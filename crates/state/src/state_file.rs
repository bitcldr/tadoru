//! The open of the state file at a start: one step, right after the start takes the lock of the
//! state root, before any part has a connection and before any task starts.
//!
//! Only its result, [`OpenedState`], opens a part at a start, so every part stays closed until the
//! step ends. The step holds `auth.gate` and `auth.lock` exclusive from its first act to its last,
//! taken as a restore takes them: the gate first, then it waits for each account command that runs.
//! A step that replaces the file also takes `prune.lock` exclusive first, so it waits for a backup
//! that reads the file, and says every [`BACKUP_WAIT_EVERY`] that it waits. A step that replaces
//! nothing takes no `prune.lock`. In order, the step:
//!
//! 1. Finishes a publication that a stop cut short, by its marker (`crate::publish`).
//! 2. Deletes a `state.sqlite.new` and a `state.sqlite.restore` that no marker names, with their
//!    side files: no publication began, so neither was ever the file.
//! 3. Decides what stands: a file, or none. A `-wal`, a `-shm` or a `-journal` with no file is a
//!    loss, and the publication of the new file moves them aside first.
//! 4. Where there is no file, makes `state.sqlite.new` whole, with every part of the file at the
//!    steps of this build, and publishes it to the absent name.
//! 5. Opens the file as an administrator, which refuses a file of another application id before
//!    SQLite reads it, and reads the version of each part. A part past the build is damage of it.
//!    A part that this build does not keep in the file refuses.
//! 6. Checks the structure of each part that it can make again: `integrity_check` of each table
//!    of the part at the version that the file holds, from the reference of the part at that
//!    version. A table that a later step adds is not looked for yet. The check of a table visits
//!    each page once, so a chain of pages that loops ends.
//! 7. Migrates each part, as an administrator. A step that meets another schema than its version
//!    names is damage. Another failure, such as the disk or a damaged page that the parts share,
//!    refuses the start.
//! 8. Reads every row of each part with each value checked, with the longest value bounded.
//! 9. Runs the salvage where step 6, 7 or 8 finds damage, with no connection to the file open: a
//!    new file with each damaged part made again by its rule, published in place of the damaged
//!    one, which goes aside.
//! 10. Lets the locks go, and gives [`OpenedState`].
//!
//! The file holds four parts today. `record_times` comes back empty where it does not read, and
//! `serials` with the mark of a lost history. `auth` and `control` are never made again: where one
//! does not read, the start refuses and leaves the file as it is, and a restore is the way back. So
//! the salvage makes a new file with `record_times` empty and the parts `auth` and `control` copied
//! whole from the damaged file, and refuses where one does not copy whole. A file that stands with
//! no part `control` refuses too: a start makes the ledger only in a new file.
//!
//! Where no file stands, the step decides by the rule of a lost file. A root that shows a first
//! start, with no side file of the state file, no `generations/current`, and no older file of the
//! ledger or of the witness, gets a new file with no mark. Any other root lost its file: the new
//! file holds the mark `witness_since` in its ledger and the mark of a lost history in its witness
//! from its first commit.

mod accounts;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod accounts_tests;
mod build;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod build_tests;
mod check;
mod ledger;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod ledger_tests;
mod restore_check;
mod serials;
#[cfg(any(test, feature = "test-support"))]
pub mod testing;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::Connection;
use sqlite_base::part::{self, Busy, Part};

use crate::ControlStore;
use crate::auth::AuthStore;
use crate::auth_lock::AuthLock;
use crate::backup::PinnedRoot;
use crate::error::StoreError;
use crate::open::Migration;
use crate::part_copy::Source;
use crate::prune_lock::PruneLock;
use crate::publish::{self, Kind, PublishError};
use crate::record_times::{RecordTimes, TimesFound, TimesStart, ZoneTimes};
use crate::witness::{SerialWitness, WitnessFound, WitnessRows, WitnessStart};
pub(crate) use ledger::{LedgerFound, LedgerScratch, scratch_ledger};
pub(crate) use serials::{Scratch, scratch_witness};
use serials::{Serials, SerialsMade};
pub use serials::{WITNESS_ENTRY_NAME, WitnessSnapshot, witness_snapshot};
use tadoru_core::UnixSeconds;

pub use accounts::{ACCOUNTS_ENTRY_NAME, accounts_can_restore, accounts_snapshot};
pub use build::{BUILD_PREFIX, Build, BuildSources, Built, restore_build, restore_built};
pub(crate) use check::Damage;
pub use ledger::{FirstSnapshot, LEDGER_ENTRY_NAME, first_snapshot};
pub use restore_check::{
    Emptying, Finishing, HERE_FOLDER, Planned, SCRATCH_PREFIX, restore_can_empty,
    restore_leftovers_removed, restore_preview,
};

/// The name of the state file in the state root, which holds the parts, for the paths that other
/// crates name in their words and their tests.
pub const STATE_FILE: &str = part::FILE;

/// The path of the state file in `state_root`, for the words of an owner type of a part, which
/// opens its part with `open_part` and never names the file itself.
pub(crate) fn file_in(state_root: &Path) -> std::path::PathBuf {
    state_root.join(part::FILE)
}

#[cfg(test)]
thread_local! {
    /// How many opens of the state file with a writer this thread began through `open_administrator`
    /// or `open_part` of `sqlite_base::part`, for the tests that hold a refusal to come before them.
    static WRITER_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Count one open of the state file on this thread, before the open runs: an open as an
/// administrator, or an open of a part with a writer. Each call of this crate to `open_administrator`
/// or to `open_part` counts itself, so a test that reads [`writer_opens_counted`] sees each. An open
/// inside `sqlite_base` itself is not counted here.
#[cfg(test)]
pub(crate) fn count_a_writer_open() {
    WRITER_OPENS.with(|opens| opens.set(opens.get().saturating_add(1)));
}

/// How many opens of the state file through `open_administrator` or `open_part` this thread began.
#[cfg(test)]
pub(crate) fn writer_opens_counted() -> usize {
    WRITER_OPENS.with(std::cell::Cell::get)
}

/// How often the step says that it still waits for a backup that holds the lock of the prune.
pub const BACKUP_WAIT_EVERY: Duration = Duration::from_secs(10);

/// The parts that this build keeps in the state file, each with its steps.
pub(crate) const PARTS: [(Part, &[Migration]); 4] = [
    (Part::Auth, crate::auth::MIGRATIONS),
    (Part::Control, crate::control::MIGRATIONS),
    (Part::RecordTimes, crate::record_times::MIGRATIONS),
    (Part::Serials, crate::witness::MIGRATIONS),
];

/// The rule of a part of [`PARTS`]: what the salvage does where the part does not read, and what a
/// version of the part past the build is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Rule {
    pub(crate) loss: Loss,
    pub(crate) later: Later,
}

/// What the salvage does with a part that does not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Loss {
    /// The part is never made again: its damage refuses the start and leaves the file as it is,
    /// and a restore is the way back.
    Refuses,
    /// The part comes back empty in the new file.
    Empty,
    /// The part comes back in the new file with the mark of a lost history from its first commit,
    /// so the history that it held can never read as none: the serial witness.
    Marked,
}

/// What a version of a part past the build is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Later {
    /// It refuses, and the file stays as it is: a later build wrote the part.
    Refuses,
    /// It is damage of the part, which its rule of a loss takes.
    Damage,
}

impl Rule {
    /// Whether the salvage makes the part again where it does not read, so the start checks its
    /// structure first.
    pub(crate) fn remade(self) -> bool {
        self.loss != Loss::Refuses
    }
}

/// The rule of `part`. The times come back empty, and a later version of them is damage. The
/// witness comes back with the mark of a lost history, and a later version of it refuses: a later
/// build wrote a history that this build must neither read nor lose. The accounts and the ledger
/// are never made again, and a later version of them refuses. The parts that are not in the file of
/// this build take the rule of the accounts, until each joins the file with its own.
pub(crate) const fn rule(part: Part) -> Rule {
    match part {
        Part::RecordTimes => Rule {
            loss: Loss::Empty,
            later: Later::Damage,
        },
        Part::Serials => Rule {
            loss: Loss::Marked,
            later: Later::Refuses,
        },
        Part::Auth | Part::Control | Part::QueryLog => Rule {
            loss: Loss::Refuses,
            later: Later::Refuses,
        },
    }
}

/// What the step waits for, which its caller says to a person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Waiting {
    /// An account command holds the lock of the accounts, and the step waits for it to end.
    Accounts,
    /// A backup holds the lock of the prune, and the step, which replaces the file, waits for it.
    /// `waited` is the time that it waited so far.
    Backup { waited: Duration },
}

/// The open of the state file at a start could not run or finish.
#[derive(Debug)]
pub enum StateFileError {
    /// A lock, the open, a check or the make of the file failed for a cause that is no damage of a
    /// part, such as the disk, permissions, a file of another program, or a damaged page that the
    /// parts share.
    Store(StoreError),
    /// The publication of a new file, or the recovery of one that a stop cut short, failed.
    Publish(PublishError),
    /// The file holds a part that this build does not keep in it, which a later build wrote.
    PartOfAnotherBuild { path: PathBuf, part: String },
    /// The marker `marker` of a restore stands, with its new file `new`: a later build began a
    /// restore here, and no code of this build finishes the publication of a restore.
    RestoreBegun { marker: PathBuf, new: PathBuf },
    /// A part that is never made again, the accounts, does not read, for the reason of `problem`.
    /// The file stays as it was.
    PartDamaged {
        path: PathBuf,
        part: Part,
        problem: String,
    },
}

impl std::fmt::Display for StateFileError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(error) => error.fmt(formatter),
            Self::Publish(error) => error.fmt(formatter),
            Self::PartOfAnotherBuild { path, part } => write!(
                formatter,
                "{}: it holds the part {part}, which this build keeps in a file of its own, so a \
                 later build wrote it. Nothing was changed. Start that build again",
                path.display()
            ),
            Self::RestoreBegun { marker, new } => write!(
                formatter,
                "{}: a later build began a restore here, and this build finishes no restore that \
                 another build began. Nothing was changed. Finish it with that build, or, with \
                 every process stopped, move {} and {} aside",
                marker.display(),
                marker.display(),
                new.display()
            ),
            Self::PartDamaged {
                path,
                part,
                problem,
            } => write!(
                formatter,
                "{}: the part {part} does not read: {problem}. A start never makes the {part} \
                 again, so nothing was changed. Restore an archive",
                path.display()
            ),
        }
    }
}

impl std::error::Error for StateFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(error) => Some(error),
            Self::Publish(error) => Some(error),
            Self::PartOfAnotherBuild { .. }
            | Self::RestoreBegun { .. }
            | Self::PartDamaged { .. } => None,
        }
    }
}

impl From<StoreError> for StateFileError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<PublishError> for StateFileError {
    fn from(error: PublishError) -> Self {
        Self::Publish(error)
    }
}

/// What the open of the state file at a start did, and the one way that the start opens a part.
#[derive(Debug)]
pub struct OpenedState {
    root: PathBuf,
    at_start: publish::AtStart,
    /// What the step found of the part `record_times` and the rows that its checks read, until
    /// [`OpenedState::record_times`] takes them.
    times: Option<(TimesFound, BTreeMap<String, ZoneTimes>)>,
    /// Whether [`OpenedState::auth`] opened the part `auth` already.
    auth_opened: bool,
    /// The version of the part `control` before the step migrated it, until
    /// [`OpenedState::control`] takes it.
    control: Option<u32>,
    /// What the step found of the part `serials`, until [`OpenedState::witness`] takes it.
    witness: Option<StepWitness>,
}

/// What the step found of the part `serials`.
#[derive(Debug)]
enum StepWitness {
    /// The step made it by its steps with no mark, in a new file or in place: no witness existed.
    Made,
    /// It read whole, with these rows.
    Read(WitnessRows),
    /// A salvage of another part copied it whole.
    Copied,
    /// A witness existed and is gone: the step made the part with the mark of a lost history, in
    /// a new file whose publication moved these names aside.
    Lost { moved: Vec<PathBuf> },
    /// It did not read, for the reason of `problem`: the salvage made it with the mark of a lost
    /// history, and moved these names aside.
    Damaged {
        moved: Vec<PathBuf>,
        problem: String,
    },
}

/// What the step did with the witness, from what a salvage made of it, beside the damaged part.
fn salvaged_witness(
    part: Option<Part>,
    problem: &str,
    moved: &[PathBuf],
    made: SerialsMade,
) -> StepWitness {
    let moved = moved.to_vec();
    match (part, made) {
        (Some(Part::Serials), _) => StepWitness::Damaged {
            moved,
            problem: problem.to_owned(),
        },
        (_, SerialsMade::Unread { problem }) => StepWitness::Damaged { moved, problem },
        (_, SerialsMade::Marked | SerialsMade::CopiedMarked) => StepWitness::Lost { moved },
        (_, SerialsMade::Plain) => StepWitness::Made,
        (_, SerialsMade::Copied | SerialsMade::Left) => StepWitness::Copied,
    }
}

impl OpenedState {
    /// The staging leftovers that the step deleted, and the publication that it finished.
    pub fn at_start(&self) -> &publish::AtStart {
        &self.at_start
    }

    /// Open the part `record_times`, with what the step found of it and the rows that its checks
    /// read. Once: a second call is refused.
    ///
    /// A part opens only from here at a start, so no part has a connection while the step runs:
    ///
    /// ```compile_fail,E0624
    /// fn opens(root: &std::path::Path) {
    ///     let _ = state::RecordTimes::open(root);
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// [`StoreError::Refused`] on a second call, and the errors of the open of a part.
    pub fn record_times(&mut self) -> Result<TimesStart, StoreError> {
        let Some((found, zones)) = self.times.take() else {
            return Err(StoreError::Refused {
                problem: String::from(
                    "the part record_times was opened from this start of the state file already",
                ),
            });
        };
        Ok(TimesStart {
            store: RecordTimes::open(&self.root)?,
            found,
            zones,
        })
    }

    /// Open the part `auth` for the server, whose writes go through the write queue of the
    /// process, each by its own deadline. Once: a second call is refused.
    ///
    /// # Errors
    ///
    /// [`StoreError::Refused`] on a second call, and the errors of the open of a part.
    pub fn auth(&mut self) -> Result<AuthStore, StoreError> {
        if std::mem::replace(&mut self.auth_opened, true) {
            return Err(StoreError::Refused {
                problem: String::from(
                    "the part auth was opened from this start of the state file already",
                ),
            });
        }
        AuthStore::open_waiting(&self.root, Busy::Handled)
    }

    /// Open the part `control`, the ledger, for the server, whose writes go through the write queue
    /// of the process, each by its own deadline. Where the step migrated the part from below
    /// migration 23, the space that the rebuild of that step left goes back, in the long slot of
    /// the write queue. Once: a second call is refused.
    ///
    /// # Errors
    ///
    /// [`StoreError::Refused`] on a second call, and the errors of the open of the ledger.
    pub fn control(&mut self) -> Result<ControlStore, StoreError> {
        let Some(before) = self.control.take() else {
            return Err(StoreError::Refused {
                problem: String::from(
                    "the part control was opened from this start of the state file already",
                ),
            });
        };
        ControlStore::open_started(&self.root, before)
    }

    /// Open the part `serials`, the serial witness, with what the step found of it beside the mark
    /// `witness_since` of `control`, and its rows. Once: a second call is refused.
    ///
    /// - A part that the step made with no mark: [`WitnessFound::First`].
    /// - A part that the step made with the mark of a lost history: [`WitnessFound::Lost`], or
    ///   [`WitnessFound::Damaged`] where it did not read, with the names that moved aside.
    /// - A part that read, or that a salvage copied whole: [`WitnessFound::Marked`] beside the mark.
    ///   With no mark, [`WitnessFound::Lost`] where the store row holds the mark of a lost history,
    ///   which only a loss writes, and [`WitnessFound::Unmarked`] where it does not.
    ///
    /// # Errors
    ///
    /// [`StoreError::Refused`] on a second call, and the errors of the open of a part and of the
    /// reads of the mark, the store row and the rows.
    pub fn witness(&mut self, control: &ControlStore) -> Result<WitnessStart, StoreError> {
        let Some(step) = self.witness.take() else {
            return Err(StoreError::Refused {
                problem: String::from(
                    "the part serials was opened from this start of the state file already",
                ),
            });
        };
        let store = SerialWitness::open(&self.root)?;
        let (found, rows) = match step {
            StepWitness::Made => (WitnessFound::First, None),
            StepWitness::Lost { moved } => (WitnessFound::Lost { moved }, None),
            StepWitness::Damaged { moved, problem } => {
                (WitnessFound::Damaged { moved, problem }, None)
            }
            StepWitness::Read(rows) => (judged(control, &store)?, Some(rows)),
            StepWitness::Copied => (judged(control, &store)?, None),
        };
        let rows = match rows {
            Some(rows) => rows,
            None => store.read_all()?,
        };
        Ok(WitnessStart { store, found, rows })
    }
}

/// Steps 5 and 6 of the part `serials` on `connection` to the state file `path`: its version, and
/// `integrity_check` of each of its tables at that version. `Ok(Err(problem))` where the part does
/// not read. For the read of the witness with no writer, which checks what a start checks.
///
/// # Errors
///
/// [`StoreError::PartFromTheFuture`] for a part past the build, and every error of a statement
/// that is no damage of the part.
pub(crate) fn structure_of_witness(
    connection: &Connection,
    path: &Path,
) -> Result<Result<(), String>, StoreError> {
    match check::structure(connection, path, Part::Serials, crate::witness::MIGRATIONS) {
        Ok(checked) => Ok(checked),
        Err(StateFileError::Store(error)) => Err(error),
        Err(error) => Err(StoreError::Failed {
            operation: "checking the serial witness",
            problem: error.to_string(),
        }),
    }
}

/// Step 8 of the part `serials` on `connection`, inside a read that the caller holds: its schema,
/// its store row and every row. `Ok(Err(problem))` where the part does not read.
///
/// # Errors
///
/// A read that fails for a cause that is no damage of the part.
pub(crate) fn witness_rows_read(
    connection: &Connection,
) -> Result<Result<(crate::witness::WitnessFile, WitnessRows), String>, StoreError> {
    serials::rows_read(connection)
}
/// Open the part `serials` that a restore left under `state_root`, for the process of the restore
/// after its merge: what a start finds of it beside the mark `witness_since` of `control`, and its
/// rows. The restore holds the lock of the accounts and its files are in place, so this runs no
/// step and takes no lock. `None` where the state file holds no part.
///
/// # Errors
///
/// The errors of [`SerialWitness::open_at_restore`], and of the reads of the mark, the store row
/// and the rows.
pub fn witness_at_restore(
    state_root: &Path,
    control: &ControlStore,
) -> Result<Option<WitnessStart>, StoreError> {
    let Some(store) = SerialWitness::open_at_restore(state_root)? else {
        return Ok(None);
    };
    let found = judged(control, &store)?;
    let rows = store.read_all()?;
    Ok(Some(WitnessStart { store, found, rows }))
}

/// What a part that reads is, beside the mark `witness_since` of `control`.
fn judged(control: &ControlStore, store: &SerialWitness) -> Result<WitnessFound, StoreError> {
    if control.witness_since()?.is_some() {
        return Ok(WitnessFound::Marked);
    }
    Ok(match store.file()?.history_lost {
        Some(_) => WitnessFound::Lost { moved: Vec::new() },
        None => WitnessFound::Unmarked,
    })
}

/// Open the state file of `state_root` at a start, by the steps of this module. `waiting` runs
/// where the step waits for an account command, and where it waits for a backup, at the start of
/// the wait and every [`BACKUP_WAIT_EVERY`] after it, so the caller can say why the start waits.
///
/// The caller holds the lock of the state root, and no part of its process has a connection to the
/// file.
///
/// # Errors
///
/// [`StateFileError`]: the file is then as the last act that ended left it, and the next start goes
/// on from there.
pub fn open_at_start(
    state_root: &Path,
    waiting: &mut dyn FnMut(Waiting),
) -> Result<OpenedState, StateFileError> {
    let held = AuthLock::take_waiting(state_root, || waiting(Waiting::Accounts))?;
    // A publication to finish replaces the file, so the backups go first.
    let mut backups = match publish::pending(state_root)? {
        Some(_) => Some(backups_held_off(state_root, waiting)?),
        None => None,
    };
    // The marker of a restore that a later build began: the words say what to do, since no code of
    // this build finishes it.
    let at_start = publish::at_start(state_root, &held).map_err(|error| match error {
        PublishError::RestorePending { marker, .. } => StateFileError::RestoreBegun {
            marker,
            new: state_root.join(publish::RESTORE_FILE),
        },
        error => error.into(),
    })?;
    older_accounts(state_root);
    older_witness(state_root);
    older_ledger(state_root);
    let file = state_root.join(part::FILE);
    let (times, witness, control) = match stands(&file)? {
        false => {
            let orphans = side_names(&file)
                .iter()
                .any(|side| stands(side).unwrap_or(true));
            // The rule of a lost file. A side file is evidence that a file stood, with a witness
            // that is gone, and so is each other name that only a start that ran leaves. Then the
            // ledger comes back with the mark `witness_since` and the witness with the mark of a
            // lost history, both from the first commit of the new file, and never as a first make.
            let lost = orphans || !shows_a_first_start(state_root)?;
            let at = serials::now();
            let plan = match lost {
                true => Plan::steps(Serials::Marked { at }, Control::Marked { at }),
                false => Plan::steps(Serials::Plain, Control::Steps),
            };
            let backups = held_off(&mut backups, state_root, waiting)?;
            let (published, _, control) =
                fresh(state_root, Kind::Made, &held, backups.as_ref(), &plan)?;
            let witness = match lost {
                true => StepWitness::Lost {
                    moved: published.moved.clone(),
                },
                false => StepWitness::Made,
            };
            let times = match orphans {
                false => TimesFound::Made,
                true => TimesFound::Orphans {
                    moved: published.moved,
                },
            };
            ((times, BTreeMap::new()), witness, control)
        }
        true => {
            // A file with no witness beside the mark: a witness existed, so the part comes back
            // with the mark of a lost history in a new file, and never plain in place.
            let mut no_witness = |mark: bool| match mark {
                true => Ok(check::NoWitness::Lost),
                false => Ok(check::NoWitness::Make),
            };
            let (part, problem) =
                match check::parts(state_root, check::Reach::Rows, &mut no_witness)? {
                    check::Checked::Whole {
                        zones,
                        witness,
                        made,
                        control,
                    } => {
                        let witness = match (made, witness) {
                            (false, Some((_, rows))) => StepWitness::Read(rows),
                            _ => StepWitness::Made,
                        };
                        drop(backups);
                        drop(held);
                        return Ok(OpenedState {
                            root: state_root.to_path_buf(),
                            at_start,
                            times: Some((TimesFound::Read, zones)),
                            auth_opened: false,
                            control: Some(control),
                            witness: Some(witness),
                        });
                    }
                    check::Checked::Damaged { part, problem } => (Some(part), problem),
                    check::Checked::WitnessLost => (None, String::from(NO_WITNESS)),
                };
            let at = serials::now();
            // The mark `witness_since` of a copied witness with no part is read from the ledger
            // that the salvage copied, in the new file.
            let serials = match part {
                Some(Part::Serials) | None => Serials::Marked { at },
                Some(_) => Serials::Copied {
                    from: file.clone(),
                    at,
                    mark: false,
                },
            };
            let backups = held_off(&mut backups, state_root, waiting)?;
            let found = Found {
                part,
                problem: &problem,
            };
            let (moved, made, control) = salvage(
                state_root,
                &held,
                backups.as_ref(),
                found,
                Accounts::Kept,
                serials,
            )?;
            let witness = match part {
                None => StepWitness::Lost {
                    moved: moved.clone(),
                },
                Some(_) => salvaged_witness(part, &problem, &moved, made),
            };
            (
                (TimesFound::Damaged { moved, problem }, BTreeMap::new()),
                witness,
                control,
            )
        }
    };
    drop(backups);
    drop(held);
    Ok(OpenedState {
        root: state_root.to_path_buf(),
        at_start,
        times: Some(times),
        auth_opened: false,
        control: Some(control),
        witness: Some(witness),
    })
}

/// Put the parts of the state file of the state root `pinned` in the state that a restore gives
/// them, under its mark: the part `record_times` empty, and the part `auth` with the accounts of the
/// archive where `accounts` names their staged database, with every session of the archive ended.
/// Where `accounts` is `None`, the accounts of the node stay, with their sessions.
///
/// The restore holds the claim of the state root, the hold `held` of the accounts and `backups`, its
/// hold of the lock of the prune where the state root has one. The acts go by the path of the root,
/// and each group of them runs only where that path still names the root that `pinned` holds open.
/// It finishes first a publication of a start or a salvage that a stop cut short, and deletes a
/// staged file that no marker names, as a start does. Then:
///
/// - Where no file stands, it makes one where the archive carries its accounts, which go into it,
///   and where the witness comes back with the mark of a lost history, which its first commit
///   holds. Else it makes none: the next start makes the file with every part empty.
/// - Where the archive carries its accounts, it makes a new file with them and the times empty,
///   by the salvage of a start, and the file of the node goes aside unread. No page of the
///   accounts of the node is read, so a damaged one never stops the restore under its mark.
/// - Else, where the file reads by steps 5 to 7 of a start, it deletes every point and row of the
///   times in one write, and the accounts of the node stay.
/// - Else, where the times or a page that the parts share do not read, it makes a new file by the
///   salvage of a start, with the times empty and the accounts of the node copied whole, and the
///   old file goes aside.
///
/// A run again does the same. [`restore_can_empty`] runs the same checks before the mark on a copy,
/// the copy of the accounts of the node by a salvage included, so a file that this refuses refuses
/// the restore there.
///
/// # Errors
///
/// The error of the publication, [`StateFileError::PartOfAnotherBuild`],
/// [`StateFileError::PartDamaged`], and the errors of the open, of a check, of a copy or of a write
/// where they are no damage.
pub fn restore_parts(
    pinned: &PinnedRoot,
    held: &AuthLock,
    backups: Option<&PruneLock>,
    accounts: Option<&Path>,
    witness: RestoreWitness,
) -> Result<Restored, StateFileError> {
    // Each act below goes by the path of the state root, so each group of them runs only where the
    // path still names the root that the restore holds, and no link to another.
    pinned.still_at_its_path()?;
    let at_start = crate::publish::at_start(pinned.path(), held)?;
    let (times, accounts, witness) = restored(pinned, held, backups, accounts, witness)?;
    Ok(Restored {
        finished: at_start.finished,
        times,
        accounts,
        witness,
    })
}

/// Finish a publication of a new state file that a stop cut short, for the preflight of a restore
/// before its mark: the act that each start runs first, under the claim of the state root `pinned`
/// and the hold of the accounts `held`. It decides nothing, because the marker named the new file
/// before the stop, so a restore that refuses after it leaves the file that the next start makes.
/// The preflight then reads the witness of the file that stands. [`restore_parts`] runs the same
/// act again, which finds nothing where this one ran.
///
/// # Errors
///
/// [`StateFileError::Publish`] where the marker is one of a restore, or the finish fails, and the
/// error of a path that no longer names the root.
pub fn restore_finish(
    pinned: &PinnedRoot,
    held: &AuthLock,
) -> Result<Option<crate::publish::Finished>, StateFileError> {
    pinned.still_at_its_path()?;
    Ok(crate::publish::at_start(pinned.path(), held)?.finished)
}

/// The acts of [`restore_parts`], after the finish of a publication.
fn restored(
    pinned: &PinnedRoot,
    held: &AuthLock,
    backups: Option<&PruneLock>,
    accounts: Option<&Path>,
    witness: RestoreWitness,
) -> Result<(TimesEmptied, AccountsRestored, WitnessRestored), StateFileError> {
    let state_root = pinned.path();
    let file = state_root.join(part::FILE);
    pinned.still_at_its_path()?;
    if !stands(&file)? {
        // A part that the preflight read and that is gone with the file now is a loss: the part
        // comes back with the mark, and never as no part with no mark.
        let serials = match witness {
            RestoreWitness::Lost { at } => Serials::Marked { at: at.value() },
            RestoreWitness::Kept => Serials::Marked { at: serials::now() },
            RestoreWitness::Unmade => Serials::Left,
        };
        if accounts.is_none() && matches!(serials, Serials::Left) {
            return Ok((
                TimesEmptied::NoFile,
                AccountsRestored::Kept,
                WitnessRestored::Unmade,
            ));
        }
        pinned.still_at_its_path()?;
        let plan = Plan {
            accounts: accounts.map(|source| (source.to_path_buf(), Source::Alone)),
            control: Control::Steps,
            serials,
        };
        let (published, made, _) = fresh(state_root, Kind::Made, held, backups, &plan)?;
        let restored = match accounts {
            Some(_) => AccountsRestored::Made,
            None => AccountsRestored::Kept,
        };
        return Ok((
            TimesEmptied::NoFile,
            restored,
            witness_restored(made, published.moved),
        ));
    }
    // How a new file makes the witness: copied whole from the node where it stays, with the mark
    // where it does not read, with the mark where it is lost, and none where there is none.
    let at = match witness {
        RestoreWitness::Lost { at } => at.value(),
        RestoreWitness::Kept | RestoreWitness::Unmade => serials::now(),
    };
    let anew = |damaged: Option<Part>| match (witness, damaged) {
        (RestoreWitness::Unmade, _) => Serials::Left,
        (RestoreWitness::Lost { .. }, _) | (RestoreWitness::Kept, Some(Part::Serials)) => {
            Serials::Marked { at }
        }
        (RestoreWitness::Kept, _) => Serials::Copied {
            from: file.clone(),
            at,
            mark: true,
        },
    };
    // The accounts of the archive go into a new file, with the times empty, and the file of the
    // node goes aside: no page of the accounts of the node is read, so none that no check read can
    // stop the restore under its mark.
    if let Some(source) = accounts {
        pinned.still_at_its_path()?;
        let found = Found {
            part: None,
            problem: REPLACED,
        };
        let (moved, made, _) = salvage(
            state_root,
            held,
            backups,
            found,
            Accounts::From(source),
            anew(None),
        )?;
        let witness = witness_restored(made, moved.clone());
        return Ok((
            TimesEmptied::Replaced { moved },
            AccountsRestored::Put,
            witness,
        ));
    }
    let mut no_witness = |_: bool| {
        Ok(match witness {
            // A part that the preflight read and that the file no longer holds is a loss.
            RestoreWitness::Lost { .. } | RestoreWitness::Kept => check::NoWitness::Lost,
            RestoreWitness::Unmade => check::NoWitness::Leave,
        })
    };
    let (part, problem) = match check::parts(state_root, check::Reach::Migrated, &mut no_witness) {
        // A lost witness whose part does not hold the mark yet comes back with it in a new file,
        // and never in place: the publication holds the decision whole.
        Ok(check::Checked::Whole {
            witness: Some((file, _)),
            ..
        }) if matches!(witness, RestoreWitness::Lost { .. }) && file.history_lost.is_none() => {
            (Some(Part::Serials), String::from(LOST_HERE))
        }
        Ok(check::Checked::Whole { witness: rows, .. }) => {
            pinned.still_at_its_path()?;
            match RecordTimes::open(state_root).and_then(|times| times.empty()) {
                Ok(points) => {
                    let kept = match rows {
                        Some(_) => WitnessRestored::Kept,
                        None => WitnessRestored::Unmade,
                    };
                    return Ok((TimesEmptied::Points(points), AccountsRestored::Kept, kept));
                }
                Err(error) => (
                    Some(Part::RecordTimes),
                    Damage::of(&error).ok_or(StateFileError::Store(error))?,
                ),
            }
        }
        Ok(check::Checked::Damaged { part, problem }) => (Some(part), problem),
        Ok(check::Checked::WitnessLost) => {
            let problem = match witness {
                RestoreWitness::Kept => GONE_HERE,
                RestoreWitness::Lost { .. } | RestoreWitness::Unmade => NO_WITNESS,
            };
            (Some(Part::Serials), String::from(problem))
        }
        // A page that the parts share: the start refuses it, and the restore is the way back.
        Err(StateFileError::Store(error @ StoreError::NotADatabase { .. })) => {
            (None, error.to_string())
        }
        Err(error) => return Err(error),
    };
    pinned.still_at_its_path()?;
    let found = Found {
        part,
        problem: &problem,
    };
    let (moved, made, _) = salvage(state_root, held, backups, found, Accounts::Kept, anew(part))?;
    let witness = witness_restored(made, moved.clone());
    Ok((
        TimesEmptied::Salvaged { moved, problem },
        AccountsRestored::Kept,
        witness,
    ))
}

/// What a restore did with the witness, from what the make of a new file did with it.
fn witness_restored(made: SerialsMade, moved: Vec<PathBuf>) -> WitnessRestored {
    match made {
        SerialsMade::Copied => WitnessRestored::Kept,
        SerialsMade::Left | SerialsMade::Plain => WitnessRestored::Unmade,
        SerialsMade::Marked | SerialsMade::CopiedMarked => WitnessRestored::Marked {
            moved,
            problem: None,
        },
        SerialsMade::Unread { problem } => WitnessRestored::Marked {
            moved,
            problem: Some(problem),
        },
    }
}

/// Warn, once for a start, where the ledger of an older build stands in `state_root`: this build
/// keeps the ledger in the state file and never opens that file.
fn older_ledger(state_root: &Path) {
    let older = state_root.join(crate::control::FILE);
    if std::fs::symlink_metadata(&older).is_ok() {
        tracing::warn!(
            target: "state::open",
            file = %older.display(),
            "this file holds the ledger of an older build, which kept it in a file of its own, \
             and this build does not read it: the ledger of this build is in the state file"
        );
    }
}

/// Whether `state_root` shows a first start: no state file and no side file of it, no
/// `generations/current`, and no older file of the ledger or of the witness. Each of those is left
/// only where a start ran, so a root that shows any of them lost its state file. A root that a
/// person emptied by hand reads as new.
///
/// # Errors
///
/// A look at a name that fails for another cause than its absence.
pub(crate) fn shows_a_first_start(state_root: &Path) -> Result<bool, StoreError> {
    let file = state_root.join(part::FILE);
    let names = std::iter::once(file.clone())
        .chain(side_names(&file))
        .chain([
            state_root.join("generations").join("current"),
            state_root.join(crate::control::FILE),
            state_root.join(crate::witness::FILE),
        ]);
    for name in names {
        if stands(&name)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Warn, once for a start, where the file of the serial witness of an older build stands in
/// `state_root`: this build keeps the witness in the state file and never reads that file.
fn older_witness(state_root: &Path) {
    let older = state_root.join(crate::witness::FILE);
    if std::fs::symlink_metadata(&older).is_ok() {
        tracing::warn!(
            target: "state::open",
            file = %older.display(),
            "this file holds the serial witness of an older build, which kept it in a file of its \
             own, and this build does not read it: the witness of this build is in the state file"
        );
    }
}

/// Why the step makes the witness again where the file holds no part beside the mark.
const NO_WITNESS: &str =
    "the state file holds no serial witness, though the mark witness_since says that one existed";

/// Why a restore makes the witness again where its preflight read the part of the node and the
/// state file holds none now.
const GONE_HERE: &str = "the restore read the serial witness of the node before its mark, and the state file holds it no more";

/// Why a restore makes the witness again where it decided a loss and the part has no mark yet.
const LOST_HERE: &str = "the restore found the serial witness of the node lost, and the part does not hold the mark yet";

/// What a restore does with the serial witness, decided before its mark from what stands on the
/// node, the copy of the archive and the mark `witness_since` that the restore puts back. The
/// binary decides it, and [`restore_parts`] carries it into each path that makes or keeps the part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreWitness {
    /// The part of the node reads, and stays with its rows and any mark of a loss that it holds.
    /// A copy of it that a new file finds damaged takes the mark of a lost history.
    Kept,
    /// The witness of the node is lost, or a copy comes to a node with none: the part comes back
    /// with the mark of a lost history at `at`.
    Lost { at: UnixSeconds },
    /// The node has no witness and the archive none to merge: no part. The next start is a first
    /// start.
    Unmade,
}

/// What [`restore_parts`] did with the serial witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessRestored {
    /// The part of the node stays, in place or copied whole into a new file.
    Kept,
    /// The part came back with the mark of a lost history, in a new file whose publication moved
    /// `moved` aside. `problem` says why where the copy of the part of the node did not read.
    Marked {
        moved: Vec<PathBuf>,
        problem: Option<String>,
    },
    /// No part stands.
    Unmade,
}
/// Warn, once for a start, where the file of the accounts of an older build stands in
/// `state_root`: this build keeps the accounts in the state file and never reads that file, so a
/// person makes each account again by hand.
fn older_accounts(state_root: &Path) {
    let older = state_root.join(crate::auth::FILE);
    if std::fs::symlink_metadata(&older).is_ok() {
        tracing::warn!(
            target: "state::open",
            file = %older.display(),
            "this file holds the accounts of an older build, which kept them in a file of their \
             own, and this build does not read it: make each account again by hand with `tadoru \
             accounts add`, then delete the file"
        );
    }
}

/// Why a restore makes a new state file where the archive carries its accounts: the words of the
/// log of [`salvage`].
const REPLACED: &str = "the archive puts its accounts in place of those of the node";

/// What [`restore_parts`] did: the publication that it finished first, where a marker stood, the
/// empty of the times, and the accounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    pub finished: Option<publish::Finished>,
    pub times: TimesEmptied,
    pub accounts: AccountsRestored,
    pub witness: WitnessRestored,
}

/// What [`restore_parts`] did with the accounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountsRestored {
    /// The archive carries none that this run opened: the accounts of the node stay, with their
    /// sessions.
    Kept,
    /// The accounts of the archive took the place of those of the node in a new file, and the
    /// sessions of the archive ended.
    Put,
    /// No state file stood: the restore made one with the accounts of the archive, whose sessions
    /// ended.
    Made,
}

/// What the empty of [`restore_parts`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimesEmptied {
    /// No state file stood before the restore. The next start makes the part.
    NoFile,
    /// The part read, and this many points went with their rows.
    Points(usize),
    /// The file did not read. It is empty in a new file, and the old one went aside.
    Salvaged {
        moved: Vec<PathBuf>,
        problem: String,
    },
    /// The archive carries its accounts: a new file holds them with no time, and the file of the
    /// node went aside, with these names, unread.
    Replaced { moved: Vec<PathBuf> },
}

/// Where the part `auth` of the new file of a salvage comes from.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Accounts<'a> {
    /// The part of the damaged file, copied whole with its sessions: the accounts of the node.
    Kept,
    /// The database of the part alone at this path, as an archive carries it, which a restore
    /// puts in place of the accounts of the node. Its sessions end.
    From(&'a Path),
}

/// What a salvage found: the first part that the checks found damaged, none where a page that the
/// parts share does not read or where a restore puts the accounts of its archive in place, and why,
/// in words for the log.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Found<'a> {
    pub(crate) part: Option<Part>,
    pub(crate) problem: &'a str,
}

/// Make a new file in place of the damaged one, with each damaged part made again by its rule,
/// and publish it, of the kind "a salvage". The damaged file and its side files go aside. `held`
/// is the hold of the accounts that the caller took exclusive, and `backups` its hold of the lock
/// of the prune, `None` where the state root holds no such lock: a start and a restore pass theirs,
/// so the salvage takes no lock of its own, never waits for its own process, and no account command
/// writes the file during the copy. Gives the names that it moved aside.
///
/// The part `record_times` comes back empty. The part `auth` comes from `accounts`: copied whole
/// from the damaged file, which is never made again, or from a database of the part alone. The
/// part `control` is copied whole from the damaged file, which is never made again either. Where
/// one does not copy whole, the new file is deleted, the damaged file stays as it is, and the
/// salvage refuses. Gives the names that it moved aside, what it made of the witness, and the
/// version of the ledger that it copied.
///
/// # Errors
///
/// [`StateFileError::PartDamaged`] where the accounts or the ledger do not copy whole, and the
/// errors of the make, of the copy and of the publication.
fn salvage(
    state_root: &Path,
    held: &AuthLock,
    backups: Option<&PruneLock>,
    found: Found<'_>,
    accounts: Accounts<'_>,
    serials: Serials,
) -> Result<(Vec<PathBuf>, SerialsMade, u32), StateFileError> {
    let Found { part, problem } = found;
    let damaged = part.map_or("", Part::name);
    match accounts {
        Accounts::Kept => tracing::warn!(
            target: "state::open",
            file = %state_root.join(part::FILE).display(),
            damaged,
            problem,
            "the state file does not read whole, so a new file takes its place with the part \
             record_times empty, the parts auth and control copied whole from the file, and the \
             serial witness copied whole where it reads, else made with the mark of a lost \
             history, and the damaged file goes aside"
        ),
        Accounts::From(_) => tracing::info!(
            target: "state::open",
            file = %state_root.join(part::FILE).display(),
            problem,
            "a restore puts the accounts of its archive in a new state file with the part \
             record_times empty, and the file of the node goes aside unread"
        ),
    }
    // The file of the node goes aside with what it holds of the accounts: the publication gives it
    // and its side files the mode of a database before it moves them.
    let accounts = match accounts {
        Accounts::Kept => (state_root.join(part::FILE), Source::Whole),
        Accounts::From(path) => (path.to_path_buf(), Source::Alone),
    };
    let plan = Plan {
        accounts: Some(accounts),
        control: Control::Copied(state_root.join(part::FILE)),
        serials,
    };
    fresh(state_root, Kind::Salvage, held, backups, &plan)
        .map(|(published, serials, control)| (published.moved, serials, control))
}

/// How [`fresh`] makes the parts of a new file. The times always come back empty, by their steps.
#[derive(Debug, Clone)]
struct Plan {
    /// The source of the part `auth`, a whole state file or a database of the part alone, which a
    /// salvage and a restore copy, since the accounts are never made again. `None` for a first
    /// make, which makes them by their steps.
    accounts: Option<(PathBuf, Source)>,
    /// How the part `control` is made.
    control: Control,
    /// How the part `serials` is made. Where the ledger is copied, a copy of the witness that finds
    /// no part goes by the mark `witness_since` of the copied ledger.
    serials: Serials,
}

impl Plan {
    /// The plan of a make with no file: every part by its steps, the ledger as `control` says, and
    /// the witness as `serials` says.
    fn steps(serials: Serials, control: Control) -> Self {
        Self {
            accounts: None,
            control,
            serials,
        }
    }
}

/// How [`fresh`] makes the part `control`, the ledger.
#[derive(Debug, Clone)]
enum Control {
    /// By its steps, with no row: a first start.
    Steps,
    /// By its steps, with the mark `witness_since` at `at` from the first commit of the new file:
    /// a file that a start lost.
    Marked { at: i64 },
    /// Copied whole from the state file at this path, which the salvage moves aside. A ledger that
    /// does not copy whole refuses.
    Copied(PathBuf),
}

/// Make the part `control` in the new file `new`, open on `connection`, as `how` says, and give the
/// version of the ledger before the steps: that of the copy, 0 for a make.
fn made_ledger(connection: &Connection, new: &Path, how: &Control) -> Result<u32, StateFileError> {
    match how {
        Control::Steps => {
            part::migrate_part(connection, new, Part::Control, crate::control::MIGRATIONS)?;
            Ok(0)
        }
        Control::Marked { at } => {
            part::migrate_part(connection, new, Part::Control, crate::control::MIGRATIONS)?;
            ledger::marked(connection, *at)?;
            Ok(0)
        }
        Control::Copied(from) => ledger::copied_ledger(connection, new, from, Source::Whole),
    }
}

/// Make `state.sqlite.new` whole, with every part of [`PARTS`] at the steps of this build, each as
/// `plan` says, close it, and publish it as `kind`. A new file that does not publish is deleted
/// where the make, the steps or the copy fail, as a staging leftover: the next start would delete
/// it too. Gives what the publication moved, what the make did with the witness, and the version of
/// the ledger before its steps.
fn fresh(
    state_root: &Path,
    kind: Kind,
    held: &AuthLock,
    backups: Option<&PruneLock>,
    plan: &Plan,
) -> Result<(publish::Published, SerialsMade, u32), StateFileError> {
    let _ = backups;
    let new = state_root.join(kind.new_file());
    let made = part::make(&new)
        .map_err(StateFileError::from)
        .and_then(|connection| {
            let mut witness = SerialsMade::Left;
            let mut control = 0;
            for (part, steps) in PARTS {
                match (part, &plan.accounts) {
                    (Part::Auth, Some((source, shape))) => {
                        copied_accounts(&connection, &new, source, *shape)?;
                    }
                    (Part::Control, _) => {
                        control = made_ledger(&connection, &new, &plan.control)?;
                    }
                    (Part::Serials, _) => {
                        let how = match (&plan.serials, &plan.control) {
                            (Serials::Copied { from, at, .. }, Control::Copied(_)) => {
                                Serials::Copied {
                                    from: from.clone(),
                                    at: *at,
                                    mark: ledger::mark_in(&connection, &new)?,
                                }
                            }
                            (how, _) => how.clone(),
                        };
                        witness = serials::made(&connection, &new, &how)?;
                    }
                    _ => {
                        part::migrate_part(&connection, &new, part, steps)?;
                    }
                }
            }
            connection
                .close()
                .map_err(|(_, error)| StoreError::unopenable(&new, &error))?;
            Ok((witness, control))
        });
    let (witness, control) = match made {
        Ok(made) => made,
        Err(error) => {
            for name in std::iter::once(new.clone()).chain(side_names(&new)) {
                let _ = std::fs::remove_file(name);
            }
            return Err(error);
        }
    };
    Ok((publish::publish(state_root, kind, held)?, witness, control))
}

/// Copy the part `auth` of `source` into the new file `new`, open on `connection`, and bring it to
/// the steps of this build. A source of the part alone, as an archive carries it, loses its
/// sessions: a session is one node's.
fn copied_accounts(
    connection: &Connection,
    new: &Path,
    source: &Path,
    shape: Source,
) -> Result<(), StateFileError> {
    accounts::attached_copy(connection, new, source, shape)?;
    part::migrate_part(connection, new, Part::Auth, crate::auth::MIGRATIONS)?;
    if shape == Source::Alone {
        connection
            .execute("DELETE FROM main.sessions", [])
            .map_err(|error| StoreError::failed("ending the sessions of an archive", &error))?;
    }
    Ok(())
}

/// The hold of the lock of the prune that `backups` holds, taken now where it holds none: a step
/// that replaces the file waits for the backups first.
fn held_off<'a>(
    backups: &'a mut Option<Option<PruneLock>>,
    state_root: &Path,
    waiting: &mut dyn FnMut(Waiting),
) -> Result<&'a Option<PruneLock>, StateFileError> {
    if backups.is_none() {
        *backups = Some(backups_held_off(state_root, waiting)?);
    }
    Ok(backups.get_or_insert(None))
}

/// Take `prune.lock` exclusive, waiting for each backup that holds it shared. `None` where the
/// state root holds no such lock, so no backup can hold it. The wait runs on a thread of its own,
/// so this thread says every [`BACKUP_WAIT_EVERY`] that it still waits.
fn backups_held_off(
    state_root: &Path,
    waiting: &mut dyn FnMut(Waiting),
) -> Result<Option<PruneLock>, StateFileError> {
    enum Took {
        Waits,
        Done(Result<Option<PruneLock>, StoreError>),
    }
    let (sent, received) = std::sync::mpsc::channel();
    let root = state_root.to_path_buf();
    let taker = std::thread::spawn(move || {
        let waits = sent.clone();
        let took = PruneLock::take_waiting(&root, || {
            let _ = waits.send(Took::Waits);
        });
        let _ = sent.send(Took::Done(took));
    });
    let started = std::time::Instant::now();
    let took = loop {
        match received.recv_timeout(BACKUP_WAIT_EVERY) {
            Ok(Took::Done(took)) => break took,
            Ok(Took::Waits) => waiting(Waiting::Backup {
                waited: started.elapsed(),
            }),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => waiting(Waiting::Backup {
                waited: started.elapsed(),
            }),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                break Err(StoreError::Failed {
                    operation: "taking the lock of the prune",
                    problem: String::from("the thread that waited for it ended with no answer"),
                });
            }
        }
    };
    let _ = taker.join();
    Ok(took?)
}

/// Whether a name stands at `path`, a link as a link.
fn stands(path: &Path) -> Result<bool, StoreError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(StoreError::unopenable(path, &error)),
    }
}

/// The `-wal`, the `-shm` and the `-journal` of the database at `path`.
fn side_names(path: &Path) -> [PathBuf; 3] {
    ["-wal", "-shm", "-journal"].map(|side| {
        let mut name = path.as_os_str().to_owned();
        name.push(side);
        PathBuf::from(name)
    })
}
