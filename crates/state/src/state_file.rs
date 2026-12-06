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
//! The file holds two parts today. `record_times` comes back empty where it does not read. `auth`
//! is never made again: where it does not read, the start refuses and leaves the file as it is, and
//! a restore is the way back. So the salvage makes a new file with `record_times` empty and the
//! part `auth` copied whole from the damaged file, and refuses where `auth` does not copy whole.

mod accounts;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod accounts_tests;
mod check;
mod modes;
mod restore_check;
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

use crate::auth::AuthStore;
use crate::auth_lock::AuthLock;
use crate::backup::PinnedRoot;
use crate::error::StoreError;
use crate::open::Migration;
use crate::part_copy::Source;
use crate::prune_lock::PruneLock;
use crate::publish::{self, Kind, PublishError};
use crate::record_times::{RecordTimes, TimesFound, TimesStart, ZoneTimes};

pub use accounts::{ACCOUNTS_ENTRY_NAME, accounts_can_restore, accounts_snapshot};
pub(crate) use check::Damage;
pub use restore_check::{Emptying, Finishing, Planned, SCRATCH_PREFIX, restore_can_empty};

/// How often the step says that it still waits for a backup that holds the lock of the prune.
pub const BACKUP_WAIT_EVERY: Duration = Duration::from_secs(10);

/// The parts that this build keeps in the state file, each with its steps.
pub(crate) const PARTS: [(Part, &[Migration]); 2] = [
    (Part::Auth, crate::auth::MIGRATIONS),
    (Part::RecordTimes, crate::record_times::MIGRATIONS),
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
/// accounts are never made again, and a later version of them refuses. The parts that are not in
/// the file of this build take the rule of the accounts, until each joins the file with its own.
pub(crate) const fn rule(part: Part) -> Rule {
    match part {
        Part::RecordTimes => Rule {
            loss: Loss::Empty,
            later: Later::Damage,
        },
        Part::Auth | Part::Control | Part::Serials | Part::QueryLog => Rule {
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
    let file = state_root.join(part::FILE);
    let found = match stands(&file)? {
        false => {
            let orphans = side_names(&file)
                .iter()
                .any(|side| stands(side).unwrap_or(true));
            let backups = held_off(&mut backups, state_root, waiting)?;
            let published = fresh(state_root, Kind::Made, &held, backups.as_ref(), &|_| {
                Made::Steps
            })?;
            match orphans {
                false => (TimesFound::Made, BTreeMap::new()),
                true => (
                    TimesFound::Orphans {
                        moved: published.moved,
                    },
                    BTreeMap::new(),
                ),
            }
        }
        true => match check::parts(state_root, check::Reach::Rows)? {
            check::Checked::Whole { zones } => (TimesFound::Read, zones),
            check::Checked::Damaged { part, problem } => {
                let backups = held_off(&mut backups, state_root, waiting)?;
                let moved = salvage(
                    state_root,
                    &held,
                    backups.as_ref(),
                    Found {
                        part: Some(part),
                        problem: &problem,
                    },
                    Accounts::Kept,
                )?;
                (TimesFound::Damaged { moved, problem }, BTreeMap::new())
            }
        },
    };
    drop(backups);
    drop(held);
    Ok(OpenedState {
        root: state_root.to_path_buf(),
        at_start,
        times: Some(found),
        auth_opened: false,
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
/// - Where no file stands, it makes one, with the accounts of the archive, where the archive carries
///   them. Else it makes none: the next start makes the file with every part empty.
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
) -> Result<Restored, StateFileError> {
    // Each act below goes by the path of the state root, so each group of them runs only where the
    // path still names the root that the restore holds, and no link to another.
    pinned.still_at_its_path()?;
    let at_start = crate::publish::at_start(pinned.path(), held)?;
    let (times, accounts) = restored(pinned, held, backups, accounts)?;
    Ok(Restored {
        finished: at_start.finished,
        times,
        accounts,
    })
}

/// The acts of [`restore_parts`], after the finish of a publication.
fn restored(
    pinned: &PinnedRoot,
    held: &AuthLock,
    backups: Option<&PruneLock>,
    accounts: Option<&Path>,
) -> Result<(TimesEmptied, AccountsRestored), StateFileError> {
    let state_root = pinned.path();
    pinned.still_at_its_path()?;
    if !stands(&state_root.join(part::FILE))? {
        let Some(source) = accounts else {
            return Ok((TimesEmptied::NoFile, AccountsRestored::Kept));
        };
        pinned.still_at_its_path()?;
        let made = with_accounts((source.to_path_buf(), Source::Alone));
        fresh(state_root, Kind::Made, held, backups, &made)?;
        return Ok((TimesEmptied::NoFile, AccountsRestored::Made));
    }
    // The accounts of the archive go into a new file, with the times empty, and the file of the
    // node goes aside: no page of the accounts of the node is read, so none that no check read can
    // stop the restore under its mark.
    if let Some(source) = accounts {
        pinned.still_at_its_path()?;
        let found = Found {
            part: None,
            problem: REPLACED,
        };
        let moved = salvage(state_root, held, backups, found, Accounts::From(source))?;
        return Ok((TimesEmptied::Replaced { moved }, AccountsRestored::Put));
    }
    let (part, problem) = match check::parts(state_root, check::Reach::Migrated) {
        Ok(check::Checked::Whole { .. }) => {
            pinned.still_at_its_path()?;
            match RecordTimes::open(state_root).and_then(|times| times.empty()) {
                Ok(points) => {
                    return Ok((TimesEmptied::Points(points), AccountsRestored::Kept));
                }
                Err(error) => (
                    Some(Part::RecordTimes),
                    Damage::of(&error).ok_or(StateFileError::Store(error))?,
                ),
            }
        }
        Ok(check::Checked::Damaged { part, problem }) => (Some(part), problem),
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
    let moved = salvage(state_root, held, backups, found, Accounts::Kept)?;
    Ok((
        TimesEmptied::Salvaged { moved, problem },
        AccountsRestored::Kept,
    ))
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
/// from the damaged file, which is never made again, or from a database of the part alone. Where
/// it does not copy whole, the new file is deleted, the damaged file stays as it is, and the
/// salvage refuses.
///
/// # Errors
///
/// [`StateFileError::PartDamaged`] where the accounts do not copy whole, and the errors of the
/// make, of the copy and of the publication.
pub(crate) fn salvage(
    state_root: &Path,
    held: &AuthLock,
    backups: Option<&PruneLock>,
    found: Found<'_>,
    accounts: Accounts<'_>,
) -> Result<Vec<PathBuf>, StateFileError> {
    let Found { part, problem } = found;
    let damaged = part.map_or("", Part::name);
    match accounts {
        Accounts::Kept => tracing::warn!(
            target: "state::open",
            file = %state_root.join(part::FILE).display(),
            damaged,
            problem,
            "the state file does not read whole, so a new file takes its place with the part \
             record_times empty and the part auth copied whole from the file, and the damaged \
             file goes aside"
        ),
        Accounts::From(_) => tracing::info!(
            target: "state::open",
            file = %state_root.join(part::FILE).display(),
            problem,
            "a restore puts the accounts of its archive in a new state file with the part \
             record_times empty, and the file of the node goes aside unread"
        ),
    }
    // The file of the node goes aside with what it holds of the accounts, so with the mode of a
    // database, which the open of a start gives too, before anything moves.
    modes::narrowed(state_root)?;
    let source = match accounts {
        Accounts::Kept => (state_root.join(part::FILE), Source::Whole),
        Accounts::From(path) => (path.to_path_buf(), Source::Alone),
    };
    let made = with_accounts(source);
    fresh(state_root, Kind::Salvage, held, backups, &made).map(|published| published.moved)
}

/// How a salvage, and a restore whose archive carries accounts, make each part of the new file,
/// chosen by the part: the accounts are never made again, so they are copied whole from `source`,
/// and the times, which come back empty, are made by their steps. The other parts are not in the
/// file of this build, and [`fresh`] never makes them.
fn with_accounts(source: (PathBuf, Source)) -> impl Fn(Part) -> Made {
    move |part| match part {
        Part::Auth => Made::Accounts(source.clone()),
        Part::RecordTimes | Part::Control | Part::Serials | Part::QueryLog => Made::Steps,
    }
}

/// How [`fresh`] makes a part of the new file.
#[derive(Debug, Clone)]
enum Made {
    /// Empty, by the steps of this build.
    Steps,
    /// The part `auth`, copied from a source, of a whole state file or of the part alone, and
    /// brought to the steps of this build.
    Accounts((PathBuf, Source)),
}

/// Make `state.sqlite.new` whole, with every part of [`PARTS`] at the steps of this build, each as
/// `made` says, close it, and publish it as `kind`. A new file that does not publish is deleted
/// where the make, the steps or the copy fail, as a staging leftover: the next start would delete
/// it too.
fn fresh(
    state_root: &Path,
    kind: Kind,
    held: &AuthLock,
    backups: Option<&PruneLock>,
    made: &dyn Fn(Part) -> Made,
) -> Result<publish::Published, StateFileError> {
    let _ = backups;
    let new = state_root.join(kind.new_file());
    let made = part::make(&new)
        .map_err(StateFileError::from)
        .and_then(|connection| {
            for (part, steps) in PARTS {
                match made(part) {
                    Made::Accounts((source, shape)) if part == Part::Auth => {
                        copied_accounts(&connection, &new, &source, shape)?;
                    }
                    Made::Accounts(_) => {
                        return Err(StoreError::Failed {
                            operation: "making a part of a new state file",
                            problem: format!("the part {part} is no copy of the accounts"),
                        }
                        .into());
                    }
                    Made::Steps => {
                        part::migrate_part(&connection, &new, part, steps)?;
                    }
                }
            }
            connection
                .close()
                .map_err(|(_, error)| StoreError::unopenable(&new, &error).into())
        });
    if let Err(error) = made {
        for name in std::iter::once(new.clone()).chain(side_names(&new)) {
            let _ = std::fs::remove_file(name);
        }
        return Err(error);
    }
    Ok(publish::publish(state_root, kind, held)?)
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
