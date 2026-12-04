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
//! The file holds one part today, `record_times`, whose rule of a loss is to come back empty. So
//! the salvage makes a new file with the part empty, and copies nothing.

mod check;
mod restore_check;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sqlite_base::part::{self, Part};

use crate::auth_lock::AuthLock;
use crate::backup::PinnedRoot;
use crate::error::StoreError;
use crate::open::Migration;
use crate::prune_lock::PruneLock;
use crate::publish::{self, Kind, PublishError};
use crate::record_times::{RecordTimes, TimesFound, TimesStart, ZoneTimes};

pub(crate) use check::Damage;
pub use restore_check::{Emptying, Finishing, Planned, SCRATCH_PREFIX, restore_can_empty};

/// How often the step says that it still waits for a backup that holds the lock of the prune.
pub const BACKUP_WAIT_EVERY: Duration = Duration::from_secs(10);

/// The parts that this build keeps in the state file, each with its steps.
pub(crate) const PARTS: [(Part, &[Migration]); 1] =
    [(Part::RecordTimes, crate::record_times::MIGRATIONS)];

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
        }
    }
}

impl std::error::Error for StateFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(error) => Some(error),
            Self::Publish(error) => Some(error),
            Self::PartOfAnotherBuild { .. } | Self::RestoreBegun { .. } => None,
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
    let file = state_root.join(part::FILE);
    let found = match stands(&file)? {
        false => {
            let orphans = side_names(&file)
                .iter()
                .any(|side| stands(side).unwrap_or(true));
            let backups = held_off(&mut backups, state_root, waiting)?;
            let published = fresh(state_root, Kind::Made, &held, backups.as_ref())?;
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
            check::Checked::Damaged { problem } => {
                let backups = held_off(&mut backups, state_root, waiting)?;
                let moved = salvage(state_root, &held, backups.as_ref(), &problem)?;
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
    })
}

/// Make the part `record_times` empty in the state file of the state root `pinned`, for a restore,
/// which holds the claim of the state root, the hold `held` of the accounts and `backups`, its hold
/// of the lock of the prune where the state root has one. The acts go by the path of the root, and
/// each group of them runs only where that path still names the root that `pinned` holds open. It finishes first a publication of a start or a
/// salvage that a stop cut short, and deletes a staged file that no marker names, as a start does.
/// Where the file stands, it checks it as a start does, by steps 5 to 7, and deletes every point
/// and row in one write. Where the part does not read, or a page that the parts share does not, it
/// makes the part again empty in a new file by the salvage of a start, and the old file goes aside.
/// With no file it does nothing: the next start makes the file, with the part empty. A run again
/// does the same. [`restore_can_empty`] runs the same checks before the mark on a copy, so a file
/// that this refuses refuses the restore there.
///
/// # Errors
///
/// The error of the publication, [`StateFileError::PartOfAnotherBuild`], and the errors of the
/// open, of a check or of the write where they are no damage.
pub fn empty_record_times(
    pinned: &PinnedRoot,
    held: &AuthLock,
    backups: Option<&PruneLock>,
) -> Result<Emptied, StateFileError> {
    // Each act below goes by the path of the state root, so each group of them runs only where the
    // path still names the root that the restore holds, and no link to another.
    pinned.still_at_its_path()?;
    let at_start = crate::publish::at_start(pinned.path(), held)?;
    let times = emptied(pinned, held, backups)?;
    Ok(Emptied {
        finished: at_start.finished,
        times,
    })
}

/// The empty of [`empty_record_times`], after the finish of a publication.
fn emptied(
    pinned: &PinnedRoot,
    held: &AuthLock,
    backups: Option<&PruneLock>,
) -> Result<TimesEmptied, StateFileError> {
    let state_root = pinned.path();
    pinned.still_at_its_path()?;
    if !stands(&state_root.join(part::FILE))? {
        return Ok(TimesEmptied::NoFile);
    }
    let problem = match check::parts(state_root, check::Reach::Migrated) {
        Ok(check::Checked::Whole { .. }) => {
            pinned.still_at_its_path()?;
            match RecordTimes::open(state_root).and_then(|times| times.empty()) {
                Ok(points) => return Ok(TimesEmptied::Points(points)),
                Err(error) => Damage::of(&error).ok_or(StateFileError::Store(error))?,
            }
        }
        Ok(check::Checked::Damaged { problem }) => problem,
        // A page that the parts share: the start refuses it, and the restore is the way back.
        Err(StateFileError::Store(error @ StoreError::NotADatabase { .. })) => error.to_string(),
        Err(error) => return Err(error),
    };
    pinned.still_at_its_path()?;
    let moved = salvage(state_root, held, backups, &problem)?;
    Ok(TimesEmptied::Salvaged { moved, problem })
}

/// What [`empty_record_times`] did: the publication that it finished first, where a marker stood,
/// and the empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Emptied {
    pub finished: Option<publish::Finished>,
    pub times: TimesEmptied,
}

/// What the empty of [`empty_record_times`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimesEmptied {
    /// No state file stands. The next start makes it, with the part empty.
    NoFile,
    /// The part read, and this many points went with their rows.
    Points(usize),
    /// The part did not read. It is empty in a new file, and the old one went aside.
    Salvaged {
        moved: Vec<PathBuf>,
        problem: String,
    },
}

/// Make a new file in place of the damaged one, with each damaged part made again by its rule,
/// and publish it, of the kind "a salvage". The damaged file and its side files go aside. `held`
/// is the hold of the accounts that the caller took exclusive, and `backups` its hold of the lock
/// of the prune, `None` where the state root holds no such lock: a start and a restore pass theirs,
/// so the salvage takes no lock of its own and never waits for its own process. Gives the names
/// that it moved aside.
///
/// The file holds one part, `record_times`, which comes back empty, so nothing is copied.
///
/// # Errors
///
/// The errors of the make and of the publication.
pub(crate) fn salvage(
    state_root: &Path,
    held: &AuthLock,
    backups: Option<&PruneLock>,
    problem: &str,
) -> Result<Vec<PathBuf>, StateFileError> {
    tracing::warn!(
        target: "state::open",
        file = %state_root.join(part::FILE).display(),
        problem,
        "the part record_times of the state file does not read, so a new file takes its place \
         with the part empty, and the damaged file goes aside"
    );
    fresh(state_root, Kind::Salvage, held, backups).map(|published| published.moved)
}

/// Make `state.sqlite.new` whole, with every part of [`PARTS`] at the steps of this build, close
/// it, and publish it as `kind`. A new file that does not publish is deleted where the make or the
/// steps fail, as a staging leftover: the next start would delete it too.
fn fresh(
    state_root: &Path,
    kind: Kind,
    held: &AuthLock,
    backups: Option<&PruneLock>,
) -> Result<publish::Published, StateFileError> {
    let _ = backups;
    let new = state_root.join(kind.new_file());
    let made = part::make(&new).and_then(|connection| {
        for (part, steps) in PARTS {
            part::migrate_part(&connection, &new, part, steps)?;
        }
        connection
            .close()
            .map_err(|(_, error)| StoreError::unopenable(&new, &error))
    });
    if let Err(error) = made {
        for name in std::iter::once(new.clone()).chain(side_names(&new)) {
            let _ = std::fs::remove_file(name);
        }
        return Err(error.into());
    }
    Ok(publish::publish(state_root, kind, held)?)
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
