//! The publication of a new state file: how the start, the salvage and the restore put a file that
//! they made whole under another name at the name `state.sqlite`.
//!
//! A marker, `state.sqlite.aside`, records each publication from before its first move to after
//! its last. It holds the kind of the publication, the name of the new file and the name aside of
//! the old one, and for a restore the fingerprint of its archive and its selection of entries. While
//! it stands, no ordinary open of a part runs. The steps:
//!
//! 1. The new file, which its maker left in rollback-journal mode with no side file, is synced.
//!    The old file and each side file that stands get the mode of a database, so a mode that
//!    cannot change refuses before any marker. Step 4 narrows again, for a recovery.
//! 2. The marker is written as `state.sqlite.aside.new`, synced, renamed, and the directory synced.
//! 3. No descriptor of this process holds the old file or a side file of it.
//! 4. Each of `state.sqlite-wal`, `-shm`, `-journal` and `state.sqlite` that stands moves to the
//!    name aside, in that order, and the directory is synced, whether a name moved or not.
//! 5. The new file is renamed to `state.sqlite`, and the directory synced.
//! 6. The marker is deleted, and the directory synced. The next ordinary open sets write-ahead
//!    logging.
//!
//! The one rule of the steps: the rename of step 5 comes only after a sync of the directory that
//! the same process ran after its last move of step 4. A recovery keeps it by always running step
//! 4 again first. So no new file ever stands beside the log or the journal of an old one, which
//! SQLite would replay into it. A failed sync stops the publication with its error, and the next
//! start goes on from what stands ([`at_start`]).
//!
//! The publisher holds `auth.gate` and `auth.lock` from before it writes the marker to after it
//! deletes it, and passes that hold here: the publication takes no lock of the accounts of its own.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use sqlite_base::part::MARKER_NEW;
/// The name of the state file, and of the marker of a publication, for the callers that name them.
pub use sqlite_base::part::{FILE, MARKER};

use crate::auth_lock::AuthLock;

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub(crate) mod hooks;
mod marker;
mod modes;
mod recovery;
mod restore;
#[cfg(test)]
mod tests;

#[cfg(all(debug_assertions, feature = "test-support"))]
pub use hooks::{
    ACTS_OF_A_PUBLICATION, fail_next_meeting, stop_after_act, stop_after_the_marker,
    stop_after_the_move_of_the_file,
};
pub use marker::{Marker, asides_with_no_file};
pub use recovery::{AtStart, Finished, at_start, clear_staged, finish, finishes};
pub use restore::{
    Met, OverFinished, PendingReport, RestoreFinished, Seen, finish_restore, finish_restore_over,
    pending_report, restore_marker_met, restore_marker_seen,
};

/// The name of the new file of a start, for a first start or a loss, and of a salvage.
pub const NEW_FILE: &str = "state.sqlite.new";

/// The name of the new file of a restore.
pub const RESTORE_FILE: &str = "state.sqlite.restore";

/// The side files of the state file, in the order in which step 4 moves them, before the file.
const SIDES: [&str; 3] = ["-wal", "-shm", "-journal"];

/// What a publication puts in place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// The file that a start makes where there is none: on the first start of a node, or after a
    /// loss of every part. The side files of a lost file go aside.
    Made,
    /// The file that a salvage makes from a damaged one, which goes aside.
    Salvage,
    /// The file that a restore builds, in place of the file of the node, valid, damaged or absent.
    Restore(Restored),
}

/// What the marker of a restore records of its run, so only a run of the same restore finishes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    /// The fingerprint of the archive, as the mark of a restore holds it.
    pub fingerprint: String,
    /// The entries of the archive that the run opened and placed, the sealed ones included.
    pub selection: Vec<String>,
}

impl Kind {
    /// The name of the new file of the kind.
    pub fn new_file(&self) -> &'static str {
        match self {
            Self::Made | Self::Salvage => NEW_FILE,
            Self::Restore(_) => RESTORE_FILE,
        }
    }

    /// The first name aside of the kind: the next ones add `.2`, `.3` and on.
    fn aside_stem(&self) -> &'static str {
        match self {
            Self::Made | Self::Salvage => "state.sqlite.damaged",
            Self::Restore(_) => "state.sqlite.replaced",
        }
    }

    /// The name of the kind in the marker and in a message.
    fn label(&self) -> &'static str {
        match self {
            Self::Made => "made",
            Self::Salvage => "salvage",
            Self::Restore(_) => "restore",
        }
    }
}

/// What a publication moved: the name aside that its marker holds, and each name that it moved
/// there, the old file and its side files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    pub aside: PathBuf,
    pub moved: Vec<PathBuf>,
}

/// A publication could not run or finish.
#[derive(Debug)]
pub enum PublishError {
    /// The marker of a publication stands, or its staging name: it must be finished first.
    Pending { marker: PathBuf },
    /// The marker of a restore stands, which only a run of the same restore finishes.
    RestorePending {
        marker: PathBuf,
        fingerprint: String,
    },
    /// The marker of a restore of the archive `marked` stands, and the run restores the archive
    /// `ours`: only a run of the same restore finishes it.
    OtherArchive {
        marker: PathBuf,
        marked: String,
        ours: String,
    },
    /// The marker of a restore of the archive `marked` stands, where the run replaces the unfinished
    /// restore of the archive `over` with another archive: only a run of `marked` finishes it.
    ThirdArchive {
        marker: PathBuf,
        marked: String,
        over: String,
    },
    /// The marker of a restore of the archive `marked` stands with its new file `staged`, and no
    /// mark of that restore does: nothing says that this restore made the file, so the finish could
    /// put the accounts of another installation in the place of those here.
    NoMark {
        marker: PathBuf,
        marked: String,
        staged: PathBuf,
    },
    /// The new file is not ready to publish: missing, not a regular file, or with a side file.
    NotReady { path: PathBuf, problem: String },
    /// A descriptor of this process holds the file or a side file of it, which a move would leave
    /// writing to a file aside or beside the new one.
    StillOpen { path: PathBuf },
    /// A name that a step renames to stands already.
    Taken { from: PathBuf, to: PathBuf },
    /// The marker does not read.
    BadMarker { marker: PathBuf, problem: String },
    /// The marker is not the one that the caller read before, so the caller decided on another.
    Changed { marker: PathBuf },
    /// The marker of this publication would be one that a start could not read, so the
    /// publication does not begin.
    Unwritable { marker: PathBuf, problem: String },
    /// A state file stands under the name where a publication of the kind made, of a first start
    /// or a loss, finds none by its rule.
    FileStands { path: PathBuf },
    /// The marker stands with no new file and no file under the name.
    Lost { marker: PathBuf, aside: PathBuf },
    /// Every name aside of the kind is taken.
    NoAside { root: PathBuf },
    /// An act on the disk failed: a look, a write, a rename, a delete or a sync.
    Disk {
        doing: &'static str,
        path: PathBuf,
        error: std::io::Error,
    },
}

impl std::fmt::Display for PublishError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Changed { marker } => write!(
                formatter,
                "{}: the marker of a publication changed since this run read it, so this run \
                 stops",
                marker.display()
            ),
            Self::Pending { marker } => write!(
                formatter,
                "{}: a publication of the state file is pending, or its marker was never placed. \
                 A start of the server finishes one of a start or a salvage, and a run of the same \
                 restore with --yes finishes one of a restore",
                marker.display()
            ),
            Self::RestorePending {
                marker,
                fingerprint,
            } => write!(
                formatter,
                "{}: a restore of the archive {fingerprint} is between its steps. Run the same \
                 restore again with --yes to finish it",
                marker.display()
            ),
            Self::OtherArchive {
                marker,
                marked,
                ours,
            } => write!(
                formatter,
                "{}: a restore of the archive {marked} is between its steps, and this run restores \
                 the archive {ours}. Nothing was changed. Run the restore of {marked} again with \
                 --yes to finish it, then restore this archive",
                marker.display()
            ),
            Self::ThirdArchive {
                marker,
                marked,
                over,
            } => write!(
                formatter,
                "{}: a restore of the archive {marked} is between its steps, while this run replaces \
                 the unfinished restore of the archive {over} with another archive. This run does \
                 not finish the publication of a third archive. Nothing was replaced",
                marker.display()
            ),
            Self::NoMark {
                marker,
                marked,
                staged,
            } => write!(
                formatter,
                "{} names a publication of a restore of the archive {marked}, and no mark of that \
                 restore stands, so {} can be of another installation. Nothing was replaced",
                marker.display(),
                staged.display()
            ),
            Self::NotReady { path, problem } => {
                write!(formatter, "{}: {problem}", path.display())
            }
            Self::StillOpen { path } => write!(
                formatter,
                "{}: this process holds it open, so it cannot move aside",
                path.display()
            ),
            Self::Taken { from, to } => write!(
                formatter,
                "{} cannot move to {}, which stands already. Look at both, and move one away \
                 with every process stopped",
                from.display(),
                to.display()
            ),
            Self::BadMarker { marker, problem } => write!(
                formatter,
                "{}: the marker of a publication does not read: {problem}. Nothing was changed. \
                 Look at it and at the files beside it",
                marker.display()
            ),
            Self::Lost { marker, aside } => write!(
                formatter,
                "{} names a publication whose new file is gone, and no state file stands. The old \
                 file is at {}. Look at both before you start again",
                marker.display(),
                aside.display()
            ),
            Self::Unwritable { marker, problem } => write!(
                formatter,
                "{}: the marker of this publication cannot be written: {problem}. Nothing was \
                 changed",
                marker.display()
            ),
            Self::FileStands { path } => write!(
                formatter,
                "{}: a state file stands, and a first start or a loss makes a file only where \
                 none stands. Nothing was changed. Look at it with every process stopped",
                path.display()
            ),
            Self::NoAside { root } => write!(
                formatter,
                "{}: every name aside of the state file is taken. Delete the old ones that you \
                 do not need",
                root.display()
            ),
            Self::Disk { doing, path, error } => {
                write!(formatter, "{doing} {}: {error}", path.display())
            }
        }
    }
}

impl std::error::Error for PublishError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Disk { error, .. } => Some(error),
            _ => None,
        }
    }
}

/// One act of the steps, for the hooks of the tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Event {
    /// Step 1: the sync of the new file.
    SyncedNew,
    /// Step 2: the write of the marker under its staging name.
    WroteMarker,
    /// Step 2: the sync of the marker under its staging name.
    SyncedMarker,
    /// Step 2: the rename of the marker to its name.
    PlacedMarker,
    /// Step 2: the sync of the directory after it.
    SyncedPlaced,
    /// Step 4: the move of `state.sqlite-wal`.
    MovedWal,
    /// Step 4: the move of `state.sqlite-shm`.
    MovedShm,
    /// Step 4: the move of `state.sqlite-journal`.
    MovedJournal,
    /// Step 4: the move of `state.sqlite`.
    MovedFile,
    /// Step 4: the sync of the directory after the moves.
    SyncedMoves,
    /// Step 5: the rename of the new file to the name.
    Renamed,
    /// Step 5: the sync of the directory after it.
    SyncedRename,
    /// Step 6: the delete of the marker.
    DeletedMarker,
    /// Step 6: the sync of the directory after it.
    SyncedDelete,
    /// A start: the delete of a staging leftover.
    Cleared,
    /// A start: the sync of the directory after the deletes.
    SyncedCleared,
}

/// Publish the new file of `kind`, which its maker made whole in the state root `root`, at the
/// name `state.sqlite`, by the steps of this module. `held` is the hold of `auth.gate` and
/// `auth.lock` that the start or the restore took exclusive: the publication takes no lock of its
/// own.
///
/// # Errors
///
/// [`PublishError::Pending`] where a marker stands, [`PublishError::NotReady`] where the new file
/// is not a regular file with no side file, and the error of the step that failed. A failure from
/// step 2 on leaves the marker, and the next start goes on from it.
pub fn publish(root: &Path, kind: Kind, held: &AuthLock) -> Result<Published, PublishError> {
    publish_below(None, root, kind, held)
}

/// [`publish`], where the name aside is chosen below the open directory `directory`, where one is
/// given, and not by the path.
pub(crate) fn publish_below(
    directory: Option<std::os::fd::BorrowedFd<'_>>,
    root: &Path,
    kind: Kind,
    held: &AuthLock,
) -> Result<Published, PublishError> {
    let _ = held;
    for name in [MARKER, MARKER_NEW] {
        let marker = root.join(name);
        if stands(&marker)? {
            return Err(PublishError::Pending { marker });
        }
    }
    let new = root.join(kind.new_file());
    ready(&new)?;
    if kind == Kind::Made && stands(&root.join(FILE))? {
        return Err(PublishError::FileStands {
            path: root.join(FILE),
        });
    }
    closed(root, &new)?;
    for side in SIDES {
        let path = with_suffix(&new, side);
        if stands(&path)? {
            return Err(PublishError::NotReady {
                path,
                problem: String::from(
                    "a side file of the new file stands: its maker folds the file and closes it \
                     before it publishes it",
                ),
            });
        }
    }
    let marker = Marker::new(directory, root, kind)?;
    sync(&new, Event::SyncedNew, false)?;
    // A mode that cannot narrow refuses here, with no marker: the steps narrow again for a
    // recovery, which finds each name as narrow as this left it.
    modes::narrowed(&root.join(FILE))?;
    marker.write(root)?;
    closed(root, &new)?;
    steps(root, &marker)
}

/// The marker of the publication that stands in `root`, if one does, for a caller that decides
/// whether it may finish it, as a restore compares its archive with the one of the marker.
///
/// # Errors
///
/// [`PublishError::BadMarker`] where the marker does not read, and [`PublishError::Disk`] where it
/// cannot be looked at.
pub fn pending(root: &Path) -> Result<Option<Marker>, PublishError> {
    Marker::read(root)
}

/// [`pending`] in the directory `directory`, held open, which `root` names in the errors: the
/// marker is read below that directory, whatever the path names since.
///
/// # Errors
///
/// As [`pending`].
pub fn pending_in(
    directory: std::os::fd::BorrowedFd<'_>,
    root: &Path,
) -> Result<Option<Marker>, PublishError> {
    Marker::read_in(Some(directory), root)
}

/// Steps 4 to 6. Before any move, each name that step 4 moves gets the mode of a database, in a
/// first publication and in a recovery alike, so whatever goes aside is the owner's alone.
fn steps(root: &Path, marker: &Marker) -> Result<Published, PublishError> {
    let file = root.join(FILE);
    let aside = root.join(marker.aside());
    modes::narrowed(&file)?;
    let mut moved = Vec::new();
    for side in SIDES.into_iter().chain([""]) {
        let from = with_suffix(&file, side);
        if !stands(&from)? {
            continue;
        }
        let to = with_suffix(&aside, side);
        if stands(&to)? {
            return Err(PublishError::Taken { from, to });
        }
        std::fs::rename(&from, &to).map_err(|error| disk("moving aside", &from, error))?;
        moved.push(to);
        reached(match side {
            "-wal" => Event::MovedWal,
            "-shm" => Event::MovedShm,
            "-journal" => Event::MovedJournal,
            _ => Event::MovedFile,
        })?;
    }
    sync(root, Event::SyncedMoves, true)?;

    let new = root.join(marker.kind().new_file());
    if stands(&file)? {
        return Err(PublishError::Taken {
            from: new,
            to: file,
        });
    }
    std::fs::rename(&new, &file).map_err(|error| disk("putting in place", &new, error))?;
    reached(Event::Renamed)?;
    sync(root, Event::SyncedRename, true)?;
    delete_marker(root)?;
    Ok(Published { aside, moved })
}

/// Step 6: the delete of the marker, and the sync of the directory.
fn delete_marker(root: &Path) -> Result<(), PublishError> {
    delete(&root.join(MARKER), "deleting the marker of a publication")?;
    reached(Event::DeletedMarker)?;
    sync(root, Event::SyncedDelete, true)
}

/// Refuse a new file that is not a regular file of its own name: a link, a directory or nothing.
fn ready(new: &Path) -> Result<(), PublishError> {
    match std::fs::symlink_metadata(new) {
        Ok(found) if found.file_type().is_file() => Ok(()),
        Ok(_) => Err(PublishError::NotReady {
            path: new.to_path_buf(),
            problem: String::from("is not a regular file"),
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(PublishError::NotReady {
            path: new.to_path_buf(),
            problem: String::from("is missing"),
        }),
        Err(error) => Err(disk("looking at", new, error)),
    }
}

/// Step 3: refuse where a descriptor of this process holds the state file, a side file of it, or
/// the new file `new`, whose connection would write into it after it took the name.
fn closed(root: &Path, new: &Path) -> Result<(), PublishError> {
    let file = root.join(FILE);
    for path in SIDES
        .iter()
        .map(|side| with_suffix(&file, side))
        .chain([file.clone(), new.to_path_buf()])
    {
        let found = match rustix::fs::lstat(&path) {
            Ok(found) => found,
            Err(rustix::io::Errno::NOENT) => continue,
            Err(error) => return Err(disk("looking at", &path, error.into())),
        };
        let held = sqlite_base::open::process_holds(sqlite_base::open::identity_of(&found))
            .map_err(|problem| {
                disk(
                    "looking at the open files of this process for",
                    &path,
                    std::io::Error::other(problem),
                )
            })?;
        if held {
            return Err(PublishError::StillOpen { path });
        }
    }
    Ok(())
}

/// Whether a name stands at `path`, a link as a link.
fn stands(path: &Path) -> Result<bool, PublishError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(disk("looking at", path, error)),
    }
}

fn delete(path: &Path, doing: &'static str) -> Result<(), PublishError> {
    std::fs::remove_file(path).map_err(|error| disk(doing, path, error))
}

/// Sync `path`, a file opened with no link followed or, with `directory`, a directory, as the act
/// `event`. A test can fail it.
fn sync(path: &Path, event: Event, directory: bool) -> Result<(), PublishError> {
    use rustix::fs::{Mode, OFlags};

    hooks::syncing(event, path)?;
    let flags = match directory {
        true => OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        false => OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
    };
    rustix::fs::open(path, flags, Mode::empty())
        .and_then(|opened| file_io::sync::full(&opened))
        .map_err(|error| disk("syncing", path, error.into()))?;
    reached(event)
}

/// The point after the act `event`, where a test can stop the steps as a crash stops them.
fn reached(event: Event) -> Result<(), PublishError> {
    hooks::reached(event)
}

/// Write `octets` to the new file `path`, with mode 0600, and sync it. Nothing stands at the name:
/// the caller looked.
fn write_synced(path: &Path, octets: &[u8]) -> Result<(), PublishError> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(sqlite_base::open::DATABASE_MODE)
        .open(path)
        .map_err(|error| disk("writing", path, error))?;
    file.write_all(octets)
        .map_err(|error| disk("writing", path, error))?;
    reached(Event::WroteMarker)?;
    hooks::syncing(Event::SyncedMarker, path)?;
    file.sync_all()
        .map_err(|error| disk("syncing", path, error))?;
    reached(Event::SyncedMarker)
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn disk(doing: &'static str, path: &Path, error: std::io::Error) -> PublishError {
    PublishError::Disk {
        doing,
        path: path.to_path_buf(),
        error,
    }
}

/// A build without the hooks of the tests has their fallbacks: no sync fails, no act stops the
/// steps, and each change of a mode and each read of a marker runs.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
mod hooks {
    use std::path::Path;

    use super::{Event, PublishError};

    #[inline(always)]
    pub(super) fn syncing(_: Event, _: &Path) -> Result<(), PublishError> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn reached(_: Event) -> Result<(), PublishError> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn narrowing(_: &Path) -> Result<(), PublishError> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn meeting(_: &Path) -> Result<(), PublishError> {
        Ok(())
    }
}
