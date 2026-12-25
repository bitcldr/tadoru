//! The marker of a publication as a restore meets it: its finish by a run of the same restore, and
//! its report to a preview, which changes nothing.

use std::path::{Path, PathBuf};

use sqlite_base::part::MARKER;

use super::{
    Event, Finished, Kind, Marker, PublishError, RESTORE_FILE, Restored, disk, finish, hooks,
    pending, pending_in,
};
use crate::auth_lock::AuthLock;
use crate::backup::{Mark, PinnedRoot};

/// How [`finish_restore`] ended the publication whose marker stood.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreFinished {
    /// No marker stood.
    Nothing,
    /// The marker of a start or of a salvage, finished as a start finishes it.
    Other(Finished),
    /// The marker of this restore, with the same selection: every other file of the archive is in
    /// place, because the marker comes after them. The run goes on at the steps after the files.
    Same(Finished),
    /// The marker of a restore of the same archive with another selection, `marked`, finished as a
    /// start finishes it. The run builds again with its own selection.
    Reselected {
        finished: Finished,
        marked: Vec<String>,
    },
}

/// How the marker of a publication that stands in a state root meets a run of a restore, read
/// alone, with nothing finished: [`restore_marker_seen`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seen {
    /// No marker stands.
    Nothing,
    /// The marker of a start or of a salvage.
    Other,
    /// The marker of this restore, with the same selection.
    Same,
    /// The marker of a restore of the same archive with another selection, `marked`.
    Reselected { marked: Vec<String> },
}

/// The marker that one read found in a state root, if any, with its class for a run of a restore: a
/// run looks at the class first and then finishes that marker, with no second read between.
#[derive(Debug)]
pub struct Met(Option<(Marker, Seen)>);

impl Met {
    /// The class of the marker.
    pub fn seen(&self) -> Seen {
        self.0
            .as_ref()
            .map_or(Seen::Nothing, |(_, seen)| seen.clone())
    }

    /// Finish the publication of this marker in `root`, as [`finish_restore`] says.
    ///
    /// # Errors
    ///
    /// The errors of [`finish`].
    pub fn finish(self, root: &Path, held: &AuthLock) -> Result<RestoreFinished, PublishError> {
        let Some((marker, seen)) = self.0 else {
            return Ok(RestoreFinished::Nothing);
        };
        let finished = finish(root, &marker, held)?;
        Ok(match seen {
            Seen::Same => RestoreFinished::Same(finished),
            Seen::Reselected { marked } => RestoreFinished::Reselected { finished, marked },
            // `restore_marker_met` gives no `Nothing` beside a marker.
            Seen::Other | Seen::Nothing => RestoreFinished::Other(finished),
        })
    }
}

/// How the marker that stands in `root` meets a run of the restore that `restored` holds: the
/// class that [`finish_restore`] then finishes, by the same code. It reads the marker alone and
/// changes nothing.
///
/// # Errors
///
/// [`PublishError::OtherArchive`] where the marker is one of a restore of another archive,
/// [`PublishError::NoMark`] where its new file stands with no mark of the restore, and the errors of
/// [`pending`].
pub fn restore_marker_seen(root: &Path, restored: &Restored) -> Result<Seen, PublishError> {
    Ok(restore_marker_met(root, restored)?.seen())
}

/// The marker that stands in `root`, if any, read once, with its class for `restored`.
///
/// # Errors
///
/// As [`restore_marker_seen`].
pub fn restore_marker_met(root: &Path, restored: &Restored) -> Result<Met, PublishError> {
    let opened = opened(root)?;
    hooks::meeting(root)?;
    let Some(marker) = pending_in(opened.descriptor(), root)? else {
        return Ok(Met(None));
    };
    let seen = match marker.kind() {
        Kind::Restore(marked) if marked.fingerprint != restored.fingerprint => {
            return Err(PublishError::OtherArchive {
                marker: root.join(MARKER),
                marked: marked.fingerprint.clone(),
                ours: restored.fingerprint.clone(),
            });
        }
        Kind::Restore(marked) if marked.selection == restored.selection => Seen::Same,
        Kind::Restore(marked) => Seen::Reselected {
            marked: marked.selection.clone(),
        },
        Kind::Made | Kind::Salvage => Seen::Other,
    };
    marked(&opened, &marker)?;
    Ok(Met(Some((marker, seen))))
}

/// The directory at `root`, held open, so the marker, its new file and the mark of the restore are
/// read in one directory, whatever the path names since.
fn opened(root: &Path) -> Result<PinnedRoot, PublishError> {
    PinnedRoot::open(root).map_err(|error| disk("opening", root, std::io::Error::other(error)))
}

/// Refuse the marker of a restore whose new file stands in `root` with no mark of that restore. A
/// marker with no new file moves no file into place, so it needs no mark.
fn marked(root: &PinnedRoot, marker: &Marker) -> Result<(), PublishError> {
    use rustix::fs::AtFlags;
    let Kind::Restore(restored) = marker.kind() else {
        return Ok(());
    };
    let staged = root.path().join(RESTORE_FILE);
    match rustix::fs::statat(root.descriptor(), RESTORE_FILE, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => {}
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(error) => return Err(disk("looking at", &staged, error.into())),
    }
    let mark = Mark::read(root)
        .map_err(|error| disk("looking at", root.path(), std::io::Error::other(error)))?;
    match mark.is_some_and(|mark| mark.fingerprint() == restored.fingerprint) {
        true => Ok(()),
        false => Err(PublishError::NoMark {
            marker: root.path().join(MARKER),
            marked: restored.fingerprint.clone(),
            staged,
        }),
    }
}

/// Finish the publication whose marker stands in `root`, for a run of a restore with `--yes`, the
/// archive and the selection of which `restored` holds. `held` is the hold of the accounts that the
/// run took. A marker of this archive is finished, whatever its selection, and the answer says
/// whether the selection is the same. A marker of a start or of a salvage is finished as a start
/// finishes it. The class is that of [`restore_marker_seen`].
///
/// # Errors
///
/// [`PublishError::OtherArchive`] where the marker is one of a restore of another archive, and
/// [`PublishError::NoMark`] where its new file stands with no mark of the restore, each with
/// nothing changed, and the errors of [`pending`] and of [`finish`].
pub fn finish_restore(
    root: &Path,
    held: &AuthLock,
    restored: &Restored,
) -> Result<RestoreFinished, PublishError> {
    restore_marker_met(root, restored)?.finish(root, held)
}

/// What [`pending_report`] found: a marker, its kind with the archive of a restore, and the name
/// aside that it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingReport {
    pub marker: PathBuf,
    pub kind: Kind,
    pub aside: PathBuf,
}

impl std::fmt::Display for PendingReport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let marker = self.marker.display();
        match &self.kind {
            Kind::Restore(restored) => write!(
                formatter,
                "{marker}: a restore of the archive {} is between its steps. Run the same restore \
                 with --yes to finish it",
                restored.fingerprint
            ),
            Kind::Made | Kind::Salvage => write!(
                formatter,
                "{marker}: the publication of the state file of {} is between its steps. Start the \
                 server to finish it, or run the restore with --yes, which finishes it first",
                match self.kind {
                    Kind::Made => "a start",
                    _ => "a salvage",
                }
            ),
        }
    }
}

/// The marker of the publication that stands in `root`, for a preview, which finishes nothing and
/// changes nothing: it reads the marker alone.
///
/// # Errors
///
/// The errors of [`pending`]: a marker that does not read, and a look that fails.
pub fn pending_report(root: &Path) -> Result<Option<PendingReport>, PublishError> {
    Ok(pending(root)?.map(|marker: Marker| PendingReport {
        marker: root.join(MARKER),
        aside: root.join(marker.aside()),
        kind: marker.kind().clone(),
    }))
}

/// What [`finish_restore_over`] did.
#[derive(Debug)]
pub enum OverFinished {
    /// No marker stood.
    Nothing,
    /// The marker of a start or of a salvage, finished as a start finishes it.
    Other(Finished),
    /// The marker of the restore that the run replaces, finished as a start would finish it.
    Replaced(Finished),
}

/// Finish the publication whose marker stands in `root`, for a run that replaces the unfinished
/// restore of the archive whose fingerprint is `over` by another archive. The marker must be the one
/// that the run read before, `expected`, so it acts on what it decided on: none, the marker of a
/// start or of a salvage, or the marker of a restore of `over`. `held` is the hold of the accounts
/// that the run took.
///
/// # Errors
///
/// [`PublishError::Changed`] where the marker is not `expected`,
/// [`PublishError::ThirdArchive`] where it is one of a restore of another archive than `over`, and
/// [`PublishError::NoMark`] where its new file stands with no mark of the restore, each with
/// nothing changed, and the errors of [`pending`], of the sync of the directory and of
/// [`finish`].
pub fn finish_restore_over(
    root: &Path,
    held: &AuthLock,
    expected: Option<&Marker>,
    over: &str,
) -> Result<OverFinished, PublishError> {
    let opened = opened(root)?;
    let marker = pending_in(opened.descriptor(), root)?;
    if marker.as_ref() != expected {
        return Err(PublishError::Changed {
            marker: root.join(MARKER),
        });
    }
    let Some(marker) = marker else {
        return Ok(OverFinished::Nothing);
    };
    if let Kind::Restore(marked) = marker.kind()
        && marked.fingerprint != over
    {
        return Err(PublishError::ThirdArchive {
            marker: root.join(MARKER),
            marked: marked.fingerprint.clone(),
            over: over.to_owned(),
        });
    }
    marked(&opened, &marker)?;
    // The run that placed the marker may have stopped before the sync of the directory after it, so
    // one sync comes before the first move that the marker names.
    super::sync(root, Event::SyncedPlaced, true)?;
    match marker.kind() {
        Kind::Restore(_) => finish(root, &marker, held).map(OverFinished::Replaced),
        Kind::Made | Kind::Salvage => finish(root, &marker, held).map(OverFinished::Other),
    }
}
