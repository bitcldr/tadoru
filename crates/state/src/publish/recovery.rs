//! The recovery of a publication that a stop cut short, by its marker, and what a start does first.

use std::path::{Path, PathBuf};

use sqlite_base::part::{FILE, MARKER, MARKER_NEW};

use super::{
    Event, Kind, Marker, NEW_FILE, PublishError, Published, RESTORE_FILE, SIDES, closed, delete,
    delete_marker, pending, reached, ready, stands, steps, sync, with_suffix,
};
use crate::auth_lock::AuthLock;

/// How [`finish`] ended a publication that a stop cut short.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finished {
    /// The new file stood: the steps from 4 ran again, and it stands under the name now.
    Published(Published),
    /// The rename of step 5 had happened: the marker went, after a sync of the directory.
    MarkerDeleted,
}

/// What a start found and did before it opens or deletes anything else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtStart {
    /// The staging leftovers that it deleted: a marker that was never placed, and a new file that
    /// no marker names, with its side files.
    pub cleared: Vec<PathBuf>,
    /// The publication that it finished, where a marker stood.
    pub finished: Option<Finished>,
}

/// Finish the publication of `marker`, which a stop cut short: where its new file stands, run the
/// steps from 4 again, whatever stands under the name. Where it does not and the file stands, the
/// rename of step 5 happened: sync the directory, then delete the marker as step 6 does. `held` is
/// the hold of the accounts that the start or the restore took, as for [`publish`].
///
/// # Errors
///
/// [`PublishError::Lost`] where neither the new file nor the file stands, which a person looks at,
/// and the error of the step that failed.
pub fn finish(root: &Path, marker: &Marker, held: &AuthLock) -> Result<Finished, PublishError> {
    let _ = held;
    let new = root.join(marker.kind().new_file());
    if stands(&new)? {
        ready(&new)?;
        if *marker.kind() == Kind::Made && stands(&root.join(FILE))? {
            return Err(PublishError::FileStands {
                path: root.join(FILE),
            });
        }
        closed(root, &new)?;
        return steps(root, marker).map(Finished::Published);
    }
    let file = root.join(FILE);
    if !stands(&file)? {
        return Err(PublishError::Lost {
            marker: root.join(MARKER),
            aside: root.join(marker.aside()),
        });
    }
    for side in SIDES {
        let path = with_suffix(&file, side);
        if stands(&path)? {
            return Err(PublishError::NotReady {
                path,
                problem: String::from(
                    "a side file stands beside the published state file while the marker of its \
                     publication stands, so something opened it. Look at it with every process \
                     stopped",
                ),
            });
        }
    }
    sync(root, Event::SyncedRename, true)?;
    delete_marker(root)?;
    Ok(Finished::MarkerDeleted)
}

/// What a start does first, before it opens or deletes anything else: it deletes a marker that was
/// never placed, finishes a publication by its marker, and deletes each new file that no marker
/// names, with its side files, because no publication of it began. It reads the marker before it
/// changes anything, so a marker that does not read and a marker of a restore refuse with every
/// file as it was: only a run of the same restore finishes the marker of a restore. It ends with a
/// sync of the directory on every path that answers `Ok`, so a start after a sync that failed, such
/// as the last one of step 6, never answers `Ok` with no barrier behind it. A path that answers an
/// error, such as one of [`finish`], makes no such promise, and the next start syncs again.
///
/// # Errors
///
/// [`PublishError::RestorePending`], and the errors of [`pending`] and [`finish`].
pub fn at_start(root: &Path, held: &AuthLock) -> Result<AtStart, PublishError> {
    let marker = pending(root)?;
    if let Some(Kind::Restore(restored)) = marker.as_ref().map(Marker::kind) {
        return Err(PublishError::RestorePending {
            marker: root.join(MARKER),
            fingerprint: restored.fingerprint.clone(),
        });
    }
    let named = marker.as_ref().map(|marker| marker.kind().new_file());
    let mut cleared = Vec::new();
    clear(&mut cleared, [root.join(MARKER_NEW)])?;
    if named.is_none() {
        clear(&mut cleared, unnamed(root, None))?;
    }
    let finished = match marker {
        None => None,
        Some(marker) => Some(finish(root, &marker, held)?),
    };
    if named.is_some() {
        clear(&mut cleared, unnamed(root, named))?;
    }
    sync(root, Event::SyncedCleared, true)?;
    Ok(AtStart { cleared, finished })
}

/// Delete a marker that was never placed, `state.sqlite.aside.new`, and sync the directory, for a
/// restore that finds one: no publication began, so it was never the marker. Gives its path where
/// one stood. A start does the same in [`at_start`].
///
/// # Errors
///
/// [`PublishError::Disk`] where the look, the delete or the sync fails.
pub fn clear_staged(root: &Path, held: &AuthLock) -> Result<Option<PathBuf>, PublishError> {
    let _ = held;
    let mut cleared = Vec::new();
    clear(&mut cleared, [root.join(MARKER_NEW)])?;
    sync(root, Event::SyncedCleared, true)?;
    Ok(cleared.pop())
}

/// The new files of the start and of a restore, with their side files, less the one of `named`.
fn unnamed(root: &Path, named: Option<&str>) -> Vec<PathBuf> {
    [NEW_FILE, RESTORE_FILE]
        .into_iter()
        .filter(|new| Some(*new) != named)
        .flat_map(|new| {
            let new = root.join(new);
            SIDES
                .iter()
                .map(|side| with_suffix(&new, side))
                .chain([new.clone()])
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Delete each of `paths` that stands, as a staging leftover, and note it in `cleared`.
fn clear(
    cleared: &mut Vec<PathBuf>,
    paths: impl IntoIterator<Item = PathBuf>,
) -> Result<(), PublishError> {
    for path in paths {
        if stands(&path)? {
            delete(&path, "deleting a staging leftover of a publication")?;
            cleared.push(path);
            reached(Event::Cleared)?;
        }
    }
    Ok(())
}
