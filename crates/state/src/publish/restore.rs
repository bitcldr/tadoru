//! The marker of a publication as a restore meets it: its finish by a run of the same restore, and
//! its report to a preview, which changes nothing.

use std::path::{Path, PathBuf};

use sqlite_base::part::MARKER;

use super::{Finished, Kind, Marker, PublishError, Restored, finish, pending};
use crate::auth_lock::AuthLock;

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

/// Finish the publication whose marker stands in `root`, for a run of a restore with `--yes`, the
/// archive and the selection of which `restored` holds. `held` is the hold of the accounts that the
/// run took. A marker of this archive is finished, whatever its selection, and the answer says
/// whether the selection is the same. A marker of a start or of a salvage is finished as a start
/// finishes it.
///
/// # Errors
///
/// [`PublishError::OtherArchive`] where the marker is one of a restore of another archive, with
/// nothing changed, and the errors of [`pending`] and of [`finish`].
pub fn finish_restore(
    root: &Path,
    held: &AuthLock,
    restored: &Restored,
) -> Result<RestoreFinished, PublishError> {
    let Some(marker) = pending(root)? else {
        return Ok(RestoreFinished::Nothing);
    };
    let marked = match marker.kind() {
        Kind::Restore(marked) if marked.fingerprint != restored.fingerprint => {
            return Err(PublishError::OtherArchive {
                marker: root.join(MARKER),
                marked: marked.fingerprint.clone(),
                ours: restored.fingerprint.clone(),
            });
        }
        Kind::Restore(marked) => Some(marked.selection.clone()),
        Kind::Made | Kind::Salvage => None,
    };
    let finished = finish(root, &marker, held)?;
    Ok(match marked {
        None => RestoreFinished::Other(finished),
        Some(marked) if marked == restored.selection => RestoreFinished::Same(finished),
        Some(marked) => RestoreFinished::Reselected { finished, marked },
    })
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
