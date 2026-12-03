//! The delete of a segment, and the removal of the folders of `log/` that a delete or a cut left
//! empty, from the day up.
//!
//! Each step is form 5: one `unlink` or one `rmdir`, then an `fsync` of the folder that changed.
//! An `rmdir` refuses a folder that holds an entry, so no removal of a folder ever takes a segment.
//! No folder on the path of the open segment ever goes, so the writer always finds the folders of
//! the file that it appends to. Each step takes the hold that keeps a backup out.

use super::{Place, two_digits, year_of};
use crate::durable::{BackupsOut, DurableError, Removal, Tree};

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::segment::folders";

/// Delete the segment `place` by form 5, then its day folder where it is now empty, then its month
/// folder, then its year folder, each by form 5. It stops at the first folder that is not empty,
/// and never removes a folder on the path of `open`, the open segment.
///
/// # Errors
///
/// [`DurableError::BadPath`] for the open segment itself, or the step of the durable layer that
/// failed. A cut after any step leaves the segment, or an empty folder that the next turn of the
/// prune removes.
pub fn remove_segment(
    tree: &Tree,
    out: &BackupsOut<'_>,
    place: Place,
    open: Option<Place>,
) -> Result<(), DurableError> {
    if open == Some(place) {
        return Err(DurableError::BadPath { path: place.path() });
    }
    tree.remove(out, &place.path())?;
    let day = place.folder();
    let month = format!("log/{:04}/{:02}", place.year, place.month);
    let year = format!("log/{:04}", place.year);
    for folder in [day, month, year] {
        if open.is_some_and(|open| open.on_path(&folder)) {
            break;
        }
        if tree.remove_folder(out, &folder)? == Removal::NotEmpty {
            break;
        }
        tracing::debug!(target: TARGET, %folder, "an empty folder of the log is removed");
    }
    Ok(())
}

/// Remove each empty folder of `log/` by form 5, each day folder before its month and each month
/// before its year, at each turn of the prune. A folder on the path of `open`, and a folder whose
/// name is no year, month or date of its month, are never touched. The folders that went.
///
/// # Errors
///
/// The step of the durable layer that failed, or the list of a folder that failed.
pub fn remove_empty_folders(
    tree: &Tree,
    out: &BackupsOut<'_>,
    open: Option<Place>,
) -> Result<usize, DurableError> {
    let mut removed = 0;
    let mut remove = |folder: &str| -> Result<bool, DurableError> {
        if open.is_some_and(|open| open.on_path(folder)) {
            return Ok(false);
        }
        let gone = tree.remove_folder(out, folder)? == Removal::Removed;
        if gone {
            removed += 1;
            tracing::debug!(target: TARGET, %folder, "an empty folder of the log is removed");
        }
        Ok(gone)
    };
    for year_name in folders_of(tree, "log", |name| year_of(name).is_some())? {
        let year = format!("log/{year_name}");
        let months = folders_of(tree, &year, |name| {
            two_digits(name).is_some_and(|month| (1..=12).contains(&month))
        })?;
        for month_name in months {
            let month = format!("{year}/{month_name}");
            // A day folder names a date of its month: `30` in `02` is no folder of the store.
            let date = |day: &str| {
                let (Some(year), Some(month), Some(day)) = (
                    year_of(&year_name),
                    two_digits(&month_name),
                    two_digits(day),
                ) else {
                    return false;
                };
                tadoru_core::retry::days_from_civil(year.into(), month.into(), day.into()).is_some()
            };
            let days = folders_of(tree, &month, date)?;
            for day in days {
                remove(&format!("{month}/{day}"))?;
            }
            remove(&month)?;
        }
        remove(&year)?;
    }
    Ok(removed)
}

/// The names of the folders in `folder`, below the root of the tree, that `shaped` takes, in their
/// order. None where `folder` is missing.
fn folders_of(
    tree: &Tree,
    folder: &str,
    shaped: impl Fn(&str) -> bool,
) -> Result<Vec<String>, DurableError> {
    let listed = super::files::list(tree, folder)?;
    let mut names: Vec<String> = listed
        .into_iter()
        .filter(|(name, kind)| *kind == super::files::Entry::Folder && shaped(name))
        .map(|(name, _)| name)
        .collect();
    names.sort_unstable();
    Ok(names)
}
