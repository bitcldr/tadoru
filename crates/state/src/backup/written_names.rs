//! The names of what a backup writes: the older revisions that it leaves out because two of their
//! names clash, and the checks of the running revision, its pointer and the names of the whole
//! archive before the rename. Each refusal comes before the rename, so the file at the output path
//! keeps its bytes.

use std::collections::BTreeSet;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use super::names::{self, Clash};
use super::{Manifest, Message, StoreError, Wanted};

/// An older revision that a backup leaves out, and the words of the first clash of its names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClashingLeftOut {
    pub revision: u64,
    pub clash: String,
}

impl ClashingLeftOut {
    /// The line that a backup says of it.
    pub fn line(&self) -> String {
        format!(
            "revision {revision} is not in the archive: {clash}. A restore of this archive \
             cannot roll back to revision {revision}",
            revision = self.revision,
            clash = self.clash
        )
    }
}

/// The refusal of a backup by a clash that it does not leave out: in the running revision
/// `running`, or outside a revision, or of an exact kind.
fn refused(clash: &Clash<'_>, said: &str, running: u64) -> StoreError {
    StoreError::failed(
        names::UNRESTORABLE,
        &Message(match clash.revision {
            Some(revision) if revision == running && clash.kind.in_case() => format!(
                "{said}, in revision {running}, the revision that runs, so no restore could take \
                 this archive. Rename one of the two in the config root, and back up again. No \
                 archive was written"
            ),
            _ => format!(
                "{said}, which a restore refuses, so no archive was written. Rename one of the \
                 two, and back up again"
            ),
        }),
    )
}

/// The older revisions among `files`, the walk of the generation store with the lock, whose names
/// clash in case, by their canonical numbers: each goes from `files`, and is answered with its
/// first clash. Any other clash refuses the backup.
///
/// # Errors
///
/// The refusal of a clash in the running revision `running`, outside a revision, or of an exact
/// kind.
pub(super) fn left_out_of_walk(
    files: &mut Vec<(PathBuf, PathBuf)>,
    running: u64,
) -> Result<Vec<ClashingLeftOut>, StoreError> {
    let mut left_out: Vec<ClashingLeftOut> = Vec::new();
    let mut refusal = None;
    names::fold(
        files.as_slice(),
        |(relative, _)| relative.as_path(),
        |clash| match clash.revision {
            Some(revision) if clash.kind.in_case() && revision != running => {
                if !left_out.iter().any(|left| left.revision == revision) {
                    left_out.push(ClashingLeftOut {
                        revision,
                        clash: clash.said(),
                    });
                }
                ControlFlow::Continue(())
            }
            _ => {
                refusal = Some(refused(&clash, &clash.said(), running));
                ControlFlow::Break(())
            }
        },
    );
    if let Some(refusal) = refusal {
        return Err(refusal);
    }
    left_out.sort_by_key(|left| left.revision);
    warned(&left_out);
    let gone: BTreeSet<u64> = left_out.iter().map(|left| left.revision).collect();
    files.retain(|(relative, _)| {
        revision_of(relative).is_none_or(|revision| !gone.contains(&revision))
    });
    Ok(left_out)
}

/// The older revisions among `wanted`, the revisions that a backup beside a running server is about
/// to carry, whose recorded files clash in case: each answered with its first clash. The paths of
/// `Wanted::files` lie below the directory of their revision, so each clash is of that revision.
///
/// # Errors
///
/// The refusal of a clash in the running revision `running`, or of an exact kind.
pub(super) fn left_out_of_wanted(
    wanted: &[Wanted],
    running: u64,
) -> Result<Vec<ClashingLeftOut>, StoreError> {
    let mut left_out = Vec::new();
    for revision in wanted {
        let number = revision.revision.value();
        let mut first = None;
        let mut refusal = None;
        let under = Path::new("generations").join(number.to_string());
        names::fold(&revision.files, PathBuf::as_path, |clash| {
            match clash.kind.in_case() && number != running {
                true => first = Some(clash.said_under(&under)),
                false => {
                    let mut clash = clash;
                    clash.revision = Some(number);
                    refusal = Some(refused(&clash, &clash.said_under(&under), running));
                }
            }
            ControlFlow::Break(())
        });
        if let Some(refusal) = refusal {
            return Err(refusal);
        }
        if let Some(clash) = first {
            left_out.push(ClashingLeftOut {
                revision: number,
                clash,
            });
        }
    }
    warned(&left_out);
    Ok(left_out)
}

/// A line of the log for each revision in `left_out`.
fn warned(left_out: &[ClashingLeftOut]) {
    for left in left_out {
        tracing::warn!(
            revision = left.revision,
            clash = %left.clash,
            "two names of an older revision clash in case, so the archive does not carry that \
             revision"
        );
    }
}

/// The canonical number of the revision of `path`, a path of the state root below
/// `generations/<n>/`.
fn revision_of(path: &Path) -> Option<u64> {
    let mut parts = path.components().map(|part| part.as_os_str());
    if parts.next()? != "generations" {
        return None;
    }
    let number = parts.next()?.to_str()?;
    parts.next()?;
    let revision: u64 = number.parse().ok()?;
    (revision.to_string() == number).then_some(revision)
}

/// The revision that the text of a pointer `generations/current` names, by the rule of the reader
/// of the generation store in `config`: the text trimmed, as a number. A test of `tadoru` holds the
/// two to one table of texts.
pub fn pointer_reads(text: &str) -> Option<u64> {
    text.trim().parse().ok()
}

/// The checks of an archive before its rename, over `files`, the files that it carries with their
/// staged copies, and its manifest: the running revision `running` is carried with a file below its
/// directory, the pointer that it carries reads as `running`, and the names pass the check that a
/// restore runs.
///
/// # Errors
///
/// A refusal that says that no archive was written.
pub(super) fn ready(
    files: &[(PathBuf, PathBuf)],
    manifest: &Manifest,
    running: u64,
) -> Result<(), StoreError> {
    let refused = |problem: String| {
        StoreError::failed(
            "checking the archive before its rename",
            &Message(format!("{problem}. No archive was written. Run it again")),
        )
    };
    let carried = files
        .iter()
        .any(|(relative, _)| revision_of(relative) == Some(running));
    if !carried {
        return Err(refused(format!(
            "revision {running} was the one running when this started, and no file of it is \
             on disk now, so the archive would carry a pointer to nothing"
        )));
    }
    let pointer = Path::new("generations").join("current");
    let named = files
        .iter()
        .find(|(relative, _)| *relative == pointer)
        .map(|(_, staged)| std::fs::read_to_string(staged));
    match named {
        Some(Ok(text)) if pointer_reads(&text) == Some(running) => {}
        Some(Ok(text)) => {
            return Err(refused(format!(
                "the pointer that the archive carries holds {:?}, not revision {running}, the \
                 revision that runs",
                text.trim()
            )));
        }
        Some(Err(error)) => {
            return Err(refused(format!(
                "the pointer that the archive carries does not read: {error}"
            )));
        }
        None => {
            return Err(refused(String::from(
                "the archive would carry no pointer generations/current",
            )));
        }
    }
    names_ready(manifest)
}

/// The names of the archive that a backup is about to write, by the checks that a restore runs,
/// with the words of a backup: which name of the state root a restore refuses, and what to do with
/// it. No words of a restore, and no "run it again", since every run meets the same name.
fn names_ready(manifest: &Manifest) -> Result<(), StoreError> {
    let refused = |problem: String| {
        StoreError::failed(
            "checking the names of the archive before its rename",
            &Message(problem),
        )
    };
    if let Err(error) = names::entries_checked(manifest) {
        let problem = match error {
            StoreError::Failed { problem, .. } => problem,
            other => other.to_string(),
        };
        // The words of the check of a path speak of an archive to unpack. A backup says which
        // name of the state root it is, and why a restore refuses it.
        let reason = problem
            .strip_suffix(", so this archive is not one to unpack")
            .or_else(|| problem.strip_suffix(", so the archive is not one that a backup writes"))
            .unwrap_or(&problem);
        return Err(refused(format!(
            "In the state root, {reason}. A restore refuses that name, so no archive was \
             written. With the server stopped, move that file aside, and back up again"
        )));
    }
    let mut first = None;
    names::fold(
        &manifest.entries,
        |entry| entry.path.as_path(),
        |clash| {
            first = Some(clash.said());
            ControlFlow::Break(())
        },
    );
    match first {
        Some(said) => Err(refused(format!(
            "{said}. A restore refuses such a pair, so no archive was written. With the server \
             stopped, move aside the one of the two in the state root that the node does not use, \
             or rename one of the two in the config root where they are files of a revision, and \
             back up again"
        ))),
        None => Ok(()),
    }
}
