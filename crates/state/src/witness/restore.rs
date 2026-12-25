//! The serial witness of a restore.
//!
//! A restore reads the witness of this node twice. Before its mark `restore-unfinished`, its
//! preflight reads what stands with no writer ([`SerialWitness::read_at_restore`]): the decision of
//! the restore comes from it. Only a part that stands at the build or below is opened as a writer
//! there, which runs the steps, the settles and the prunes that a start runs too. After its files,
//! the merge opens the part that the restore left, with no make
//! ([`SerialWitness::open_at_restore`]).
//!
//! The copy of an archive is a database of the part alone. It is copied into a state file of its
//! own in the staging directory of the restore, with the checks of a start
//! ([`SerialWitness::open_copy`]). Where the node has no part that reads, the preview of the merge
//! runs against a part with the mark of a lost history in a state file of its own
//! ([`SerialWitness::lost_scratch`]), which gives the rows that the merge gives after the restore
//! makes the part again.

use std::path::Path;
use tadoru_core::UnixSeconds;

use super::{SerialWitness, WitnessLook, WitnessRows};
use crate::ControlStore;
use crate::error::StoreError;
use crate::state_file::{Scratch, scratch_witness};

/// What a restore finds of the witness of this node before its mark, read with no writer first.
#[derive(Debug)]
pub enum WitnessHere {
    /// A part that reads, with its rows. Its open applied the steps of this build, as a start
    /// does.
    Store {
        store: Box<SerialWitness>,
        rows: WitnessRows,
    },
    /// The witness is lost: the mark and no part, side files with no state file with or without
    /// the mark, or a part that does not read, for `problem`. The restore makes the part again
    /// with the mark of a lost history.
    Lost { problem: String },
    /// Neither the mark nor a part: the node has no witness of its own.
    Absent,
}

impl SerialWitness {
    /// What stands of the witness under `state_root`, beside the mark `witness_since` of
    /// `control`, for the preflight of a restore before its mark. It reads with
    /// [`SerialWitness::look`] first, and makes, moves and writes nothing where no part stands or
    /// where the part does not read. A part at the build or below is opened as a writer, which
    /// brings it to this build, as the next start does. The caller finished a publication that a
    /// stop cut short first, as the restore does under its claim.
    ///
    /// # Errors
    ///
    /// [`StoreError::PartFromTheFuture`] for a part of a newer build, the refusal of a read that
    /// needs a writer first, and each error of an open that is no damage.
    pub fn read_at_restore(
        state_root: &Path,
        control: &ControlStore,
    ) -> Result<WitnessHere, StoreError> {
        let marked = control.witness_since()?.is_some();
        Ok(match Self::look(state_root)? {
            WitnessLook::Absent if !marked => WitnessHere::Absent,
            WitnessLook::Absent => WitnessHere::Lost {
                problem: String::from("the mark says that the witness exists, and no part stands"),
            },
            WitnessLook::Orphans => WitnessHere::Lost {
                problem: String::from(
                    "a -wal, a -shm or a -journal stands with no state file beside it",
                ),
            },
            WitnessLook::Damaged { problem } => WitnessHere::Lost { problem },
            WitnessLook::Older { .. } | WitnessLook::Store { .. } => {
                match Self::open(state_root).and_then(|store| {
                    let rows = store.read_all()?;
                    Ok((store, rows))
                }) {
                    Ok((store, rows)) => WitnessHere::Store {
                        store: Box::new(store),
                        rows,
                    },
                    Err(
                        error @ (StoreError::Unreadable { .. }
                        | StoreError::MigrationFailed { schema: true, .. }),
                    ) => WitnessHere::Lost {
                        problem: error.to_string(),
                    },
                    Err(error) => return Err(error),
                }
            }
        })
    }

    /// Open the part that the restore left under `state_root`, for its merge, with no make:
    /// `None` where the state file holds no part.
    ///
    /// # Errors
    ///
    /// [`StoreError::Refused`] where side files alone stand or where the part does not read, which
    /// the files of the restore never leave, and the errors of the look and of the open.
    pub fn open_at_restore(state_root: &Path) -> Result<Option<SerialWitness>, StoreError> {
        match Self::look(state_root)? {
            WitnessLook::Absent => Ok(None),
            WitnessLook::Store { .. } | WitnessLook::Older { .. } => {
                Self::open(state_root).map(Some)
            }
            WitnessLook::Orphans => Err(StoreError::Refused {
                problem: String::from(
                    "the restore left no state file beside a -wal, a -shm or a -journal",
                ),
            }),
            WitnessLook::Damaged { problem } => Err(StoreError::Refused {
                problem: format!(
                    "the serial witness that the restore left does not read: {problem}"
                ),
            }),
        }
    }

    /// Open the copy of the witness of an archive, the database of the part alone at `copy`, in
    /// a state file of its own that this makes under `directory`, with the checks of a start: the
    /// copy of the part, its steps to this build, its schema and every row. So a copy from before
    /// migration 3 or 4 reads with no quarantine and no mark of a spent history.
    ///
    /// # Errors
    ///
    /// [`StoreError::WitnessCopyDamaged`] for a copy that holds no part or does not read, and each
    /// error that is no damage, such as a part of a newer build.
    pub fn open_copy(copy: &Path, directory: &Path) -> Result<SerialWitness, StoreError> {
        scratch_witness(directory, &Scratch::Alone(copy.to_path_buf()))?;
        Self::open(directory)
    }

    /// A part with a new lineage and the mark of a lost history at `now`, in a state file of its
    /// own made under `directory`, which holds none: the target of the preview of a merge where
    /// the node has no part that reads. `existed` says that the node had a witness, so the facts
    /// of its signing are lost too. A merge into it gives the rows that the merge of the
    /// restore gives after it makes the part again.
    ///
    /// # Errors
    ///
    /// The errors of the make of the file and of its open.
    pub fn lost_scratch(
        directory: &Path,
        now: UnixSeconds,
        existed: bool,
    ) -> Result<SerialWitness, StoreError> {
        scratch_witness(
            directory,
            &Scratch::Marked {
                at: now.value(),
                existed,
            },
        )?;
        Self::open(directory)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
