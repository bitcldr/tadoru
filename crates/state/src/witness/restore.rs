//! The serial witness of a restore (ADR-194 Decision 13, ADR-197, ADR-317,
//! `docs/12-zone-replication/01-serial-witness.md`, "Backup and restore").
//!
//! A restore reads the witness of this node twice. Before its mark `restore-unfinished`, its
//! preflight reads what stands with no remake and no move ([`SerialWitness::read_at_restore`]), so
//! a restore that it refuses changes no file of the witness but by the migrations and the settles
//! that a start makes too. After its files, the merge opens the witness as a start does, a loss
//! included ([`SerialWitness::open_at_restore`]). Both hold the three names of the store to a
//! regular file of one name first ([`SerialWitness::check_names`]).
//!
//! The copy of an archive opens with the checks of a start, in the staging directory of the
//! restore ([`SerialWitness::open_copy`]). Where the node has no store that reads, the preflight of
//! the merge runs against a store with the mark of a lost history in a directory of its own
//! ([`SerialWitness::lost_scratch`]), which gives the rows that the merge gives after the remake.

use std::path::Path;

use super::start::{Probe, make_lost, probe, reads, sides};
use super::{ASIDE_FILE, FILE, SerialWitness, WitnessRows};
use crate::ControlStore;
use crate::error::StoreError;

/// What a restore finds of the witness of this node before its mark, read with no remake.
#[derive(Debug)]
pub enum WitnessHere {
    /// A store that reads, with its rows. Its open applied the migrations of this build, as a
    /// start does.
    Store {
        store: Box<SerialWitness>,
        rows: WitnessRows,
    },
    /// The witness is lost: the mark and no store, a `-wal` or a `-shm` with no file (W17P-002),
    /// or a file that does not read, for `problem`. The merge of the restore makes the store
    /// again, as a start does.
    Lost { problem: String },
    /// Neither the mark nor a store: the node has no witness of its own.
    Absent,
}

impl SerialWitness {
    /// Hold `serials.sqlite`, its `-wal` and its `-shm` under `state_root` each to a regular file
    /// of one name, or to no file, with no link followed (W17P-003). A link, a file of another kind
    /// or a file of two names would take an open, a migration or a checkpoint to a file that is not
    /// the state root's alone.
    ///
    /// # Errors
    ///
    /// [`StoreError::WitnessNotPlain`] for the first name that fails, and
    /// [`StoreError::Unopenable`] where a name cannot be read.
    pub fn check_names(state_root: &Path) -> Result<(), StoreError> {
        use std::os::unix::fs::MetadataExt as _;
        // The record of the name aside too, which a loss reads and writes (R-W17-001).
        let names = sides(&state_root.join(FILE))
            .into_iter()
            .chain([state_root.join(ASIDE_FILE)]);
        for path in names {
            let found = match std::fs::symlink_metadata(&path) {
                Ok(found) => found,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(StoreError::unopenable(&path, &error)),
            };
            let kind = found.file_type();
            let why = if kind.is_symlink() {
                String::from("is a link")
            } else if !kind.is_file() {
                String::from("is not a regular file")
            } else if found.nlink() != 1 {
                format!("has {} names", found.nlink())
            } else {
                continue;
            };
            return Err(StoreError::WitnessNotPlain { path, why });
        }
        Ok(())
    }

    /// What stands of the witness under `state_root`, beside the mark `witness_since` of
    /// `control`, for the preflight of a restore before its mark. It moves nothing and makes no
    /// store. A store that reads is opened, which brings it to this build and folds its `-wal`, as
    /// the next start does.
    ///
    /// # Errors
    ///
    /// [`StoreError::WitnessNotPlain`] from [`SerialWitness::check_names`], and each error of an
    /// open that is no damage, such as the permissions, the disk or a schema of a newer build.
    pub fn read_at_restore(
        state_root: &Path,
        control: &ControlStore,
    ) -> Result<WitnessHere, StoreError> {
        Self::check_names(state_root)?;
        let marked = control.witness_since()?.is_some();
        Ok(match probe(&state_root.join(FILE))? {
            Probe::Absent | Probe::NoSchema if !marked => WitnessHere::Absent,
            Probe::Absent | Probe::NoSchema => WitnessHere::Lost {
                problem: String::from("the mark says that the witness exists, and no store stands"),
            },
            Probe::Orphans => WitnessHere::Lost {
                problem: String::from("a -wal or a -shm stands with no file beside it"),
            },
            Probe::Damaged(problem) => WitnessHere::Lost { problem },
            Probe::Holds => match reads(state_root) {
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
            },
        })
    }

    /// Open the copy of the witness of an archive, staged under `directory`, with the checks of a
    /// start: its names, its size, its integrity check, its schema and every row. The open brings
    /// it to this build in the staging directory, so a copy from before migration 3 or 4 reads with
    /// no quarantine and no mark of a spent history (ADR-308).
    ///
    /// # Errors
    ///
    /// [`StoreError::WitnessCopyDamaged`] for a copy that is no store or does not read, and each
    /// error of an open that is no damage, such as a schema of a newer build.
    pub fn open_copy(directory: &Path) -> Result<SerialWitness, StoreError> {
        let damaged = |problem: String| StoreError::WitnessCopyDamaged { problem };
        // The directory of the copy is a directory of its own, and no link (C-004).
        match std::fs::symlink_metadata(directory) {
            Ok(found) if found.file_type().is_dir() => {}
            Ok(_) => {
                return Err(damaged(format!(
                    "{} is no directory of its own",
                    directory.display()
                )));
            }
            Err(error) => return Err(StoreError::unopenable(directory, &error)),
        }
        match Self::check_names(directory) {
            Ok(()) => {}
            Err(StoreError::WitnessNotPlain { path, why }) => {
                return Err(damaged(format!("{} {why}", path.display())));
            }
            Err(error) => return Err(error),
        }
        match probe(&directory.join(FILE))? {
            Probe::Absent | Probe::Orphans => Err(damaged(String::from("it holds no file"))),
            Probe::NoSchema => Err(damaged(String::from("it holds no store"))),
            Probe::Damaged(problem) => Err(damaged(problem)),
            Probe::Holds => match reads(directory) {
                Ok((store, _)) => Ok(store),
                Err(
                    error @ (StoreError::Unreadable { .. }
                    | StoreError::MigrationFailed { schema: true, .. }),
                ) => Err(damaged(error.to_string())),
                Err(error) => Err(error),
            },
        }
    }

    /// A store with a new lineage and the mark of a lost history at `now`, made under
    /// `directory`, which holds no store: the target of the preflight of a merge where the node has
    /// no store that reads. A merge into it gives the rows that the merge of the restore gives
    /// after it makes the store again.
    ///
    /// # Errors
    ///
    /// [`StoreError::Failed`] where the store cannot be made, and the errors of its open.
    pub fn lost_scratch(directory: &Path, now: i64) -> Result<SerialWitness, StoreError> {
        make_lost(directory, now).map_err(|(step, problem)| {
            StoreError::failed(
                "making a store for the preflight of a restore",
                &format!("{}: {problem}", step.label()),
            )
        })?;
        Ok(Self::open(directory)?.0)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
