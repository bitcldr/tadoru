//! What a start found of the serial witness, the part `serials` of the state file, and the read of
//! the part with no writer.
//!
//! The mark `witness_since` of the ledger says that the witness exists. The step of the state
//! file at a start makes, checks, migrates and salvages the part with the other parts, and decides
//! by the mark where it makes the part: a part made where a witness existed comes back with the
//! mark of a lost history from the first commit of its new file. [`WitnessFound`] is what the start
//! of the server reads of that decision.

use std::path::{Path, PathBuf};

use rusqlite::Connection;
use sqlite_base::part::{self, Part};

use super::{COLUMNS, MIGRATIONS, SerialWitness, WitnessRows, applied, quarantine, uncovered};
use crate::error::StoreError;

/// What a start found of the witness, beside the mark `witness_since`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessFound {
    /// No mark, and no witness: the step made the part with a new lineage. This is the first
    /// start of this build.
    First,
    /// No mark, and a part that reads: a first start that stopped before its mark. The start
    /// keeps each row, seeds the rows that are missing, and writes the mark.
    Unmarked,
    /// The mark, and a part that reads.
    Marked,
    /// A witness existed and is gone: the mark with no part, side files with no state file, or a
    /// part with the mark of a lost history and no mark `witness_since` beside it. The part holds
    /// the mark of a lost history. `moved` names each file that the publication of the new state
    /// file moved aside.
    Lost { moved: Vec<PathBuf> },
    /// A part that did not read, for `problem`. The salvage made it again with the mark of a lost
    /// history in a new state file, and `moved` names each file that it moved aside.
    Damaged {
        moved: Vec<PathBuf>,
        problem: String,
    },
    /// No mark and no witness, and a restore that brings the copy of an archive: the node has no
    /// witness of its own. The restore wrote the mark `witness_since` first, and made the part with
    /// the mark of a lost history, so the merge fences each row that the copy brings. `moved`
    /// names each file that its publication moved aside.
    Unowned { moved: Vec<PathBuf> },
}

/// The store that a start opened, what it found, and the rows that it read.
#[derive(Debug)]
pub struct WitnessStart {
    pub store: SerialWitness,
    pub found: WitnessFound,
    pub rows: WitnessRows,
}

/// What a reader with the server stopped finds of the part, read with no writer: no page of the
/// file and no byte of its `-wal` change, and no part is made.
#[derive(Debug)]
pub enum WitnessLook {
    /// No state file and no side file of one, or a state file with no part `serials`.
    Absent,
    /// A `-wal`, a `-shm` or a `-journal` with no state file: a file stood, and is gone.
    Orphans,
    /// A part of an older build whose structure reads at its version, which the next start brings
    /// to this build. Its rows are not read: they need the steps first.
    Older { version: u32 },
    /// A part that does not read, for `problem`.
    Damaged { problem: String },
    /// A part at the build that reads, with its store row and every row.
    Store {
        file: super::WitnessFile,
        rows: WitnessRows,
    },
}

impl SerialWitness {
    /// What stands of the part `serials` of the state file under `state_root`, for a reader that
    /// must make nothing: the open to read alone of the state file writes no page, migrates
    /// nothing and makes no part. It narrows the modes of the file, and beside a file in
    /// write-ahead logging it can leave an empty `-wal` and a `-shm`. A part below the build is
    /// held to the structure of its version. A part at the build is held to its structure, its
    /// schema, its store row and every row, in one read.
    ///
    /// # Errors
    ///
    /// [`StoreError::PartFromTheFuture`] for a part of a newer build, the refusal of an open that
    /// needs a writer first, which says to start the server once, and every error of the open or a
    /// read that is no damage of the part.
    pub fn look(state_root: &Path) -> Result<WitnessLook, StoreError> {
        let file = crate::state_file::file_in(state_root);
        match std::fs::symlink_metadata(&file) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let orphans = sides(&file).into_iter().skip(1).any(|side| {
                    !matches!(
                        std::fs::symlink_metadata(side),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound
                    )
                });
                return Ok(match orphans {
                    true => WitnessLook::Orphans,
                    false => WitnessLook::Absent,
                });
            }
            Err(error) => return Err(StoreError::unopenable(&file, &error)),
            Ok(_) => {}
        }
        let (connection, version) =
            match part::open_part_read_only(state_root, Part::Serials, MIGRATIONS) {
                Ok(opened) => opened,
                Err(error @ StoreError::NotADatabase { .. }) => {
                    return Ok(WitnessLook::Damaged {
                        problem: error.to_string(),
                    });
                }
                Err(error) => return Err(error),
            };
        if version == 0 {
            return Ok(WitnessLook::Absent);
        }
        if let Err(problem) = crate::state_file::structure_of_witness(&connection, &file)? {
            return Ok(WitnessLook::Damaged { problem });
        }
        let known = MIGRATIONS
            .iter()
            .map(|step| step.version)
            .max()
            .unwrap_or(0);
        if version < known {
            return Ok(WitnessLook::Older { version });
        }
        let failed = |error: rusqlite::Error| StoreError::unopenable(&file, &error);
        connection.execute_batch("BEGIN").map_err(failed)?;
        let read = crate::state_file::witness_rows_read(&connection);
        connection.execute_batch("COMMIT").map_err(failed)?;
        Ok(match read? {
            Ok((file, rows)) => WitnessLook::Store { file, rows },
            Err(problem) => WitnessLook::Damaged { problem },
        })
    }
}

impl SerialWitness {
    /// Each table and column that this build reads, after the migrations, as [`schema_stands`].
    #[cfg(test)]
    pub(super) fn check_schema(&self) -> Result<(), StoreError> {
        schema_stands(&self.lock())
    }
}

/// Each table and column of the witness that this build reads, on any connection to the part. A
/// missing one is [`StoreError::Unreadable`]: SQLITE_ERROR at a prepare is no such table or column.
pub(crate) fn schema_stands(connection: &Connection) -> Result<(), StoreError> {
    let reads = [
        format!("SELECT {COLUMNS} FROM witness"),
        String::from("SELECT made_at, lineage, history_lost FROM store"),
        format!("SELECT {} FROM applied", applied::COLUMNS),
        format!("SELECT {} FROM quarantine", quarantine::SCHEMA),
        format!("SELECT {} FROM uncovered", uncovered::SCHEMA),
        format!("SELECT {} FROM rekey_pending", super::pending::SCHEMA),
    ];
    for read in reads {
        let lacks = match connection.prepare(&read) {
            Ok(_) => continue,
            Err(rusqlite::Error::SqliteFailure(error, message))
                if error.extended_code == rusqlite::ffi::SQLITE_ERROR =>
            {
                message.unwrap_or_else(|| error.to_string())
            }
            Err(rusqlite::Error::SqlInputError { error, msg, .. })
                if error.extended_code == rusqlite::ffi::SQLITE_ERROR =>
            {
                msg
            }
            Err(error) => return Err(StoreError::failed("reading the schema", &error)),
        };
        return Err(StoreError::unreadable(
            "schema",
            crate::state_file::STATE_FILE,
            format!("a part of its schema is missing: {lacks}"),
        ));
    }
    Ok(())
}

/// The names of the database at `path`: the file, its `-wal`, its `-shm` and its `-journal`.
pub(super) fn sides(path: &Path) -> [PathBuf; 4] {
    ["", "-wal", "-shm", "-journal"].map(|suffix| {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        PathBuf::from(name)
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
