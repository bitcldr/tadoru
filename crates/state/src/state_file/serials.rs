//! The part `serials`, the serial witness, in the steps of the state file: the read of the mark
//! `witness_since` where a step makes the part, the make of the part with the mark of a lost
//! history, and its copy whole from a file that a salvage moves aside.
//!
//! The mark of a loss is in the store row of the part from the first commit of the new file, and
//! the new file is published whole. So no state file that a reader meets holds a part made after a
//! loss without its mark.

use std::path::{Path, PathBuf};

use rusqlite::Connection;
use sqlite_base::part::{self, Part};

use super::StateFileError;
use crate::error::StoreError;
use crate::part_copy::{CopyError, PartCopy, Source};
use crate::witness;

/// The name of the schema of the attached source of a copy of the part.
const ATTACHED: &str = "serials_source";

/// How a step makes the part `serials` of a new file.
#[derive(Debug, Clone)]
pub(super) enum Serials {
    /// By its steps, with a new lineage and no mark: the first make of the witness, with no mark
    /// `witness_since` and no file that a witness could have held.
    Plain,
    /// By its steps, with the mark of a lost history at `at` in the store row.
    Marked { at: i64 },
    /// Copied whole from the state file `from`, with its lineage, its mark and every row of its
    /// five tables. Where it does not read, it is made with the mark at `at`. Where `from` holds no
    /// part, it is made with the mark at `at` where `mark` says that the mark `witness_since`
    /// stands, and plain where it does not.
    Copied { from: PathBuf, at: i64, mark: bool },
    /// For a witness that a restore found lost: copied whole from the state file `from` where its
    /// part reads, with its rows and its lineage, and with the mark of a lost history at `at` where
    /// it holds none yet. A mark that it holds stays, so the first loss stays the one that it
    /// names. Else made by its steps with the mark at `at`: no part, and a part that does not read.
    LostKept { from: PathBuf, at: i64 },
    /// No part: a restore with no witness to keep and none lost.
    Left,
}

/// What the make of the part did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SerialsMade {
    /// Made by its steps with no mark.
    Plain,
    /// Made by its steps with the mark of a lost history.
    Marked,
    /// Copied whole.
    Copied,
    /// Copied whole, with the mark of a lost history added to a part that held none.
    CopiedMarked,
    /// The source did not read, for the reason of `problem`, so the part was made with the mark.
    Unread { problem: String },
    /// No part was made.
    Left,
}

/// Make the part `serials` in the new file `new`, open on `connection`, as `how` says, at the
/// steps of this build.
///
/// # Errors
///
/// The errors of the steps and of the write of the mark, [`StoreError::PartFromTheFuture`] where
/// the source of a copy holds a part past the build, and the errors of a copy that are no damage.
pub(super) fn made(
    connection: &Connection,
    new: &Path,
    how: &Serials,
) -> Result<SerialsMade, StateFileError> {
    match how {
        Serials::Left => Ok(SerialsMade::Left),
        Serials::Plain => {
            steps(connection, new)?;
            Ok(SerialsMade::Plain)
        }
        Serials::Marked { at } => {
            marked(connection, new, *at)?;
            Ok(SerialsMade::Marked)
        }
        Serials::Copied { from, at, mark } => match copied(connection, new, from, Source::Whole)? {
            // The rows are checked at the schema of the build, after the steps, as step 8 of a
            // start checks them. A copy that a step or the check finds damaged goes, and the part
            // comes back with the mark.
            Copy::Whole => match checked_copy(connection, new)? {
                Ok(()) => Ok(SerialsMade::Copied),
                Err(problem) => {
                    dropped(connection, new)?;
                    marked(connection, new, *at)?;
                    Ok(SerialsMade::Unread { problem })
                }
            },
            Copy::None if *mark => {
                marked(connection, new, *at)?;
                Ok(SerialsMade::Marked)
            }
            Copy::None => {
                steps(connection, new)?;
                Ok(SerialsMade::Plain)
            }
            Copy::Unread(problem) => {
                marked(connection, new, *at)?;
                Ok(SerialsMade::Unread { problem })
            }
        },
        Serials::LostKept { from, at } => match copied(connection, new, from, Source::Whole)? {
            Copy::Whole => match checked_copy(connection, new)? {
                Ok(()) if history_lost(connection)? => Ok(SerialsMade::Copied),
                Ok(()) => {
                    mark_added(connection, *at)?;
                    Ok(SerialsMade::CopiedMarked)
                }
                Err(problem) => {
                    dropped(connection, new)?;
                    marked(connection, new, *at)?;
                    Ok(SerialsMade::Unread { problem })
                }
            },
            Copy::None => {
                marked(connection, new, *at)?;
                Ok(SerialsMade::Marked)
            }
            Copy::Unread(problem) => {
                marked(connection, new, *at)?;
                Ok(SerialsMade::Unread { problem })
            }
        },
    }
}

/// The mark of a lost history at `at` in the store row of the part in the schema `main`, where it
/// holds none: a mark that stands is never moved.
fn mark_added(connection: &Connection, at: i64) -> Result<(), StoreError> {
    connection
        .execute(
            "UPDATE main.store SET history_lost = ?1 WHERE one = 1 AND history_lost IS NULL",
            [at],
        )
        .map(drop)
        .map_err(|error| StoreError::failed("writing the mark of a lost history", &error))
}

/// Whether the store row of the part in the schema `main` holds the mark of a lost history.
fn history_lost(connection: &Connection) -> Result<bool, StoreError> {
    connection
        .query_row(
            "SELECT history_lost IS NOT NULL FROM main.store WHERE one = 1",
            [],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading the mark of a lost history", &error))
}

/// The steps of a copied part, then the check of step 8 of its rows. `Ok(Err(problem))` where a
/// step meets another schema than its version names, or where the rows do not read.
fn checked_copy(connection: &Connection, new: &Path) -> Result<Result<(), String>, StoreError> {
    if let Err(error) = steps(connection, new) {
        return match super::Damage::of(&error) {
            Some(problem) => Ok(Err(problem)),
            None => Err(error),
        };
    }
    let failed = |error: rusqlite::Error| StoreError::unopenable(new, &error);
    connection.execute_batch("BEGIN").map_err(failed)?;
    let read = rows_read(connection);
    connection.execute_batch("COMMIT").map_err(failed)?;
    Ok(read?.map(drop))
}

/// Drop every table of the part from the new file, with its row of `schema_parts`, so a copy that
/// did not read leaves nothing for the make with the mark to meet. The new file is not published
/// yet, so no reader sees it between the two.
fn dropped(connection: &Connection, new: &Path) -> Result<(), StoreError> {
    let mut statements = String::from("BEGIN;");
    for table in Part::Serials.tables() {
        statements.push_str(&format!("DROP TABLE IF EXISTS main.\"{table}\";"));
    }
    statements.push_str(&format!(
        "DELETE FROM main.{} WHERE part = '{}'; COMMIT;",
        part::SCHEMA_PARTS,
        Part::Serials.name()
    ));
    connection
        .execute_batch(&statements)
        .map_err(|error| StoreError::unopenable(new, &error))
}

/// The steps of the part in the new file.
fn steps(connection: &Connection, new: &Path) -> Result<(), StoreError> {
    part::migrate_part(connection, new, Part::Serials, witness::MIGRATIONS).map(drop)
}

/// The part by its steps, then the mark of a lost history at `at` in its store row. The new file
/// is published only after both, so no reader meets the part without the mark.
fn marked(connection: &Connection, new: &Path, at: i64) -> Result<(), StoreError> {
    steps(connection, new)?;
    connection
        .execute(
            "UPDATE main.store SET history_lost = ?1 WHERE one = 1",
            [at],
        )
        .map_err(|error| StoreError::failed("writing the mark of a lost history", &error))?;
    Ok(())
}

/// What a copy of the part from a whole state file gave.
enum Copy {
    Whole,
    /// The source holds no part.
    None,
    Unread(String),
}

/// Copy the part from `from`, a whole state file or a database of the part alone as `source` says,
/// into the schema `main` of `connection`. Its rows are checked after the steps, by `checked_copy`.
fn copied(
    connection: &Connection,
    new: &Path,
    from: &Path,
    source: Source,
) -> Result<Copy, StateFileError> {
    // A source whose header or schema does not read holds no part that reads: the same as a table
    // of the part that does not read.
    match crate::part_copy::attach(connection, from, ATTACHED) {
        Ok(()) => {}
        Err(StoreError::NotADatabase { problem, .. }) => return Ok(Copy::Unread(problem)),
        Err(error) => return Err(error.into()),
    }
    let plan = PartCopy {
        part: Part::Serials,
        steps: witness::MIGRATIONS,
        from: ATTACHED,
        into: "main",
        source,
    };
    // The copy holds each object to the reference of the part at the version of the source. Its
    // rows are checked after the steps bring them to the build, by `checked_copy`.
    let copy = crate::part_copy::copy(connection, &plan, || Ok(()));
    let detached = connection.execute_batch(&format!("DETACH DATABASE {ATTACHED}"));
    let copy = match copy {
        Ok(copied) if copied.version == 0 => Copy::None,
        Ok(_) => Copy::Whole,
        Err(CopyError::Unread { problem, .. }) => Copy::Unread(problem),
        Err(CopyError::FromTheFuture { found, known, .. }) => {
            return Err(StoreError::PartFromTheFuture {
                path: from.to_path_buf(),
                part: Part::Serials.name(),
                found,
                known,
            }
            .into());
        }
        Err(error @ CopyError::Failed { .. }) => {
            return Err(StoreError::Failed {
                operation: "copying the serial witness into a new state file",
                problem: error.to_string(),
            }
            .into());
        }
    };
    detached.map_err(|error| StoreError::unopenable(new, &error))?;
    Ok(copy)
}

/// The check of step 8 of the part on `connection`, in the schema `main`: each table and column of
/// the build, the store row, and every row of the witness by the rules of its read. `Ok(Err)` with
/// the words where the part does not read.
///
/// # Errors
///
/// A read that fails for a cause that is no damage of the part, such as the disk.
pub(super) fn rows_read(
    connection: &Connection,
) -> Result<Result<(witness::WitnessFile, witness::WitnessRows), String>, StoreError> {
    let read = witness::schema_stands(connection)
        .and_then(|()| {
            witness::read_file(connection)?.ok_or_else(|| {
                StoreError::unreadable(
                    "store",
                    "1",
                    "no row, though the part holds its schema: the mark of a lost history and \
                     the lineage of the witness are gone",
                )
            })
        })
        .and_then(|file| witness::read_rows(connection).map(|rows| (file, rows)));
    match read {
        Ok(rows) => Ok(Ok(rows)),
        Err(error @ StoreError::Unreadable { .. }) => Ok(Err(error.to_string())),
        Err(error) => Err(error),
    }
}

/// Whether the mark `witness_since` stands in `control.sqlite` of `state_root`. The ledger is read
/// through its own open, a writer, so a `-wal` that holds the mark is read. Where the ledger does
/// not stand, the mark does not either. The handle is dropped before this returns, so no step
/// holds it beside a connection to the state file.
///
/// # Errors
///
/// The errors of the open of the ledger and of the read of the mark: a ledger that does not open
/// refuses the step.
pub(super) fn mark_stands(state_root: &Path) -> Result<bool, StoreError> {
    let ledger = state_root.join(crate::control::FILE);
    match std::fs::symlink_metadata(&ledger) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(StoreError::unopenable(&ledger, &error)),
        Ok(_) => {}
    }
    let control = crate::ControlStore::open(state_root)?;
    Ok(control.witness_since()?.is_some())
}

/// The clock of a mark of a lost history that a step writes.
pub(super) fn now() -> i64 {
    crate::backup::now().value()
}

/// How [`scratch_witness`] makes the part.
#[derive(Debug, Clone)]
pub(crate) enum Scratch {
    /// By its steps with the mark of a lost history at `at`.
    Marked { at: i64 },
    /// Copied from the database of the part alone at this path, as an archive carries it.
    Alone(PathBuf),
    /// Copied from the whole state file at this path, as the dry run of a restore reads its copy
    /// of the file of the node.
    Whole(PathBuf),
}

/// Make a state file under `directory`, which holds none, with the part `serials` alone, as `how`
/// says: the target of the preview of a merge onto a node with no witness that reads, or the copy
/// of the witness of an archive, staged with the checks of a start.
///
/// # Errors
///
/// [`StoreError::WitnessCopyDamaged`] where the copy of an archive does not read, with the problem,
/// and the errors of the make, of the steps and of a copy that are no damage.
pub(crate) fn scratch_witness(directory: &Path, how: &Scratch) -> Result<(), StoreError> {
    let new = directory.join(part::FILE);
    let failed = |error: StateFileError| match error {
        StateFileError::Store(error) => error,
        error => StoreError::Failed {
            operation: "making a state file with the serial witness alone",
            problem: error.to_string(),
        },
    };
    let connection = part::make(&new)?;
    match how {
        Scratch::Marked { at } => marked(&connection, &new, *at)?,
        Scratch::Alone(from) | Scratch::Whole(from) => {
            let damaged = |problem: String| StoreError::WitnessCopyDamaged { problem };
            let source = match how {
                Scratch::Whole(_) => Source::Whole,
                _ => Source::Alone,
            };
            match copied(&connection, &new, from, source).map_err(failed)? {
                Copy::None => return Err(damaged(String::from("it holds no serial witness"))),
                Copy::Unread(problem) => return Err(damaged(problem)),
                Copy::Whole => {}
            }
            if let Err(problem) = checked_copy(&connection, &new)? {
                return Err(damaged(problem));
            }
        }
    }
    connection
        .close()
        .map_err(|(_, error)| StoreError::unopenable(&new, &error))
}

/// The name of the database of the part `serials` under `parts/` of an archive.
pub const WITNESS_ENTRY_NAME: &str = "serials.sqlite";

/// What [`witness_snapshot`] made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessSnapshot {
    /// The copy of the part, at this path.
    Copied(PathBuf),
    /// No state file stands, or it holds no part: no copy.
    None,
    /// The part does not read, for the reason of the words: no copy, and the archive says why.
    LeftOut(String),
}

/// Copy the part `serials` of the state file of `state_root` into a new database of the part
/// alone, [`WITNESS_ENTRY_NAME`] in `directory`, which this makes, from one read of the file that
/// begins after the generations of the backup: the second snapshot of a backup. The copy then
/// holds a row at or past each serial that a carried generation serves. The copy is held to the
/// checks that a restore runs on it, so a part that a restore would refuse stays out of the
/// archive, with why.
///
/// The backup holds the lock of the prune shared over both snapshots, so no start replaces the file
/// meanwhile, and a writer of the server goes on during the read. The new file is in
/// rollback-journal mode, so it has no side file.
///
/// # Errors
///
/// [`StoreError::PartFromTheFuture`] for a part past the build, the errors of the open of the file,
/// which refuses a publication that waits and a file of another program, and the errors of the
/// make and of the copy that are no damage of the part.
pub fn witness_snapshot(
    state_root: &Path,
    directory: &Path,
) -> Result<WitnessSnapshot, StoreError> {
    if !super::stands(&state_root.join(part::FILE))? {
        return Ok(WitnessSnapshot::None);
    }
    std::fs::create_dir_all(directory)
        .map_err(|error| StoreError::failed("making a place for the serial witness", &error))?;
    let copy = directory.join(WITNESS_ENTRY_NAME);
    drop(part::make(&copy)?);
    #[cfg(test)]
    super::count_a_writer_open();
    let connection = part::open_administrator(state_root)?;
    connection
        .execute(
            "ATTACH DATABASE ?1 AS ?2",
            rusqlite::params![
                sqlite_base::open::resolved(&copy)?.to_string_lossy(),
                ATTACHED
            ],
        )
        .map_err(|error| StoreError::unopenable(&copy, &error))?;
    let failed = |error: rusqlite::Error| StoreError::failed("reading the serial witness", &error);
    // A read of its own, after the generations. The copy is a savepoint inside it, and the pragma
    // of the keys does nothing inside a transaction, so it goes off first.
    connection
        .execute_batch("PRAGMA foreign_keys = OFF; BEGIN")
        .map_err(failed)?;
    let plan = PartCopy {
        part: Part::Serials,
        steps: witness::MIGRATIONS,
        from: "main",
        into: ATTACHED,
        source: Source::Whole,
    };
    let copied = crate::part_copy::copy(&connection, &plan, || Ok(()));
    let ended = connection.execute_batch("COMMIT");
    let detached = connection.execute_batch(&format!("DETACH DATABASE {ATTACHED}"));
    let closed = connection.close();
    let left_out = |problem: String| -> Result<WitnessSnapshot, StoreError> {
        std::fs::remove_file(&copy)
            .map_err(|error| StoreError::failed("deleting a copy of the serial witness", &error))?;
        Ok(match problem.is_empty() {
            true => WitnessSnapshot::None,
            false => WitnessSnapshot::LeftOut(problem),
        })
    };
    let copied = match copied {
        Ok(copied) => copied,
        Err(CopyError::Unread { problem, .. }) => return left_out(problem),
        Err(CopyError::FromTheFuture { found, known, .. }) => {
            return Err(StoreError::PartFromTheFuture {
                path: state_root.join(part::FILE),
                part: Part::Serials.name(),
                found,
                known,
            });
        }
        Err(error @ CopyError::Failed { .. }) => {
            return Err(StoreError::Failed {
                operation: "copying the serial witness into the backup",
                problem: error.to_string(),
            });
        }
    };
    ended.map_err(failed)?;
    detached.map_err(failed)?;
    closed.map_err(|(_, error)| StoreError::unopenable(&state_root.join(part::FILE), &error))?;
    if copied.version == 0 {
        return left_out(String::new());
    }
    // The checks that a restore runs on the copy, in a folder of its own beside it that goes after.
    let scratch = tempfile::Builder::new()
        .prefix(".witness-check-")
        .tempdir_in(directory)
        .map_err(|error| StoreError::failed("making a folder to check the witness", &error))?;
    match scratch_witness(scratch.path(), &Scratch::Alone(copy.clone())) {
        Ok(()) => Ok(WitnessSnapshot::Copied(copy)),
        Err(StoreError::WitnessCopyDamaged { problem }) => {
            drop(scratch);
            left_out(problem)
        }
        Err(error) => Err(error),
    }
}
