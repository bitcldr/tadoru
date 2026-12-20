//! The part `control` of the state file, the ledger, in the steps of the state file: its copy whole
//! into a new file by a salvage and by the build of a restore, its copy from a database of the part
//! alone that an archive carries, the read of the mark `witness_since` by a step, and the first
//! snapshot of a backup, which copies the ledger and the accounts from one read.
//!
//! The ledger is never made again: a copy that does not read whole refuses with
//! [`StateFileError::PartDamaged`], and the file stays as it is. Each copy goes through the copy of
//! a part, which never runs text of the source.

use std::path::{Path, PathBuf};

use rusqlite::Connection;
use sqlite_base::part::{self, Part};

use super::{StateFileError, stands};
use crate::error::StoreError;
use crate::part_copy::{CopyError, PartCopy, Source};

/// The name of the database of the part `control` under `parts/` of an archive.
pub const LEDGER_ENTRY_NAME: &str = "control.sqlite";

/// The schema under which a copy attaches its source, or the database of the part alone.
const ATTACHED: &str = "ledger_part";

/// The schema under which the first snapshot attaches the copy of the accounts.
const ACCOUNTS_ATTACHED: &str = "accounts_part";

/// Copy the part `control` of `source`, a whole state file or a database of the part alone as
/// `shape` says, into the new file `new`, open on `connection`, bring it to the steps of this
/// build, and check it as the start checks it. Gives the version that it copied, before the steps.
///
/// # Errors
///
/// [`StateFileError::PartDamaged`] where the source holds no part, or where the part does not read
/// whole, by the copy, a step or the check. [`StoreError::PartFromTheFuture`] where a whole state
/// file holds a part past the build, and the errors of a copy that are no damage.
pub(super) fn copied_ledger(
    connection: &Connection,
    new: &Path,
    source: &Path,
    shape: Source,
) -> Result<u32, StateFileError> {
    let version = attached_copy(connection, new, source, shape)?;
    if version == 0 {
        return Err(StateFileError::PartDamaged {
            path: source.to_path_buf(),
            part: Part::Control,
            problem: String::from(
                "it holds no part control, and a start never makes the ledger in a file that \
                 stands",
            ),
        });
    }
    stepped(connection, new, source)?;
    Ok(version)
}

/// Copy the part `control` of `source` into the new file `new`, open on `connection`, and give the
/// version that it copied, 0 where the source holds no part. The connection attaches the source to
/// read alone and detaches it.
fn attached_copy(
    connection: &Connection,
    new: &Path,
    source: &Path,
    shape: Source,
) -> Result<u32, StateFileError> {
    crate::part_copy::attach(connection, source, ATTACHED)?;
    let copied = copied(connection, ATTACHED, "main", shape);
    let detached = connection.execute_batch(&format!("DETACH DATABASE {ATTACHED}"));
    let version = damage_of(copied, source, shape)?;
    detached.map_err(|error| StoreError::unopenable(new, &error))?;
    Ok(version)
}

/// The steps of this build on the copied ledger in the new file `new`, then the check of a start.
/// A step that meets another schema, or damage that the check finds, is damage of the ledger of
/// `source`.
fn stepped(connection: &Connection, new: &Path, source: &Path) -> Result<(), StateFileError> {
    let damaged = |problem: String| StateFileError::PartDamaged {
        path: source.to_path_buf(),
        part: Part::Control,
        problem,
    };
    if let Err(error) =
        part::migrate_part(connection, new, Part::Control, crate::control::MIGRATIONS)
    {
        return match super::Damage::of(&error) {
            Some(problem) => Err(damaged(problem)),
            None => Err(error.into()),
        };
    }
    match crate::control::check::check(connection) {
        Ok(()) => Ok(()),
        Err(error @ StoreError::Unreadable { .. }) => Err(damaged(error.to_string())),
        Err(error) => Err(error.into()),
    }
}

/// Copy the part `control` from the schema `from` into the schema `into` of `connection`.
fn copied(
    connection: &Connection,
    from: &str,
    into: &str,
    source: Source,
) -> Result<u32, CopyError> {
    let plan = PartCopy {
        part: Part::Control,
        steps: crate::control::MIGRATIONS,
        from,
        into,
        source,
    };
    crate::part_copy::copy(connection, &plan, || Ok(())).map(|copied| copied.version)
}

/// The version that a copy from `source` gave, or its error, as for the copy of the accounts.
fn damage_of(
    copied: Result<u32, CopyError>,
    source: &Path,
    shape: Source,
) -> Result<u32, StateFileError> {
    let damaged = |problem: String| StateFileError::PartDamaged {
        path: source.to_path_buf(),
        part: Part::Control,
        problem,
    };
    match copied {
        Ok(version) => Ok(version),
        Err(CopyError::Unread { problem, .. }) => Err(damaged(problem)),
        Err(CopyError::FromTheFuture { found, known, .. }) if shape == Source::Whole => {
            Err(StoreError::PartFromTheFuture {
                path: source.to_path_buf(),
                part: Part::Control.name(),
                found,
                known,
            }
            .into())
        }
        Err(error @ CopyError::FromTheFuture { .. }) => Err(damaged(error.to_string())),
        Err(error @ CopyError::Failed { .. }) => Err(StoreError::Failed {
            operation: "copying the ledger",
            problem: error.to_string(),
        }
        .into()),
    }
}

/// Whether the mark `witness_since` stands in the schema `main` of `connection`, the state file of
/// a step, whose part `control` the step checked. A ledger of a version before the table holds no
/// mark.
pub(super) fn mark_in(connection: &Connection, path: &Path) -> Result<bool, StoreError> {
    let failed = |error: rusqlite::Error| StoreError::unopenable(path, &error);
    let table: bool = connection
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM main.sqlite_master WHERE type = 'table' AND name = \
             'witness_since')",
            [],
            |row| row.get(0),
        )
        .map_err(failed)?;
    if !table {
        return Ok(false);
    }
    connection
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM main.witness_since)",
            [],
            |row| row.get(0),
        )
        .map_err(failed)
}

/// Write the mark `witness_since` at `at` into the part `control` of the new file on `connection`,
/// made by its steps: the mark of a loss of the file, which its first commit holds.
pub(super) fn marked(connection: &Connection, at: i64) -> Result<(), StoreError> {
    connection
        .execute(
            "INSERT INTO main.witness_since (one, at) VALUES (1, ?1)",
            [at],
        )
        .map(drop)
        .map_err(|error| {
            StoreError::failed("writing the mark that the serial witness exists", &error)
        })
}

/// What the first snapshot of a backup copied.
#[derive(Debug, Default)]
pub struct FirstSnapshot {
    /// The database of the part `auth` alone, where the file holds the part.
    pub accounts: Option<PathBuf>,
    /// The database of the part `control` alone, where the file holds the part.
    pub ledger: Option<PathBuf>,
}

/// Copy the parts `auth` and `control` of the state file of `state_root` into two new databases of
/// the part alone in `directory`, which this makes, from one read of the file: the first snapshot
/// of a backup, so the accounts and the ledger are of one point. Nothing where no state file
/// stands, as on a state root that no start took. A part that the file does not hold gives no copy.
///
/// The backup holds the lock of the prune shared, so no start replaces the file meanwhile, and a
/// writer of the server goes on during the read. The new files are in rollback-journal mode, so
/// they have no side file.
///
/// # Errors
///
/// The errors of the open of the file, which refuses a publication that waits and a file of another
/// program, and of the make and the copies.
pub fn first_snapshot(state_root: &Path, directory: &Path) -> Result<FirstSnapshot, StoreError> {
    if !stands(&state_root.join(part::FILE))? {
        return Ok(FirstSnapshot::default());
    }
    std::fs::create_dir_all(directory)
        .map_err(|error| StoreError::failed("making a place for the parts", &error))?;
    let accounts = directory.join(super::ACCOUNTS_ENTRY_NAME);
    let ledger = directory.join(LEDGER_ENTRY_NAME);
    drop(part::make(&accounts)?);
    drop(part::make(&ledger)?);
    super::hooks::count_a_writer_open();
    let connection = part::open_administrator(state_root)?;
    for (copy, name) in [(&accounts, ACCOUNTS_ATTACHED), (&ledger, ATTACHED)] {
        connection
            .execute(
                "ATTACH DATABASE ?1 AS ?2",
                rusqlite::params![sqlite_base::open::resolved(copy)?.to_string_lossy(), name],
            )
            .map_err(|error| StoreError::unopenable(copy, &error))?;
    }
    let failed = |error: rusqlite::Error| StoreError::failed("reading the state file", &error);
    // One read of the file for the parts of the snapshot. Each copy is a savepoint inside it, and
    // the pragma of the keys does nothing inside a transaction, so it goes off first.
    connection
        .execute_batch("PRAGMA foreign_keys = OFF; BEGIN")
        .map_err(failed)?;
    let copies =
        super::accounts::copied_into(&connection, "main", ACCOUNTS_ATTACHED, Source::Whole)
            .and_then(|accounts| {
                hooks::between_the_copies();
                copied(&connection, "main", ATTACHED, Source::Whole)
                    .map(|ledger| (accounts, ledger))
            });
    let ended = connection.execute_batch("COMMIT");
    let (with_accounts, with_ledger) = copies.map_err(|error| StoreError::Failed {
        operation: "copying the parts into the backup",
        problem: error.to_string(),
    })?;
    ended.map_err(failed)?;
    connection
        .execute_batch(&format!(
            "DETACH DATABASE {ACCOUNTS_ATTACHED}; DETACH DATABASE {ATTACHED}"
        ))
        .map_err(failed)?;
    connection
        .close()
        .map_err(|(_, error)| StoreError::unopenable(&state_root.join(part::FILE), &error))?;
    let kept = |copy: PathBuf, version: u32| match version {
        0 => std::fs::remove_file(&copy)
            .map(|()| None)
            .map_err(|error| StoreError::failed("deleting an empty copy of a part", &error)),
        _ => Ok(Some(copy)),
    };
    Ok(FirstSnapshot {
        accounts: kept(accounts, with_accounts)?,
        ledger: kept(ledger, with_ledger)?,
    })
}

/// The hook of the tests between the two copies of the first snapshot, inside its read.
#[cfg(test)]
pub(crate) mod hooks {
    use std::cell::RefCell;

    thread_local! {
        static BETWEEN: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }

    /// Run `step` once on this thread, inside the read of the next first snapshot, between the
    /// copy of the accounts and the copy of the ledger.
    pub(crate) fn between_the_copies_run(step: impl FnOnce() + 'static) {
        BETWEEN.with(|between| *between.borrow_mut() = Some(Box::new(step)));
    }

    pub(super) fn between_the_copies() {
        if let Some(step) = BETWEEN.with(|between| between.borrow_mut().take()) {
            step();
        }
    }
}

/// Outside the tests of this crate, nothing runs between the copies.
#[cfg(not(test))]
mod hooks {
    #[inline(always)]
    pub(super) fn between_the_copies() {}
}

/// How [`scratch_ledger`] makes the part `control`.
#[derive(Debug, Clone)]
pub(crate) enum LedgerScratch {
    /// By its steps, with no row.
    Steps,
    /// Copied whole from the whole state file at this path, as the preflight of a restore reads
    /// its copy of the file of the node.
    Whole(PathBuf),
    /// Copied from the database of the part alone at this path, as an archive carries it.
    Alone(PathBuf),
}

/// What [`scratch_ledger`] found of its source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LedgerFound {
    /// The new file holds the ledger, made or copied whole.
    Made,
    /// The source holds no part `control`: no file is made.
    Absent,
    /// The part did not copy whole, for `problem`: no file is made.
    Damaged { problem: String },
}

/// Make a state file under `directory`, which holds none, with the part `control` alone, as `how`
/// says, at the steps of this build: the copy of the ledger of the node that the preflight of a
/// restore reads and writes, or the ledger of an archive, which the restore stages. Where the
/// source holds no part or does not copy whole, the new file goes with its side files, and the
/// answer says why.
///
/// # Errors
///
/// [`StoreError::PartFromTheFuture`] where the source holds a part past the build, and the errors
/// of the make, of the steps and of a copy that are no damage.
pub(crate) fn scratch_ledger(
    directory: &Path,
    how: &LedgerScratch,
) -> Result<LedgerFound, StoreError> {
    let new = directory.join(part::FILE);
    let connection = part::make(&new)?;
    let made = match how {
        LedgerScratch::Steps => {
            part::migrate_part(&connection, &new, Part::Control, crate::control::MIGRATIONS)
                .map(|_| LedgerFound::Made)
        }
        LedgerScratch::Whole(from) | LedgerScratch::Alone(from) => {
            let shape = match how {
                LedgerScratch::Whole(_) => Source::Whole,
                _ => Source::Alone,
            };
            let copied =
                attached_copy(&connection, &new, from, shape).and_then(|version| match version {
                    0 => Ok(LedgerFound::Absent),
                    _ => stepped(&connection, &new, from).map(|()| LedgerFound::Made),
                });
            match copied {
                Ok(found) => Ok(found),
                Err(StateFileError::PartDamaged { problem, .. }) => {
                    Ok(LedgerFound::Damaged { problem })
                }
                Err(StateFileError::Store(error)) => Err(error),
                Err(error) => Err(StoreError::Failed {
                    operation: "making a state file with the ledger alone",
                    problem: error.to_string(),
                }),
            }
        }
    };
    let closed = connection
        .close()
        .map_err(|(_, error)| StoreError::unopenable(&new, &error));
    let made = made.and_then(|made| closed.map(|()| made));
    if made
        .as_ref()
        .map_or(true, |made| *made != LedgerFound::Made)
    {
        for name in std::iter::once(new.clone()).chain(super::side_names(&new)) {
            match std::fs::remove_file(&name) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(StoreError::failed("removing a copy of a ledger", &error));
                }
            }
        }
    }
    made
}
