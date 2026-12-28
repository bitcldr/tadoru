//! The part `auth` of the state file in an archive: its copy by a backup into a database of the part
//! alone, and the check of such a database by a restore before its mark. After the mark, the
//! salvage copies it into a new state file, with the end of its sessions.
//!
//! Each copy goes through the copy of a part, which never runs text of the source: an archive
//! comes from outside.

use std::path::{Path, PathBuf};

use rusqlite::Connection;
use sqlite_base::part::{self, Part};

use super::StateFileError;
use crate::error::StoreError;
use crate::part_copy::{CheckError, CopyError, PartCopy, Source};

/// The name of the database of the part `auth` under `parts/` of an archive.
pub const ACCOUNTS_ENTRY_NAME: &str = "auth.sqlite";

/// The schema under which a copy attaches the database of the part alone.
pub(super) const ATTACHED: &str = "accounts_part";

/// Copy the part `auth` of the state file of `state_root` into a new database of the part alone,
/// `ACCOUNTS_ENTRY_NAME` in `directory`, by the first snapshot of a backup
/// ([`super::ledger::first_snapshot`]), which copies the ledger from the same read. `None` where no
/// state file stands, as on a state root that no start took, and where the file holds no part
/// `auth`, which every restore refuses. The copy of the ledger goes.
///
/// # Errors
///
/// The errors of the first snapshot.
pub fn accounts_snapshot(
    state_root: &Path,
    directory: &Path,
) -> Result<Option<PathBuf>, StoreError> {
    let snapshot = super::ledger::first_snapshot(state_root, directory)?;
    if let Some(ledger) = snapshot.ledger {
        std::fs::remove_file(&ledger)
            .map_err(|error| StoreError::failed("deleting a copy of the ledger", &error))?;
    }
    Ok(snapshot.accounts)
}

/// Check that `source`, the database of the part `auth` that a restore staged from an archive,
/// copies whole into a state file, by a copy into a new file in a folder of its own beside
/// `source`, mode 0700, that goes after it: before the mark, so a restore whose accounts would not
/// go in refuses while nothing is replaced. A database that holds no part refuses too: no backup
/// writes one, and its copy would leave the node with no account.
///
/// # Errors
///
/// [`StateFileError::PartDamaged`] where the part does not copy whole, and the errors of the make
/// and the copy for another cause.
pub fn accounts_can_restore(source: &Path) -> Result<(), StateFileError> {
    // Beside the staged part, which holds the same secrets, so the copy goes nowhere else.
    let scratch = tempfile::Builder::new()
        .prefix(".accounts-check-")
        .tempdir_in(source.parent().unwrap_or_else(|| Path::new(".")))
        .map_err(|error| StoreError::failed("making a folder to check the accounts", &error))?;
    let new = scratch.path().join(part::FILE);
    let connection = part::make(&new)?;
    let version = attached_copy(&connection, &new, source, Source::Alone)?;
    let damaged = |problem: &str| StateFileError::PartDamaged {
        path: source.to_path_buf(),
        part: Part::Auth,
        problem: problem.to_string(),
    };
    if version == 0 {
        return Err(damaged("it holds no part auth, which no backup writes"));
    }
    connection
        .close()
        .map_err(|(_, error)| StoreError::unopenable(&new, &error))?;
    Ok(())
}

/// Copy the part `auth` of `source`, a database of the part alone or a whole state file as `shape`
/// says, into `connection`, the new file `new` of a salvage or of a check, made by `part::make`, and
/// give the version that it copied, 0 where the source holds no row of the part. The connection
/// attaches the source to read alone and detaches it.
pub(super) fn attached_copy(
    connection: &Connection,
    new: &Path,
    source: &Path,
    shape: Source,
) -> Result<u32, StateFileError> {
    crate::part_copy::attach(connection, source, ATTACHED)?;
    let copied = copied_into(connection, ATTACHED, "main", shape);
    let detached = connection.execute_batch(&format!("DETACH DATABASE {ATTACHED}"));
    let version = damage_of(copied, source, shape)?;
    detached.map_err(|error| StoreError::unopenable(new, &error))?;
    Ok(version)
}

/// Copy the part `auth` from the schema `from` into the schema `into` of `connection`, with the
/// check that each of its tables stands. Gives the version that it copied.
pub(super) fn copied_into(
    connection: &Connection,
    from: &str,
    into: &str,
    source: Source,
) -> Result<u32, CopyError> {
    let plan = PartCopy {
        part: Part::Auth,
        steps: crate::auth::MIGRATIONS,
        from,
        into,
        source,
    };
    crate::part_copy::copy(connection, &plan, || {
        // A source that holds no row of the part copies nothing.
        let version: Option<u32> = connection
            .query_row(
                &format!(
                    "SELECT version FROM \"{into}\".{} WHERE part = ?1",
                    part::SCHEMA_PARTS
                ),
                [Part::Auth.name()],
                |row| row.get(0),
            )
            .map(Some)
            .or_else(|error| match error {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                error => Err(CheckError::Sqlite(error)),
            })?;
        let Some(version) = version else {
            return Ok(());
        };
        // Only a guard of this check: the copy of a part refuses a source with a table missing
        // before it, by its comparison of the schemas, so no test reaches this.
        if let Some(table) =
            crate::auth::missing_table(connection, into, version).map_err(CheckError::Sqlite)?
        {
            return Err(CheckError::Damage {
                problem: format!("its table {table} does not stand"),
            });
        }
        // The schema holds no bound and no rule of a name, so an archive from outside can break one.
        if version < 2 {
            return Ok(());
        }
        let mut problem =
            crate::auth::groups::not_of_this_store(connection, into).map_err(CheckError::Sqlite)?;
        if problem.is_none() && version >= crate::auth::second_factor::SINCE {
            problem = crate::auth::second_factor::not_of_this_store(connection, into)
                .map_err(CheckError::Sqlite)?;
        }
        if problem.is_none() && version >= crate::auth::outside::SINCE {
            problem = crate::auth::outside::not_of_this_store(connection, into)
                .map_err(CheckError::Sqlite)?;
        }
        match problem {
            None => Ok(()),
            Some(problem) => Err(CheckError::Damage { problem }),
        }
    })
    .map(|copied| copied.version)
}

/// The version that a copy from `source` gave, or its error: damage of the part where it does not
/// read, a part past the build where the source is a state file of a node, which a later build
/// wrote, damage where an archive holds such a part, and a failure for every other cause.
fn damage_of(
    copied: Result<u32, CopyError>,
    source: &Path,
    shape: Source,
) -> Result<u32, StateFileError> {
    let damaged = |problem: String| StateFileError::PartDamaged {
        path: source.to_path_buf(),
        part: Part::Auth,
        problem,
    };
    match copied {
        Ok(version) => Ok(version),
        Err(CopyError::Unread { problem, .. }) => Err(damaged(problem)),
        Err(CopyError::FromTheFuture { found, known, .. }) if shape == Source::Whole => {
            Err(StoreError::PartFromTheFuture {
                path: source.to_path_buf(),
                part: Part::Auth.name(),
                found,
                known,
            }
            .into())
        }
        Err(error @ CopyError::FromTheFuture { .. }) => Err(damaged(error.to_string())),
        Err(error @ CopyError::Failed { .. }) => Err(StoreError::Failed {
            operation: "copying the accounts",
            problem: error.to_string(),
        }
        .into()),
    }
}
