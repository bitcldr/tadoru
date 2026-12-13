//! The part `query_log`, the small state of the store of the query log, in the steps of the state
//! file: the check of its rows at step 8 and in each copy of the part, and its make in a new file,
//! copied whole or empty by its steps.
//!
//! The rules of its rows are in `query-log`, as the text of the reads and pure judges of plain
//! values. The reads run here, on a connection of this crate, so no connection leaves its crate.

use std::path::{Path, PathBuf};

use query_log::part::{FoundRecord, FoundStore};
use rusqlite::{Connection, OptionalExtension as _};
use sqlite_base::part::{self, Part, SCHEMA_PARTS};

use super::StateFileError;
use crate::error::StoreError;
use crate::part_copy::{CheckError, CopyError, PartCopy, Source};

/// The name of the schema of the attached source of a copy of the part.
const ATTACHED: &str = "query_log_source";

/// How a step makes the part `query_log` of a new file.
#[derive(Debug, Clone)]
pub(super) enum QueryLogHow {
    /// By its steps, empty.
    Steps,
    /// Copied whole from `from`, a whole state file or a database of the part alone as `source`
    /// says. Where it does not read, the caller decides by what `made` gives.
    Copied { from: PathBuf, source: Source },
}

/// What the make of the part did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum QueryLogMade {
    /// Made by its steps, empty: a make by its steps, or a source that holds no part.
    Steps,
    /// Copied whole, every row checked.
    Copied,
    /// The source did not read, for the reason of `problem`. With [`Unread::Empty`], the part was
    /// made empty by its steps in its place, and with [`Unread::Left`] nothing of it was made.
    Unread { problem: String },
}

/// What [`made`] does with a source that does not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Unread {
    /// Make the part empty in its place: a salvage.
    Empty,
    /// Make nothing, for the caller to refuse: the build of a restore.
    Left,
}

/// Make the part in the new file `new`, open on `connection`, as `how` says, at the steps of this
/// build. A copy runs the check of the rows of the part inside its savepoint, so a copy that does
/// not read leaves nothing of the part, and `unread` says what comes next.
///
/// # Errors
///
/// The errors of the steps, and the errors of a copy that are no damage, such as the disk.
pub(super) fn made(
    connection: &Connection,
    new: &Path,
    how: &QueryLogHow,
    unread: Unread,
) -> Result<QueryLogMade, StateFileError> {
    let QueryLogHow::Copied { from, source } = how else {
        steps(connection, new)?;
        return Ok(QueryLogMade::Steps);
    };
    let made = match copied(connection, new, from, *source)? {
        Ok(0) => QueryLogMade::Steps,
        Ok(_) => QueryLogMade::Copied,
        Err(problem) => QueryLogMade::Unread { problem },
    };
    match (&made, unread) {
        (QueryLogMade::Unread { .. }, Unread::Left) => {}
        _ => steps(connection, new)?,
    }
    Ok(made)
}

/// The steps of the part in the new file.
fn steps(connection: &Connection, new: &Path) -> Result<(), StoreError> {
    part::migrate_part(
        connection,
        new,
        Part::QueryLog,
        ::query_log::part::MIGRATIONS,
    )
    .map(drop)
}

/// Copy the part from `from` into the schema `main` of `connection`, with the check of its rows
/// inside the copy. Gives the version of the copied part, 0 where the source holds none, or the
/// words where it does not read. A part past the build does not read: its rule is damage.
fn copied(
    connection: &Connection,
    new: &Path,
    from: &Path,
    source: Source,
) -> Result<Result<u32, String>, StateFileError> {
    // A source whose header or schema does not read holds no part that reads.
    match crate::part_copy::attach(connection, from, ATTACHED) {
        Ok(()) => {}
        Err(StoreError::NotADatabase { problem, .. }) => return Ok(Err(problem)),
        Err(error) => return Err(error.into()),
    }
    let plan = PartCopy {
        part: Part::QueryLog,
        steps: ::query_log::part::MIGRATIONS,
        from: ATTACHED,
        into: "main",
        source,
    };
    let copy = crate::part_copy::copy(connection, &plan, || checked(connection, plan.into));
    let detached = connection.execute_batch(&format!("DETACH DATABASE {ATTACHED}"));
    let copy = match copy {
        Ok(copied) => Ok(copied.version),
        Err(error @ (CopyError::Unread { .. } | CopyError::FromTheFuture { .. })) => {
            Err(error.to_string())
        }
        Err(error @ CopyError::Failed { .. }) => {
            return Err(StoreError::Failed {
                operation: "copying the part of the query log into a new state file",
                problem: error.to_string(),
            }
            .into());
        }
    };
    detached.map_err(|error| StoreError::unopenable(new, &error))?;
    Ok(copy)
}

/// The check of the rows of the part in the schema `schema` of a copy, for its savepoint.
pub(crate) fn checked(connection: &Connection, schema: &str) -> Result<(), CheckError> {
    match judged(connection, schema) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(problem)) => Err(CheckError::Damage { problem }),
        Err(error) => Err(CheckError::Sqlite(error)),
    }
}

/// Step 8 of the part on `connection`, in the schema `schema`, inside a read that the caller holds,
/// for the file at `path`. `Ok(Err(problem))` where the part does not read: a row that breaks a rule
/// of the part, a value that does not decode, or a page that does not read.
///
/// # Errors
///
/// A read that fails for a cause that is no damage of the part, such as the disk.
pub(crate) fn rows_read(
    connection: &Connection,
    path: &Path,
    schema: &str,
) -> Result<Result<(), String>, StoreError> {
    match judged(connection, schema) {
        Ok(judged) => Ok(judged),
        Err(error) if super::check::damage(&error) => Ok(Err(error.to_string())),
        Err(error) => Err(StoreError::unopenable(path, &error)),
    }
}

/// The rows of the part in the schema `schema`, each judged by the rules of `query-log`. A schema
/// whose `schema_parts` holds no row of the part holds no part yet, which passes: the step of a
/// start makes it. `Ok(Err(problem))` where a row breaks a rule or a value does not decode.
fn judged(connection: &Connection, schema: &str) -> rusqlite::Result<Result<(), String>> {
    let quoted = format!("\"{}\"", schema.replace('"', "\"\""));
    let version: Option<i64> = connection
        .query_row(
            &format!("SELECT version FROM {quoted}.{SCHEMA_PARTS} WHERE part = ?1"),
            [Part::QueryLog.name()],
            |row| row.get(0),
        )
        .optional()?;
    if version.is_none() {
        return Ok(Ok(()));
    }
    let reads = ::query_log::part::check_reads(schema);
    let decoded = |read: rusqlite::Result<Result<(), String>>| match read {
        Err(
            error @ (rusqlite::Error::InvalidColumnType(..)
            | rusqlite::Error::FromSqlConversionFailure(..)
            | rusqlite::Error::IntegralValueOutOfRange(..)),
        ) => Ok(Err(format!(
            "a value of the part query_log does not decode: {error}"
        ))),
        read => read,
    };
    let store = connection
        .query_row(&reads.store, [], |row| {
            Ok(FoundStore {
                store: row.get(0)?,
                made_at: row.get(1)?,
                lost: row.get(2)?,
            })
        })
        .optional();
    let store = match store {
        Ok(store) => store,
        Err(error) => return decoded(Err(error)),
    };
    let reserved = match connection
        .query_row(&reads.ids, [], |row| row.get::<_, i64>(0))
        .optional()
    {
        Ok(reserved) => reserved,
        Err(error) => return decoded(Err(error)),
    };
    if let Err(broken) = ::query_log::part::judge_store(store.as_ref(), reserved) {
        return Ok(Err(broken.to_string()));
    }
    decoded((|| {
        let mut statement = connection.prepare(&reads.records)?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let found = FoundRecord {
                id: row.get(0)?,
                job: row.get(1)?,
                request: row.get(2)?,
                at: row.get(3)?,
                column: row.get(4)?,
                rows: row.get(5)?,
                who: row.get(6)?,
                deleted: row.get(7)?,
            };
            if let Err(broken) = ::query_log::part::judge_record(&found) {
                return Ok(Err(broken.to_string()));
            }
        }
        Ok(Ok(()))
    })())
}

/// Warn, once for a start, where the part of the query log of an earlier build stands in the tree
/// of `state_root`: this build keeps the part in the state file and never reads that file.
pub(super) fn older_part(state_root: &Path) {
    let older = state_root.join(query_log::backup::TREE).join(part::FILE);
    if std::fs::symlink_metadata(&older).is_ok() {
        tracing::warn!(
            target: "state::open",
            file = %older.display(),
            "this file holds the part of the query log of an earlier build, which kept it in the \
             folder of the log, and this build does not read it: the part of this build is in the \
             state file"
        );
    }
}

/// The hook of a test that runs after the steps of the parts of a start, before the connection of
/// the checks closes, with the path of the file.
#[cfg(test)]
pub(super) mod hooks {
    use std::cell::RefCell;
    use std::path::Path;

    type Hook = Box<dyn FnOnce(&Path)>;

    thread_local! {
        static AFTER_THE_STEPS: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Run `hook` after the steps of the next start on this thread.
    pub(crate) fn after_the_steps(hook: impl FnOnce(&Path) + 'static) {
        AFTER_THE_STEPS.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    /// The steps of a start ran on the file at `path`.
    pub(crate) fn steps_ran(path: &Path) {
        if let Some(hook) = AFTER_THE_STEPS.with(|slot| slot.borrow_mut().take()) {
            hook(path);
        }
    }
}
