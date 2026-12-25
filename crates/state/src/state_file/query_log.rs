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
        Err(error) if super::check::damage(&error) => Ok(Err(crate::short_read::words(&error))),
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

/// The name of the database of the part `query_log` alone that an archive carries under `parts/`.
pub const QUERY_LOG_ENTRY_NAME: &str = "query_log.sqlite";

/// The name of the schema of the copy of the third snapshot of a backup.
const SNAPSHOT: &str = "query_log_snapshot";

/// What the third snapshot of a backup took of the part `query_log`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryLogSnapshot {
    /// The database of the part alone at this path, each row checked.
    Copied(PathBuf),
    /// No copy, with why: the part does not read, is past the build, or is not made yet. The
    /// archive still carries the tree, and a restore of it makes the part empty.
    LeftOut(String),
}

/// Copy the part `query_log` of the state file of `state_root` into a database of the part alone,
/// [`QUERY_LOG_ENTRY_NAME`] in `directory`, from a read of its own: the third snapshot of a
/// backup, after the copy of the tree, so the reserved end of the copy is at or past each id of
/// the copied segments. The rows of the copy are held to the check of the part before it commits.
/// A part that does not read, a part past the build, and a file with no part yet leave the copy
/// out, with why, and the backup goes on.
///
/// # Errors
///
/// The errors of the open of the file, which refuses a publication that waits and a file of
/// another program, and the errors of the make and of the copy that are no damage of the part, such
/// as the disk.
pub fn query_log_snapshot(
    state_root: &Path,
    directory: &Path,
) -> Result<QueryLogSnapshot, StoreError> {
    if !super::stands(&state_root.join(part::FILE))? {
        return Ok(QueryLogSnapshot::LeftOut(String::from(
            "the state root holds no state file, so it holds no part query_log",
        )));
    }
    std::fs::create_dir_all(directory)
        .map_err(|error| StoreError::failed("making a place for the part query_log", &error))?;
    let copy = directory.join(QUERY_LOG_ENTRY_NAME);
    drop(part::make(&copy)?);
    super::hooks::count_a_writer_open();
    let connection = part::open_administrator(state_root)?;
    connection
        .execute(
            "ATTACH DATABASE ?1 AS ?2",
            rusqlite::params![
                sqlite_base::open::resolved(&copy)?.to_string_lossy(),
                SNAPSHOT
            ],
        )
        .map_err(|error| StoreError::unopenable(&copy, &error))?;
    let failed = |error: rusqlite::Error| StoreError::failed("reading the part query_log", &error);
    // A read of its own, after the tree. The copy is a savepoint inside it, and the pragma of the
    // keys does nothing inside a transaction, so it goes off first.
    connection
        .execute_batch("PRAGMA foreign_keys = OFF; BEGIN")
        .map_err(failed)?;
    let plan = PartCopy {
        part: Part::QueryLog,
        steps: ::query_log::part::MIGRATIONS,
        from: "main",
        into: SNAPSHOT,
        source: Source::Whole,
    };
    let copied = crate::part_copy::copy(&connection, &plan, || checked(&connection, SNAPSHOT));
    let ended = connection.execute_batch("COMMIT");
    let detached = connection.execute_batch(&format!("DETACH DATABASE {SNAPSHOT}"));
    let closed = connection.close();
    let left_out = |problem: String| -> Result<QueryLogSnapshot, StoreError> {
        std::fs::remove_file(&copy)
            .map_err(|error| StoreError::failed("deleting a copy of the part query_log", &error))?;
        Ok(QueryLogSnapshot::LeftOut(problem))
    };
    let version = match copied {
        Ok(copied) => copied.version,
        Err(error @ (CopyError::Unread { .. } | CopyError::FromTheFuture { .. })) => {
            return left_out(error.to_string());
        }
        Err(error @ CopyError::Failed { .. }) => {
            return Err(StoreError::Failed {
                operation: "copying the part query_log into the backup",
                problem: error.to_string(),
            });
        }
    };
    ended.map_err(failed)?;
    detached.map_err(failed)?;
    closed.map_err(|(_, error)| StoreError::unopenable(&state_root.join(part::FILE), &error))?;
    if version == 0 {
        return left_out(String::from(
            "the state file holds no part query_log yet. Start the server once, which makes it",
        ));
    }
    Ok(QueryLogSnapshot::Copied(copy))
}

/// The checked copies that the redaction report of a restore reads, in a private folder of the
/// staging directory, which goes when this drops: a copy of the state file of the node, and the
/// part of the archive copied into a state file of its own. The report never opens the state file
/// of the node, and never reads the database of the archive as it stands.
#[derive(Debug)]
pub struct QueryLogScratch {
    folder: tempfile::TempDir,
    /// Why the copy of the node file did not recover, where it did not.
    node: Option<String>,
    /// The copy of the part of the archive: None where the archive carries none, or why it does
    /// not read.
    archive: Option<Result<(), String>>,
}

/// The name of the folder of the copy of the node file in a scratch.
const SCRATCH_NODE: &str = "node";

/// The name of the folder of the copy of the part of the archive in a scratch.
const SCRATCH_ARCHIVE: &str = "archive";

impl QueryLogScratch {
    /// The state root of the copy of the node file. It holds no state file where the node holds
    /// none.
    pub fn node_root(&self) -> PathBuf {
        self.folder.path().join(SCRATCH_NODE)
    }

    /// Why the copy of the node file did not recover, where it did not: its part then does not
    /// read.
    pub fn node_unread(&self) -> Option<&str> {
        self.node.as_deref()
    }

    /// The state root of the checked copy of the part of the archive, or why that part does not
    /// read. None where the archive carries no part.
    pub fn archive_root(&self) -> Option<Result<PathBuf, &str>> {
        self.archive.as_ref().map(|read| match read {
            Ok(()) => Ok(self.folder.path().join(SCRATCH_ARCHIVE)),
            Err(problem) => Err(problem.as_str()),
        })
    }
}

/// Make the [`QueryLogScratch`] of the redaction report of a restore in a private folder, mode
/// 0700, of the staging directory `staging`: the part of the archive at `archive`, where it
/// carries one, copied whole and checked into a state file of its own, and a copy of the state
/// file of `node_root` with its side files, recovered there. The room of both copies together,
/// with the slack of the staging, is checked before the first.
///
/// # Errors
///
/// A refusal for room, which names the folder and the bytes, and the errors of the folder, of the
/// copies and of the make that are no damage. A part that does not read is no error: the scratch
/// says why.
pub fn query_log_scratch(
    staging: &Path,
    node_root: &Path,
    archive: Option<&Path>,
) -> Result<QueryLogScratch, StateFileError> {
    use crate::backup::staging::{SLACK, room_at};
    let size = |path: &Path| std::fs::symlink_metadata(path).map_or(0, |found| found.len());
    let node = node_root.join(part::FILE);
    let node_bytes = ["", "-wal", "-journal"]
        .iter()
        .map(|side| size(Path::new(&format!("{}{side}", node.display()))))
        .fold(0_u64, u64::saturating_add);
    let node_stands = super::stands(&node)?;
    // Both copies stand in the scratch at once, so the room is checked once for their sum.
    let needed = archive
        .map_or(0, size)
        .saturating_add(if node_stands { node_bytes } else { 0 })
        .saturating_add(SLACK);
    room_at(
        staging,
        needed,
        "the scratch of the list of the redactions, which copies the part query_log of the \
         archive and the state file of the node,",
    )?;
    let folder = tempfile::Builder::new()
        .prefix(".query-log-scratch-")
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir_in(staging)
        .map_err(|error| StoreError::failed("making the folder of the redaction list", &error))?;
    let archive = match archive {
        Some(archive) => {
            let root = folder.path().join(SCRATCH_ARCHIVE);
            std::fs::create_dir(&root).map_err(|error| {
                StoreError::failed("making the folder of the redaction list", &error)
            })?;
            let new = root.join(part::FILE);
            let connection = part::make(&new)?;
            let copied = copied(&connection, &new, archive, Source::Alone);
            let closed = connection
                .close()
                .map_err(|(_, error)| StoreError::unopenable(&new, &error));
            let copied = copied?;
            closed?;
            Some(copied.map(drop))
        }
        None => None,
    };
    let node_copy = folder.path().join(SCRATCH_NODE);
    let node = match node_stands {
        true => super::build::node_copied(&node, &node_copy)?,
        false => {
            std::fs::create_dir(&node_copy).map_err(|error| {
                StoreError::failed("making the folder of the redaction list", &error)
            })?;
            None
        }
    };
    Ok(QueryLogScratch {
        folder,
        node,
        archive,
    })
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

/// Outside the tests of this crate, nothing runs after the steps.
#[cfg(not(test))]
pub(super) mod hooks {
    #[inline(always)]
    pub(crate) fn steps_ran(_: &std::path::Path) {}
}
