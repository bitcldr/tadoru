//! The copy of the ledger of the node, the part `control` of its state file, that the preflight of
//! a restore reads and writes, so the state file of the node keeps each byte until the mark of the
//! restore. The copy is a state file of its own, with the part `control` alone.
//!
//! The copy takes one of three branches, by what the node holds:
//!
//! - Copied: the copy of the part ends, and the check of its open finds no damage. The mark
//!   `witness_since` is read from the copy.
//! - Absent: the node holds no ledger: no state file, or a state file with no part `control`. The
//!   copy is a ledger made by its steps, with no row. The mark is unknown, unless the state root
//!   shows a first start.
//! - Damaged: the copy stops on damage, or the check of its open finds damage. The copy is a ledger
//!   made by its steps, and each row that still reads from the ledger of the node goes into it, by
//!   a point read: the row of the mark, each audit row at `received`, and the audit rows that the
//!   caller names. Before the reads, each object of a table that they read is held to the reference
//!   of this build, and the read of a table whose objects do not match is not made.
//!
//! A version of the ledger past the build refuses before any copy, and so does every error of a
//! read that shows no damage. An unknown mark counts as a witness that existed.

use std::path::{Path, PathBuf};

use rusqlite::types::Value;
use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension as _, params_from_iter};
use tadoru_core::UnixSeconds;

use super::check;
use super::read_alone::{READ_WAIT, sides_plain};
use super::witness_commands::{COLUMNS, ROW_COLUMNS};
use super::{ControlStore, Length, MIGRATIONS, uri_path};
use crate::error::StoreError;
use crate::part_copy::schema::{self, Object};

/// What the copy found of the ledger of the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeLedger {
    /// The ledger copied whole.
    Copied,
    /// No ledger stands.
    Absent,
    /// The ledger did not copy whole, for `problem`. The copy holds the rows that a point read
    /// still gave.
    Damaged { problem: String },
}

/// The mark `witness_since` of the node, as the copy read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeMark {
    /// Read: the mark at its time, or no mark.
    Known(Option<UnixSeconds>),
    /// Not read, so a witness can have existed.
    Unknown,
}

/// The copy of the ledger of the node, open as a store of its own.
pub struct NodeCopy {
    pub store: ControlStore,
    pub ledger: NodeLedger,
    pub mark: NodeMark,
    /// The copy of the files of the ledger of the node, which the point reads of the damaged
    /// branch read: none in the other branches.
    source: Option<Source>,
}

/// The files of the state file of the node, copied byte for byte into a directory of their own and
/// recovered there, so every read of the node goes to them and no byte of the node changes, no
/// `-shm` included. They go when the value drops.
struct Source {
    /// The copy of `state.sqlite`, in a directory of its own, with its side files beside it.
    copy: PathBuf,
    /// The state file of the node, which the words of an error name.
    node: PathBuf,
}

impl Drop for Source {
    fn drop(&mut self) {
        for side in ["", "-wal", "-shm", "-journal"] {
            let mut name = self.copy.as_os_str().to_owned();
            name.push(side);
            // A copy left behind is in a directory of the caller, which goes with the staging.
            let _ = std::fs::remove_file(PathBuf::from(name));
        }
    }
}

impl ControlStore {
    /// Copy the ledger of `node_root` into a state file of its own in `to`, a directory that holds
    /// no state file, and open the copy, for the preflight of a restore. The state file of the node
    /// is only read: by a look at its names, and by a copy of its file, its `-wal` and its
    /// `-journal`, with no link followed, into `files`, an empty directory. The copy of those files
    /// is recovered there by a connection of its own, then read alone by the copy of the part and
    /// the point reads. The branches and the rules of the mark are those of the module.
    ///
    /// # Errors
    ///
    /// [`StoreError::PartFromTheFuture`] for a ledger past the build, [`StoreError::Unopenable`]
    /// for a name that is no regular file or that has a second name, and every error of a read
    /// that shows no damage, such as an error of the disk, a permission or a busy lock.
    pub fn node_copy(
        node_root: &Path,
        (to, files): (&Path, &Path),
    ) -> Result<NodeCopy, StoreError> {
        let source = crate::state_file::file_in(node_root);
        let absent = |mark| {
            made_by_steps(to)?;
            Ok(NodeCopy {
                store: ControlStore::open(to)?,
                ledger: NodeLedger::Absent,
                mark,
                source: None,
            })
        };
        match std::fs::symlink_metadata(&source) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return match crate::state_file::shows_a_first_start(node_root)? {
                    true => absent(NodeMark::Known(None)),
                    false => absent(NodeMark::Unknown),
                };
            }
            Err(error) => return Err(StoreError::unopenable(&source, &error)),
            Ok(found) if !plain(&found) => {
                return Err(StoreError::Unopenable {
                    path: source,
                    problem: String::from(
                        "is no regular file of one name. Move it away, then run the restore again",
                    ),
                });
            }
            Ok(_) => {}
        }
        sides_plain(&source)?;
        let files = Source::copied(&source, files)?;
        let reading = read_alone(&files)?;
        let version = version_read(&reading, &source);
        drop(reading);
        let copied = match version {
            Ok(_) => crate::state_file::scratch_ledger(
                to,
                &crate::state_file::LedgerScratch::Whole(files.copy.clone()),
            )
            .map_err(|error| match error {
                StoreError::PartFromTheFuture {
                    part, found, known, ..
                } => Read::Failed(StoreError::PartFromTheFuture {
                    path: source.clone(),
                    part,
                    found,
                    known,
                }),
                error => Read::Failed(error),
            }),
            Err(read) => Err(read),
        };
        let problem = match copied {
            Ok(crate::state_file::LedgerFound::Absent) => {
                drop(files);
                return absent(NodeMark::Unknown);
            }
            Ok(crate::state_file::LedgerFound::Damaged { problem }) => {
                format!("{}: {problem}", source.display())
            }
            Ok(crate::state_file::LedgerFound::Made) => match ControlStore::open(to) {
                Ok(store) => {
                    let mark = NodeMark::Known(store.witness_since()?);
                    drop(files);
                    return Ok(NodeCopy {
                        store,
                        ledger: NodeLedger::Copied,
                        mark,
                        source: None,
                    });
                }
                Err(error @ StoreError::Unreadable { .. }) => error.to_string(),
                Err(error) => return Err(error),
            },
            Err(Read::Damaged(problem)) => problem,
            Err(Read::Failed(error)) => return Err(error),
        };
        for side in ["", "-wal", "-shm", "-journal"] {
            let made = to.join(format!("{}{side}", sqlite_base::part::FILE));
            match std::fs::remove_file(&made) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(StoreError::failed("removing a copy of a ledger", &error));
                }
            }
        }
        made_by_steps(to)?;
        let copy = NodeCopy {
            store: ControlStore::open(to)?,
            ledger: NodeLedger::Damaged { problem },
            mark: NodeMark::Unknown,
            source: Some(files),
        };
        let mark = copy.point_read("witness_since", "SELECT one, at FROM witness_since", &[])?;
        let mark = match mark.as_deref() {
            Some([row]) => match row.as_slice() {
                [Value::Integer(1), Value::Integer(at)] => {
                    NodeMark::Known(Some(UnixSeconds::new(*at)))
                }
                _ => NodeMark::Unknown,
            },
            _ => NodeMark::Unknown,
        };
        copy.store.queued(Length::Short, |transaction| {
            if let NodeMark::Known(Some(at)) = mark {
                transaction
                    .execute(
                        "INSERT INTO witness_since (one, at) VALUES (1, ?1)",
                        [at.value()],
                    )
                    .map_err(|error| StoreError::failed("copying the mark of a ledger", &error))?;
            }
            Ok(())
        })?;
        let received = format!(
            "SELECT {COLUMNS} FROM witness_commands INDEXED BY witness_commands_received \
             WHERE state = 'received'"
        );
        copy.audits_by(&received, &[])?;
        Ok(NodeCopy { mark, ..copy })
    }
}

impl ControlStore {
    /// Copy `copy`, the database of the part `control` alone that an archive carries, into a new
    /// state file under `directory`, which holds none, and open it: the ledger of an archive that a
    /// restore stages, read and written only there. The copy runs the checks of a start, and the
    /// open migrates it to this build.
    ///
    /// # Errors
    ///
    /// [`StoreError::Unreadable`], with the part named, for a database that holds no part or does
    /// not copy whole, and each error that is no damage, such as a part of a newer build.
    pub fn open_copy(copy: &Path, directory: &Path) -> Result<Self, StoreError> {
        let how = crate::state_file::LedgerScratch::Alone(copy.to_path_buf());
        match crate::state_file::scratch_ledger(directory, &how)? {
            crate::state_file::LedgerFound::Made => Self::open(directory),
            crate::state_file::LedgerFound::Absent => Err(StoreError::Unreadable {
                table: "schema_parts",
                id: String::from(check::OF_THE_PART),
                problem: String::from("the database holds no part control"),
            }),
            crate::state_file::LedgerFound::Damaged { problem } => Err(StoreError::Unreadable {
                table: "sqlite_master",
                id: String::from(check::OF_THE_PART),
                problem,
            }),
        }
    }
}

impl NodeCopy {
    /// Put into a copy of the damaged branch the audit row of each of `commands`, with its intent,
    /// where it still reads from the ledger of the node. The other branches hold every row already.
    ///
    /// # Errors
    ///
    /// Each error of a read that shows no damage, and an error of a write of the copy.
    pub fn audits_of(&self, commands: &[[u8; 16]]) -> Result<(), StoreError> {
        if !matches!(self.ledger, NodeLedger::Damaged { .. }) {
            return Ok(());
        }
        let by_id = format!("SELECT {COLUMNS} FROM witness_commands WHERE command = ?1");
        for command in commands {
            self.audits_by(&by_id, &[Value::Blob(command.to_vec())])?;
        }
        Ok(())
    }

    /// The audit rows that `sql` reads from the ledger of the node, each with its intent rows,
    /// written into the copy where both read. A row that is there already stays.
    fn audits_by(&self, sql: &str, bound: &[Value]) -> Result<(), StoreError> {
        let Some(heads) = self.point_read("witness_commands", sql, bound)? else {
            return Ok(());
        };
        for head in heads {
            let Some(command) = head.first().cloned() else {
                continue;
            };
            let rows = format!(
                "SELECT command, position, {ROW_COLUMNS} FROM witness_command_rows \
                 WHERE command = ?1 ORDER BY position"
            );
            let Some(rows) = self.point_read("witness_command_rows", &rows, &[command])? else {
                continue;
            };
            self.store.queued(Length::Short, |transaction| {
                let failed = |error| StoreError::failed("copying an audit row of a ledger", &error);
                let marks = |values: &[Value]| vec!["?"; values.len()].join(", ");
                let added = transaction
                    .execute(
                        &format!(
                            "INSERT INTO witness_commands ({COLUMNS}) VALUES ({}) \
                             ON CONFLICT DO NOTHING",
                            marks(&head)
                        ),
                        params_from_iter(head.iter()),
                    )
                    .map_err(failed)?;
                for row in rows.iter().filter(|_| added == 1) {
                    transaction
                        .execute(
                            &format!(
                                "INSERT INTO witness_command_rows \
                                 (command, position, {ROW_COLUMNS}) VALUES ({})",
                                marks(row)
                            ),
                            params_from_iter(row.iter()),
                        )
                        .map_err(failed)?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// The rows that `sql` reads from `table` of the ledger of the node, in one read transaction,
    /// after each object of the table is held to the reference of this build. `None` where an
    /// object does not match, or where the version or a read meets damage: that evidence is
    /// unavailable. Every other error refuses.
    fn point_read(
        &self,
        table: &str,
        sql: &str,
        bound: &[Value],
    ) -> Result<Option<Vec<Vec<Value>>>, StoreError> {
        let Some(files) = &self.source else {
            return Ok(None);
        };
        let reading = read_alone(files)?;
        let read = || -> rusqlite::Result<Option<Vec<Vec<Value>>>> {
            if hooks::point_fails() {
                return Err(rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_IOERR),
                    Some(String::from("disk I/O error")),
                ));
            }
            reading.execute_batch("PRAGMA query_only = ON; BEGIN")?;
            let version: Option<u32> = reading
                .query_row(
                    "SELECT version FROM schema_parts WHERE part = 'control'",
                    [],
                    |row| row.get(0),
                )
                .optional()?;
            let known = MIGRATIONS
                .iter()
                .map(|step| step.version)
                .max()
                .unwrap_or(0);
            // The point reads name the columns of this build, so an older ledger gives none.
            if version != Some(known) {
                return Ok(None);
            }
            let Ok(wanted) = check::wanted(known) else {
                return Ok(None);
            };
            let found = schema::objects(&reading, "main")?;
            if objects_of(&found, table) != objects_of(&wanted, table) {
                return Ok(None);
            }
            let mut statement = reading.prepare(sql)?;
            let width = statement.column_count();
            let rows = statement
                .query_map(params_from_iter(bound.iter()), |row| {
                    (0..width).map(|at| row.get::<_, Value>(at)).collect()
                })?
                .collect::<rusqlite::Result<Vec<Vec<Value>>>>()?;
            Ok(Some(rows))
        };
        match read() {
            Ok(rows) => Ok(rows),
            Err(error) if damage(&error) => Ok(None),
            Err(error) => Err(StoreError::failed("reading a ledger with damage", &error)),
        }
    }
}

/// Each object of `objects` that a read of `table` needs: the table, each index and trigger on it,
/// and each view or trigger whose text names it.
fn objects_of(objects: &[Object], table: &str) -> Vec<Object> {
    let mut of: Vec<Object> = objects
        .iter()
        .filter(|object| {
            object.table.eq_ignore_ascii_case(table)
                || object.name.eq_ignore_ascii_case(table)
                || object
                    .sql
                    .as_deref()
                    .is_some_and(|sql| sql.to_ascii_lowercase().contains(table))
        })
        .cloned()
        .collect();
    of.sort();
    of
}

/// How a read of the ledger of the node ended where it did not end well.
enum Read {
    Damaged(String),
    Failed(StoreError),
}

/// The version of the ledger in the copy of the state file of the node at `source`, 0 where it
/// holds no part, read alone. A read that meets damage is the damaged branch, and every other error
/// refuses.
fn version_read(reading: &Connection, source: &Path) -> Result<u32, Read> {
    let failed = |error: rusqlite::Error| match damage(&error) {
        true => Read::Damaged(format!("{}: {error}", source.display())),
        false => Read::Failed(StoreError::failed("copying the ledger of the node", &error)),
    };
    let version: Option<u32> = reading
        .query_row(
            "SELECT version FROM schema_parts WHERE part = 'control'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(failed)?;
    Ok(version.unwrap_or(0))
}

/// Make a state file in `to` with the part `control` alone, by its steps, with no row.
fn made_by_steps(to: &Path) -> Result<(), StoreError> {
    crate::state_file::scratch_ledger(to, &crate::state_file::LedgerScratch::Steps).map(drop)
}

impl Source {
    /// Copy `node`, the ledger of the node, and its `-wal` and `-journal` where they stand, into
    /// the empty directory `to`, each read with no link followed and written as a new file of mode
    /// 0600. Then recover the copy with a connection of its own: a hot journal rolls back, and a
    /// log folds into the file. A recovery that fails leaves the copy as it is, and the reads find
    /// its damage.
    fn copied(node: &Path, to: &Path) -> Result<Self, StoreError> {
        let files = Self {
            copy: to.join(sqlite_base::part::FILE),
            node: node.to_path_buf(),
        };
        for side in ["", "-wal", "-journal"] {
            let mut from = node.as_os_str().to_owned();
            from.push(side);
            let mut into = files.copy.as_os_str().to_owned();
            into.push(side);
            copied_file(&PathBuf::from(from), &PathBuf::from(into), side.is_empty())?;
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        if let Ok(recovering) = Connection::open_with_flags(&files.copy, flags) {
            // The first read rolls a hot journal back, and the change of the journal mode folds a
            // log. Nothing here runs text of the copy: the schema is parsed, never run.
            let _ = recovering.execute_batch(
                "PRAGMA trusted_schema = OFF; SELECT count(*) FROM sqlite_master; \
                 PRAGMA journal_mode = DELETE;",
            );
        }
        Ok(files)
    }
}

/// Copy the file at `from` to the new file `into`, read with no link followed. A side file that
/// does not stand, where `whole` is false, is no copy.
fn copied_file(from: &Path, into: &Path, whole: bool) -> Result<(), StoreError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let opened = rustix::fs::open(
        from,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::NOCTTY
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    );
    let mut reader = match opened {
        Ok(opened) => std::fs::File::from(opened),
        Err(rustix::io::Errno::NOENT) if !whole => return Ok(()),
        Err(error) => return Err(StoreError::unopenable(from, &std::io::Error::from(error))),
    };
    let regular = reader
        .metadata()
        .map_err(|error| StoreError::unopenable(from, &error))?
        .is_file();
    if !regular {
        return Err(StoreError::Unopenable {
            path: from.to_path_buf(),
            problem: String::from(
                "is no regular file of one name. Move it away, then run the restore again",
            ),
        });
    }
    let mut writer = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(into)
        .map_err(|error| StoreError::failed("copying the ledger of the node", &error))?;
    std::io::copy(&mut reader, &mut writer)
        .map_err(|error| StoreError::failed("copying the ledger of the node", &error))?;
    Ok(())
}

/// A connection that reads the copy of the files of the ledger of the node alone: no link
/// followed, no create, no write. Its errors name the ledger of the node.
fn read_alone(files: &Source) -> Result<Connection, StoreError> {
    let source = files.copy.as_path();
    if let Some(error) = hooks::read_fails() {
        return Err(StoreError::Failed {
            operation: "reading the ledger of the node",
            problem: std::io::Error::from_raw_os_error(error).to_string(),
        });
    }
    let reading = Connection::open_with_flags(
        format!("file:{}?mode=ro", uri_path(&crate::open::resolved(source)?)),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|error| StoreError::unopenable(&files.node, &error))?;
    reading
        .execute_batch("PRAGMA trusted_schema = OFF;")
        .and_then(|()| reading.busy_timeout(READ_WAIT))
        .map_err(|error| StoreError::unopenable(&files.node, &error))?;
    Ok(reading)
}

/// Whether `error` shows damage of the ledger: a damaged page or no database, as SQLite finds it,
/// or a table of the reads that is not there.
fn damage(error: &rusqlite::Error) -> bool {
    let missing = error.to_string().contains("no such table");
    missing
        || error.sqlite_error_code().is_some_and(|code| {
            matches!(code, ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase)
        })
}

/// Whether a name stands as a regular file with no second name.
fn plain(found: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    found.file_type().is_file() && found.nlink() == 1
}

/// The hook of the tests that fails the next read of the ledger of the node.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub mod hooks {
    thread_local! {
        static READ_FAILS: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
    }

    /// Fail the next read of the ledger of a node on this thread once, with the error `errno` of
    /// the system, as a disk fails.
    pub fn fail_next_node_read(errno: i32) {
        READ_FAILS.with(|fails| fails.set(Some(errno)));
    }

    #[cfg(test)]
    thread_local! {
        static POINT_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// The error of the system that a test asked the next read of the ledger of a node to fail
    /// with, once.
    pub(super) fn read_fails() -> Option<i32> {
        READ_FAILS.with(std::cell::Cell::take)
    }

    /// Whether a test asked the next point read to fail, once.
    #[cfg(test)]
    pub(super) fn point_fails() -> bool {
        POINT_FAILS.with(std::cell::Cell::take)
    }

    /// Outside the tests of this crate, no point read fails.
    #[cfg(not(test))]
    #[inline(always)]
    pub(super) fn point_fails() -> bool {
        false
    }

    /// Fail the next point read on this thread once inside SQLite, with `SQLITE_IOERR`, as a disk
    /// fails under a read of a damaged ledger.
    #[cfg(test)]
    pub(super) fn fail_next_point_read() {
        POINT_FAILS.with(|fails| fails.set(true));
    }
}

/// Outside the tests and the feature `test-support`, or in a build without debug assertions, no
/// read of the ledger of a node fails.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
mod hooks {
    #[inline(always)]
    pub(super) fn read_fails() -> Option<i32> {
        None
    }

    #[inline(always)]
    pub(super) fn point_fails() -> bool {
        false
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
