//! The part `query_log`: the small state of the store of the query log, which the log can lose
//! without harm, and nothing of its rows.
//!
//! Three tables in the file `state.sqlite` of the folder of the part: the id of the store, the end
//! of the ids that the writer reserved, and the record of each redaction, at most 10,000 of them.
//! The file opens through the open of a part of `sqlite-base`, with its application id, its table
//! of versions, write-ahead logging, a flush at each commit and the authorizer of the part.
//!
//! The part holds the end of the reserved ids, so a start goes on above every id that a run gave,
//! also the ids of rows that a reader saw and that no sync covered, as the module `ids` says.
//!
//! A start that finds the part missing or damaged makes it again, empty, and goes on: the id of
//! the store comes back from the heads of the segments, the ids come back from the newest frame and
//! the clock, and the record of past redactions is lost.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, params};
use sqlite_base::open::Migration;
use sqlite_base::part::{self, Busy};

use crate::durable::{BackupsOut, DurableError, SetAside, Tree, Untrusted};
use crate::frame::MAX_ID;
use crate::{Column, StoreError};

#[cfg(test)]
pub(crate) mod hooks;
mod ids;
#[cfg(test)]
mod ids_tests;

pub use ids::{
    Again, Began, Exhausted, IDS_PER_MS, Ids, Log, MOST_UNSYNCED, RESERVE, Reserved, StoreId,
    Withheld,
};
use ids::{began, first_id, next_end};

/// The target of the events here. It is fixed, so that a move of the module keeps it.
const TARGET: &str = "state::telemetry::part";

/// The most records of redactions that the part keeps. A new record pushes out the oldest.
pub const MAX_REDACTIONS: u32 = 10_000;

/// The longest name of who asked for a redaction, in bytes.
pub const MAX_WHO: usize = 1024;

/// How long a write of the part waits for the write lock of its file.
const WAIT: Duration = Duration::from_secs(5);

/// The side files of SQLite beside the file of the part. Each goes before a new file takes the
/// name, because SQLite replays a write-ahead log of the old file into a new file beside it.
const SIDES: [&str; 3] = ["-wal", "-shm", "-journal"];

/// The end of the name under which a make writes the new file whole, after the name of the file,
/// before its rename to the name.
const MAKING: &str = ".make";

/// The first bytes of a database of SQLite.
const SQLITE_HEADER: &[u8] = b"SQLite format 3\0";

/// The write of a record. A record of the same job, request and column stands where a cut came
/// after its first write: it stays, and takes the names of the deleted files of the second. A row
/// that fails a check of the table still fails.
const RECORD: &str =
    "INSERT INTO query_log_redactions (job, request, at, column_name, rows, who, deleted)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
    ON CONFLICT (job, request, column_name)
    DO UPDATE SET deleted = excluded.deleted WHERE excluded.deleted IS NOT NULL";

/// The delete of the records past the newest [`MAX_REDACTIONS`], the oldest first.
const TRIM: &str = "DELETE FROM query_log_redactions WHERE id < (
    SELECT min(id) FROM (SELECT id FROM query_log_redactions ORDER BY id DESC LIMIT ?1))";

/// The tables of the part, at the version of this build.
const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    statements: "
        CREATE TABLE query_log_store (
            one     INTEGER PRIMARY KEY CHECK (one = 1),
            store   BLOB    NOT NULL CHECK (length(store) = 16),
            -- When this part was made, in milliseconds since the Unix epoch.
            made_at INTEGER NOT NULL,
            -- Whether it was made in place of a part that was lost.
            lost    INTEGER NOT NULL CHECK (lost IN (0, 1))
        ) STRICT;
        CREATE TABLE query_log_ids (
            one      INTEGER PRIMARY KEY CHECK (one = 1),
            -- The end of the reserved ids: no id at or past it was ever given.
            reserved INTEGER NOT NULL CHECK (reserved BETWEEN 1 AND 9007199254740992)
        ) STRICT;
        CREATE TABLE query_log_redactions (
            id          INTEGER PRIMARY KEY,
            -- The id of the job of the redaction, and the number of the request in it.
            job         INTEGER NOT NULL CHECK (job >= 1),
            request     INTEGER NOT NULL CHECK (request >= 0),
            at          INTEGER NOT NULL,
            column_name TEXT    NOT NULL CHECK (column_name IN ('name', 'client')),
            rows        INTEGER NOT NULL CHECK (rows >= 0),
            who         TEXT    NOT NULL CHECK (length(CAST(who AS BLOB)) BETWEEN 1 AND 1024),
            -- The names of the files that the job deleted, as a JSON array of text, on the row of
            -- its first request alone.
            deleted     TEXT,
            UNIQUE (job, request, column_name)
        ) STRICT;
    ",
}];

/// When the part was made, as its store row holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Made {
    /// In milliseconds since the Unix epoch.
    pub at_ms: i64,
    /// Made in place of a part that was lost or damaged.
    pub lost: bool,
}

/// The record of one request of a redaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redaction {
    /// The id of the job, and the number of the request in it.
    pub job: u64,
    pub request: u32,
    /// When it was asked, in milliseconds since the Unix epoch.
    pub at_ms: i64,
    pub column: Column,
    /// The rows that it cleared.
    pub rows: u64,
    /// Who asked: an account name, or the command line.
    pub who: String,
    /// The names of the files that the job deleted, on the record of its first request alone.
    pub deleted: Option<Vec<String>>,
}

/// What a start of the part gives.
#[derive(Debug)]
pub struct Started {
    pub part: Part,
    pub store: StoreId,
    pub ids: Ids,
    pub began: Began,
    pub made: Made,
}

/// What failed in the part.
#[derive(Debug, thiserror::Error)]
pub enum PartError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Durable(#[from] DurableError),
    #[error(transparent)]
    Exhausted(#[from] Exhausted),
    #[error("the name of who asked for a redaction is {bytes} bytes long, and takes 1 to 1024")]
    Who { bytes: usize },
}

/// The connection of the part, which the writer thread alone holds.
#[derive(Debug)]
pub struct Part {
    connection: Connection,
    path: PathBuf,
}

/// What the part held at a start.
#[derive(Debug, Default)]
struct Kept {
    store: Option<(StoreId, Made)>,
    reserved: Option<u64>,
}

/// What an open of the part found.
enum Look {
    Fine(Part, Kept),
    /// Missing or damaged, with the reason.
    Lost(StoreError),
}

impl Part {
    /// Open the part in the folder of `tree`, or make it again where it is missing or damaged, and
    /// reserve the first range of ids of this start above every id that it can know of. `out` is
    /// the hold that keeps a backup out of `tree`, because a make again deletes the files of the
    /// part. The ids are given only after the commit of their reservation.
    ///
    /// # Errors
    ///
    /// An open that fails for a cause other than damage, such as a permission, a full disk or the
    /// marker of a publication, which deletes nothing. A step of the layer of files that fails.
    /// [`PartError::Exhausted`] where no range fits below 2^53.
    pub fn start(
        tree: &Tree,
        out: &BackupsOut,
        log: Log,
        now_ms: i64,
    ) -> Result<Started, PartError> {
        // A publication would put its staged file in place of the part. None runs in the folder of
        // the part, so a marker there is a refusal that changes nothing.
        for marker in [part::MARKER, part::MARKER_NEW] {
            let marker = tree.path().join(marker);
            if stands(&marker)? {
                return Err(StoreError::PublicationPending { marker }.into());
            }
        }
        let (mut part, kept, damaged) = match Self::open(tree.path())? {
            Look::Fine(part, kept) => (part, kept, false),
            Look::Lost(why) => {
                let damaged = !matches!(why, StoreError::NoStateFile { .. });
                if damaged {
                    tracing::warn!(target: TARGET, error = %why,
                        "the small state of the query log is damaged, and is made again empty");
                }
                Self::make(tree, out)?;
                match Self::open(tree.path())? {
                    Look::Fine(part, kept) => (part, kept, damaged),
                    Look::Lost(why) => return Err(why.into()),
                }
            }
        };

        let (first, end) = first_id(kept.reserved, log.newest, now_ms)?;
        let began = began(kept.reserved, log);
        // The store of the segments, and a new one where no segment names one: a log with no segment
        // of its store is a new log.
        let store = log.store.or(log.made).unwrap_or_else(StoreId::new);
        if let (Some((held, _)), Some(_)) = (kept.store, log.store)
            && held != store
        {
            tracing::warn!(target: TARGET,
                "the small state of the query log names another store than its segments, which win");
        }
        let lost = damaged || (kept.reserved.is_none() && log.holds_a_segment());
        let made = part.begin(
            store,
            end,
            Made {
                at_ms: now_ms,
                lost,
            },
        )?;
        if let Began::Again(why) = began {
            tracing::warn!(target: TARGET, ?why, first,
                "the ids of the query log may begin again: an id that a reader saw can come twice");
        }
        Ok(Started {
            part,
            store,
            ids: Ids::starting(first, end),
            began,
            made,
        })
    }

    /// Reserve the next range of ids after `end`, the end that the intake holds now, in one
    /// transaction that a flush ends. Give its end to [`Ids::extend`].
    ///
    /// # Errors
    ///
    /// [`PartError::Exhausted`] at 2^53, and the write that fails.
    pub fn reserve(&mut self, end: u64) -> Result<Reserved, PartError> {
        let next = next_end(end)?;
        let path = &self.path;
        let transaction = write(&mut self.connection, path)?;
        let reserved: i64 = transaction
            .query_row(
                "UPDATE query_log_ids SET reserved = max(reserved, ?1) WHERE one = 1
                 RETURNING reserved",
                [as_sql(next)],
                |row| row.get(0),
            )
            .and_then(|reserved| transaction.commit().map(|()| reserved))
            .map_err(|error| failed(path, "reserving ids", &error))?;
        Ok(Reserved::committed(
            u64::try_from(reserved).unwrap_or(next).max(next),
        ))
    }

    /// Write the record of a redaction, and push out the oldest past [`MAX_REDACTIONS`], in one
    /// transaction.
    ///
    /// # Errors
    ///
    /// As [`Part::record_job`].
    pub fn record(&mut self, redaction: &Redaction) -> Result<(), PartError> {
        self.record_job(std::slice::from_ref(redaction))
    }

    /// Write the records of each request of a job, and push out the oldest past
    /// [`MAX_REDACTIONS`], in one transaction. A record that stands for the same job, request and
    /// column keeps its row.
    ///
    /// # Errors
    ///
    /// [`PartError::Who`] where the name of who asked is empty or too long, and the write that
    /// fails, a row that fails a check of the table among them. Then no row is written.
    pub fn record_job(&mut self, redactions: &[Redaction]) -> Result<(), PartError> {
        for redaction in redactions {
            let bytes = redaction.who.len();
            if !(1..=MAX_WHO).contains(&bytes) {
                return Err(PartError::Who { bytes });
            }
        }
        let path = &self.path;
        #[cfg(test)]
        {
            hooks::before_record(path);
            if hooks::record_fails(path) {
                hooks::fail_next_commit();
            }
        }
        let transaction = write(&mut self.connection, path)?;
        let mut done = Ok(());
        for redaction in redactions {
            let deleted = redaction
                .deleted
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .unwrap_or(None);
            done = transaction
                .execute(
                    RECORD,
                    params![
                        as_sql(redaction.job),
                        redaction.request,
                        redaction.at_ms,
                        redaction.column.label(),
                        as_sql(redaction.rows),
                        redaction.who,
                        deleted,
                    ],
                )
                .map(|_| ());
            if done.is_err() {
                break;
            }
        }
        let done = done
            .and_then(|()| transaction.execute(TRIM, [MAX_REDACTIONS]).map(|_| ()))
            .and_then(|()| transaction.commit());
        done.map_err(|error| failed(path, "recording a redaction", &error))?;
        #[cfg(test)]
        hooks::after_record(path);
        Ok(())
    }

    /// The records of the redactions, the newest first.
    ///
    /// # Errors
    ///
    /// The read that fails, and a record whose column this build does not know.
    pub fn redactions(&self) -> Result<Vec<Redaction>, PartError> {
        redactions_of(&self.connection, &self.path, None)
    }

    /// Open the part that stands in `folder`, and check its tables and its rows.
    fn open(folder: &Path) -> Result<Look, PartError> {
        let path = file_in(folder);
        if !stands(&path)? {
            return Ok(Look::Lost(StoreError::NoStateFile { path }));
        }
        let opened = part::open_part(
            folder,
            part::Part::QueryLog,
            MIGRATIONS,
            Busy::Timeout(WAIT),
        );
        let connection = match opened {
            Ok(connection) => connection,
            Err(error @ StoreError::NotTheStateFile { .. })
                if !settled(&error) && !ours(&path)? =>
            {
                return Err(error.into());
            }
            Err(error) if lost(&error) => return Ok(Look::Lost(error)),
            Err(error) => return Err(error.into()),
        };
        let part = Self { connection, path };
        match part.check() {
            Ok(kept) => Ok(Look::Fine(part, kept)),
            Err(error) if lost(&error) => Ok(Look::Lost(error)),
            Err(error) => Err(error.into()),
        }
    }

    /// Make the part again in the folder of `tree`, empty, with no connection to it open. The new
    /// file is made whole under the name of the file with [`MAKING`] after it, with its tables,
    /// and a flush at its commit. Then the old file and each side file go, and a rename that
    /// replaces nothing puts the new file at the name, with a sync of the folder. So a file at the
    /// name is always whole, and its name is on the disk before any id that it reserves goes out.
    /// The layer opens no descriptor of the file, whose close would let go the locks of every
    /// connection to it in the process.
    fn make(tree: &Tree, out: &BackupsOut) -> Result<(), PartError> {
        // Each name that the make removes is missing or a regular file before the first remove, so
        // a refusal of one of them deletes nothing.
        let sides = SIDES.map(|side| format!("{}{side}", part::FILE));
        let making = format!("{}{MAKING}", part::FILE);
        let journal = format!("{making}-journal");
        let names = [part::FILE, making.as_str(), journal.as_str()]
            .into_iter()
            .chain(sides.iter().map(String::as_str));
        for name in names {
            let path = tree.path().join(name);
            match std::fs::symlink_metadata(&path) {
                Ok(found) if found.is_file() => {}
                Ok(_) => {
                    let why = Untrusted::NotAFile;
                    return Err(DurableError::Untrusted { path, why }.into());
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(StoreError::unopenable(&path, &error).into()),
            }
        }
        let staged = tree.path().join(&making);
        for name in [making.as_str(), journal.as_str()] {
            remove(tree, out, name)?;
        }
        let connection = part::make(&staged)?;
        let migrated = part::migrate_part(&connection, &staged, part::Part::QueryLog, MIGRATIONS);
        drop(connection);
        migrated?;
        remove(tree, out, part::FILE)?;
        for side in &sides {
            remove(tree, out, side)?;
        }
        match tree.set_aside(out, &making, part::FILE)? {
            SetAside::Moved => {}
            SetAside::Taken => {
                return Err(StoreError::Unopenable {
                    path: tree.path().join(part::FILE),
                    problem: String::from("another file took the name while the part was made"),
                }
                .into());
            }
        }
        tracing::info!(target: TARGET, path = %tree.path().join(part::FILE).display(),
            "made the small state of the query log");
        Ok(())
    }

    /// Check the tables of the part, and read its two rows.
    fn check(&self) -> Result<Kept, StoreError> {
        let failed = |error: rusqlite::Error| StoreError::unopenable(&self.path, &error);
        // The open knows the file and the version of the part now, so each table of that version
        // must stand.
        for table in part::Part::QueryLog.tables() {
            let stands: Option<i64> = self
                .connection
                .query_row(
                    "SELECT 1 FROM main.sqlite_master WHERE type = 'table' AND name = ?1",
                    [table],
                    |row| row.get(0),
                )
                .optional()
                .map_err(failed)?;
            if stands.is_none() {
                return Err(self.damaged(table, "no table"));
            }
        }
        // A file of an older form of migration 1 lacks the columns of the record of a job, or its
        // key, so each record of the jobs would fail: it is damage, which a start makes again.
        if let Err(error) = self
            .connection
            .prepare("SELECT job, request, deleted FROM query_log_redactions LIMIT 0")
        {
            return match error.to_string().contains("no such column") {
                true => Err(self.damaged("query_log_redactions", "no column of a job")),
                false => Err(failed(error)),
            };
        }
        let keyed: Option<i64> = self
            .connection
            .query_row(
                "SELECT 1 FROM main.sqlite_master WHERE type = 'index'
                 AND name = 'sqlite_autoindex_query_log_redactions_1'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(failed)?;
        if keyed.is_none() {
            return Err(self.damaged("query_log_redactions", "no key of a job"));
        }
        for table in part::Part::QueryLog.tables() {
            let mut statement = self
                .connection
                .prepare(&format!("PRAGMA integrity_check({table})"))
                .map_err(failed)?;
            let found = statement
                .query_map([], |row| row.get::<_, String>(0))
                .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
                .map_err(failed)?;
            if found != ["ok"] {
                return Err(self.damaged(table, &format!("{found:?}")));
            }
        }
        #[cfg(test)]
        hooks::read().map_err(|error| self.unreadable("query_log_store", &error))?;
        let store = self
            .connection
            .query_row(
                "SELECT store, made_at, lost FROM query_log_store WHERE one = 1",
                [],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| self.unreadable("query_log_store", &error))?;
        let store = match store {
            None => None,
            Some((bytes, at_ms, lost)) => {
                let id = <[u8; 16]>::try_from(bytes.as_slice()).ok();
                let lost = match lost {
                    0 => Some(false),
                    1 => Some(true),
                    _ => None,
                };
                match id.zip(lost) {
                    Some((id, lost)) => Some((StoreId::from_row(id), Made { at_ms, lost })),
                    None => {
                        return Err(self.damaged("query_log_store", "a bad row"));
                    }
                }
            }
        };
        let reserved = self
            .connection
            .query_row(
                "SELECT reserved FROM query_log_ids WHERE one = 1",
                [],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map_err(|error| self.unreadable("query_log_ids", &error))?;
        let reserved = match reserved.map(u64::try_from) {
            None => None,
            Some(Ok(end)) if (1..=MAX_ID).contains(&end) => Some(end),
            Some(_) => return Err(self.damaged("query_log_ids", "a bad end")),
        };
        Ok(Kept { store, reserved })
    }

    /// The first write of a start: the store row and the first reserved end, in one transaction
    /// that a flush ends. The time and the loss of the make stay where the row stands.
    fn begin(&mut self, store: StoreId, end: u64, made: Made) -> Result<Made, PartError> {
        let path = &self.path;
        let transaction = write(&mut self.connection, path)?;
        let done = transaction
            .execute(
                "INSERT INTO query_log_store (one, store, made_at, lost) VALUES (1, ?1, ?2, ?3)
                 ON CONFLICT (one) DO UPDATE SET store = excluded.store",
                params![&store.bytes()[..], made.at_ms, made.lost],
            )
            .and_then(|_| {
                transaction.execute(
                    "INSERT INTO query_log_ids (one, reserved) VALUES (1, ?1)
                     ON CONFLICT (one) DO UPDATE SET reserved = excluded.reserved
                     WHERE excluded.reserved > query_log_ids.reserved",
                    [as_sql(end)],
                )
            })
            .and_then(|changed| {
                // A part of another build can hold more records than the bound.
                transaction.execute(TRIM, [MAX_REDACTIONS])?;
                let made = transaction.query_row(
                    "SELECT made_at, lost FROM query_log_store WHERE one = 1",
                    [],
                    |row| {
                        Ok(Made {
                            at_ms: row.get(0)?,
                            lost: row.get(1)?,
                        })
                    },
                )?;
                Ok((changed, made))
            });
        let (changed, made) = done.map_err(|error| failed(path, "starting the ids", &error))?;
        // The end of a start is above the reserved end, so the row always moves.
        if changed != 1 {
            return Err(damaged(path, "query_log_ids", "an end that did not move").into());
        }
        transaction
            .commit()
            .map_err(|error| failed(path, "starting the ids", &error))?;
        Ok(made)
    }

    /// The error of a read of a row: a value that does not decode is a damaged row, and every
    /// other error is that of the open, damage only where SQLite says so. So a read that fails for
    /// the disk, a lock or the memory never makes the part again.
    fn unreadable(&self, table: &'static str, error: &rusqlite::Error) -> StoreError {
        match error {
            rusqlite::Error::InvalidColumnType(..)
            | rusqlite::Error::FromSqlConversionFailure(..)
            | rusqlite::Error::IntegralValueOutOfRange(..) => {
                StoreError::unreadable(table, "1", error.to_string())
            }
            _ => StoreError::unopenable(&self.path, error),
        }
    }

    fn damaged(&self, table: &str, problem: &str) -> StoreError {
        damaged(&self.path, table, problem)
    }
}

/// One write of the part: a `BEGIN IMMEDIATE`, which takes the write lock of the file first.
fn write<'c>(
    connection: &'c mut Connection,
    path: &Path,
) -> Result<rusqlite::Transaction<'c>, PartError> {
    #[cfg(test)]
    hooks::arm(connection).map_err(|error| StoreError::unopenable(path, &error))?;
    connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| StoreError::unopenable(path, &error).into())
}

/// The records of the redactions of the part file at `path`, the newest first, by a normal open
/// read only with no start: each retained record, with those that wait in its `-wal` file. With
/// `of`, only the record of that job and request, read by its key.
///
/// # Errors
///
/// The open or the read that fails, and a record whose column this build does not know.
pub fn read_redactions(path: &Path, of: Option<(u64, u32)>) -> Result<Vec<Redaction>, PartError> {
    let flags =
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let connection = Connection::open_with_flags(path, flags)
        .map_err(|error| failed(path, "opening the part to read its redactions", &error))?;
    redactions_of(&connection, path, of)
}

/// The read of every record, the newest first.
const READ_ALL: &str = "SELECT id, job, request, at, column_name, rows, who, deleted
    FROM query_log_redactions ORDER BY id DESC";

/// The read of the record of one job and request, by the key of the records.
pub(crate) const READ_ONE: &str = "SELECT id, job, request, at, column_name, rows, who, deleted
    FROM query_log_redactions WHERE job = ?1 AND request = ?2 ORDER BY id DESC";

/// The rows of the records of a read, as SQLite gives them.
type Row = (i64, i64, i64, i64, String, i64, String, Option<String>);

/// The records of the redactions of the part open at `connection`, from the file at `path`, the
/// newest first, or only the record of the job and request `of`. A list of deleted names that
/// does not read leaves the record with none, and the log says so, so one row fails no read.
fn redactions_of(
    connection: &Connection,
    path: &Path,
    of: Option<(u64, u32)>,
) -> Result<Vec<Redaction>, PartError> {
    let failed = |error: rusqlite::Error| failed(path, "reading the redactions", &error);
    // The rows that SQLite gives, before any step of this build looks at them.
    #[cfg(test)]
    let decoded = std::cell::Cell::new(0_usize);
    let read = |row: &rusqlite::Row<'_>| -> rusqlite::Result<Row> {
        #[cfg(test)]
        decoded.set(decoded.get() + 1);
        Ok((
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
            row.get(6)?,
            row.get(7)?,
        ))
    };
    let rows: Vec<Row> = match of {
        Some((job, request)) => connection.prepare(READ_ONE).and_then(|mut statement| {
            statement
                .query_map(params![as_sql(job), request], read)?
                .collect()
        }),
        None => connection
            .prepare(READ_ALL)
            .and_then(|mut statement| statement.query_map([], read)?.collect()),
    }
    .map_err(failed)?;
    #[cfg(test)]
    hooks::decoded(path, decoded.get());
    rows.into_iter()
        .map(|(id, job, request, at_ms, column, rows, who, deleted)| {
            let column = match column.as_str() {
                "name" => Column::Name,
                "client" => Column::Client,
                other => {
                    return Err(StoreError::unreadable(
                        "query_log_redactions",
                        id.to_string(),
                        format!("names the column {other:?}"),
                    )
                    .into());
                }
            };
            let deleted = deleted.and_then(|text| {
                serde_json::from_str::<Vec<String>>(&text)
                    .inspect_err(|error| {
                        tracing::warn!(target: TARGET, id, %error, "the names of the deleted files of a record of a redaction do not read");
                    })
                    .ok()
            });
            Ok(Redaction {
                job: u64::try_from(job).unwrap_or(0),
                request: u32::try_from(request).unwrap_or(u32::MAX),
                at_ms,
                column,
                rows: u64::try_from(rows).unwrap_or(0),
                who,
                deleted,
            })
        })
        .collect()
}

/// The error of a statement of the part: damage where SQLite says that the file is damaged.
fn failed(path: &Path, operation: &'static str, error: &rusqlite::Error) -> PartError {
    match StoreError::unopenable(path, error) {
        damaged @ StoreError::NotADatabase { .. } => damaged.into(),
        _ => StoreError::failed(operation, error).into(),
    }
}

/// The damage of a table of the part, as a damaged file is.
fn damaged(path: &Path, table: &str, problem: &str) -> StoreError {
    StoreError::NotADatabase {
        path: path.to_path_buf(),
        problem: format!("the table {table} of the part query_log holds {problem}"),
    }
}

/// Whether an open or a check of the part found it missing or damaged, which a start makes again,
/// rather than a cause such as a permission, a full disk, a lock, a publication, or a part of a
/// later build, which a start gives back and which deletes nothing. A migration runs only on a
/// file of this build that a make or a later step left whole, so its failure is no damage.
fn lost(error: &StoreError) -> bool {
    matches!(
        error,
        StoreError::NoStateFile { .. }
            | StoreError::NotADatabase { .. }
            | StoreError::NotTheStateFile { .. }
            | StoreError::Unreadable { .. }
    )
}

/// The path of the file of the part in `folder`. The part keeps its own file, and the open looks
/// at that path before and after `open_part`, which names only the folder. A backup takes the
/// name of the file from it too.
pub(crate) fn file_in(folder: &Path) -> PathBuf {
    folder.join(part::FILE)
}

/// Whether a name stands, as any kind of file.
fn stands(path: &Path) -> Result<bool, StoreError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(StoreError::unopenable(path, &error)),
    }
}

/// Remove `name` of the folder of `tree` where it stands, by form 5.
fn remove(tree: &Tree, out: &BackupsOut, name: &str) -> Result<(), PartError> {
    if stands(&tree.path().join(name))? {
        tree.remove(out, name)?;
    }
    Ok(())
}

/// Whether the open of a part refused the file only after SQLite read, from the header that it
/// recovered, the application id of the state file: the file holds no table of versions. The open
/// reads that id through SQLite, after a hot journal and the last commit of the log, and refuses
/// with these words only past that check. So the open settled whose file it is, whatever the side
/// files hold, and the file is the part, damaged.
fn settled(error: &StoreError) -> bool {
    let words = format!("it holds no table {}", part::SCHEMA_PARTS);
    matches!(error, StoreError::NotTheStateFile { problem, .. } if problem.starts_with(&words))
}

/// Whether a file at `path` that the open of a part refused as not the state file, before it
/// settled whose file it is, is the part, damaged, so that a start can make it again. The open
/// reads the header that SQLite would read, after a hot journal and the last commit of the log,
/// and a refusal by that header stands. So the file is the part only where the open read no
/// header past the main file: a file with no header of SQLite, such as a make that a cut left or
/// bytes of damage, whose check reads no side file. Or a main file with the application id of the
/// state file and no side file that can hold another header, a log or a journal with bytes in it,
/// or any entry at their names that is not a regular file. Every other file stays, and the start
/// refuses it. It runs with no connection to the file open, so the close of its descriptors lets
/// no lock go.
fn ours(path: &Path) -> Result<bool, StoreError> {
    for side in ["-wal", "-journal"] {
        let mut name = path.as_os_str().to_owned();
        name.push(side);
        match std::fs::symlink_metadata(&name) {
            Ok(found) if found.is_file() && found.len() == 0 => {}
            Ok(_) => return Ok(sqlite_header(path)?.is_none()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(StoreError::unopenable(Path::new(&name), &error)),
        }
    }
    Ok(sqlite_header(path)?.is_none_or(|id| id == part::APPLICATION_ID))
}

/// The application id in the main file at `path`, where it starts with the header of SQLite. A
/// file that is not regular counts as a header of another program.
fn sqlite_header(path: &Path) -> Result<Option<u32>, StoreError> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let unopenable = |error: std::io::Error| StoreError::unopenable(path, &error);
    let file =
        rustix::fs::open(path, flags, Mode::empty()).map_err(|errno| unopenable(errno.into()))?;
    let stat = rustix::fs::fstat(&file).map_err(|errno| unopenable(errno.into()))?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile {
        return Ok(Some(0));
    }
    let mut header = [0u8; 72];
    let mut file = std::fs::File::from(file);
    match std::io::Read::read_exact(&mut file, &mut header) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(unopenable(error)),
    }
    let id = u32::from_be_bytes([header[68], header[69], header[70], header[71]]);
    Ok(header.starts_with(SQLITE_HEADER).then_some(id))
}

/// An id or a count as SQLite holds it. Each is below 2^53.
fn as_sql(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}
