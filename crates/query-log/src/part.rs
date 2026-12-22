//! The part `query_log`: the small state of the store of the query log, which the log can lose
//! without harm, and nothing of its rows.
//!
//! Three tables of the part `query_log` in the state file `state.sqlite` of the state root: the id
//! of the store, the end of the ids that the writer reserved, and the record of each redaction, at
//! most 10,000 of them. The part opens through the open of a part of `sqlite-base`, with the
//! authorizer of the part, and each write waits in the write queue of the process.
//!
//! The part holds the end of the reserved ids, so a start goes on above every id that a run gave,
//! also the ids of rows that a reader saw and that no sync covered, as the module `ids` says.
//!
//! The step of the start of the server makes and migrates the part, and makes it again, empty,
//! where it does not read: the id of the store then comes back from the heads of the segments, the
//! ids come back from the newest frame and the clock, and the record of past redactions is lost.
//! The log never makes or migrates the part itself: a part that is missing or does not read at the
//! start of the log refuses, and the next start of the server salvages it.
//!
//! The checks of the rows of the part are here, as SQL text and pure judges of plain values, so the
//! step of the start runs them on its own connection, and no connection leaves its crate.

use std::path::{Path, PathBuf};

use rusqlite::{Connection, OptionalExtension as _, Transaction, params};
use sqlite_base::open::Migration;
use sqlite_base::part::{self, Busy};
use sqlite_base::write::{Take, WriteQueue};

use crate::frame::MAX_ID;
use crate::{Column, StoreError};

#[cfg(test)]
pub(crate) mod hooks;

/// The records of the parts that fail next, by the path of the part, for a test of the writer or
/// of a caller of it, such as a route of the API: a record that fails writes no row, as a commit
/// that fails.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub(crate) mod record_faults {
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, PoisonError};

    /// The state roots whose part fails its next records, with the count of them.
    static FAILS: Mutex<Vec<(PathBuf, u32)>> = Mutex::new(Vec::new());

    /// The key of the directory `root`: its path with each link resolved, as SQLite names the
    /// directory of the file that it opened, or `root` where it does not resolve.
    fn key(root: &Path) -> PathBuf {
        std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
    }

    /// The state root of the part at `path`, the state file.
    fn root_of(path: &Path) -> &Path {
        path.parent().unwrap_or(path)
    }

    /// Make the next `count` records of the part at `path` fail.
    #[cfg(test)]
    pub(crate) fn fail(path: &Path, count: u32) {
        fail_in(root_of(path), count);
    }

    /// Make the next `count` records of the part in the state root `state_root` fail.
    pub(crate) fn fail_in(state_root: &Path, count: u32) {
        let root = key(state_root);
        let mut fails = FAILS.lock().unwrap_or_else(PoisonError::into_inner);
        fails.retain(|(at, _)| *at != root);
        fails.push((root, count));
    }

    /// Whether this record of the part at `path` fails, as a test asked.
    pub(crate) fn take(path: &Path) -> bool {
        let root = key(root_of(path));
        let mut fails = FAILS.lock().unwrap_or_else(PoisonError::into_inner);
        match fails.iter_mut().find(|(at, _)| *at == root) {
            Some((_, count)) if *count > 0 => {
                *count -= 1;
                true
            }
            _ => false,
        }
    }
}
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

/// The steps of the part, at the version of this build, which the step of the start of the server
/// runs.
pub const MIGRATIONS: &[Migration] = &[Migration {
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
pub(crate) struct Started {
    pub part: Part,
    pub store: StoreId,
    pub ids: Ids,
}

/// What a start of the part says of itself beside [`Started`], which only the tests read: how the
/// ids began, and when the part was made.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct Noted {
    pub began: Began,
    pub made: Made,
}

/// What failed in the part.
#[derive(Debug, thiserror::Error)]
pub enum PartError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Exhausted(#[from] Exhausted),
    #[error("the name of who asked for a redaction is {bytes} bytes long, and takes 1 to 1024")]
    Who { bytes: usize },
}

/// The connection of the part, which the writer thread alone holds, so it takes no mutex: the mark
/// of the thread stands for one around each write.
#[derive(Debug)]
pub(crate) struct Part {
    connection: Connection,
    /// The state root that holds the state file.
    root: PathBuf,
    /// The state file as SQLite names the file that it opened, which names the part in the words
    /// of an error and in the hooks of a test.
    path: PathBuf,
    queue: &'static WriteQueue,
}

/// What the part held at a start, as [`judge_store`] gives it.
#[derive(Debug, Default)]
pub struct Kept {
    store: Option<(StoreId, Made)>,
    reserved: Option<u64>,
}

/// A row of the part that breaks a rule of the part: the part does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the table {table} of the part query_log holds {problem}")]
pub struct Broken {
    pub table: &'static str,
    pub problem: String,
}

/// The three reads of the check of the part, on the tables of one database: the store row, the
/// row of the ids, and every record. The step of the start of the server runs them on its own
/// connection, and the part runs the first two on its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckReads {
    /// One row or none: `store`, `made_at`, `lost`, as a [`FoundStore`].
    pub store: String,
    /// One row or none: `reserved`.
    pub ids: String,
    /// Each record, the oldest first: `id`, `job`, `request`, `at`, `column_name`, `rows`, `who`,
    /// `deleted`, as a [`FoundRecord`].
    pub records: String,
}

/// The reads of the check of the part in the database `schema` of a connection, `main` or the name
/// of an attached database. Each text value comes as bytes, so a read never fails on bad text and
/// the judges see what the row holds.
#[must_use]
pub fn check_reads(schema: &str) -> CheckReads {
    let schema = format!("\"{}\"", schema.replace('"', "\"\""));
    CheckReads {
        store: format!(
            "SELECT CAST(store AS BLOB), made_at, lost FROM {schema}.query_log_store WHERE one = 1"
        ),
        ids: format!("SELECT reserved FROM {schema}.query_log_ids WHERE one = 1"),
        records: format!(
            "SELECT id, job, request, at, CAST(column_name AS BLOB), rows, CAST(who AS BLOB),
             CAST(deleted AS BLOB) FROM {schema}.query_log_redactions ORDER BY id"
        ),
    }
}

/// The store row of the part, as [`CheckReads::store`] reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundStore {
    pub store: Vec<u8>,
    pub made_at: i64,
    pub lost: i64,
}

/// A record of a redaction, as [`CheckReads::records`] reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundRecord {
    pub id: i64,
    pub job: i64,
    pub request: i64,
    pub at: i64,
    pub column: Vec<u8>,
    pub rows: i64,
    pub who: Vec<u8>,
    pub deleted: Option<Vec<u8>>,
}

/// Judge the store row and the reserved end of the part. A store of other than 16 bytes, a loss
/// other than 0 or 1, and a reserved end outside 1 to 2^53 break the rules of the part.
///
/// # Errors
///
/// [`Broken`], with the table.
pub fn judge_store(store: Option<&FoundStore>, reserved: Option<i64>) -> Result<Kept, Broken> {
    let broken = |table: &'static str, problem: &str| Broken {
        table,
        problem: problem.to_owned(),
    };
    let store = match store {
        None => None,
        Some(found) => {
            let id = <[u8; 16]>::try_from(found.store.as_slice()).ok();
            let lost = match found.lost {
                0 => Some(false),
                1 => Some(true),
                _ => None,
            };
            match id.zip(lost) {
                Some((id, lost)) => Some((
                    StoreId::from_row(id),
                    Made {
                        at_ms: found.made_at,
                        lost,
                    },
                )),
                None => return Err(broken("query_log_store", "a bad row")),
            }
        }
    };
    let reserved = match reserved.map(u64::try_from) {
        None => None,
        Some(Ok(end)) if (1..=MAX_ID).contains(&end) => Some(end),
        Some(_) => return Err(broken("query_log_ids", "a bad end")),
    };
    Ok(Kept { store, reserved })
}

/// Judge a record of a redaction, and give it. A `who` or a column that is not text, and a column
/// that this build does not know, break the rules of the part. A list of deleted files that is not
/// a JSON array of text leaves the record with none, and the log says so, so that one list never
/// makes the part again.
///
/// # Errors
///
/// [`Broken`], with the table and the id of the record.
pub fn judge_record(found: &FoundRecord) -> Result<Redaction, Broken> {
    let broken = |problem: String| Broken {
        table: "query_log_redactions",
        problem: format!("the record {}, {problem}", found.id),
    };
    let column = match std::str::from_utf8(&found.column) {
        Ok("name") => Column::Name,
        Ok("client") => Column::Client,
        Ok(other) => return Err(broken(format!("which names the column {other:?}"))),
        Err(_) => return Err(broken(String::from("whose column is not text"))),
    };
    let who = String::from_utf8(found.who.clone())
        .map_err(|_| broken(String::from("whose name of who asked is not text")))?;
    let deleted = found.deleted.as_deref().and_then(|bytes| {
        serde_json::from_slice::<Vec<String>>(bytes)
            .inspect_err(|error| {
                tracing::warn!(target: TARGET, id = found.id, %error, "the names of the deleted files of a record of a redaction do not read");
            })
            .ok()
    });
    Ok(Redaction {
        job: u64::try_from(found.job).unwrap_or(0),
        request: u32::try_from(found.request).unwrap_or(u32::MAX),
        at_ms: found.at,
        column,
        rows: u64::try_from(found.rows).unwrap_or(0),
        who,
        deleted,
    })
}

/// The store row that `read` gives, as [`CheckReads::store`] reads it.
fn store_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<FoundStore> {
    Ok(FoundStore {
        store: row.get(0)?,
        made_at: row.get(1)?,
        lost: row.get(2)?,
    })
}

/// A record that a read gives, as [`CheckReads::records`] reads it.
fn record_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<FoundRecord> {
    Ok(FoundRecord {
        id: row.get(0)?,
        job: row.get(1)?,
        request: row.get(2)?,
        at: row.get(3)?,
        column: row.get(4)?,
        rows: row.get(5)?,
        who: row.get(6)?,
        deleted: row.get(7)?,
    })
}

impl Part {
    /// Open the part in the state file of `state_root`, which the step of the start of the server
    /// made, and reserve the first range of ids of this start above every id that it can know of.
    /// Each write waits in `queue`. The ids are given only after the commit of their reservation.
    ///
    /// It never makes or migrates the part, and changes nothing where it refuses: a missing file, a
    /// part that the step of the start did not make, a publication that waits, a part that does not
    /// read, and ids with no room left. It judges the rows and the room of the ids through an open
    /// to read alone before any open to write, so a refusal neither turns a file in rollback-journal
    /// mode to write-ahead logging nor folds a log into the file at the close of a writer. The next
    /// start of the server makes it, or salvages it. Where `log.remade` says
    /// that the step of the start made the part again from a loss, the part says so in [`Made`].
    ///
    /// # Errors
    ///
    /// The errors of the open, a store row or an end that breaks the rules of the part as damage,
    /// a read or a write that fails, and [`PartError::Exhausted`] where no range fits below 2^53.
    pub fn start(
        state_root: &Path,
        queue: &'static WriteQueue,
        log: Log,
        now_ms: i64,
    ) -> Result<Started, PartError> {
        Self::start_with(state_root, queue, log, now_ms, |_, _| ()).map(|(started, ())| started)
    }

    /// [`Part::start`], with what it says of itself.
    ///
    /// # Errors
    ///
    /// As [`Part::start`].
    #[cfg(test)]
    pub(crate) fn start_noted(
        state_root: &Path,
        queue: &'static WriteQueue,
        log: Log,
        now_ms: i64,
    ) -> Result<(Started, Noted), PartError> {
        Self::start_with(state_root, queue, log, now_ms, |began, made| Noted {
            began,
            made,
        })
    }

    /// [`Part::start`], with `note` taking how the ids began and when the part was made.
    fn start_with<N>(
        state_root: &Path,
        queue: &'static WriteQueue,
        log: Log,
        now_ms: i64,
        note: impl FnOnce(Began, Made) -> N,
    ) -> Result<(Started, N), PartError> {
        let (reader, version) =
            part::open_part_read_only(state_root, part::Part::QueryLog, MIGRATIONS)?;
        // A part at another version refuses at the open to write below, which reads it alone too
        // and takes away an empty `-wal` of its read. This reader closes first, so that the close
        // there is the last.
        let judged =
            (Some(version) == MIGRATIONS.iter().map(|step| step.version).max()).then(|| {
                let file = file_of(&reader);
                let judged = kept_in(&reader, &file)
                    .map_err(PartError::from)
                    .and_then(|kept| {
                        first_id(kept.reserved, log.newest, now_ms)
                            .map(drop)
                            .map_err(PartError::from)
                    });
                (file, judged)
            });
        drop(reader);
        if let Some((file, Err(refusal))) = judged {
            // Beside a file in write-ahead logging, the read can leave an empty `-wal`. Where
            // the log holds no frame, an open to write switches nothing and folds nothing, and
            // its close as the last connection takes that `-wal` away, so the refusal leaves
            // the files as they were. SQLite deletes it only where no other connection holds
            // the file.
            if logs_no_frame(&file) {
                drop(part::open_part_made(
                    state_root,
                    part::Part::QueryLog,
                    MIGRATIONS,
                    Busy::Handled,
                ));
            }
            return Err(refusal);
        }
        let connection =
            part::open_part_made(state_root, part::Part::QueryLog, MIGRATIONS, Busy::Handled)?;
        let path = file_of(&connection);
        let mut part = Self {
            connection,
            root: state_root.to_path_buf(),
            path,
            queue,
        };
        let kept = part.check()?;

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
        let lost = log.remade || (kept.reserved.is_none() && log.holds_a_segment());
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
        Ok((
            Started {
                part,
                store,
                ids: Ids::starting(first, end),
            },
            note(began, made),
        ))
    }

    /// Reserve the next range of ids after `end`, the end that the intake holds now, in one write
    /// that a flush ends. Give its end to [`Ids::extend`].
    ///
    /// # Errors
    ///
    /// [`PartError::Exhausted`] at 2^53, and the write that fails, as one whose deadline passed in
    /// the write queue.
    pub fn reserve(&mut self, end: u64) -> Result<Reserved, PartError> {
        let next = next_end(end)?;
        let reserved: i64 = self.write("reserving ids", |transaction| {
            transaction.query_row(
                "UPDATE query_log_ids SET reserved = max(reserved, ?1) WHERE one = 1
                 RETURNING reserved",
                [as_sql(next)],
                |row| row.get(0),
            )
        })?;
        #[cfg(test)]
        hooks::committed(&self.path, "reserve");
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
    #[cfg(test)]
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
        #[cfg(test)]
        hooks::before_record(&self.path);
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        if record_faults::take(&self.path) {
            return Err(PartError::Store(StoreError::unopenable(
                &self.path,
                &"the record fails, as a test asked",
            )));
        }
        self.write("recording a redaction", |transaction| {
            for redaction in redactions {
                let deleted = redaction
                    .deleted
                    .as_ref()
                    .map(serde_json::to_string)
                    .transpose()
                    .unwrap_or(None);
                transaction.execute(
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
                )?;
            }
            transaction.execute(TRIM, [MAX_REDACTIONS]).map(|_| ())
        })?;
        #[cfg(test)]
        hooks::committed(&self.path, "record");
        #[cfg(test)]
        hooks::after_record(&self.path);
        Ok(())
    }

    /// The records of the redactions, the newest first.
    ///
    /// # Errors
    ///
    /// The read that fails, and a record that breaks a rule of the part.
    #[cfg(test)]
    pub fn redactions(&self) -> Result<Vec<Redaction>, PartError> {
        redactions_of(&self.connection, &self.path, None)
    }

    /// The state file that holds the part.
    #[cfg(test)]
    pub(crate) fn file(&self) -> &Path {
        &self.path
    }

    /// The state root of the state file that holds the part.
    pub(crate) fn state_root(&self) -> &Path {
        &self.root
    }

    /// Read the store row and the row of the ids, and judge them.
    fn check(&self) -> Result<Kept, StoreError> {
        kept_in(&self.connection, &self.path)
    }

    /// The first write of a start: the store row and the first reserved end, in one transaction
    /// that a flush ends. The time and the loss of the make stay where the row stands.
    fn begin(&mut self, store: StoreId, end: u64, made: Made) -> Result<Made, PartError> {
        let path = self.path.clone();
        let begun = self.write_checked(|transaction| {
            transaction
                .execute(
                    "INSERT INTO query_log_store (one, store, made_at, lost) VALUES (1, ?1, ?2, ?3)
                     ON CONFLICT (one) DO UPDATE SET store = excluded.store",
                    params![&store.bytes()[..], made.at_ms, made.lost],
                )
                .map_err(|error| store_failed(&path, "starting the ids", &error))?;
            let changed = transaction
                .execute(
                    "INSERT INTO query_log_ids (one, reserved) VALUES (1, ?1)
                     ON CONFLICT (one) DO UPDATE SET reserved = excluded.reserved
                     WHERE excluded.reserved > query_log_ids.reserved",
                    [as_sql(end)],
                )
                .map_err(|error| store_failed(&path, "starting the ids", &error))?;
            // The end of a start is above the reserved end, so the row always moves.
            if changed != 1 {
                return Err(damaged(&path, "query_log_ids", "an end that did not move"));
            }
            // A part of another build can hold more records than the bound.
            transaction
                .execute(TRIM, [MAX_REDACTIONS])
                .and_then(|_| {
                    transaction.query_row(
                        "SELECT made_at, lost FROM query_log_store WHERE one = 1",
                        [],
                        |row| {
                            Ok(Made {
                                at_ms: row.get(0)?,
                                lost: row.get(1)?,
                            })
                        },
                    )
                })
                .map_err(|error| store_failed(&path, "starting the ids", &error))
        })?;
        #[cfg(test)]
        hooks::committed(&path, "begin");
        Ok(begun)
    }

    /// One write of the part, whose statements fail as `operation`: see [`Part::write_checked`].
    fn write<T>(
        &mut self,
        operation: &'static str,
        body: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<T>,
    ) -> Result<T, PartError> {
        let path = self.path.clone();
        self.write_checked(|transaction| {
            body(transaction).map_err(|error| store_failed(&path, operation, &error))
        })
    }

    /// One write of the part: an ask of the write queue of the process, then `BEGIN IMMEDIATE`
    /// within its deadline, `body`, and the commit, with the thread marked as the holder of the
    /// part for the whole write. A take of the mutex of another part inside it is a fault.
    fn write_checked<T>(
        &mut self,
        body: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError>,
    ) -> Result<T, PartError> {
        let ask = self.queue.ask();
        #[cfg(test)]
        hooks::asked(&self.path);
        let lock = std::ptr::from_ref(&self.connection) as usize;
        let _marked = sqlite_base::write::mark(part::Part::QueryLog, lock, Take::Alone);
        #[cfg(test)]
        hooks::arm(&mut self.connection)
            .map_err(|error| StoreError::unopenable(&self.path, &error))?;
        #[cfg(test)]
        hooks::in_write();
        Ok(ask.write(&mut self.connection, body)?)
    }
}

/// Whether the state file `file` is in write-ahead logging, by its header, with a `-wal` that holds
/// no frame or none at all. An open to write then neither switches the mode of the file nor folds
/// a frame into it. Anything that does not read says no.
fn logs_no_frame(file: &Path) -> bool {
    use std::io::Read as _;
    let mut header = [0_u8; 20];
    let in_wal = std::fs::File::open(file)
        .and_then(|mut opened| opened.read_exact(&mut header))
        .is_ok_and(|()| header[18] == 2 && header[19] == 2);
    let wal = PathBuf::from(format!("{}-wal", file.display()));
    in_wal
        && match std::fs::symlink_metadata(&wal) {
            Ok(found) => found.is_file() && found.len() == 0,
            Err(error) => error.kind() == std::io::ErrorKind::NotFound,
        }
}

/// Read the store row and the row of the ids of the part open on `connection`, in the state file
/// `path`, and judge them.
fn kept_in(connection: &Connection, path: &Path) -> Result<Kept, StoreError> {
    let reads = check_reads("main");
    #[cfg(test)]
    hooks::read().map_err(|error| unreadable(path, "query_log_store", &error))?;
    let store = connection
        .query_row(&reads.store, [], store_row)
        .optional()
        .map_err(|error| unreadable(path, "query_log_store", &error))?;
    let reserved = connection
        .query_row(&reads.ids, [], |row| row.get::<_, i64>(0))
        .optional()
        .map_err(|error| unreadable(path, "query_log_ids", &error))?;
    judge_store(store.as_ref(), reserved)
        .map_err(|broken| damaged(path, broken.table, &broken.problem))
}

/// The error of a read of a row of the part in the state file `path`: a value that does not decode
/// is a damaged row, and every other error is that of the open, damage only where SQLite says so.
/// So a read that fails for the disk, a lock or the memory never reads as damage.
fn unreadable(path: &Path, table: &'static str, error: &rusqlite::Error) -> StoreError {
    match error {
        rusqlite::Error::InvalidColumnType(..)
        | rusqlite::Error::FromSqlConversionFailure(..)
        | rusqlite::Error::IntegralValueOutOfRange(..) => {
            StoreError::unreadable(table, "1", error.to_string())
        }
        _ => StoreError::unopenable(path, error),
    }
}

/// The records of the redactions of the part in the state file of `state_root`, the newest first,
/// by an open of the part to read alone, with the authorizer of the part: each retained record,
/// with those that wait in the `-wal` of the file. With `of`, only the record of that job and
/// request, read by its key. A file whose part the step of the start did not make holds none.
///
/// # Errors
///
/// The open or the read that fails, and a record that breaks a rule of the part.
pub(crate) fn read_redactions(
    state_root: &Path,
    of: Option<(u64, u32)>,
) -> Result<Vec<Redaction>, PartError> {
    let (connection, version) =
        part::open_part_read_only(state_root, part::Part::QueryLog, MIGRATIONS)?;
    if version == 0 {
        return Ok(Vec::new());
    }
    redactions_of(&connection, &file_of(&connection), of)
}

/// The file open on `connection`, as SQLite names it. A part names no state file itself: the open
/// of `sqlite-base` finds it in the state root.
fn file_of(connection: &Connection) -> PathBuf {
    connection.path().map(PathBuf::from).unwrap_or_default()
}

/// The read of every record, the newest first.
const READ_ALL: &str = "SELECT id, job, request, at, CAST(column_name AS BLOB), rows,
    CAST(who AS BLOB), CAST(deleted AS BLOB) FROM query_log_redactions ORDER BY id DESC";

/// The read of the record of one job and request, by the key of the records.
pub(crate) const READ_ONE: &str = "SELECT id, job, request, at, CAST(column_name AS BLOB), rows,
    CAST(who AS BLOB), CAST(deleted AS BLOB) FROM query_log_redactions
    WHERE job = ?1 AND request = ?2 ORDER BY id DESC";

/// The records of the redactions of the part open at `connection`, from the file at `path`, the
/// newest first, or only the record of the job and request `of`, each judged by [`judge_record`].
fn redactions_of(
    connection: &Connection,
    path: &Path,
    of: Option<(u64, u32)>,
) -> Result<Vec<Redaction>, PartError> {
    let failed = |error: rusqlite::Error| store_failed(path, "reading the redactions", &error);
    // The rows that SQLite gives, before any step of this build looks at them.
    #[cfg(test)]
    let decoded = std::cell::Cell::new(0_usize);
    let read = |row: &rusqlite::Row<'_>| -> rusqlite::Result<FoundRecord> {
        #[cfg(test)]
        decoded.set(decoded.get() + 1);
        record_row(row)
    };
    let rows: Vec<FoundRecord> = match of {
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
    rows.iter()
        .map(|found| {
            judge_record(found).map_err(|broken| {
                StoreError::unreadable(broken.table, found.id.to_string(), broken.problem).into()
            })
        })
        .collect()
}

/// The error of a statement of the part: damage where SQLite says that the file is damaged.
fn store_failed(path: &Path, operation: &'static str, error: &rusqlite::Error) -> StoreError {
    match StoreError::unopenable(path, error) {
        damaged @ StoreError::NotADatabase { .. } => damaged,
        _ => StoreError::failed(operation, error),
    }
}

/// The damage of a table of the part, as a damaged file is.
fn damaged(path: &Path, table: &str, problem: &str) -> StoreError {
    StoreError::NotADatabase {
        path: path.to_path_buf(),
        problem: format!("the table {table} of the part query_log holds {problem}"),
    }
}

/// An id or a count as SQLite holds it. Each is below 2^53.
fn as_sql(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}
