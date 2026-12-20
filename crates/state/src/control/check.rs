//! The check of the ledger, the part `control` of the state file, at its open and at a start: its
//! schema held to the reference of this build, then the rows that a start reads. Damage refuses
//! with [`StoreError::Unreadable`], with the part named, and nothing makes the ledger again.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use rusqlite::{Connection, ErrorCode};

use super::MIGRATIONS;
use crate::error::StoreError;
use crate::part_copy::Source;
use crate::part_copy::schema::{self, Object};
use sqlite_base::part::Part;

/// The id of a row of [`StoreError::Unreadable`] from the check: the part, as the words name it.
pub(super) const OF_THE_PART: &str = "of the part control";

/// The reads of the rows that a start reads, each with its table: the unfinished commands, the
/// highest place of each journal, the mark of the witness and the era of the record changes. Each
/// counts the rows whose values break the rules of their columns, so it reads every row that the
/// start reads.
const ROWS: [(&str, &str); 4] = [
    (
        "commands",
        "SELECT count(*) FROM commands WHERE state NOT IN ('activated', 'failed')
           AND (typeof(id) != 'text' OR typeof(state) != 'text' OR typeof(origin) != 'text'
                OR typeof(summary) != 'text' OR typeof(received_at) != 'integer'
                OR (revision IS NOT NULL AND typeof(revision) != 'integer')
                OR (generation IS NOT NULL AND typeof(generation) != 'blob')
                OR (actor IS NOT NULL AND typeof(actor) != 'text')
                OR (problem IS NOT NULL AND typeof(problem) != 'text')
                OR (finished_at IS NOT NULL AND typeof(finished_at) != 'integer'))",
    ),
    (
        "journal_highest",
        "SELECT count(*) FROM journal_highest
         WHERE typeof(journal) != 'blob' OR octet_length(journal) != 16
            OR typeof(sequence) != 'integer' OR sequence < 0",
    ),
    (
        "witness_since",
        "SELECT count(*) FROM witness_since
         WHERE one IS NOT 1 OR typeof(at) != 'integer'",
    ),
    (
        "record_change_era",
        "SELECT count(*) + (SELECT count(*) = 0 FROM record_change_era WHERE id = 1)
         FROM record_change_era
         WHERE id IS NOT 1 OR typeof(era) != 'integer' OR era < 1",
    ),
];

/// Check the ledger on `connection`, a connection of the part or of an administrator to the state
/// file, at the newest version of this build. First its schema ([`held_at`]). Then the rows that a
/// start reads, through statements of their own. `SQLITE_CORRUPT` or `SQLITE_NOTADB` in a read, or
/// a value that breaks the rule of its column, is damage.
///
/// # Errors
///
/// [`StoreError::Unreadable`] for damage, with the part named, and [`StoreError::Failed`] for
/// every other error of a read.
pub(crate) fn check(connection: &Connection) -> Result<(), StoreError> {
    held_at(
        connection,
        MIGRATIONS.iter().map(|m| m.version).max().unwrap_or(0),
    )?;
    for (table, sql) in ROWS {
        let broken: i64 = connection
            .query_row(sql, [], |row| row.get(0))
            .map_err(|error| damaged(table, "reading the rows of the ledger", &error))?;
        if broken != 0 {
            return Err(StoreError::Unreadable {
                table,
                id: String::from(OF_THE_PART),
                problem: format!(
                    "{broken} rows that a start reads with values that break the rules of their \
                     columns"
                ),
            });
        }
    }
    Ok(())
}

/// Hold the schema of the ledger in the state file on `connection` to the reference at `version`:
/// each object of `sqlite_master` held by the rule of the copy of a part from a whole state file,
/// so a missing table or column, an extra object of the part, an object of another part that names
/// a table of the ledger, or other text is damage. A start runs it before the migration of the
/// part too, so a migration never runs on a schema that this build did not make.
///
/// # Errors
///
/// [`StoreError::Unreadable`] for an object that the reference does not hold, or holds with other
/// text, and for a damaged page. A failure of the read for every other error.
pub(crate) fn held_at(connection: &Connection, version: u32) -> Result<(), StoreError> {
    let found = schema::objects(connection, "main").map_err(|error| unread_schema(&error))?;
    let (wanted, sequence) = schema::split_sequence(wanted(version)?.to_vec());
    hold(&found, &wanted, sequence.as_ref())
}

/// The refusal of a read of the schema of the ledger.
fn unread_schema(error: &rusqlite::Error) -> StoreError {
    damaged("sqlite_master", "reading the schema of the ledger", error)
}

/// The objects of the reference of the ledger at `version`, made once in a process for each
/// version. The steps are code of the build, so the reference at a version does not change, and
/// each make runs every step on a database in memory, which took most of the time of an open.
pub(super) fn wanted(version: u32) -> Result<Arc<[Object]>, StoreError> {
    static MADE: Mutex<BTreeMap<u32, Arc<[Object]>>> = Mutex::new(BTreeMap::new());
    let made = |version| {
        MADE.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&version)
            .map(Arc::clone)
    };
    if let Some(objects) = made(version) {
        return Ok(objects);
    }
    let objects: Arc<[Object]> = schema::objects(&reference(version)?, "main")
        .map_err(|error| StoreError::failed("reading the reference of the ledger", &error))?
        .into();
    Ok(Arc::clone(
        MADE.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(version)
            .or_insert(objects),
    ))
}

/// The reference of the ledger at `version`: the steps of this build.
pub(super) fn reference(version: u32) -> Result<Connection, StoreError> {
    hooks::made_a_reference();
    schema::reference(MIGRATIONS, version)
        .map_err(|error| StoreError::failed("making the reference of the ledger", &error))
}

/// Hold the objects `found` of the state file to the objects `wanted` of the reference of the
/// ledger, by the rule of the copy of a part from a whole state file.
fn hold(found: &[Object], wanted: &[Object], sequence: Option<&Object>) -> Result<(), StoreError> {
    schema::hold(Part::Control, Source::Whole, found, wanted, sequence).map_err(|problem| {
        StoreError::Unreadable {
            table: "sqlite_master",
            id: String::from(OF_THE_PART),
            problem,
        }
    })
}

/// The read `read` of `row` of an unfinished command, where a value that does not decode to its
/// Rust type, such as text that is no UTF-8, is damage of the row, with its command named, rather
/// than a failure of SQLite. Every other read comes as it is.
pub(super) fn decoded(
    row: &rusqlite::Row<'_>,
    read: rusqlite::Result<super::RowResult>,
) -> rusqlite::Result<super::RowResult> {
    match read {
        Err(error) if undecoded(&error) => Ok(Err(StoreError::unreadable(
            "commands",
            id_of(row),
            format!("a value that this build does not read: {error}"),
        ))),
        read => read,
    }
}

/// Whether `error` of a read of a row is a value that does not decode to its Rust type.
fn undecoded(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::FromSqlConversionFailure(..)
            | rusqlite::Error::InvalidColumnType(..)
            | rusqlite::Error::IntegralValueOutOfRange(..)
            | rusqlite::Error::Utf8Error(..)
    )
}

/// The `id` of a row of `commands` as the words name it, whatever its bytes.
fn id_of(row: &rusqlite::Row<'_>) -> String {
    match row.get_ref(0) {
        Ok(rusqlite::types::ValueRef::Text(bytes)) => String::from_utf8_lossy(bytes).into_owned(),
        _ => String::from("with an id that is no text"),
    }
}

/// The error of a read of `table` in the check: damage where SQLite finds the file damaged, a
/// failure of `operation` for every other error.
fn damaged(table: &'static str, operation: &'static str, error: &rusqlite::Error) -> StoreError {
    let damage = error
        .sqlite_error_code()
        .is_some_and(|code| matches!(code, ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase));
    match damage {
        true => StoreError::Unreadable {
            table,
            id: String::from(OF_THE_PART),
            problem: format!("a damaged page: {error}"),
        },
        false => StoreError::failed(operation, error),
    }
}

/// Outside the tests of this crate, nothing counts the references.
#[cfg(not(test))]
mod hooks {
    #[inline(always)]
    pub(super) fn made_a_reference() {}
}

#[cfg(test)]
pub(super) use hooks::makes_for_tests;

/// The count of the references that [`reference`] made on this thread, for the tests that hold
/// the ledger to make one reference for each version.
#[cfg(test)]
mod hooks {
    thread_local! {
        /// How many references [`super::reference`] made on this thread.
        static MAKES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    pub(super) fn made_a_reference() {
        MAKES.with(|makes| makes.set(makes.get() + 1));
    }

    /// How many references [`super::reference`] made on this thread.
    pub(in crate::control) fn makes_for_tests() -> usize {
        MAKES.with(std::cell::Cell::get)
    }
}
