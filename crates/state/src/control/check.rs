//! The check of the ledger at its open: its schema held to the reference of this build, then the
//! rows that a start reads. Damage refuses the open with [`StoreError::Unreadable`], with the part
//! named, and nothing makes the ledger again.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use rusqlite::{Connection, ErrorCode, OpenFlags};

use super::MIGRATIONS;
use crate::error::StoreError;
use crate::part_copy::Source;
use crate::part_copy::schema::{self, Object};
use sqlite_base::part::{Part, SCHEMA_PARTS};

/// The id of a row of [`StoreError::Unreadable`] from the check: the part, as the words name it.
pub(super) const OF_THE_PART: &str = "of the part control";

/// The statement with which the open of a database makes the table of its versions. The ledger is
/// still a database of its own, so the table stands beside the objects of the part.
const VERSIONS: &str = "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)";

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

/// Check the ledger on `connection`, at the newest version of this build. First its schema: each
/// object of `sqlite_master` held to the reference of the part, by the rule of the copy of a part,
/// so a missing table or column, an extra object, or other text is damage. Then the rows that a
/// start reads, through statements of their own. `SQLITE_CORRUPT` or `SQLITE_NOTADB` in a read, or
/// a value that breaks the rule of its column, is damage.
///
/// # Errors
///
/// [`StoreError::Unreadable`] for damage, with the part named, and [`StoreError::Failed`] for
/// every other error of a read.
pub(super) fn check(connection: &Connection) -> Result<(), StoreError> {
    let found = schema::objects(connection, "main")
        .map_err(|error| damaged("sqlite_master", "reading the schema of the ledger", &error))?;
    let version = MIGRATIONS.iter().map(|m| m.version).max().unwrap_or(0);
    let (wanted, sequence) = schema::split_sequence(wanted(version)?.to_vec());
    hold(&found, &wanted, sequence.as_ref())?;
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

/// Hold the schema of the ledger at `path` to the reference at the version that it holds, before
/// the open of a writer migrates it, so a migration never runs on a schema that this build did not
/// make. Read alone, with no migration, at the path that the open takes, in one read transaction
/// from the version through the objects. Two cases are left to the open, whose check after the
/// migrations holds them: a file that does not stand or that is at the newest version or past it,
/// and a file that a read alone cannot read, such as one with a log that only a writer recovers.
/// Every other failure refuses.
///
/// # Errors
///
/// [`StoreError::Unreadable`] for an object that the reference at the version does not hold, or
/// holds with other text, and for a damaged page. [`StoreError::Unopenable`] where the path does
/// not resolve, and a failure of the read for every other error.
pub(super) fn before_migrations(path: &Path) -> Result<(), StoreError> {
    #[cfg(test)]
    if UNCHECKED_BEFORE.with(std::cell::Cell::get) {
        return Ok(());
    }
    let resolved = crate::open::resolved(path)?;
    match std::fs::symlink_metadata(&resolved) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(StoreError::unopenable(path, &error)),
        Ok(_) => {}
    }
    let connection = Connection::open_with_flags(
        format!("file:{}?mode=ro", super::uri_path(&resolved)),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    );
    let read = connection.and_then(|connection| {
        connection.busy_timeout(super::READ_WAIT)?;
        connection.execute_batch("BEGIN")?;
        let held = older_schema(&connection, &resolved);
        connection.execute_batch("COMMIT")?;
        Ok(held)
    });
    match read {
        Ok(held) => held,
        Err(error) if super::read_alone::needs_a_writer(&error) => Ok(()),
        Err(error) => Err(unread_schema(&error)),
    }
}

/// Inside the read transaction of [`before_migrations`]: the version of the ledger, then its
/// objects held to the reference at that version. A file with no table of the versions holds
/// version 0. A file that reads as new, with no objects or with only an empty table of the
/// versions, as a first open that stopped part way leaves it, passes only where its pages pass
/// [`whole`]: a damaged first page can read as an empty schema, and the open would make the ledger
/// again over the pages that it lost.
fn older_schema(connection: &Connection, path: &Path) -> Result<(), StoreError> {
    let alone = |error: rusqlite::Error| match super::read_alone::needs_a_writer(&error) {
        true => None,
        false => Some(unread_schema(&error)),
    };
    let versioned = connection.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_version'",
        [],
        |row| row.get::<_, i64>(0),
    );
    let versioned = match versioned {
        Ok(count) => count > 0,
        Err(error) => return alone(error).map_or(Ok(()), Err),
    };
    let version = match versioned {
        true => connection.query_row("SELECT MAX(version) FROM schema_version", [], |row| {
            row.get::<_, Option<u32>>(0)
        }),
        false => Ok(None),
    };
    let (version, unversioned) = match version {
        Ok(version) => (version.unwrap_or(0), version.is_none()),
        Err(error) => return alone(error).map_or(Ok(()), Err),
    };
    if version >= MIGRATIONS.iter().map(|m| m.version).max().unwrap_or(0) {
        return Ok(());
    }
    #[cfg(test)]
    if let Some(between) = BETWEEN.with(|between| between.borrow_mut().take()) {
        between();
    }
    let found = match schema::objects(connection, "main") {
        Ok(found) => found,
        Err(error) => return alone(error).map_or(Ok(()), Err),
    };
    let as_new = found.is_empty()
        || (unversioned && found.iter().all(|object| object.name == "schema_version"));
    if as_new {
        return whole(connection, path);
    }
    let (wanted, sequence) = schema::split_sequence(wanted(version)?.to_vec());
    hold(&found, &wanted, sequence.as_ref())
}

/// Hold a file that reads as new, at `path`, to its size and to `PRAGMA quick_check`, in the read
/// transaction of the check. The file holds no page past the count of its snapshot: a check of the
/// file visits only that many pages, so a page 1 of an empty file over the pages of a ledger would
/// pass it. The log can hold pages past the end of the file, which is no damage. Then the check of
/// the file passes only on `ok`. Anything else refuses as damage of the schema of the part.
fn whole(connection: &Connection, path: &Path) -> Result<(), StoreError> {
    let refused = |problem: String| StoreError::Unreadable {
        table: "sqlite_master",
        id: String::from(OF_THE_PART),
        problem,
    };
    let pragma = |name: &str| {
        connection
            .query_row(&format!("PRAGMA {name}"), [], |row| row.get::<_, u64>(0))
            .map_err(|error| unread_schema(&error))
    };
    let (page_size, pages) = (pragma("page_size")?, pragma("page_count")?);
    let length = std::fs::metadata(path)
        .map_err(|error| StoreError::unopenable(path, &error))?
        .len();
    let in_file = length.div_ceil(page_size.max(1));
    if in_file > pages {
        return Err(refused(format!(
            "no schema, over a file of {in_file} pages, past the {pages} that its snapshot counts"
        )));
    }
    let found = connection
        .prepare("PRAGMA quick_check(8)")
        .and_then(|mut statement| {
            statement
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<String>>>()
        })
        .map_err(|error| unread_schema(&error))?;
    match found.as_slice() {
        [only] if only == "ok" => Ok(()),
        _ => Err(refused(format!(
            "no schema, over pages that do not pass a check of the file: {}",
            found.join(", ")
        ))),
    }
}

/// The refusal of the check before the migrations where its read fails for a reason other than a
/// log or a side file that only a writer handles.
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

/// The reference of the ledger at `version`: the steps of this build, and the table of the
/// versions that the open makes.
pub(super) fn reference(version: u32) -> Result<Connection, StoreError> {
    #[cfg(test)]
    MAKES.with(|makes| makes.set(makes.get() + 1));
    let failed =
        |error: rusqlite::Error| StoreError::failed("making the reference of the ledger", &error);
    let reference = schema::reference(MIGRATIONS, version).map_err(failed)?;
    reference.execute_batch(VERSIONS).map_err(failed)?;
    Ok(reference)
}

/// Hold the objects `found` of the ledger to the objects `wanted` of the reference, by the rule of
/// the copy of a part for a database of the part alone. The rule passes every object named
/// `schema_parts`, the table of the parts that the caller holds in a state file. A ledger of its
/// own has no such table, so any object of that name, in any case, is damage.
fn hold(found: &[Object], wanted: &[Object], sequence: Option<&Object>) -> Result<(), StoreError> {
    let unreadable = |problem: String| StoreError::Unreadable {
        table: "sqlite_master",
        id: String::from(OF_THE_PART),
        problem,
    };
    if let Some(object) = found
        .iter()
        .find(|object| object.name.eq_ignore_ascii_case(SCHEMA_PARTS))
    {
        return Err(unreadable(format!("{object} is no object of the part")));
    }
    schema::hold(Part::Control, Source::Alone, found, wanted, sequence).map_err(unreadable)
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

#[cfg(test)]
thread_local! {
    /// Whether the opens on this thread skip the check before the migrations, for a test of a
    /// migration that plants damage in the schema of an older ledger ([`UncheckedBefore`]).
    static UNCHECKED_BEFORE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
thread_local! {
    /// The step that [`before_migrations`] runs once between its read of the version and its read
    /// of the objects, such as a migration by another connection ([`between_for_tests`]).
    static BETWEEN: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    /// How many references [`reference`] made on this thread.
    static MAKES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many references [`reference`] made on this thread.
#[cfg(test)]
pub(super) fn makes_for_tests() -> usize {
    MAKES.with(std::cell::Cell::get)
}

/// Run `step` once in the next check before the migrations on this thread, between its read of the
/// version and its read of the objects.
#[cfg(test)]
pub(super) fn between_for_tests(step: impl FnOnce() + 'static) {
    BETWEEN.with(|between| *between.borrow_mut() = Some(Box::new(step)));
}

/// While it stands, the opens of the ledger on this thread skip the check before the migrations,
/// so a test of a migration meets the damage that its fixture plants, as an older build that ran
/// no such check left it. The check after the migrations still runs.
#[cfg(test)]
pub(super) struct UncheckedBefore;

#[cfg(test)]
impl UncheckedBefore {
    pub(super) fn new() -> Self {
        UNCHECKED_BEFORE.with(|unchecked| unchecked.set(true));
        Self
    }
}

#[cfg(test)]
impl Drop for UncheckedBefore {
    fn drop(&mut self) {
        UNCHECKED_BEFORE.with(|unchecked| unchecked.set(false));
    }
}
