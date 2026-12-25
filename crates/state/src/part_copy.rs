//! The copy of a part of the state file from one database into another, for the backup, the
//! restore and the salvage.
//!
//! The source is not trusted: an archive comes from outside, and a damaged file can hold any bytes.
//! So the copy never runs text of the source. It reads the schema of the source as rows and holds
//! it to the reference of the part: a database in memory that the steps of the part in this build
//! make, up to the version that the source names. It makes every object of the new part from the
//! text of the reference, and reads the rows of the source only after its objects match the
//! reference, inside one read of the source. So every expression that SQLite evaluates in that
//! read, of a generated column, a partial index or a view, is text of the reference.

use rusqlite::limits::Limit;
use rusqlite::{Connection, ErrorCode, OptionalExtension as _};
use sqlite_base::open::Migration;
use sqlite_base::part::{Part, SCHEMA_PARTS};

mod attach;
/// The copy on a source that a fuzz target writes. Its file is named as a file of tests, because
/// it opens stores to make a source, and only a test or a fuzz build has it.
#[cfg(any(test, fuzzing))]
#[path = "part_copy/fuzzing_tests.rs"]
pub mod fuzzing;
#[cfg(test)]
mod hooks;
mod scan;
pub(crate) mod schema;
#[cfg(test)]
mod tests;

pub use attach::attach;

use schema::Object;

/// The longest value, and the longest row, that the copy reads or writes. Far above the largest
/// valid row of any part, a row of the ledger with a generation of 1 MiB, its changes of 64 KiB and
/// its texts, so no healthy row meets it. A damaged cell that claims a longer value fails at once,
/// so the read of a damaged part holds at most this much of one value in memory.
pub const MAX_VALUE_BYTES: i32 = 16 << 20;

/// What the source of a copy is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// A database of the part alone, as an archive carries it: every object of the source is an
    /// object of the part, `schema_parts` or `sqlite_sequence`.
    Alone,
    /// A whole state file, with the other parts beside this one. An object of another part is held
    /// to its reference by the copy of that part, and only a trigger or a view of another part that
    /// names a table of this part refuses this one.
    Whole,
}

/// One copy of a part: what is copied, from where, to where.
#[derive(Clone, Copy)]
pub struct PartCopy<'a> {
    /// The part.
    pub part: Part,
    /// The steps of the part in this build, which make its reference.
    pub steps: &'a [Migration],
    /// The name of the schema of the source on the connection: `main` or an attached name.
    pub from: &'a str,
    /// The name of the schema of the new file on the connection, made by
    /// `sqlite_base::part::make`, which holds no object of the part yet.
    pub into: &'a str,
    /// Whether the source is a database of the part alone or a whole state file.
    pub source: Source,
}

/// What a copy did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Copied {
    /// The version of the part in the source, and now in the new file. 0 where the source holds no
    /// row of the part: the copy then makes nothing, and the next open of the part migrates it.
    pub version: u32,
    /// The rows that the copy wrote into the tables of the part.
    pub rows: u64,
}

/// How a check of the part, which the caller of a copy runs on the copied rows, failed.
#[derive(Debug)]
pub enum CheckError {
    /// A row breaks a rule of the part: the part does not read.
    Damage { problem: String },
    /// A statement of the check failed. Its code says whether that is damage, as for every
    /// statement of the copy, or a cause such as the disk.
    Sqlite(rusqlite::Error),
}

/// How a copy of a part failed.
#[derive(Debug)]
pub enum CopyError {
    /// The part does not read: a statement answered that the source is damaged or holds a value
    /// past [`MAX_VALUE_BYTES`], a row breaks a rule of the part, or the schema of the source is
    /// not the schema of the part. The caller applies the rule of a loss of the part.
    Unread { part: Part, problem: String },
    /// The source holds the part at a version that this build does not know.
    FromTheFuture { part: Part, found: u32, known: u32 },
    /// The copy could not run, for a cause that is no damage of the source, such as the disk or a
    /// file that is busy. Nothing is known of the part, so no rule of a loss applies.
    Failed { part: Part, problem: String },
}

impl std::fmt::Display for CopyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unread { part, problem } => {
                write!(formatter, "the part {part} does not read: {problem}")
            }
            Self::FromTheFuture { part, found, known } => write!(
                formatter,
                "the part {part} is at schema version {found} and this build knows {known}. An \
                 older build must not read a newer part"
            ),
            Self::Failed { part, problem } => {
                write!(formatter, "the copy of the part {part} failed: {problem}")
            }
        }
    }
}

impl std::error::Error for CopyError {}

/// Copy `plan.part` from the schema `plan.from` into the schema `plan.into` of `connection`, and
/// run `checks` on the copied rows before the copy commits. `checks` reads them through the
/// connection of the caller, in the schema `plan.into`, inside the transaction of the copy: the copy
/// hands out no connection.
///
/// The connection reaches both as an administrator, with no authorizer. Outside a transaction, the
/// copy is one transaction of its own. Inside a transaction of the caller, as a backup holds one
/// read of the file for several parts, it is a savepoint of it, and the caller turned
/// `foreign_keys` off before its `BEGIN`, because the pragma does nothing inside a transaction. In
/// order, the copy:
///
/// 1. Reads the version of the part in `schema_parts` of the source, whose object must be the one
///    that `make` wrote, and builds the reference of the part at that version.
/// 2. Holds each object of the part in the schema of the source to the reference: the same kinds,
///    names, tables and text, and nothing more.
/// 3. Makes each table in the new file from the text of the reference, one statement each.
/// 4. Copies the rows of each table over the columns of the reference, with the rowid of a table
///    that has one, and the rows of `sqlite_sequence` that name a table of the part.
/// 5. Makes the indexes, the views and the triggers of the reference after the rows, so no trigger
///    fires for a copied row.
/// 6. Checks the foreign keys of the tables of the part, writes the row of the part in
///    `schema_parts`, and runs `checks`.
///
/// While it runs, the connection holds `trusted_schema` off and the longest value at
/// [`MAX_VALUE_BYTES`], and it sets both back after, with `foreign_keys`.
///
/// # Errors
///
/// [`CopyError::Unread`] where the part does not read, [`CopyError::FromTheFuture`], and
/// [`CopyError::Failed`] for every other cause. On an error, nothing of the part stays in the new
/// file.
pub fn copy(
    connection: &Connection,
    plan: &PartCopy<'_>,
    checks: impl FnOnce() -> Result<(), CheckError>,
) -> Result<Copied, CopyError> {
    let part = plan.part;
    let failed = |problem: String| CopyError::Failed { part, problem };
    for name in [plan.from, plan.into] {
        if !schema::plain(name) || name.eq_ignore_ascii_case("temp") {
            return Err(failed(format!(
                "{name:?} is not the name of an attached database"
            )));
        }
    }
    if plan.from.eq_ignore_ascii_case(plan.into) {
        return Err(failed(String::from(
            "the source and the new file are one database",
        )));
    }
    let outside = connection.is_autocommit();
    if !outside {
        let keys: i64 = connection
            .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
            .map_err(|error| failed(error.to_string()))?;
        if keys != 0 {
            return Err(failed(String::from(
                "the transaction of the caller runs with foreign keys on",
            )));
        }
    }
    let saved = Saved::set(connection, outside).map_err(|error| failed(error.to_string()))?;
    let copied = within(connection, plan, checks);
    let restored = saved.restore(connection);
    let copied = copied?;
    restored.map_err(|error| failed(format!("setting the connection back: {error}")))?;
    Ok(copied)
}

/// The copy inside one savepoint, which a failure rolls back.
fn within(
    connection: &Connection,
    plan: &PartCopy<'_>,
    checks: impl FnOnce() -> Result<(), CheckError>,
) -> Result<Copied, CopyError> {
    let part = plan.part;
    connection
        .execute_batch("SAVEPOINT part_copy")
        .map_err(|error| CopyError::Failed {
            part,
            problem: error.to_string(),
        })?;
    let copied = steps(connection, plan, checks).and_then(|copied| {
        connection
            .execute_batch("RELEASE part_copy")
            .map(|()| copied)
            .map_err(|error| sqlite(part, "committing the copy", &error))
    });
    if copied.is_err() {
        let _ = connection.execute_batch("ROLLBACK TO part_copy; RELEASE part_copy");
    }
    copied
}

fn steps(
    connection: &Connection,
    plan: &PartCopy<'_>,
    checks: impl FnOnce() -> Result<(), CheckError>,
) -> Result<Copied, CopyError> {
    let PartCopy {
        part, from, into, ..
    } = *plan;
    let failed = |problem: String| CopyError::Failed { part, problem };
    let unread = |problem: String| CopyError::Unread { part, problem };

    // The new file: made by `make`, with no object and no version of the part yet.
    let made = schema::objects(connection, into)
        .map_err(|error| sqlite(part, "reading the schema of the new file", &error))?;
    let Some(versions) = made.iter().find(|object| object.is(SCHEMA_PARTS)) else {
        return Err(failed(format!(
            "the new file holds no table {SCHEMA_PARTS}"
        )));
    };
    if let Some(object) = made.iter().find(|object| object.of(part)) {
        return Err(failed(format!("the new file holds {object} already")));
    }
    let versioned: Option<i64> = connection
        .query_row(
            &format!(
                "SELECT version FROM {}.{SCHEMA_PARTS} WHERE part = ?1",
                schema::quoted(into)
            ),
            [part.name()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| sqlite(part, "reading the versions of the new file", &error))?;
    if let Some(versioned) = versioned {
        return Err(failed(format!(
            "the new file holds the part at version {versioned} already"
        )));
    }

    // The first read of the source starts the read of the savepoint, so the schema and the rows
    // that the copy reads are one point of the source.
    let found = schema::objects(connection, from)
        .map_err(|error| sqlite(part, "reading the schema of the source", &error))?;
    match found.iter().find(|object| object.is(SCHEMA_PARTS)) {
        Some(object) if object == versions => {}
        Some(object) => return Err(unread(format!("{object} is not the table of the versions"))),
        None => return Err(unread(format!("the source holds no table {SCHEMA_PARTS}"))),
    }
    let version = version(connection, plan)?;

    let reference = schema::reference(plan.steps, version).map_err(|error| {
        failed(format!(
            "making the reference at version {version}: {error}"
        ))
    })?;
    let wanted = schema::objects(&reference, "main")
        .map_err(|error| failed(format!("reading the reference: {error}")))?;
    let (wanted, sequence) = schema::split_sequence(wanted);
    schema::hold(part, plan.source, &found, &wanted, sequence.as_ref()).map_err(unread)?;
    hooks::held();

    for table in wanted.iter().filter(|object| object.kind == "table") {
        make(connection, part, into, table)?;
    }
    let mut rows = 0;
    for table in wanted.iter().filter(|object| object.kind == "table") {
        rows += copy_rows(connection, &reference, plan, &table.name)?;
    }
    if sequence.is_some() {
        copy_sequence(connection, plan, &wanted)?;
    }
    for kind in ["index", "view", "trigger"] {
        for object in wanted
            .iter()
            .filter(|object| object.kind == kind && object.sql.is_some())
        {
            make(connection, part, into, object)?;
        }
    }
    let made = schema::objects(connection, into)
        .map_err(|error| sqlite(part, "reading the schema of the new file", &error))?;
    let made: Vec<Object> = made.into_iter().filter(|object| object.of(part)).collect();
    if !schema::same(&made, &wanted) {
        return Err(failed(String::from(
            "the objects that the copy made are not the objects of the reference",
        )));
    }

    for table in wanted.iter().filter(|object| object.kind == "table") {
        let broken: Option<String> = connection
            .query_row(
                &format!(
                    "PRAGMA {}.foreign_key_check({})",
                    schema::quoted(into),
                    schema::quoted(&table.name)
                ),
                [],
                |row| row.get(2),
            )
            .optional()
            .map_err(|error| sqlite(part, "checking the keys", &error))?;
        if let Some(parent) = broken {
            return Err(unread(format!(
                "a row of {} names a row of {parent} that is not there",
                table.name
            )));
        }
    }
    if version > 0 {
        connection
            .execute(
                &format!(
                    "INSERT INTO {}.{SCHEMA_PARTS} (part, version) VALUES (?1, ?2)",
                    schema::quoted(into)
                ),
                rusqlite::params![part.name(), version],
            )
            .map_err(|error| sqlite(part, "writing the version of the part", &error))?;
    }
    checks().map_err(|error| match error {
        CheckError::Damage { problem } => unread(problem),
        CheckError::Sqlite(error) => sqlite(part, "checking the part", &error),
    })?;
    Ok(Copied { version, rows })
}

/// The version of the part in `schema_parts` of the source: 0 where it holds no row of the part.
fn version(connection: &Connection, plan: &PartCopy<'_>) -> Result<u32, CopyError> {
    let part = plan.part;
    let found: Option<i64> = connection
        .query_row(
            &format!(
                "SELECT version FROM {}.{SCHEMA_PARTS} WHERE part = ?1",
                schema::quoted(plan.from)
            ),
            [part.name()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| sqlite(part, "reading the version of the part", &error))?;
    let known = plan
        .steps
        .iter()
        .map(|step| step.version)
        .max()
        .unwrap_or(0);
    let Some(found) = found else {
        return Ok(0);
    };
    let found = u32::try_from(found).map_err(|_| CopyError::Unread {
        part,
        problem: format!("its version is {found}"),
    })?;
    if found > known {
        return Err(CopyError::FromTheFuture { part, found, known });
    }
    if !plan.steps.iter().any(|step| step.version == found) {
        return Err(CopyError::Unread {
            part,
            problem: format!("its version is {found}, which no step of this build makes"),
        });
    }
    Ok(found)
}

/// Make `object` of the reference in the schema `into`, from the text of the reference alone.
fn make(connection: &Connection, part: Part, into: &str, object: &Object) -> Result<(), CopyError> {
    let failed = |problem: String| CopyError::Failed { part, problem };
    let Some(placed) = object
        .sql
        .as_deref()
        .and_then(|sql| schema::placed(sql, into))
    else {
        return Err(failed(format!("the text of {object} cannot be placed")));
    };
    // `prepare` refuses a text of more than one statement, so the text makes one object.
    connection
        .prepare(&placed)
        .and_then(|mut statement| statement.raw_execute())
        .map(drop)
        .map_err(|error| sqlite(part, &format!("making {object}"), &error))
}

/// Copy the rows of `table` from the source into the new file, over the columns of the reference,
/// with the rowid where the table has one, and give how many.
fn copy_rows(
    connection: &Connection,
    reference: &Connection,
    plan: &PartCopy<'_>,
    table: &str,
) -> Result<u64, CopyError> {
    let part = plan.part;
    let columns = schema::columns(reference, table).map_err(|error| CopyError::Failed {
        part,
        problem: format!("reading the columns of {table}: {error}"),
    })?;
    let list = columns
        .iter()
        .map(|column| schema::quoted(column))
        .collect::<Vec<_>>()
        .join(", ");
    let quoted = schema::quoted(table);
    let statement = format!(
        "INSERT INTO {into}.{quoted} ({list}) SELECT {list} FROM {from}.{quoted}",
        into = schema::quoted(plan.into),
        from = schema::quoted(plan.from),
    );
    let rows = crate::short_read::hooks::reading_rows(connection, part, plan.from)
        .and_then(|()| connection.execute(&statement, []))
        .map_err(|error| sqlite(part, &format!("copying the rows of {table}"), &error))?;
    Ok(u64::try_from(rows).unwrap_or(u64::MAX))
}

/// Copy the rows of `sqlite_sequence` of the source that name a table of the part: the largest key
/// that each table with `AUTOINCREMENT` gave. The new file keeps the larger of that and the key
/// that its copied rows left, so no key is given again.
fn copy_sequence(
    connection: &Connection,
    plan: &PartCopy<'_>,
    wanted: &[Object],
) -> Result<(), CopyError> {
    let part = plan.part;
    let (from, into) = (schema::quoted(plan.from), schema::quoted(plan.into));
    for table in wanted.iter().filter(|object| object.kind == "table") {
        let found: Vec<(String, Option<i64>)> = connection
            .prepare(&format!(
                "SELECT typeof(seq), CASE typeof(seq) WHEN 'integer' THEN seq END
                   FROM {from}.sqlite_sequence WHERE name = ?1"
            ))
            .and_then(|mut statement| {
                statement
                    .query_map([&table.name], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect()
            })
            .map_err(|error| sqlite(part, "reading sqlite_sequence", &error))?;
        let mut largest = None;
        for (kind, seq) in found {
            let Some(seq) = seq else {
                return Err(CopyError::Unread {
                    part,
                    problem: format!(
                        "the key of {} in sqlite_sequence is of the type {kind}",
                        table.name
                    ),
                });
            };
            largest = largest.max(Some(seq));
        }
        let Some(largest) = largest else {
            continue;
        };
        let updated = connection
            .execute(
                &format!("UPDATE {into}.sqlite_sequence SET seq = max(seq, ?2) WHERE name = ?1"),
                rusqlite::params![table.name, largest],
            )
            .and_then(|updated| match updated {
                0 => connection.execute(
                    &format!("INSERT INTO {into}.sqlite_sequence (name, seq) VALUES (?1, ?2)"),
                    rusqlite::params![table.name, largest],
                ),
                updated => Ok(updated),
            });
        updated.map_err(|error| sqlite(part, "writing sqlite_sequence", &error))?;
    }
    Ok(())
}

/// The error of a statement of the copy, by its code: a damaged file, a value past the limit, a row
/// that breaks a rule, or a value of the wrong type is a part that does not read. So is a file that
/// ends inside a page, as [`crate::short_read`] says. Every other code, such as a full disk, a read
/// that fails, a busy or a read-only file, is a failure that says nothing of the part, so no rule of
/// a loss throws a healthy part away.
fn sqlite(part: Part, doing: &str, error: &rusqlite::Error) -> CopyError {
    let damage = match error {
        rusqlite::Error::SqliteFailure(failure, _) => {
            matches!(
                failure.code,
                ErrorCode::DatabaseCorrupt
                    | ErrorCode::NotADatabase
                    | ErrorCode::TooBig
                    | ErrorCode::ConstraintViolation
                    | ErrorCode::TypeMismatch
            ) || crate::short_read::is_cut(error)
        }
        rusqlite::Error::FromSqlConversionFailure(..)
        | rusqlite::Error::Utf8Error(..)
        | rusqlite::Error::IntegralValueOutOfRange(..)
        | rusqlite::Error::InvalidColumnType(..) => true,
        _ => false,
    };
    let problem = format!("{doing}: {}", crate::short_read::words(error));
    match damage {
        true => CopyError::Unread { part, problem },
        false => CopyError::Failed { part, problem },
    }
}

/// The settings of the connection that the copy changes, as they were before it.
struct Saved {
    /// `foreign_keys`, where the copy runs outside a transaction and so turns it off itself.
    keys: Option<i64>,
    trusted: i64,
    length: i32,
}

impl Saved {
    fn set(connection: &Connection, outside: bool) -> rusqlite::Result<Self> {
        let read =
            |pragma: &str| connection.query_row(&format!("PRAGMA {pragma}"), [], |row| row.get(0));
        let keys = match outside {
            true => Some(read("foreign_keys")?),
            false => None,
        };
        let saved = Self {
            keys,
            trusted: read("trusted_schema")?,
            length: connection.limit(Limit::SQLITE_LIMIT_LENGTH)?,
        };
        if saved.keys.is_some() {
            connection.pragma_update(None, "foreign_keys", "OFF")?;
        }
        connection.pragma_update(None, "trusted_schema", "OFF")?;
        connection.set_limit(Limit::SQLITE_LIMIT_LENGTH, MAX_VALUE_BYTES)?;
        Ok(saved)
    }

    fn restore(self, connection: &Connection) -> rusqlite::Result<()> {
        let length = connection
            .set_limit(Limit::SQLITE_LIMIT_LENGTH, self.length)
            .map(drop);
        let trusted = connection.pragma_update(None, "trusted_schema", self.trusted);
        let keys = match self.keys {
            Some(keys) => connection.pragma_update(None, "foreign_keys", keys),
            None => Ok(()),
        };
        length.and(trusted).and(keys)
    }
}

/// Outside the tests of this crate, nothing runs after the hold of the schema of the source.
#[cfg(not(test))]
mod hooks {
    #[inline(always)]
    pub(super) fn held() {}
}
