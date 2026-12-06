//! Steps 5 to 8 of the open of the state file at a start, which a restore runs too: the versions of
//! the parts, the check of the structure of each part that the salvage makes again at the version
//! that the file holds, the migration, and the check of the rows. Damage of a part that is never
//! made again, the accounts, refuses: [`StateFileError::PartDamaged`].

use std::collections::BTreeMap;
use std::path::Path;

use rusqlite::limits::Limit;
use rusqlite::{Connection, ErrorCode, OptionalExtension as _};
use sqlite_base::part::{self, Part, SCHEMA_PARTS};

use super::{Later, PARTS, StateFileError, rule};
use crate::error::StoreError;
use crate::open::Migration;
use crate::record_times::{Unread, ZoneTimes};

/// The most lines of an answer of `integrity_check` that a problem names.
const MOST_LINES: usize = 8;

/// How far the checks go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reach {
    /// To step 8, for a start, which keeps the rows that it read.
    Rows,
    /// To step 7, for a restore, which deletes the rows after it.
    Migrated,
}

/// What the checks found.
#[derive(Debug)]
pub(super) enum Checked {
    /// Every part reads whole, and these are the rows of `record_times`, none where the checks
    /// stopped at [`Reach::Migrated`].
    Whole { zones: BTreeMap<String, ZoneTimes> },
    /// The part `part` does not read, for the reason of `problem`. The checks stop at the first
    /// damage that they find.
    Damaged { part: Part, problem: String },
}

/// Why an error of an open or a statement is damage of a part, which its rule of a loss takes: the
/// words, or `None` for a cause that says nothing of the part.
pub(crate) struct Damage;

impl Damage {
    /// The words of `error` where it is damage of the part: a file or a page that does not read, a
    /// step of a migration that meets another schema than its version names, or a part past the
    /// build. `None` for every other cause, such as the disk, permissions or a busy file.
    pub(crate) fn of(error: &StoreError) -> Option<String> {
        match error {
            StoreError::NotADatabase { .. }
            | StoreError::MigrationFailed { schema: true, .. }
            | StoreError::PartFromTheFuture { .. } => Some(error.to_string()),
            _ => None,
        }
    }
}

/// Steps 5 to 8 over the state file of `state_root`, which stands, on a connection of an
/// administrator that this closes before it returns, as far as `reach`.
pub(super) fn parts(state_root: &Path, reach: Reach) -> Result<Checked, StateFileError> {
    let path = state_root.join(part::FILE);
    let connection = part::open_administrator(state_root)?;
    // The bound of the copy of a part holds for every check of this connection: a damaged cell that
    // claims a longer value fails at once, in the check of the structure and in the read of the
    // rows, so a check holds at most that much of one value in memory.
    connection
        .set_limit(
            Limit::SQLITE_LIMIT_LENGTH,
            crate::part_copy::MAX_VALUE_BYTES,
        )
        .map_err(|error| StoreError::unopenable(&path, &error))?;
    let checked = checked(&connection, &path, reach);
    connection
        .close()
        .map_err(|(_, error)| StoreError::unopenable(&path, &error))?;
    checked
}

fn checked(connection: &Connection, path: &Path, reach: Reach) -> Result<Checked, StateFileError> {
    kept(connection, path)?;
    // The structure of the parts that the salvage makes again alone: the accounts are never made
    // again, and their size is never damage, so the start reads no page of them to check the times.
    for (part, steps) in PARTS {
        if rule(part).remade()
            && let Err(problem) = structure(connection, path, part, steps)?
        {
            return Ok(Checked::Damaged { part, problem });
        }
    }
    for (part, steps) in PARTS {
        if let Err(error) = part::migrate_part(connection, path, part, steps) {
            return match Damage::of(&error) {
                Some(problem) if rule(part).remade() => Ok(Checked::Damaged { part, problem }),
                Some(problem) => Err(StateFileError::PartDamaged {
                    path: path.to_path_buf(),
                    part,
                    problem,
                }),
                None => Err(error.into()),
            };
        }
    }
    // Step 8 of the accounts: each of their tables stands at the schema of the build.
    if let Some(table) =
        crate::auth::missing_table(connection, "main").map_err(|error| shared(path, &error))?
    {
        return Err(StateFileError::PartDamaged {
            path: path.to_path_buf(),
            part: Part::Auth,
            problem: format!("its table {table} does not stand"),
        });
    }
    if reach == Reach::Migrated {
        return Ok(Checked::Whole {
            zones: BTreeMap::new(),
        });
    }
    match rows(connection, path)? {
        Ok(zones) => Ok(Checked::Whole { zones }),
        Err(problem) => Ok(Checked::Damaged {
            part: Part::RecordTimes,
            problem: format!("the part {}: {problem}", Part::RecordTimes),
        }),
    }
}

/// The refusal of a part that `schema_parts` names and this build does not keep in the file.
fn kept(connection: &Connection, path: &Path) -> Result<(), StateFileError> {
    let failed = |error: rusqlite::Error| shared(path, &error);
    let mut statement = connection
        .prepare(&format!("SELECT part FROM main.{SCHEMA_PARTS}"))
        .map_err(failed)?;
    let named = statement
        .query_map([], |row| row.get::<_, String>(0))
        .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
        .map_err(failed)?;
    drop(statement);
    if let Some(other) = named
        .iter()
        .find(|name| !PARTS.iter().any(|(part, _)| part.name() == name.as_str()))
    {
        return Err(StateFileError::PartOfAnotherBuild {
            path: path.to_path_buf(),
            part: other.clone(),
        });
    }
    Ok(())
}

/// Step 5 and 6 for `part`: its version, and `integrity_check` of each of its tables at that
/// version. `Ok(Err(problem))` where the part does not read.
pub(super) fn structure(
    connection: &Connection,
    path: &Path,
    part: Part,
    steps: &[Migration],
) -> Result<Result<(), String>, StateFileError> {
    // The version as SQLite holds it first: the column takes any integer, and one that no build
    // writes is damage of the part, which its rule of a loss takes.
    let stored: Option<i64> = connection
        .query_row(
            &format!("SELECT version FROM main.{SCHEMA_PARTS} WHERE part = ?1"),
            [part.name()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| shared(path, &error))?;
    if let Some(stored) = stored
        && u32::try_from(stored).is_err()
    {
        return Ok(Err(format!(
            "the part {part} is at schema version {stored}, which no build writes"
        )));
    }
    let version = part::version_of(connection, path, part)?;
    let known = steps.iter().map(|step| step.version).max().unwrap_or(0);
    if version > known {
        return match rule(part).later {
            Later::Damage => Ok(Err(format!(
                "the part {part} is at schema version {version}, and this build knows {known}"
            ))),
            Later::Refuses => Err(StoreError::PartFromTheFuture {
                path: path.to_path_buf(),
                part: part.name(),
                found: version,
                known,
            }
            .into()),
        };
    }
    for table in tables_at(part, steps, version).map_err(|error| StoreError::Failed {
        operation: "making the reference of a part",
        problem: error.to_string(),
    })? {
        let stands: bool = connection
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM main.sqlite_master WHERE type = 'table' AND name = ?1)",
                [&table],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::unopenable(path, &error))?;
        if !stands {
            return Ok(Err(format!(
                "the part {part} is at schema version {version}, and its table {table} does not \
                 stand"
            )));
        }
        match integrity(connection, &table) {
            Ok(answer) if answer == ["ok"] => {}
            Ok(answer) => {
                return Ok(Err(format!(
                    "the part {part}: the check of the table {table} finds: {}",
                    answer.join("; ")
                )));
            }
            Err(error) if damage(&error) => {
                return Ok(Err(format!(
                    "the part {part}: the check of the table {table} fails: {error}"
                )));
            }
            Err(error) => return Err(StoreError::unopenable(path, &error).into()),
        }
    }
    Ok(Ok(()))
}

/// The tables of `part` that its steps make up to `version`, from its reference in memory.
fn tables_at(part: Part, steps: &[Migration], version: u32) -> rusqlite::Result<Vec<String>> {
    let reference = crate::part_copy::schema::reference(steps, version)?;
    let mut statement =
        reference.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY rowid")?;
    let names = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(names.into_iter().filter(|name| part.holds(name)).collect())
}

/// The answer of `integrity_check` of `table` and its indexes, at most [`MOST_LINES`] lines.
fn integrity(connection: &Connection, table: &str) -> rusqlite::Result<Vec<String>> {
    let mut statement = connection.prepare(&format!(
        "PRAGMA main.integrity_check(\"{}\")",
        table.replace('"', "\"\"")
    ))?;
    let mut rows = statement.query([])?;
    let mut answer = Vec::new();
    while let Some(row) = rows.next()? {
        if answer.len() == MOST_LINES {
            answer.push(String::from("and more"));
            break;
        }
        answer.push(row.get::<_, String>(0)?);
    }
    Ok(answer)
}

/// The error of a read of what the parts share, `schema_parts` or the schema: a page that does not
/// read, or a value past the bound, is damage of the file, which a start refuses and a restore
/// salvages. Every other cause is no damage.
fn shared(path: &Path, error: &rusqlite::Error) -> StoreError {
    match damage(error) {
        true => StoreError::NotADatabase {
            path: path.to_path_buf(),
            problem: format!("a page that the parts share does not read: {error}"),
        },
        false => StoreError::unopenable(path, error),
    }
}

/// Whether an error of a check is damage of the part: a page that does not read, or a value past
/// the longest that a read takes.
fn damage(error: &rusqlite::Error) -> bool {
    matches!(
        error.sqlite_error_code(),
        Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase | ErrorCode::TooBig)
    )
}

/// Step 8: every row of the part, each value checked, in one read, with the longest value at the
/// bound of the copy of a part, which [`parts`] set. `Ok(Err(problem))` where the part does not read.
fn rows(
    connection: &Connection,
    path: &Path,
) -> Result<Result<BTreeMap<String, ZoneTimes>, String>, StateFileError> {
    let failed = |error: rusqlite::Error| StoreError::unopenable(path, &error);
    let read = connection
        .execute_batch("BEGIN")
        .map_err(failed)
        .map(|()| crate::record_times::read_rows(connection));
    let ended = connection.execute_batch("COMMIT");
    let read = read?;
    ended.map_err(failed)?;
    match read {
        Ok(zones) => Ok(Ok(zones)),
        Err(Unread::Damaged(problem)) => Ok(Err(problem)),
        Err(Unread::Failed(problem)) => Err(StoreError::Unopenable {
            path: path.to_path_buf(),
            problem,
        }
        .into()),
    }
}
