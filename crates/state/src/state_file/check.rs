//! Steps 5 to 8 of the open of the state file at a start, which a restore runs too: the versions of
//! the parts, the check of the structure of each part that the salvage makes again at the version
//! that the file holds, the migration, and the check of the rows. Damage of a part that is never
//! made again, the accounts and the ledger, refuses: [`StateFileError::PartDamaged`]. So does a
//! file with no ledger, which a start never makes in a file that stands.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use rusqlite::limits::Limit;
use rusqlite::{Connection, ErrorCode, OptionalExtension as _};
use sqlite_base::part::{self, Part, SCHEMA_PARTS};

use super::{Later, PARTS, StateFileError, rule, serials};
use crate::error::StoreError;
use crate::open::Migration;
use crate::record_times::{Unread, ZoneTimes};
use crate::witness::{WitnessFile, WitnessRows};

/// The most lines of an answer of `integrity_check` that a problem names.
const MOST_LINES: usize = 8;

/// How far the checks go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reach {
    /// To step 8, for a start, which keeps the rows that it read.
    Rows,
    /// To step 7, for a restore, which deletes the rows after it. It judges no part `control`:
    /// the build of a restore takes the ledger of the archive, or the copy of the ledger here.
    Migrated,
}

/// What the checks found.
#[derive(Debug)]
pub(super) enum Checked {
    /// Every part reads whole. `zones` are the rows of `record_times`, none where the checks stopped
    /// at [`Reach::Migrated`]. `witness` holds the store row and the rows of the serial witness,
    /// `None` where the file holds no part and [`NoWitness::Leave`] left it so. `made` says whether
    /// the migration made the part in place, from no part. `control` is the version of the ledger
    /// before the migration, 0 at [`Reach::Migrated`].
    Whole {
        zones: BTreeMap<String, ZoneTimes>,
        witness: Option<(WitnessFile, WitnessRows)>,
        made: bool,
        control: u32,
        /// Whether the migration made the part `query_log` in place, from no part.
        log_made: bool,
    },
    /// The part `part` does not read, for the reason of `problem`. The checks stop at the first
    /// damage that they find.
    Damaged { part: Part, problem: String },
    /// The file holds no part `serials`, and [`NoWitness::Lost`] said that a witness existed: the
    /// mark `witness_since` stands, or a restore decided a loss. The checks made nothing.
    WitnessLost,
}

/// What the checks do where the file holds no part `serials`, asked only then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NoWitness {
    /// Make it in place by its steps, with a new lineage and no mark: no witness existed.
    Make,
    /// A witness existed, so the checks stop with [`Checked::WitnessLost`] and make nothing: the
    /// part comes back in a new file whose first commit holds the mark of a lost history.
    Lost,
    /// Leave the file with no part: a restore that has no witness to keep and none lost.
    Leave,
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
/// administrator that this closes before it returns, as far as `reach`. `no_witness` says what to
/// do where the file holds no part `serials`, and runs only then, with whether the mark
/// `witness_since` stands in the ledger of the file. At [`Reach::Migrated`] it gets `false`, and
/// the ledger of the file is not read.
///
/// The versions of the parts are read first through an open to read alone, before any writer opens
/// the file: a part that a later build wrote and this build refuses then keeps every page, and a
/// writer never recovers a journal or folds a log of it. Where the open to read alone needs a
/// writer, as for a crash image, the writer of the checks recovers it, which decides nothing, and
/// the check of the structure refuses the part after it.
pub(super) fn parts(
    state_root: &Path,
    reach: Reach,
    no_witness: &mut dyn FnMut(bool) -> Result<NoWitness, StoreError>,
) -> Result<Checked, StateFileError> {
    let path = state_root.join(part::FILE);
    later_refused(state_root)?;
    super::hooks::count_a_writer_open();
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
    let checked = checked(&connection, &path, reach, no_witness);
    connection
        .close()
        .map_err(|(_, error)| StoreError::unopenable(&path, &error))?;
    checked
}

/// The refusal of a part past the build whose rule refuses it, read with no writer. Every other
/// answer of the open to read alone goes on to the writer of the checks, which meets it again.
fn later_refused(state_root: &Path) -> Result<(), StateFileError> {
    for (part, steps) in PARTS {
        if rule(part).later != Later::Refuses {
            continue;
        }
        match part::open_part_read_only(state_root, part, steps) {
            Err(error @ StoreError::PartFromTheFuture { .. }) => return Err(error.into()),
            Ok((connection, _)) => drop(connection),
            Err(_) => {}
        }
    }
    Ok(())
}

fn checked(
    connection: &Connection,
    path: &Path,
    reach: Reach,
    no_witness: &mut dyn FnMut(bool) -> Result<NoWitness, StoreError>,
) -> Result<Checked, StateFileError> {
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
    // The ledger before any step runs: a file with no ledger refuses, and a schema that this build
    // did not make at its version refuses, so no step runs on it. A restore judges no ledger of
    // the file: its build takes the ledger of the archive, or the copy of the ledger here, which
    // the checks of the ledger here judge.
    let restore = reach == Reach::Migrated;
    let control = match restore {
        true => 0,
        false => ledger_held(connection, path)?,
    };
    // A file with no witness: the question goes to the caller, which knows whether one existed. A
    // start asks with the mark of the ledger here, and a page of the mark that does not read is
    // damage of the ledger. A restore decided the witness by its preflight and asks with no mark,
    // so it reads no page of the ledger here.
    let made = part::version_of(connection, path, Part::Serials)? == 0;
    let log_made = part::version_of(connection, path, Part::QueryLog)? == 0;
    let leave = match made {
        true => {
            let marked = match restore {
                true => false,
                false => {
                    super::ledger::mark_in(connection, path).map_err(|error| {
                        match Damage::of(&error) {
                            Some(problem) => StateFileError::PartDamaged {
                                path: path.to_path_buf(),
                                part: Part::Control,
                                problem,
                            },
                            None => error.into(),
                        }
                    })?
                }
            };
            match no_witness(marked)? {
                NoWitness::Make => false,
                NoWitness::Lost => return Ok(Checked::WitnessLost),
                NoWitness::Leave => true,
            }
        }
        false => false,
    };
    for (part, steps) in PARTS {
        if (leave && part == Part::Serials) || (restore && part == Part::Control) {
            continue;
        }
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
    super::query_log::hooks::steps_ran(path);
    // Step 8 of the accounts: each of their tables stands at the schema of the build.
    if let Some(table) = crate::auth::missing_table(connection, "main", crate::auth::newest())
        .map_err(|error| shared(path, &error))?
    {
        return Err(StateFileError::PartDamaged {
            path: path.to_path_buf(),
            part: Part::Auth,
            problem: format!("its table {table} does not stand"),
        });
    }
    // Step 8 of the ledger: its schema at the build, and the rows that a start reads. A restore
    // judges no ledger of the file, as above.
    if !restore {
        match crate::control::check::check(connection) {
            Ok(()) => {}
            Err(error @ StoreError::Unreadable { .. }) => {
                return Err(StateFileError::PartDamaged {
                    path: path.to_path_buf(),
                    part: Part::Control,
                    problem: error.to_string(),
                });
            }
            Err(error) => return Err(error.into()),
        }
    }
    // Step 8 of the witness, for a start and for a restore: its schema, its store row and every
    // row by the rules of its read.
    let witness = match leave {
        true => None,
        false => match witness_rows(connection, path)? {
            Ok(rows) => Some(rows),
            Err(problem) => {
                return Ok(Checked::Damaged {
                    part: Part::Serials,
                    problem: format!("the part {}: {problem}", Part::Serials),
                });
            }
        },
    };
    if reach == Reach::Migrated {
        return Ok(Checked::Whole {
            zones: BTreeMap::new(),
            witness,
            made: made && !leave,
            control,
            log_made,
        });
    }
    // Step 8 of the small state of the query log: its store row, its reserved end and each record.
    if let Err(problem) = log_rows(connection, path)? {
        return Ok(Checked::Damaged {
            part: Part::QueryLog,
            problem: format!("the part {}: {problem}", Part::QueryLog),
        });
    }
    match rows(connection, path)? {
        Ok(zones) => Ok(Checked::Whole {
            zones,
            witness,
            made: made && !leave,
            control,
            log_made,
        }),
        Err(problem) => Ok(Checked::Damaged {
            part: Part::RecordTimes,
            problem: format!("the part {}: {problem}", Part::RecordTimes),
        }),
    }
}

/// The version of the ledger in the file on `connection`, with its schema held to the reference at
/// that version, before any step runs on it. A file with no part `control` refuses, because a start
/// never makes the ledger in a file that stands, and a schema that this build did not make refuses:
/// [`StateFileError::PartDamaged`] for both, and the file stays as it is.
fn ledger_held(connection: &Connection, path: &Path) -> Result<u32, StateFileError> {
    let damaged = |problem: String| StateFileError::PartDamaged {
        path: path.to_path_buf(),
        part: Part::Control,
        problem,
    };
    let version = part::version_of(connection, path, Part::Control)?;
    let known = crate::control::MIGRATIONS
        .iter()
        .map(|step| step.version)
        .max()
        .unwrap_or(0);
    if version == 0 {
        return Err(damaged(String::from(
            "the file holds no part control, and a start never makes the ledger in a file that \
             stands",
        )));
    }
    if version > known {
        return Err(StoreError::PartFromTheFuture {
            path: path.to_path_buf(),
            part: Part::Control.name(),
            found: version,
            known,
        }
        .into());
    }
    match crate::control::check::held_at(connection, version) {
        Ok(()) => Ok(version),
        Err(error @ StoreError::Unreadable { .. }) => Err(damaged(error.to_string())),
        Err(error) => Err(error.into()),
    }
}

/// Step 8 of the part `query_log` in one read. `Ok(Err(problem))` where the part does not read. A
/// statement that fails for a cause that is no damage, such as the disk, refuses.
fn log_rows(connection: &Connection, path: &Path) -> Result<Result<(), String>, StateFileError> {
    let failed = |error: rusqlite::Error| StoreError::unopenable(path, &error);
    connection.execute_batch("BEGIN").map_err(failed)?;
    let read = super::query_log::rows_read(connection, path, "main");
    crate::short_read::read_ended(connection, read.as_ref().is_ok_and(Result::is_ok))
        .map_err(failed)?;
    Ok(read?)
}

/// Step 8 of the witness in one read. `Ok(Err(problem))` where the part does not read. A statement
/// that fails for a cause that is no damage, such as the disk, refuses.
fn witness_rows(
    connection: &Connection,
    path: &Path,
) -> Result<Result<(WitnessFile, WitnessRows), String>, StateFileError> {
    let failed = |error: rusqlite::Error| StoreError::unopenable(path, &error);
    connection.execute_batch("BEGIN").map_err(failed)?;
    let read = serials::rows_read(connection);
    crate::short_read::read_ended(connection, read.as_ref().is_ok_and(Result::is_ok))
        .map_err(failed)?;
    Ok(read?)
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
pub(crate) fn structure(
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
    let tables = tables_at(part, steps, version).map_err(|error| StoreError::Failed {
        operation: "making the reference of a part",
        problem: error.to_string(),
    })?;
    for table in tables.iter() {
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
        match integrity(connection, table) {
            Ok(answer) if answer == ["ok"] => {}
            Ok(answer) => {
                return Ok(Err(format!(
                    "the part {part}: the check of the table {table} finds: {}",
                    answer.join("; ")
                )));
            }
            Err(error) if damage(&error) => {
                return Ok(Err(format!(
                    "the part {part}: the check of the table {table} fails: {}",
                    crate::short_read::words(&error)
                )));
            }
            Err(error) => return Err(StoreError::unopenable(path, &error).into()),
        }
    }
    Ok(Ok(()))
}

/// The tables of `part` that its steps make up to `version`, kept for the process once they are
/// made: each start and each look at the serial witness asks for them, and each make runs every
/// step on a database in memory. The steps are code of the build and the key holds the text of
/// each one that ran, so what is kept does not change. An error is not kept, and no lock is held
/// while a reference is made: two threads that ask first make the same tables.
fn tables_at(part: Part, steps: &[Migration], version: u32) -> rusqlite::Result<Arc<[String]>> {
    /// The part, and the version and the statements of each step up to the version asked for.
    type Key = (Part, Vec<(u32, &'static str)>);
    static MADE: Mutex<BTreeMap<Key, Arc<[String]>>> = Mutex::new(BTreeMap::new());
    let kept = || MADE.lock().unwrap_or_else(PoisonError::into_inner);
    let ran = steps.iter().filter(|step| step.version <= version);
    let key = (
        part,
        ran.map(|step| (step.version, step.statements)).collect(),
    );
    if let Some(tables) = kept().get(&key) {
        return Ok(Arc::clone(tables));
    }
    let tables = made_tables(part, steps, version)?.into();
    Ok(Arc::clone(kept().entry(key).or_insert(tables)))
}

/// The tables of `part` in the reference that `steps` make up to `version`.
fn made_tables(part: Part, steps: &[Migration], version: u32) -> rusqlite::Result<Vec<String>> {
    hooks::made_tables();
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
            problem: format!(
                "a page that the parts share does not read: {}",
                crate::short_read::words(error)
            ),
        },
        false => StoreError::unopenable(path, error),
    }
}

/// Whether an error of a check is damage of the part: a page that does not read, a value past the
/// longest that a read takes, or a file that ends inside a page ([`crate::short_read`]).
pub(super) fn damage(error: &rusqlite::Error) -> bool {
    matches!(
        error.sqlite_error_code(),
        Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase | ErrorCode::TooBig)
    ) || crate::short_read::is_cut(error)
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
    let ended = crate::short_read::read_ended(connection, matches!(read, Ok(Ok(_))));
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

/// Outside the tests of this crate, nothing counts the makes.
#[cfg(not(test))]
mod hooks {
    #[inline(always)]
    pub(super) fn made_tables() {}
}

#[cfg(test)]
mod hooks {
    thread_local! {
        /// How many times [`super::made_tables`] ran on this thread.
        static MAKES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    pub(super) fn made_tables() {
        MAKES.with(|makes| makes.set(makes.get() + 1));
    }

    pub(super) fn makes() -> usize {
        MAKES.with(std::cell::Cell::get)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
