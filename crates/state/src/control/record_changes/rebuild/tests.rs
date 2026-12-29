//! The tests of migration 23: the rebuild of `record_changes`, on a ledger that migration 22 left.

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use rusqlite::Connection;
use rusqlite::types::Value;

use super::super::super::queue_tests::{GiveBack, alone, before, given_back, held_for};
use super::super::super::{ControlStore, Durability, MIGRATIONS, hex, open};
use super::super::audit::{AUDIT_WALK, PINNED_DAMAGED, PINNED_PENDING, PINNED_PLACES};
use super::super::era::loosen_at;
use super::super::insert::{CALLER_JOURNAL, CALLER_QUIET, SERVER_JOURNAL, ZONE_JOURNAL};
use super::super::prune::{EARLIER, PAST};
use super::super::tests::{
    OPTIONAL, RESULTS, allowed, columns_of, command_of, holds, insert_command, key, raised,
    row_sql, whole, with_line,
};
use super::super::{MIGRATION_10, RecordKey, RecordResult, RecordSettled};
use super::MIGRATION_23;
use crate::error::StoreError;
use crate::state_file::STATE_FILE as FILE;

/// The columns of `record_changes` before migration 23, in their order.
const COLUMNS: &str = "key_id, command, caller, fingerprint, precondition, revision, result,
    settled_at, journal, sequence, outcomes, serial, version, rule, list, line, excerpt, status,
    body, counts_shared_quotas, era";

/// The journal of the rows of the fixture, whose highest sequence is past each of their places.
const JOURNAL: &str = "07070707070707070707070707070707";

const SETTLES: &str = "a record change settles once, at its own place";
const FOLLOWS: &str = "the state of a record change follows its result";
const PREFIX: &str = "the prefix records: is for the commands of record changes";

/// The clause of `record_change_settles_once` of migration 10 that migration 23 extends.
const OLD_CLAUSE: &str = "        OR NEW.sequence IS NOT OLD.sequence
        OR (NEW.result IN ('pending', 'applied')
            AND (NEW.outcomes IS NOT OLD.outcomes OR NEW.serial IS NOT OLD.serial))
";

/// That clause after migration 23.
const NEW_CLAUSE: &str = "        OR NEW.sequence IS NOT OLD.sequence
        OR NEW.kind IS NOT OLD.kind
        OR (NEW.result IN ('pending', 'applied')
            AND (NEW.outcomes IS NOT OLD.outcomes OR NEW.serial IS NOT OLD.serial
                 OR NEW.added IS NOT OLD.added OR NEW.removed IS NOT OLD.removed
                 OR NEW.in_effect IS NOT OLD.in_effect OR NEW.skipped IS NOT OLD.skipped))
";

/// The variable that makes [`a_child_migrates_until_its_parent_kills_it`] run: the path of the
/// ledger that it opens.
const CHILD: &str = "TADORU_TEST_REBUILD_CHILD";

/// The longest wait of a test for the child that it starts.
const WAIT: Duration = Duration::from_secs(60);

/// Every answer of `sql` with `params`, each value in words with its class.
fn dump(connection: &Connection, sql: &str, params: &[Value]) -> Vec<Vec<String>> {
    let mut statement = connection
        .prepare(sql)
        .unwrap_or_else(|error| panic!("{sql}: {error}"));
    let columns = statement.column_count();
    statement
        .query_map(rusqlite::params_from_iter(params), |row| {
            (0..columns)
                .map(|index| {
                    let value = Value::try_from(row.get_ref(index)?)?;
                    Ok(format!("{value:?}"))
                })
                .collect()
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// Each row of `record_changes` with its rowid, in the columns of before migration 23.
fn rows(connection: &Connection) -> Vec<Vec<String>> {
    dump(
        connection,
        &format!("SELECT rowid, {COLUMNS} FROM record_changes ORDER BY rowid"),
        &[],
    )
}

/// Each row of `commands`, `record_change_era` and `record_audit`, which the rebuild does not
/// touch. A row of `commands` has the 12 columns of version 22, without those that a later one adds.
fn others(connection: &Connection) -> Vec<Vec<String>> {
    let mut all = dump(
        connection,
        "SELECT id, revision, origin, actor, summary, state, problem, generation, received_at,
                finished_at, kept_from, changes
         FROM commands ORDER BY rowid",
        &[],
    );
    all.extend(dump(
        connection,
        "SELECT * FROM command_zones ORDER BY rowid",
        &[],
    ));
    all.extend(dump(
        connection,
        "SELECT * FROM journal_places ORDER BY rowid",
        &[],
    ));
    all.extend(dump(connection, "SELECT * FROM record_change_era", &[]));
    all.extend(dump(connection, "SELECT * FROM record_audit", &[]));
    all
}

/// One row of `sqlite_master` apart from the page where it is: its type, its name, its table and
/// its text.
type Entry = (String, String, String, Option<String>);

/// The rows of `sqlite_master` that `filter` takes, by type and name.
fn master(connection: &Connection, filter: &str) -> Vec<Entry> {
    connection
        .prepare(&format!(
            "SELECT type, name, tbl_name, sql FROM sqlite_master WHERE {filter} ORDER BY type, name"
        ))
        .unwrap()
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// What `sqlite_master` says of the schema.
fn schema(connection: &Connection) -> Vec<Entry> {
    master(connection, "1")
}

/// The triggers and the indexes of `sqlite_master`.
fn triggers_and_indexes(connection: &Connection) -> Vec<Entry> {
    master(connection, "type IN ('trigger', 'index')")
}

/// The newest version in the ledger at `path`, read with no migration.
fn version(path: &Path) -> u32 {
    Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT version FROM schema_parts WHERE part = 'control'",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// Run `sql` with the key of `octet` as `?1` and the command of it as `?2`, as far as it names
/// them.
fn run(connection: &Connection, sql: &str, octet: u8) -> rusqlite::Result<usize> {
    let octets = key(octet);
    let key: &[u8] = &octets;
    let command = command_of(octets);
    let values: [&dyn rusqlite::ToSql; 2] = [&key, &command];
    let mut statement = connection.prepare(sql)?;
    let named = statement.parameter_count();
    statement.execute(&values[..named])
}

/// The command of the key of `octet`, of origin `api`, at `state`, with one zone.
fn command(connection: &Connection, octet: u8, state: &str, problem: Option<&str>) {
    connection
        .execute(
            "INSERT INTO commands (id, origin, actor, summary, state, problem, received_at)
             VALUES (?1, 'api', 'operator', 'a change of records', ?2, ?3, 100)",
            rusqlite::params![command_of(key(octet)), state, problem],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO command_zones (command, zone) VALUES (?1, 'example-test')",
            [command_of(key(octet))],
        )
        .unwrap();
}

/// The row of the key of `octet` at `result`, after its command, as the triggers let it in: a
/// result past pending that wrote a journal goes in pending at the sequence `octet`, then settles
/// with its witnesses and its command in one transaction. `extra` are columns beside those that
/// the result needs.
fn written(connection: &Connection, octet: u8, result: &str, extra: &[(&str, &str)]) {
    let journal = matches!(result, "applied" | "failed" | "unknown");
    let (state, problem) = match result {
        "unchanged" => ("activated", None),
        "not_held" => ("failed", Some("no zone")),
        "refused" => ("failed", Some("lifetime-differs")),
        _ => ("received", None),
    };
    command(connection, octet, state, problem);
    let first = match journal {
        true => "pending",
        false => result,
    };
    let mut columns = match result {
        "refused" => with_line("change", first),
        _ => whole(first),
    };
    if first == "pending" {
        columns.push(("sequence", octet.to_string()));
    }
    columns.extend(
        extra
            .iter()
            .map(|(name, value)| (*name, (*value).to_string())),
    );
    connection
        .execute(&row_sql(octet, first, &columns), [])
        .unwrap_or_else(|error| panic!("{octet} {result}: {error}"));
    let settle = match result {
        "applied" => {
            let version = match extra.iter().any(|(name, _)| *name == "version") {
                true => String::new(),
                false => format!(", version = x'{}'", "05".repeat(16)),
            };
            format!(
                "INSERT INTO journal_places (command, journal, sequence) VALUES (?2, x'{JOURNAL}', {octet});
                 UPDATE record_changes SET result = 'applied', status = 200, body = x'7b7d',
                        settled_at = 150{version} WHERE key_id = ?1;
                 UPDATE commands SET state = 'activated', finished_at = 150 WHERE id = ?2;"
            )
        }
        "failed" | "unknown" => {
            let problem = match result {
                "failed" => "the change failed",
                _ => "the outcome is not known: the sync failed",
            };
            format!(
                "UPDATE record_changes SET result = '{result}', outcomes = NULL, serial = NULL,
                        status = 500, body = x'7b7d', settled_at = 150 WHERE key_id = ?1;
                 UPDATE commands SET state = 'failed', problem = '{problem}', finished_at = 150
                  WHERE id = ?2;"
            )
        }
        _ => return,
    };
    connection.execute_batch("BEGIN").unwrap();
    for statement in settle.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        run(connection, statement, octet).unwrap_or_else(|error| panic!("{statement}: {error}"));
    }
    connection.execute_batch("COMMIT").unwrap();
}

/// A ledger at migration 22 with a row of each result, written through the triggers in force:
/// two applied rows, one with no version, a precondition and none, rows that count against the
/// shared quotas and rows that do not, a deleted row so the rowids have a gap, and rows of era 1
/// and of era 2. Its path.
fn ledger_at_22(dir: &Path) -> PathBuf {
    let path = dir.join(FILE);
    let connection = open(&path, Durability::Flush, &MIGRATIONS[..22]).unwrap();
    connection
        .execute(
            &format!("INSERT INTO journal_highest (journal, sequence) VALUES (x'{JOURNAL}', 1000)"),
            [],
        )
        .unwrap();
    written(&connection, 1, "pending", &[]);
    written(
        &connection,
        2,
        "applied",
        &[("counts_shared_quotas", "0"), ("precondition", "'\"v1\"'")],
    );
    written(&connection, 3, "applied", &[("version", "NULL")]);
    written(&connection, 4, "unchanged", &[("precondition", "'*'")]);
    written(&connection, 5, "not_held", &[]);
    written(&connection, 6, "refused", &[]);
    written(&connection, 7, "refused", &[("counts_shared_quotas", "0")]);
    written(&connection, 8, "failed", &[]);
    written(&connection, 9, "unknown", &[("counts_shared_quotas", "0")]);
    run(
        &connection,
        "DELETE FROM record_changes WHERE key_id = ?1",
        7,
    )
    .unwrap();
    connection
        .execute("UPDATE record_change_era SET era = 2 WHERE id = 1", [])
        .unwrap();
    written(&connection, 10, "unchanged", &[("era", "2")]);
    written(&connection, 11, "pending", &[("era", "2")]);
    written(
        &connection,
        12,
        "refused",
        &[("era", "2"), ("list", "'set_ttl'"), ("line", "999")],
    );
    path
}

/// The steps of the part `control` on the state file at `path`, through a connection of an
/// administrator and with no hold of the schema first, so a step meets what a fixture planted. The
/// version that the part had before.
fn migrated(path: &Path) -> Result<u32, StoreError> {
    let connection = sqlite_base::part::open_administrator(path.parent().unwrap())?;
    sqlite_base::part::migrate_part(
        &connection,
        path,
        sqlite_base::part::Part::Control,
        MIGRATIONS,
    )
}

/// The result of `result` in one word, as a row of the table names it.
fn label(result: &RecordResult) -> &'static str {
    match result {
        RecordResult::Pending { .. } => "pending",
        RecordResult::Settled { settled, .. } => match settled {
            RecordSettled::Applied { .. } => "applied",
            RecordSettled::Unchanged { .. } => "unchanged",
            RecordSettled::NotHeld => "not_held",
            RecordSettled::Refused { .. } => "refused",
            RecordSettled::Failed { .. } => "failed",
            RecordSettled::Unknown { .. } => "unknown",
        },
    }
}

/// Whether `error` is a refusal of a `CHECK` whose text holds `rule`.
fn refused_by(error: &rusqlite::Error, rule: &str) -> bool {
    matches!(
        error,
        rusqlite::Error::SqliteFailure(failure, Some(message))
            if failure.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_CHECK
                && message.contains(rule)
    )
}

/// A ledger at 22 keeps each row, its rowid and every value, the era of a restore and the flag of
/// the quotas: each row becomes a change with no counts, and each reads through the store as it
/// was written. The other tables stay as they were.
/// Breaks: no `rowid` in the copy; `era` or `counts_shared_quotas` left to their defaults.
#[test]
fn an_upgraded_ledger_keeps_every_row_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let path = ledger_at_22(dir.path());
    let (before, other) = {
        let connection = Connection::open(&path).unwrap();
        (rows(&connection), others(&connection))
    };
    assert_eq!(before.len(), 11);
    assert!(
        before.iter().any(|row| row[20] == "Integer(0)"),
        "{before:?}"
    );
    assert!(
        before.iter().any(|row| row[21] == "Integer(2)"),
        "{before:?}"
    );

    let store = crate::state_file::testing::control(dir.path()).unwrap();
    {
        let connection = store.lock_for_tests();
        assert_eq!(rows(&connection), before);
        assert_eq!(others(&connection), other);
        let fresh: Vec<Vec<String>> = dump(
            &connection,
            "SELECT kind, added, removed, in_effect, skipped FROM record_changes
              GROUP BY 1, 2, 3, 4, 5",
            &[],
        );
        assert_eq!(
            fresh,
            [["Text(\"change\")", "Null", "Null", "Null", "Null"]]
        );
    }
    assert_eq!(version(&path), 34);
    let results = [
        (1, "pending"),
        (2, "applied"),
        (3, "applied"),
        (4, "unchanged"),
        (5, "not_held"),
        (6, "refused"),
        (8, "failed"),
        (9, "unknown"),
        (10, "unchanged"),
        (11, "pending"),
        (12, "refused"),
    ];
    for (octet, result) in results {
        let row = store
            .record_change_of(&RecordKey::new(key(octet)))
            .unwrap_or_else(|error| panic!("{octet}: {error}"))
            .unwrap();
        assert_eq!(label(row.result()), result, "{octet}");
        assert_eq!(row.caller(), "account-1");
    }
    assert!(
        store
            .record_change_of(&RecordKey::new(key(7)))
            .unwrap()
            .is_none()
    );
}

/// Every shape of a row that the `CHECK`s of migration 22 keep comes across with every value as
/// it is, and the `CHECK`s of the new table keep it: `PRAGMA integrity_check` reads them. The
/// fixture drops the trigger of the insert, and the rebuild makes it again.
/// Breaks: a `CHECK` of the new table that refuses a row of today (the check is not `ok`); a
/// trigger that the rebuild drops with no `IF EXISTS`, which stops at the missing one.
#[test]
fn every_shape_of_today_comes_across() {
    // The fixture plants damage in the schema of the ledger at 22, which the hold of an open
    // refuses before the steps, so the test runs the steps itself: the migration meets the damage
    // on its own.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = open(&path, Durability::Flush, &MIGRATIONS[..22]).unwrap();
    connection
        .execute_batch(
            "PRAGMA foreign_keys = OFF;
             DROP TRIGGER record_change_starts_unsettled;
             BEGIN;",
        )
        .unwrap();
    let mut shapes = 0u16;
    for result in RESULTS {
        for mask in 0u32..(1 << OPTIONAL.len()) {
            if !allowed(result, |name| holds(mask, name)) {
                continue;
            }
            shapes += 1;
            let mut octets = [0xa5; 16];
            octets[..2].copy_from_slice(&shapes.to_be_bytes());
            let id = command_of(octets);
            connection
                .execute(
                    "INSERT INTO commands (id, origin, actor, summary, state, received_at)
                     VALUES (?1, 'api', 'operator', 'a change of records', 'received', 100)",
                    [&id],
                )
                .unwrap();
            let mut columns = columns_of(result, mask);
            columns.push(("key_id", format!("x'{}'", hex(&octets))));
            columns.push(("command", format!("'{id}'")));
            connection
                .execute(&row_sql(1, result, &columns), [])
                .unwrap_or_else(|error| panic!("{result} {columns:?}: {error}"));
        }
    }
    connection.execute_batch("COMMIT").unwrap();
    let before = rows(&connection);
    drop(connection);
    assert_eq!(before.len(), usize::from(shapes));
    // Pending, applied with a version and without, unchanged, not held, refused with a line and
    // without, failed and unknown.
    assert_eq!(shapes, 9);

    assert_eq!(migrated(&path).unwrap(), 22);
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let connection = store.lock_for_tests();
    assert_eq!(rows(&connection), before);
    let check: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(check, "ok");
    // The ledger of a new state root, read while this thread holds no mutex of another ledger.
    let upgraded = triggers_and_indexes(&connection);
    drop(connection);
    let fresh = tempfile::tempdir().unwrap();
    let fresh = crate::state_file::testing::control(fresh.path()).unwrap();
    assert_eq!(upgraded, triggers_and_indexes(&fresh.lock_for_tests()));
}

/// After the rebuild, every trigger and index of migrations 10 and 11 stands with the text it had,
/// but `record_change_settles_once`, which gains the kind and the counts, and the triggers that
/// the rebuild makes keep their order among themselves. The table has no `record_changes_new`,
/// and a ledger that the open makes has the schema of an upgraded one, row for row. The open runs
/// migration 24 after it, which gives the two indexes of the prune the origin `expiry`, 25 and
/// 26, which add tables and two indexes of the commands, 27, which adds columns to them, 28,
/// which adds the table of the acts, 29, which adds the values of a change, 30, which adds the index of
/// the old changes, 31, which adds columns to an override, 32, which changes no
/// table, 33, which builds the overrides again, and 34, which changes no table.
/// Breaks: an index or a trigger not made again; one made with another text; the two of
/// migration 11 made before the ten of migration 10.
#[test]
fn the_schema_after_the_rebuild_is_the_schema_before_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = ledger_at_22(dir.path());
    let before = triggers_and_indexes(&Connection::open(&path).unwrap());
    let expected: Vec<Entry> = before
        .iter()
        .map(|(kind, name, table, sql)| {
            let sql = match name.as_str() {
                "record_change_settles_once" => sql.as_ref().map(|sql| {
                    assert!(sql.contains(OLD_CLAUSE), "{sql}");
                    sql.replace(OLD_CLAUSE, NEW_CLAUSE)
                }),
                "commands_ledger_kept" | "commands_ledger_unstamped" => sql.as_ref().map(|sql| {
                    assert!(sql.contains("'aging', 'witness')"), "{sql}");
                    sql.replace("'aging', 'witness')", "'aging', 'witness', 'expiry')")
                }),
                _ => sql.clone(),
            };
            (kind.clone(), name.clone(), table.clone(), sql)
        })
        .collect();
    assert_ne!(expected, before, "the clause was not found");

    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let connection = store.lock_for_tests();
    let mut found = triggers_and_indexes(&connection);
    found.retain(|(_, name, table, _)| {
        ![
            "signing_overrides",
            "signing_cleared",
            "acts",
            "command_values",
            "audit_clock",
        ]
        .contains(&table.as_str())
            && *name != "command_values_of_a_failure"
            && !name.starts_with("commands_signing_acts")
            && !name.starts_with("commands_words")
            && *name != "commands_refused_changes"
    });
    // Migration 30 makes this index again, without the cleared rows.
    let mut expected = expected;
    expected.retain(|(_, name, _, _)| *name != "commands_refused_changes");
    assert_eq!(found, expected);
    let tables = master(
        &connection,
        "type = 'table' AND name GLOB 'record_changes*'",
    );
    assert_eq!(tables.len(), 1, "{tables:?}");
    assert_eq!(tables[0].1, "record_changes");
    assert!(
        tables[0]
            .3
            .as_deref()
            .is_some_and(|sql| sql.starts_with("CREATE TABLE \"record_changes\" (")),
        "{tables:?}"
    );

    // The order of the triggers that the rebuild makes: those of migration 10, then the two of
    // migration 11 on the table.
    let mut remade: Vec<String> = MIGRATION_10
        .lines()
        .filter_map(|line| line.trim().strip_prefix("CREATE TRIGGER "))
        .map(str::to_string)
        .collect();
    assert_eq!(remade.len(), 10);
    remade.extend(
        [
            "record_change_keeps_its_era",
            "record_change_starts_in_its_era",
        ]
        .map(String::from),
    );
    let order: Vec<String> = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' ORDER BY rowid")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .filter(|name: &String| remade.contains(name))
        .collect();
    assert_eq!(order, remade);

    // The ledger of a new state root, read while this thread holds no mutex of another ledger.
    let upgraded = schema(&connection);
    drop(connection);
    let fresh = tempfile::tempdir().unwrap();
    let fresh = crate::state_file::testing::control(fresh.path()).unwrap();
    assert_eq!(upgraded, schema(&fresh.lock_for_tests()));
}

/// An update of a command of a pending row that breaks the prefix rule of migration 12 and the
/// state rule of migration 10 is refused before and after the rebuild. The rebuild makes the
/// rule of migration 10 again after that of migration 12, so the message is the other one now.
#[test]
fn an_update_that_breaks_two_rules_is_still_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = ledger_at_22(dir.path());
    let origin = "UPDATE commands SET origin = 'filesystem' WHERE id = ?2";
    {
        let connection = Connection::open(&path).unwrap();
        assert_eq!(raised(run(&connection, origin, 1)), PREFIX);
    }
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    assert_eq!(raised(run(&store.lock_for_tests(), origin, 1)), FOLLOWS);
}

/// The queries that name an index, run before and after the rebuild, give the same answers. An
/// index that is missing, or that cannot answer its query, fails the prepare of `INDEXED BY`.
/// Breaks: an index of migration 11 not made again.
#[test]
fn each_query_that_names_an_index_runs_after_the_migration() {
    let text = |value: &str| Value::Text(value.to_string());
    let journal = Value::Blob([7u8; 16].to_vec());
    let queries: Vec<(&str, Vec<Value>)> = vec![
        (
            CALLER_JOURNAL,
            vec![text("account-1"), Value::Integer(1), Value::Integer(0)],
        ),
        (
            CALLER_JOURNAL,
            vec![text("account-1"), Value::Integer(2), Value::Integer(0)],
        ),
        (
            CALLER_QUIET,
            vec![text("account-1"), Value::Integer(1), Value::Integer(0)],
        ),
        (
            CALLER_QUIET,
            vec![text("account-1"), Value::Integer(2), Value::Integer(0)],
        ),
        (
            ZONE_JOURNAL,
            vec![text("example-test"), Value::Integer(1), Value::Integer(0)],
        ),
        (SERVER_JOURNAL, vec![Value::Integer(1), Value::Integer(0)]),
        (PINNED_PENDING, vec![Value::Null, Value::Integer(100)]),
        (
            PINNED_PENDING,
            vec![text("example-test"), Value::Integer(100)],
        ),
        (EARLIER, vec![Value::Integer(2), Value::Integer(100)]),
        (
            PAST,
            vec![
                Value::Integer(2),
                Value::Integer(1_000),
                Value::Integer(100),
            ],
        ),
        (AUDIT_WALK, vec![Value::Integer(100), Value::Integer(2)]),
        (
            PINNED_PLACES,
            vec![
                journal,
                Value::Integer(0),
                Value::Integer(100),
                Value::Integer(100),
            ],
        ),
        (PINNED_DAMAGED, vec![Value::Null, Value::Integer(100)]),
    ];
    let dir = tempfile::tempdir().unwrap();
    let path = ledger_at_22(dir.path());
    let before: Vec<Vec<Vec<String>>> = {
        let connection = Connection::open(&path).unwrap();
        queries
            .iter()
            .map(|(sql, params)| dump(&connection, sql, params))
            .collect()
    };
    // The fixture gives the counts something to count: the journal rows of era 1 of the caller.
    assert_eq!(before[0], [["Integer(4)", "Integer(150)"]]);
    assert_eq!(before[6], [["Integer(2)"]]);
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let connection = store.lock_for_tests();
    let after: Vec<Vec<Vec<String>>> = queries
        .iter()
        .map(|(sql, params)| dump(&connection, sql, params))
        .collect();
    assert_eq!(after, before);
}

/// A pending row of an import keeps its kind and its four counts as it wrote them, through
/// `applied`, and a settlement to `failed` or `unknown` clears them. A change row cannot become
/// an import.
/// Breaks: `NEW.kind IS NOT OLD.kind` out of the trigger; one count out of its clause.
#[test]
fn an_import_keeps_its_kind_and_its_counts_until_it_settles() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let import = |octet: u8| {
        insert_command(&store, &command_of(key(octet)), "received", None);
        let mut columns = with_line("import", "pending");
        columns.extend([
            ("sequence", octet.to_string()),
            ("added", "3".to_string()),
            ("removed", "1".to_string()),
            ("in_effect", "2".to_string()),
            ("skipped", "4".to_string()),
        ]);
        store
            .lock_for_tests()
            .execute(&row_sql(octet, "pending", &columns), [])
            .unwrap();
    };
    let update = |octet: u8, set: &str| {
        run(
            &store.lock_for_tests(),
            &format!("UPDATE record_changes SET {set} WHERE key_id = ?1"),
            octet,
        )
    };
    import(1);
    for set in [
        "kind = 'change'",
        "added = added + 1",
        "removed = removed + 1",
        "in_effect = in_effect + 1",
        "skipped = skipped + 1",
        "skipped = NULL",
    ] {
        assert_eq!(raised(update(1, set)), SETTLES, "{set}");
    }

    let settle = "result = 'applied', status = 200, body = x'7b7d', settled_at = 1";
    {
        let connection = store.lock_for_tests();
        connection
            .execute_batch(&format!(
                "INSERT INTO journal_highest (journal, sequence) VALUES (x'{JOURNAL}', 1000);"
            ))
            .unwrap();
        run(
            &connection,
            &format!(
                "INSERT INTO journal_places (command, journal, sequence) VALUES (?2, x'{JOURNAL}', 1)"
            ),
            1,
        )
        .unwrap();
    }
    for count in ["added", "removed", "in_effect", "skipped"] {
        let moved = update(1, &format!("{settle}, {count} = {count} + 1"));
        assert_eq!(raised(moved), SETTLES, "{count}");
    }
    {
        let mut connection = store.lock_for_tests();
        let transaction = connection.transaction().unwrap();
        run(
            &transaction,
            &format!("UPDATE record_changes SET {settle} WHERE key_id = ?1"),
            1,
        )
        .unwrap();
        run(
            &transaction,
            "UPDATE commands SET state = 'activated', finished_at = 1 WHERE id = ?2",
            1,
        )
        .unwrap();
        transaction.commit().unwrap();
    }
    let kept = dump(
        &store.lock_for_tests(),
        "SELECT kind, added, removed, in_effect, skipped, result FROM record_changes
          WHERE key_id = ?1",
        &[Value::Blob(key(1).to_vec())],
    );
    assert_eq!(
        kept,
        [[
            "Text(\"import\")",
            "Integer(3)",
            "Integer(1)",
            "Integer(2)",
            "Integer(4)",
            "Text(\"applied\")"
        ]]
    );

    // `failed` and `unknown` clear the counts with the serial.
    let fail = |octet: u8, result: &str, problem: &str, clear: &str| -> rusqlite::Result<()> {
        let mut connection = store.lock_for_tests();
        let transaction = connection.transaction()?;
        run(
            &transaction,
            &format!(
                "UPDATE record_changes SET result = '{result}', serial = NULL, status = 500,
                        body = x'7b7d', settled_at = 1{clear} WHERE key_id = ?1"
            ),
            octet,
        )?;
        run(
            &transaction,
            &format!("UPDATE commands SET state = 'failed', problem = '{problem}' WHERE id = ?2"),
            octet,
        )?;
        transaction.commit()
    };
    let clear = ", added = NULL, removed = NULL, in_effect = NULL, skipped = NULL";
    import(2);
    let error = fail(2, "failed", "x", "").unwrap_err();
    assert!(refused_by(&error, "(kind = 'import' AND result"), "{error}");
    fail(2, "failed", "x", clear).unwrap();
    import(3);
    let error = fail(3, "unknown", "the outcome is not known: x", "").unwrap_err();
    assert!(refused_by(&error, "(kind = 'import' AND result"), "{error}");
    fail(3, "unknown", "the outcome is not known: x", clear).unwrap();

    // A pending change does not become an import.
    insert_command(&store, &command_of(key(4)), "received", None);
    store
        .lock_for_tests()
        .execute(&row_sql(4, "pending", &whole("pending")), [])
        .unwrap();
    let moved = update(
        4,
        "kind = 'import', outcomes = NULL, added = 0, removed = 0, in_effect = 0, skipped = 0",
    );
    assert_eq!(raised(moved), SETTLES);
}

/// A refusal through the triggers: a change names `notes` and `replace` at an index of a request,
/// and an import names `file` at a line of its file.
/// Breaks: the bound of 999 kept for `file`; `notes` or `replace` left out of `list`.
#[test]
fn a_refusal_names_a_new_list_or_a_line_of_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    for (octet, kind, list, line, kept) in [
        (1, "change", "notes", 999_i64, true),
        (2, "change", "replace", 0, true),
        (3, "change", "notes", 1_000, false),
        (4, "import", "file", 5_000, true),
        (5, "import", "file", 4_294_967_295, true),
        (6, "import", "file", 0, false),
        (7, "import", "notes", 1, false),
    ] {
        insert_command(&store, &command_of(key(octet)), "failed", Some("x"));
        let mut columns = with_line(kind, "refused");
        columns.extend([("list", format!("'{list}'")), ("line", line.to_string())]);
        let inserted = store
            .lock_for_tests()
            .execute(&row_sql(octet, "refused", &columns), []);
        assert_eq!(inserted.is_ok(), kept, "{kind} {list} {line}: {inserted:?}");
    }
}

/// A build that knows 22 refuses the ledger at 23, names both versions, and writes nothing.
#[test]
fn an_older_build_refuses_the_ledger() {
    let dir = tempfile::tempdir().unwrap();
    let path = ledger_at_22(dir.path());
    drop(crate::state_file::testing::control(dir.path()).unwrap());
    let before = schema(&Connection::open(&path).unwrap());
    let error = open(&path, Durability::Flush, &MIGRATIONS[..22]).unwrap_err();
    assert!(
        matches!(
            error,
            StoreError::PartFromTheFuture {
                part: "control",
                found: 34,
                known: 22,
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(version(&path), 34);
    assert_eq!(schema(&Connection::open(&path).unwrap()), before);
}

/// A `record_changes_new` that a hand edit made, with the columns of the new table and a row of
/// its own, stops the migration. The ledger stays at 22, whole, with that table and its row. Once
/// it goes, the next open migrates.
/// Breaks: `CREATE TABLE IF NOT EXISTS record_changes_new`, which takes the hand-made table.
#[test]
fn a_table_in_the_way_stops_the_migration_and_leaves_22_whole() {
    // The fixture plants damage in the schema of the ledger at 22, which the check of a start
    // refuses before the migrations: the migration of an open must meet it itself.
    let dir = tempfile::tempdir().unwrap();
    let path = ledger_at_22(dir.path());
    {
        let connection = Connection::open(&path).unwrap();
        let create = &MIGRATION_23[..MIGRATION_23.find(") STRICT;").unwrap() + ") STRICT;".len()];
        connection.execute_batch(create).unwrap();
        command(&connection, 0xee, "activated", None);
        connection
            .execute(
                &format!(
                    "INSERT INTO record_changes_new (rowid, key_id, command, caller, fingerprint,
                        revision, result, settled_at, outcomes, serial, version, status, body)
                     VALUES (1000000, ?1, ?2, 'sentinel', x'{}', 4, 'unchanged', 100, x'00', 1,
                             x'{}', 200, x'7b7d')",
                    "11".repeat(32),
                    "05".repeat(16)
                ),
                rusqlite::params![key(0xee).as_slice(), command_of(key(0xee))],
            )
            .unwrap();
    }
    let (before, other, all) = {
        let connection = Connection::open(&path).unwrap();
        (rows(&connection), others(&connection), schema(&connection))
    };
    let sentinel = "SELECT rowid, caller FROM record_changes_new";

    let error = ControlStore::open(dir.path()).err().unwrap();
    assert!(
        matches!(error, StoreError::MigrationFailed { version: 23, .. }),
        "{error:?}"
    );
    assert_eq!(version(&path), 22);
    {
        let connection = Connection::open(&path).unwrap();
        assert_eq!(rows(&connection), before);
        assert_eq!(others(&connection), other);
        assert_eq!(schema(&connection), all);
        assert_eq!(
            dump(&connection, sentinel, &[]),
            [["Integer(1000000)", "Text(\"sentinel\")"]]
        );
        connection
            .execute_batch("DROP TABLE record_changes_new")
            .unwrap();
    }
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    assert_eq!(rows(&store.lock_for_tests()), before);
    assert_eq!(version(&path), 34);
}

/// Where [`a_kill_before_the_commit_leaves_22_whole`] says, in a child process: the steps of the
/// part `control` of the state file of [`CHILD`], whose step 23 waits after its last statement,
/// inside its transaction, until the parent kills the child. Run as a test of its own, it does
/// nothing.
#[test]
fn a_child_migrates_until_its_parent_kills_it() {
    let Some(path) = std::env::var_os(CHILD) else {
        return;
    };
    let path = PathBuf::from(path);
    let marker = path.with_extension("commit");
    let connection = sqlite_base::part::open_administrator(path.parent().unwrap()).unwrap();
    connection
        .create_scalar_function(
            "wait_for_the_kill",
            0,
            rusqlite::functions::FunctionFlags::SQLITE_UTF8,
            move |_| {
                let _ = std::fs::write(&marker, "");
                let started = Instant::now();
                while started.elapsed() < WAIT {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Ok(0)
            },
        )
        .unwrap();
    let waiting: &'static str =
        Box::leak(format!("{MIGRATION_23}\nSELECT wait_for_the_kill();").into_boxed_str());
    let steps: Vec<crate::open::Migration> = MIGRATIONS
        .iter()
        .map(|step| crate::open::Migration {
            version: step.version,
            statements: match step.version {
                23 => waiting,
                _ => step.statements,
            },
        })
        .collect();
    let _ = sqlite_base::part::migrate_part(
        &connection,
        &path,
        sqlite_base::part::Part::Control,
        &steps,
    );
}

/// A kill of the process inside the step 23 of the part, after every statement of the migration and
/// before its version row and its commit, leaves the ledger at 22, whole, and the next open runs 23
/// again. The test binary runs itself as the child, with the variable for the child alone. Breaks:
/// a child that commits before it waits, so the ledger is at 23 after the kill.
#[test]
fn a_kill_before_the_commit_leaves_22_whole() {
    let dir = tempfile::tempdir().unwrap();
    let path = ledger_at_22(dir.path());
    let (before, other, all) = {
        let connection = Connection::open(&path).unwrap();
        (rows(&connection), others(&connection), schema(&connection))
    };
    let marker = path.with_extension("commit");
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "control::record_changes::rebuild::tests::a_child_migrates_until_its_parent_kills_it",
            "--test-threads=1",
        ])
        .env(CHILD, &path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let started = Instant::now();
    while !marker.exists() && started.elapsed() < WAIT {
        std::thread::sleep(Duration::from_millis(10));
    }
    let reached = marker.exists();
    let running = child.try_wait().unwrap().is_none();
    child.kill().unwrap();
    let started = Instant::now();
    let ended = loop {
        match child.try_wait().unwrap() {
            Some(status) => break Some(status),
            None if started.elapsed() > WAIT => break None,
            None => std::thread::sleep(Duration::from_millis(10)),
        }
    };
    assert!(reached, "the child never reached the commit");
    assert!(running, "the child ended before the kill");
    assert!(ended.is_some(), "the child did not end after the kill");

    assert_eq!(version(&path), 22);
    {
        let connection = open(&path, Durability::Flush, &MIGRATIONS[..22]).unwrap();
        assert_eq!(rows(&connection), before);
        assert_eq!(others(&connection), other);
        assert_eq!(schema(&connection), all);
    }
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    assert_eq!(rows(&store.lock_for_tests()), before);
    assert_eq!(version(&path), 34);
}

/// A row that breaks a `CHECK` of today, as a hand edit or damage leaves it, comes across as it
/// is, with its rowid. The start names it as before: by its key where its key reads, and by its
/// rowid where it does not. The pragma that lets the copy take it is off after
/// the migration, on the connection that ran it.
/// Breaks: the copy with the `CHECK`s on, which stops the migration; the pragma left on.
#[test]
fn a_row_that_breaks_a_check_comes_across_as_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = open(&path, Durability::Flush, &MIGRATIONS[..22]).unwrap();
    command(&connection, 0x21, "received", None);
    command(&connection, 0x22, "activated", None);
    connection
        .execute_batch("PRAGMA ignore_check_constraints = ON")
        .unwrap();
    let mut columns = whole("pending");
    columns.push(("outcomes", "x''".to_string()));
    connection
        .execute(&row_sql(0x21, "pending", &columns), [])
        .unwrap();
    let mut columns = whole("unchanged");
    columns.push(("key_id", format!("x'{}'", "22".repeat(17))));
    connection
        .execute(&row_sql(0x22, "unchanged", &columns), [])
        .unwrap();
    connection
        .execute_batch("PRAGMA ignore_check_constraints = OFF")
        .unwrap();
    // `integrity_check` reads the `CHECK`s, so the test of every shape of today proves something.
    let check: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_ne!(check, "ok");
    let before = rows(&connection);
    let rowid: i64 = connection
        .query_row(
            "SELECT rowid FROM record_changes WHERE length(key_id) = 17",
            [],
            |row| row.get(0),
        )
        .unwrap();
    drop(connection);

    let store = crate::state_file::testing::control(dir.path()).unwrap();
    assert_eq!(rows(&store.lock_for_tests()), before);
    let owed: Vec<String> = store
        .owed_record_changes()
        .unwrap()
        .into_iter()
        .map(|row| match row {
            Err(StoreError::Unreadable { id, .. }) => id,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(owed, [hex(&key(0x21)), format!("row {rowid}")]);

    let connection = store.lock_for_tests();
    let ignored: i64 = connection
        .query_row("PRAGMA ignore_check_constraints", [], |row| row.get(0))
        .unwrap();
    assert_eq!(ignored, 0);
    drop(connection);
    insert_command(&store, &command_of(key(0x23)), "failed", Some("x"));
    let mut columns = with_line("change", "refused");
    columns.push(("list", "'other'".to_string()));
    let error = store
        .lock_for_tests()
        .execute(&row_sql(0x23, "refused", &columns), [])
        .unwrap_err();
    assert!(refused_by(&error, "list IN"), "{error}");
}

/// A value of another class than its column stops the migration before the copy, with a message
/// that names its row and its column, so `STRICT` never changes it in silence:
/// a flag of `REAL` 0.0, which counts against the shared quotas and would become a 0 that does
/// not, a `TEXT` era, and a `REAL` era of 1.0, which would become a 1 that reads. The ledger stays
/// at 22, whole, and once the value is mended the next open migrates.
/// Breaks: the check out of the migration, which copies the flag and the era of 1.0 changed.
#[test]
fn a_value_of_another_class_stops_the_migration_and_leaves_22_whole() {
    // The fixture plants damage in the schema of the ledger at 22, which the hold of an open
    // refuses before the steps, so the test runs the steps itself: the migration meets the damage
    // on its own.
    for (octet, damage, column, mend) in [
        (
            4,
            "counts_shared_quotas = 0.0",
            "counts_shared_quotas",
            "counts_shared_quotas = 0",
        ),
        (10, "era = 'x'", "era", "era = 2"),
        (2, "era = 1.0", "era", "era = 1"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = ledger_at_22(dir.path());
        let damaged = |sql: &str| {
            let connection = Connection::open(&path).unwrap();
            connection
                .execute_batch(
                    "DROP TRIGGER IF EXISTS record_change_keeps_its_era;
                     DROP TRIGGER IF EXISTS record_change_settles_once;",
                )
                .unwrap();
            run(
                &connection,
                &format!("UPDATE record_changes SET {sql} WHERE key_id = ?1"),
                octet,
            )
            .unwrap();
        };
        let rowid: i64 = {
            let connection = Connection::open(&path).unwrap();
            loosen_at(&connection);
            connection
                .query_row(
                    "SELECT rowid FROM record_changes WHERE key_id = ?1",
                    [key(octet).as_slice()],
                    |row| row.get(0),
                )
                .unwrap()
        };
        damaged(damage);
        let (before, other, all) = {
            let connection = Connection::open(&path).unwrap();
            (rows(&connection), others(&connection), schema(&connection))
        };

        let error = migrated(&path).unwrap_err();
        let named = format!("row {rowid} ({column})");
        assert!(
            matches!(
                &error,
                StoreError::MigrationFailed { version: 23, problem, .. }
                    if problem.contains(&named) && problem.contains("another class")
            ),
            "{damage}: {error:?}"
        );
        assert_eq!(version(&path), 22);
        {
            let connection = Connection::open(&path).unwrap();
            assert_eq!(rows(&connection), before, "{damage}");
            assert_eq!(others(&connection), other, "{damage}");
            assert_eq!(schema(&connection), all, "{damage}");
        }
        damaged(mend);
        migrated(&path).unwrap();
        assert_eq!(version(&path), 34, "{damage}");
        drop(crate::state_file::testing::control(dir.path()).unwrap());
    }
}

/// A ledger at 22 with `count` rows settled `unchanged`, each with a body of `body` random
/// octets, and their commands and zones, in a state file, whose `auto_vacuum` is `INCREMENTAL`,
/// its log folded in. Its path.
fn full_window(dir: &Path, count: u32, body: usize) -> PathBuf {
    let path = dir.join(FILE);
    let connection = open(&path, Durability::Flush, &MIGRATIONS[..22]).unwrap();
    connection
        .execute_batch("PRAGMA foreign_keys = OFF; BEGIN;")
        .unwrap();
    for at in 0..count {
        let octets = (u128::from(at) + 1).to_be_bytes();
        let id = command_of(octets);
        connection
            .execute(
                "INSERT INTO commands (id, origin, summary, state, received_at)
                 VALUES (?1, 'api', 'a change of records', 'activated', 100)",
                [&id],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO command_zones (command, zone) VALUES (?1, 'example-test')",
                [&id],
            )
            .unwrap();
        connection
            .execute(
                &format!(
                    "INSERT INTO record_changes (key_id, command, caller, fingerprint, revision,
                        result, settled_at, outcomes, serial, version, status, body)
                     VALUES (?1, ?2, 'account-1', x'{}', 4, 'unchanged', 100, x'01', 1, x'{}',
                             200, randomblob({body}))",
                    "11".repeat(32),
                    "05".repeat(16)
                ),
                rusqlite::params![octets.as_slice(), id],
            )
            .unwrap();
    }
    connection
        .execute_batch("COMMIT; PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
    path
}

/// The size of the file `name` beside the ledger in `dir`, 0 where it is not there.
fn size(dir: &Path, name: &str) -> u64 {
    std::fs::metadata(dir.join(name)).map_or(0, |metadata| metadata.len())
}

/// After migration 23, the open gives the pages of the old table back and cuts the log, so the
/// file keeps about its size of before and the log holds nothing. A reader that holds the log
/// stops the give-back, and the start goes on.
/// Breaks: no give-back after the step, so the file is about twice its size and the log as large.
#[test]
fn the_rebuild_gives_its_space_back() {
    let wal = format!("{FILE}-wal");
    let incremental = tempfile::tempdir().unwrap();
    full_window(incremental.path(), 2_000, 8_192);
    let file = size(incremental.path(), FILE);
    assert!(file > 16_000_000, "{file}");
    let store = crate::state_file::testing::control(incremental.path()).unwrap();
    let free: i64 = store
        .lock_for_tests()
        .query_row("PRAGMA freelist_count", [], |row| row.get(0))
        .unwrap();
    assert_eq!(free, 0);
    assert!(size(incremental.path(), FILE) < file + file / 10, "{file}");
    assert_eq!(size(incremental.path(), &wal), 0);
    drop(store);

    let held = tempfile::tempdir().unwrap();
    let path = full_window(held.path(), 200, 8_192);
    let reader = Connection::open(&path).unwrap();
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM commands;")
        .unwrap();
    let store = crate::state_file::testing::control(held.path()).unwrap();
    assert!(size(held.path(), &wal) > 0);
    assert_eq!(version(&path), 34);
    drop(reader);
    drop(store);
}

/// The give-back after migration 23 runs in the write queue of the process. Each chunk is a long
/// write: behind a long write that holds the slot, the first chunk waits for its end and then for
/// its gap. Each checkpoint takes a place in the queue: behind a writer that holds its place, the
/// first one waits for its end. A checkpoint follows each chunk, and one more cuts the log at the
/// end, so the free list ends at 0 and the log holds nothing. It runs alone, as it holds the queue
/// of the process for seconds. Breaks: a chunk on `ask()` in place of `ask_long()`, a direct
/// `PRAGMA incremental_vacuum` on the connection, a direct `PRAGMA wal_checkpoint(PASSIVE)` after a
/// chunk, and a direct `PRAGMA wal_checkpoint(TRUNCATE)` at the end.
#[test]
fn the_give_back_runs_in_the_write_queue() {
    if !alone("control::record_changes::rebuild::tests::the_give_back_runs_in_the_write_queue") {
        return;
    }
    let hold = Duration::from_secs(2);
    let dir = tempfile::tempdir().unwrap();
    full_window(dir.path(), 3_000, 16_384);
    let long = Rc::new(Cell::new(None));
    let short = Rc::new(Cell::new(None));
    let noted = Rc::clone(&long);
    before(GiveBack::Chunk, move || {
        noted.set(Some(held_for(hold, true)))
    });
    let noted = Rc::clone(&short);
    before(GiveBack::Checkpoint, move || {
        noted.set(Some(held_for(hold, false)))
    });
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let steps = given_back();
    let kinds: Vec<GiveBack> = steps.iter().map(|(kind, _)| *kind).collect();
    let chunks = kinds
        .iter()
        .filter(|kind| **kind == GiveBack::Chunk)
        .count();
    assert!(chunks >= 3, "{kinds:?}");
    let mut expected = [GiveBack::Chunk, GiveBack::Checkpoint].repeat(chunks);
    expected.push(GiveBack::Checkpoint);
    assert_eq!(kinds, expected);
    let ended = |kind: GiveBack| steps.iter().find(|(step, _)| *step == kind).unwrap().1;
    let long = long.get().unwrap();
    assert!(
        ended(GiveBack::Chunk) >= long + hold + hold / 2,
        "the first chunk waits for the slot and its gap: {:?}",
        ended(GiveBack::Chunk).duration_since(long)
    );
    let short = short.get().unwrap();
    assert!(
        ended(GiveBack::Checkpoint) >= short + hold,
        "the first checkpoint waits for its place: {:?}",
        ended(GiveBack::Checkpoint).duration_since(short)
    );
    let free: i64 = store
        .lock_for_tests()
        .query_row("PRAGMA freelist_count", [], |row| row.get(0))
        .unwrap();
    assert_eq!(free, 0);
    assert_eq!(size(dir.path(), &format!("{FILE}-wal")), 0);
}

/// The time and the size of the rebuild of a full window: `TADORU_REBUILD_ROWS` rows, 20,000 by
/// default, each settled `unchanged` with a body of 16 KiB, and what the give-back leaves. Run by
/// hand, in release:
/// `cargo test --release -p state --lib rebuild::tests::measure -- --ignored --nocapture`.
#[test]
#[ignore = "a measure, run by hand"]
fn measure_the_rebuild_of_a_full_window() {
    let count: u32 = std::env::var("TADORU_REBUILD_ROWS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(20_000);
    let dir = tempfile::tempdir().unwrap();
    full_window(dir.path(), count, 16_384);
    let file = size(dir.path(), FILE);
    let started = Instant::now();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let took = started.elapsed();
    eprintln!(
        "rows {count}, file before {file} bytes, after {} bytes, WAL after the open {} bytes, \
         rebuild and give-back {took:?}, SQLite {}",
        size(dir.path(), FILE),
        size(dir.path(), &format!("{FILE}-wal")),
        rusqlite::version()
    );
    drop(store);
}
