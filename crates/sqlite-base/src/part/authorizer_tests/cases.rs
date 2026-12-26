//! The authorizer of each part, by statement: what fails at its prepare with `SQLITE_AUTH`, and
//! what prepares.

use rusqlite::Connection;

use super::{administrator, denied, open, other, root, tables};
use crate::part::Part;

/// Each statement prepares on `connection`, or fails at its prepare with the refusal of the
/// authorizer, as `allowed` says.
fn holds(connection: &Connection, part: Part, cases: &[(String, bool)]) {
    for (sql, allowed) in cases {
        match (connection.prepare(sql), allowed) {
            (Ok(_), true) => {}
            (Err(error), false) if denied(&error) => {}
            (Ok(_), false) => panic!("{part}: {sql} prepared"),
            (Err(error), _) => panic!("{part}: {sql} failed with {error}"),
        }
    }
}

fn case(sql: String, allowed: bool) -> (String, bool) {
    (sql, allowed)
}

/// For each part: a read, a write, a delete, a `DROP` and a trigger of a table of another part fail
/// at their prepare with `SQLITE_AUTH`, and so does a check of another table. So do an explicit
/// write of `sqlite_sequence`, an `ATTACH`, a `VACUUM`, a table in `temp`, any `CREATE`, `DROP` or
/// `ALTER`, a recursive query, a table-valued pragma, the schema of `temp`, and a pragma off the
/// list. Break: allow a table by its name alone, whatever the database, and `temp.sqlite_master`
/// prepares; allow every pragma, and `secure_delete = FAST` prepares.
#[test]
fn each_part_is_refused_what_is_outside_it_at_the_prepare() {
    let (dir, _path) = root();
    for part in Part::ALL {
        let connection = open(dir.path(), part);
        let own = tables(part)[0];
        let (_, foreign) = other(part);
        let maintains = matches!(part, Part::Auth | Part::Control);
        let refused = |sql: &str| case(sql.to_owned(), false);
        let mut cases = vec![
            refused(&format!("SELECT value FROM {foreign}")),
            refused(&format!("SELECT count(*) FROM {foreign}")),
            refused(&format!("SELECT 1 FROM {foreign}")),
            refused(&format!("SELECT EXISTS (SELECT 1 FROM {foreign})")),
            refused(&format!("SELECT value FROM main.{foreign}")),
            refused(&format!("INSERT INTO {foreign} (value) VALUES ('x')")),
            refused(&format!("UPDATE {foreign} SET value = 'x'")),
            refused(&format!("DELETE FROM {foreign}")),
            refused(&format!("DROP TABLE {foreign}")),
            refused(&format!(
                "CREATE TRIGGER outside AFTER INSERT ON {foreign} BEGIN SELECT 1; END"
            )),
            refused(&format!(
                "CREATE TRIGGER inside AFTER INSERT ON {own} BEGIN DELETE FROM {foreign}; END"
            )),
            refused(&format!("PRAGMA integrity_check({foreign})")),
            refused(&format!("PRAGMA quick_check({foreign})")),
            refused(&format!("PRAGMA foreign_key_check({foreign})")),
            refused(&format!("SELECT a.value FROM {own} AS a, {foreign} AS b")),
            refused("INSERT INTO sqlite_sequence (name, seq) VALUES ('journals', 9)"),
            refused("UPDATE sqlite_sequence SET seq = 0"),
            refused("DELETE FROM sqlite_sequence"),
            refused("UPDATE schema_parts SET version = 1"),
            refused("DELETE FROM schema_parts"),
            refused("ATTACH DATABASE ':memory:' AS beside"),
            refused("DETACH DATABASE beside"),
            refused("CREATE TEMP TABLE scratch (a)"),
            refused("CREATE TEMP VIEW scratch AS SELECT 1"),
            refused("CREATE TABLE scratch (a)"),
            refused(&format!("CREATE INDEX scratch ON {own} (value)")),
            refused(&format!("CREATE VIEW scratch AS SELECT value FROM {own}")),
            refused(&format!("ALTER TABLE {own} ADD COLUMN more TEXT")),
            refused(&format!("DROP TABLE {own}")),
            refused(&format!("DROP INDEX {own}_by_value")),
            refused(&format!("REINDEX {own}")),
            refused(&format!("ANALYZE {own}")),
            refused(
                "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 3) SELECT x FROM n",
            ),
            refused(&format!("SELECT * FROM pragma_integrity_check('{own}')")),
            refused(&format!("SELECT * FROM pragma_foreign_key_check('{own}')")),
            refused("SELECT * FROM pragma_table_list"),
            refused("SELECT * FROM temp.sqlite_master"),
            refused("SELECT * FROM sqlite_temp_master"),
            refused("SELECT * FROM temp.sqlite_schema"),
            refused("PRAGMA secure_delete = FAST"),
            refused("PRAGMA secure_delete"),
            refused("PRAGMA synchronous = OFF"),
            refused("PRAGMA synchronous"),
            refused("PRAGMA fullfsync = OFF"),
            refused("PRAGMA checkpoint_fullfsync = OFF"),
            refused("PRAGMA writable_schema = ON"),
            refused("PRAGMA journal_mode = DELETE"),
            refused("PRAGMA journal_mode"),
            refused("PRAGMA foreign_keys = OFF"),
            refused("PRAGMA defer_foreign_keys = ON"),
            refused("PRAGMA ignore_check_constraints = ON"),
            refused("PRAGMA journal_size_limit = 0"),
            refused("PRAGMA application_id = 7"),
            refused("PRAGMA user_version = 7"),
            refused("PRAGMA query_only = OFF"),
            refused("PRAGMA trusted_schema = ON"),
            refused("PRAGMA integrity_check"),
            refused("PRAGMA quick_check"),
            refused("PRAGMA foreign_key_check"),
            refused("PRAGMA integrity_check(10)"),
            refused(&format!("PRAGMA temp.integrity_check({own})")),
            refused("PRAGMA table_info(sqlite_master)"),
            refused("PRAGMA wal_checkpoint(RESTART)"),
            refused("PRAGMA wal_checkpoint(FULL)"),
            refused("PRAGMA wal_checkpoint"),
            refused("PRAGMA incremental_vacuum(-1)"),
            refused("PRAGMA no_such_pragma"),
        ];
        let maintenance = [
            "PRAGMA wal_checkpoint(TRUNCATE)",
            "PRAGMA wal_checkpoint(passive)",
            "PRAGMA main.wal_checkpoint(PASSIVE)",
            "PRAGMA incremental_vacuum",
            "PRAGMA incremental_vacuum(16)",
        ];
        cases.extend(
            maintenance
                .into_iter()
                .map(|sql| case(sql.to_owned(), maintains)),
        );
        holds(&connection, part, &cases);
    }
}

/// For each part: a read of its tables with columns, with no column (`COUNT(*)`, a constant and
/// `EXISTS`), in `main` by name and with no name, in any case, a write of them, the shared reads,
/// a transaction, a savepoint, a function, and the pragmas of its list prepare. Break: refuse a
/// read with no database, and `COUNT(*)` fails; compare names with their case, and `MAIN.` fails.
#[test]
fn each_part_prepares_what_is_inside_it() {
    let (dir, _path) = root();
    for part in Part::ALL {
        let connection = open(dir.path(), part);
        let own = tables(part)[0];
        let upper = own.to_ascii_uppercase();
        let allowed = |sql: &str| case(sql.to_owned(), true);
        let cases = [
            allowed(&format!("SELECT value FROM {own}")),
            allowed(&format!("SELECT * FROM {own}")),
            allowed(&format!("SELECT count(*) FROM {own}")),
            allowed(&format!("SELECT 1 FROM {own}")),
            allowed(&format!("SELECT EXISTS (SELECT 1 FROM {own})")),
            allowed(&format!("SELECT 1 WHERE EXISTS (SELECT 1 FROM {own})")),
            allowed(&format!("SELECT max(id) FROM {own}")),
            allowed(&format!("SELECT count(*) FROM main.{own}")),
            allowed(&format!("SELECT VALUE FROM MAIN.{upper}")),
            allowed(&format!("SELECT value FROM \"{own}\"")),
            allowed(&format!("INSERT INTO {own} (value) VALUES ('x')")),
            allowed(&format!("UPDATE {own} SET value = 'y' WHERE id = 1")),
            allowed(&format!("DELETE FROM {own} WHERE id = 1")),
            allowed(&format!(
                "INSERT INTO {own} (value) VALUES ('x') ON CONFLICT DO NOTHING RETURNING id"
            )),
            allowed("SELECT version FROM schema_parts"),
            allowed("SELECT count(*) FROM schema_parts"),
            allowed("SELECT * FROM sqlite_master"),
            allowed("SELECT * FROM sqlite_schema"),
            allowed("SELECT * FROM main.sqlite_master"),
            allowed("SELECT * FROM sqlite_sequence"),
            allowed("SELECT lower('A'), length('abc'), randomblob(4)"),
            allowed("BEGIN IMMEDIATE"),
            allowed("COMMIT"),
            allowed("ROLLBACK"),
            allowed("SAVEPOINT inner_step"),
            allowed("RELEASE inner_step"),
            allowed("PRAGMA busy_timeout"),
            allowed("PRAGMA busy_timeout = 100"),
            allowed("PRAGMA journal_size_limit"),
            allowed(&format!("PRAGMA integrity_check({own})")),
            allowed(&format!("PRAGMA INTEGRITY_CHECK({upper})")),
            allowed(&format!("PRAGMA main.quick_check('{own}')")),
            allowed(&format!("PRAGMA quick_check = {own}")),
            allowed(&format!("PRAGMA foreign_key_check(\"{own}\")")),
        ];
        holds(&connection, part, &cases);
    }
}

/// A view and a trigger that an administrator made, which reach a table of another part, are
/// refused at the prepare of the statement that uses them: the authorizer is asked for each table
/// that the view reads and the trigger writes. Break: allow every action of a trigger or a view,
/// by its accessor.
#[test]
fn a_view_or_a_trigger_that_reaches_another_part_is_refused() {
    let (dir, path) = root();
    let admin = administrator(&path);
    let own = tables(Part::RecordTimes)[0];
    let (_, foreign) = other(Part::RecordTimes);
    admin
        .execute_batch(&format!(
            "CREATE VIEW {own}_beside AS SELECT value FROM {foreign};
             CREATE TRIGGER {own}_reaches AFTER UPDATE ON {own}
             BEGIN DELETE FROM {foreign}; END;"
        ))
        .unwrap();
    drop(admin);

    let connection = open(dir.path(), Part::RecordTimes);
    holds(
        &connection,
        Part::RecordTimes,
        &[
            case(format!("SELECT value FROM {own}_beside"), false),
            case(format!("UPDATE {own} SET value = 'z'"), false),
            case(format!("INSERT INTO {own} (value) VALUES ('x')"), true),
        ],
    );
}

/// A `VACUUM`, which rewrites every part of the file, and a `VACUUM INTO`, which writes a file
/// anywhere, prepare with no action that the authorizer sees, and fail at their step with its
/// refusal: SQLite attaches the database that it writes, and the authorizer denies `ATTACH`.
/// Nothing is written. Break: allow `ATTACH`, and the copy stands.
#[test]
fn a_vacuum_is_refused_at_its_step() {
    let (dir, _path) = root();
    let copy = dir.path().join("copy.sqlite");
    for part in Part::ALL {
        let connection = open(dir.path(), part);
        for sql in [
            String::from("VACUUM"),
            format!("VACUUM INTO '{}'", copy.display()),
        ] {
            let refused = connection.execute_batch(&sql).unwrap_err();
            assert!(denied(&refused), "{part}: {sql} failed with {refused}");
        }
        assert!(!copy.exists(), "{part}");
    }
}

/// An insert of `journals` moves its key in `sqlite_sequence`, which is no action of its own, and
/// the part reads it back. Break: refuse the read of `sqlite_sequence`, or count the move of the
/// key as a write of it.
#[test]
fn an_insert_of_journals_still_moves_its_key() {
    let (dir, _path) = root();
    let connection = open(dir.path(), Part::Control);
    for _ in 0..3 {
        connection
            .execute("INSERT INTO journals (value) VALUES ('a')", [])
            .unwrap();
    }
    connection.execute("DELETE FROM journals", []).unwrap();
    connection
        .execute("INSERT INTO journals (value) VALUES ('b')", [])
        .unwrap();
    let key: i64 = connection
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = 'journals'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(key, 4);
}

/// The pragmas of the list run, not only prepare: a check of a table of the part, a check of its
/// keys, a read of the limit of the log, and the maintenance of `auth`. Break: refuse the pragma
/// event that a table-valued form makes inside the statement form, and the check fails at its step.
#[test]
fn the_pragmas_of_the_list_run() {
    let (dir, _path) = root();
    let connection = open(dir.path(), Part::Auth);
    let checked: String = connection
        .query_row("PRAGMA integrity_check(accounts)", [], |row| row.get(0))
        .unwrap();
    assert_eq!(checked, "ok");
    let quick: String = connection
        .query_row("PRAGMA quick_check(sessions)", [], |row| row.get(0))
        .unwrap();
    assert_eq!(quick, "ok");
    let mut keys = connection
        .prepare("PRAGMA foreign_key_check(tokens)")
        .unwrap();
    assert!(keys.query([]).unwrap().next().unwrap().is_none());
    drop(keys);
    let limit: i64 = connection
        .query_row("PRAGMA journal_size_limit", [], |row| row.get(0))
        .unwrap();
    assert_eq!(limit, 1 << 20);
    let (busy, _, _): (i64, i64, i64) = connection
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .unwrap();
    assert_eq!(busy, 0);
    connection
        .execute_batch("PRAGMA incremental_vacuum(4)")
        .unwrap();
}
