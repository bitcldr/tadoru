//! The open of a part of the one state file: the pragmas that each connection reads back, the
//! versions of the parts, the files that an open refuses and leaves as they were, the modes of the
//! file and its side files, the locks of another connection of the process, and the steps of a
//! part that stay inside it. The unit tests of the crate hold the authorizer case by case.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "parts/fixtures.rs"]
mod fixtures;
#[path = "parts/locks.rs"]
mod locks;
#[path = "parts/refusals.rs"]
mod refusals;

use std::time::Duration;

use fixtures::{administrator, open, root, root_with, steps};
use rusqlite::Connection;
use sqlite_base::StoreError;
use sqlite_base::open::Migration;
use sqlite_base::part::{self, Busy, Part};

/// The pragmas of a connection of a part, read with its authorizer taken off: `journal_mode`,
/// `synchronous`, `fullfsync`, `checkpoint_fullfsync`, `page_size`, `auto_vacuum`, `secure_delete`, `journal_size_limit`,
/// `busy_timeout`, `foreign_keys`, `wal_autocheckpoint` and `application_id`.
fn pragmas(connection: &mut Connection) -> Vec<(&'static str, String)> {
    connection
        .authorizer(None::<fn(rusqlite::hooks::AuthContext<'_>) -> rusqlite::hooks::Authorization>)
        .unwrap();
    [
        "journal_mode",
        "synchronous",
        "fullfsync",
        "checkpoint_fullfsync",
        "page_size",
        "auto_vacuum",
        "secure_delete",
        "journal_size_limit",
        "busy_timeout",
        "foreign_keys",
        "wal_autocheckpoint",
        "application_id",
    ]
    .into_iter()
    .map(|pragma| {
        let value: rusqlite::types::Value = connection
            .query_row(&format!("PRAGMA {pragma}"), [], |row| row.get(0))
            .unwrap();
        let value = match value {
            rusqlite::types::Value::Integer(value) => value.to_string(),
            rusqlite::types::Value::Text(value) => value,
            other => format!("{other:?}"),
        };
        (pragma, value)
    })
    .collect()
}

/// What each part reads back: WAL, `synchronous` by the part, the full syncs of macOS, a page of 4096 bytes,
/// `INCREMENTAL`, `secure_delete = ON`, a log of 1 MiB, the wait, keys on, the default checkpoint
/// and "TDST".
fn expected(part: Part, busy: &str) -> Vec<(&'static str, String)> {
    let apple = if cfg!(target_vendor = "apple") {
        "1"
    } else {
        "0"
    };
    let (synchronous, commits, checkpoints) = match part {
        Part::RecordTimes => ("1", "0", apple),
        _ => ("2", apple, "0"),
    };
    [
        ("journal_mode", "wal"),
        ("synchronous", synchronous),
        ("fullfsync", commits),
        ("checkpoint_fullfsync", checkpoints),
        ("page_size", "4096"),
        ("auto_vacuum", "2"),
        ("secure_delete", "1"),
        ("journal_size_limit", "1048576"),
        ("busy_timeout", busy),
        ("foreign_keys", "1"),
        ("wal_autocheckpoint", "1000"),
        ("application_id", "1413763924"),
    ]
    .into_iter()
    .map(|(pragma, value)| (pragma, value.to_owned()))
    .collect()
}

/// Each pragma of a part reads back on a connection of each part: on a new file, which a make
/// leaves in rollback-journal mode, and on a file that a rewrite left in that mode after it had
/// written in write-ahead logging. Break: `secure_delete = FAST`, and every part reads 2; skip
/// `journal_mode = WAL`, and both files read `delete`; `NORMAL` for every part, and `auth` reads 1.
#[test]
fn each_pragma_reads_back_on_each_part_on_a_new_file_and_a_file_in_rollback_mode() {
    for part in Part::ALL {
        for rolled_back in [false, true] {
            let (dir, path) = root_with(&[part]);
            if rolled_back {
                drop(open(dir.path(), part));
                let back = administrator(&path);
                let mode: String = back
                    .query_row("PRAGMA journal_mode = DELETE", [], |row| row.get(0))
                    .unwrap();
                assert_eq!(mode, "delete");
            }
            let mut connection = open(dir.path(), part);
            assert_eq!(
                pragmas(&mut connection),
                expected(part, "0"),
                "{part}, rolled back {rolled_back}"
            );
        }
    }
}

/// A part opened for a person beside the server waits with the busy timeout that it asks for, and
/// one opened for the server waits with none. Break: set the timeout of `Timeout` for both.
#[test]
fn the_wait_of_a_part_is_the_one_that_it_asks_for() {
    let (dir, _path) = root();
    let mut handled =
        part::open_part(dir.path(), Part::Auth, &steps(Part::Auth), Busy::Handled).unwrap();
    let mut timed = part::open_part(
        dir.path(),
        Part::Auth,
        &steps(Part::Auth),
        Busy::Timeout(Duration::from_secs(30)),
    )
    .unwrap();
    assert_eq!(pragmas(&mut handled), expected(Part::Auth, "0"));
    assert_eq!(pragmas(&mut timed), expected(Part::Auth, "30000"));
}

/// The version of each part of a file, by its row of `schema_parts`.
fn versions(path: &std::path::Path) -> Vec<(String, u32)> {
    let connection = administrator(path);
    let mut statement = connection
        .prepare("SELECT part, version FROM schema_parts ORDER BY part")
        .unwrap();
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// Two parts migrate the same file in either order, each to its own version, and a part at a later
/// version than the build refuses alone: the other parts of the file still open. Break: one
/// version for the whole file, and the second part to open finds the version of the first.
#[test]
fn two_parts_migrate_one_file_in_either_order_and_a_later_part_refuses_alone() {
    for order in [[Part::Auth, Part::Control], [Part::Control, Part::Auth]] {
        let (dir, path) = root_with(&[]);
        for part in order {
            drop(open(dir.path(), part));
        }
        assert_eq!(
            versions(&path),
            [(String::from("auth"), 2), (String::from("control"), 2)],
            "{order:?}"
        );
        // The second part takes a step that the first part does not have.
        let mut more = steps(Part::Auth);
        more.push(Migration {
            version: 3,
            statements: "CREATE INDEX tokens_by_value ON tokens (value)",
        });
        drop(part::open_part(dir.path(), Part::Auth, &more, Busy::Handled).unwrap());
        assert_eq!(
            versions(&path),
            [(String::from("auth"), 3), (String::from("control"), 2)],
            "{order:?}"
        );
    }

    let (dir, path) = root();
    administrator(&path)
        .execute(
            "UPDATE schema_parts SET version = 9 WHERE part = 'serials'",
            [],
        )
        .unwrap();
    let refused = part::open_part(
        dir.path(),
        Part::Serials,
        &steps(Part::Serials),
        Busy::Handled,
    )
    .unwrap_err();
    assert!(
        matches!(
            refused,
            StoreError::PartFromTheFuture {
                part: "serials",
                found: 9,
                known: 2,
                ..
            }
        ),
        "{refused}"
    );
    for part in Part::ALL.into_iter().filter(|part| *part != Part::Serials) {
        drop(open(dir.path(), part));
    }
}

/// The objects of a file that name a table of `part`, and every other object, by its kind, its
/// name, its table and its text.
type Objects = Vec<(String, String, String, Option<String>)>;

/// The objects of the file outside `part`, the rows of `schema_parts` of the other parts, the rows
/// of `sqlite_sequence` of the other tables, and every row of each table of another part.
fn outside(connection: &Connection, part: Part) -> (Objects, Vec<String>) {
    let own = fixtures::tables(part);
    let mine = |table: &str| own.iter().any(|t| t.eq_ignore_ascii_case(table));
    let mut statement = connection
        .prepare("SELECT type, name, tbl_name, sql FROM main.sqlite_master ORDER BY name")
        .unwrap();
    let objects: Objects = statement
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .unwrap()
        .map(Result::unwrap)
        .filter(|(_, _, table, _): &(String, String, String, Option<String>)| !mine(table))
        .collect();
    // `sqlite_sequence` is shared: the first table with `AUTOINCREMENT` of any part makes it, and
    // its rows of the other tables are held below.
    let sequence = objects
        .iter()
        .any(|(_, name, _, _)| name == "sqlite_sequence");
    let objects: Objects = objects
        .into_iter()
        .filter(|(_, name, _, _)| name != "sqlite_sequence")
        .collect();
    let mut rows = Vec::new();
    for (other, tables) in fixtures::TABLES.iter().filter(|(other, _)| *other != part) {
        let row: Option<u32> = connection
            .query_row(
                "SELECT version FROM schema_parts WHERE part = ?1",
                [other.name()],
                |row| row.get(0),
            )
            .ok();
        rows.push(format!("{other} at {row:?}"));
        for table in *tables {
            let mut select = connection
                .prepare(&format!("SELECT id, value FROM {table} ORDER BY id"))
                .unwrap();
            let held: Vec<(i64, Option<String>)> = select
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            rows.push(format!("{table}: {held:?}"));
        }
    }
    // `sqlite_sequence` stands once a table with `AUTOINCREMENT` does.
    let mut keys = Vec::new();
    if sequence {
        let mut sequence = connection
            .prepare("SELECT name, seq FROM sqlite_sequence ORDER BY name")
            .unwrap();
        keys = sequence
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .unwrap()
            .map(Result::unwrap)
            .filter(|(table, _)| !mine(table))
            .collect();
    }
    rows.push(format!("keys: {keys:?}"));
    (objects, rows)
}

/// Whether each step of `migrations` of `part`, run on a file that holds every other part with a
/// row in each of its tables, keeps the outside of `part` as it was, and makes only objects of
/// `part`.
fn steps_stay_inside(part: Part, migrations: &[Migration]) -> Result<(), String> {
    let others: Vec<Part> = Part::ALL.into_iter().filter(|p| *p != part).collect();
    let (_dir, path) = root_with(&others);
    let connection = administrator(&path);
    for other in &others {
        for table in fixtures::tables(*other) {
            connection
                .execute(&format!("INSERT INTO {table} (value) VALUES ('kept')"), [])
                .unwrap();
        }
    }
    let before = outside(&connection, part);
    for at in 1..=migrations.len() {
        part::migrate_part(&connection, &path, part, &migrations[..at])
            .map_err(|error| error.to_string())?;
        if outside(&connection, part) != before {
            return Err(format!("step {at} of {part} changed another part"));
        }
    }
    Ok(())
}

/// The steps of each part, run on a file that holds every other part, change only the objects of
/// the part and its own row of `schema_parts`. A step that writes a row, a key of
/// `AUTOINCREMENT`, an object or the version of another part fails the check, so the check can
/// fail. Break: compare the objects alone, and the step that deletes a row of another part passes.
#[test]
fn the_steps_of_each_part_change_only_that_part() {
    for part in Part::ALL {
        assert_eq!(steps_stay_inside(part, &steps(part)), Ok(()), "{part}");
    }

    let breaks = [
        "DELETE FROM accounts",
        "UPDATE sessions SET value = 'changed'",
        "UPDATE sqlite_sequence SET seq = seq + 1 WHERE name = 'journals'",
        "CREATE INDEX accounts_by_owner ON tokens (owner)",
        "DROP TRIGGER accounts_noted",
        "UPDATE schema_parts SET version = 1 WHERE part = 'auth'",
    ];
    for statements in breaks {
        let mut migrations = steps(Part::RecordTimes);
        migrations.push(Migration {
            version: 3,
            statements,
        });
        let found = steps_stay_inside(Part::RecordTimes, &migrations);
        assert_eq!(
            found,
            Err(String::from("step 3 of record_times changed another part")),
            "{statements}"
        );
    }
}

/// A step that leaves a temporary table with the name of a table of the part refuses the open: an
/// unqualified read would reach it, and the authorizer sees such a read of no column with no name
/// of a database. Break: drop the look at `temp` after the migration, and the open answers a
/// connection whose `accounts` is the temporary one.
#[test]
fn a_migration_that_leaves_a_temporary_object_refuses_the_open() {
    let (dir, _path) = root_with(&[]);
    let mut migrations = steps(Part::Auth);
    migrations.push(Migration {
        version: 3,
        statements: "CREATE TEMP TABLE accounts (id INTEGER PRIMARY KEY, value TEXT)",
    });
    let refused = part::open_part(dir.path(), Part::Auth, &migrations, Busy::Handled).unwrap_err();
    assert!(
        matches!(refused, StoreError::Unopenable { .. }),
        "{refused}"
    );
}

/// The connection that an open gives carries the authorizer of its part: a read of a table of
/// another part fails at its prepare, and a read of its own table prepares. Break: drop the install
/// of the authorizer at the end of the open.
#[test]
fn the_open_gives_a_connection_that_reaches_its_part_alone() {
    let (dir, _path) = root();
    for part in Part::ALL {
        let connection = open(dir.path(), part);
        let (_, foreign) = fixtures::other(part);
        let refused = connection
            .prepare(&format!("SELECT value FROM {foreign}"))
            .unwrap_err();
        assert!(fixtures::denied(&refused), "{part}: {refused}");
        connection
            .prepare(&format!("SELECT value FROM {}", fixtures::tables(part)[0]))
            .unwrap();
    }
}
