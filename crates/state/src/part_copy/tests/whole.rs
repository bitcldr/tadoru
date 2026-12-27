//! The copy from a whole state file, from a read of the caller, and the attach of a source.

use std::path::{Path, PathBuf};

use rusqlite::Connection;
use sqlite_base::part::{self, Part};

use super::refusals::unread;
use super::{PARTS, alone, copied, fill, largest_rows_copy, steps};
use crate::part_copy::{PartCopy, Source, attach, copy};

/// A whole state file, with every part of this crate.
fn whole(dir: &Path) -> PathBuf {
    super::file_of(dir, "whole.sqlite", &PARTS)
}

/// A row of each part at its largest valid size, through a whole file, as the salvage and the
/// restore of the node copy it, comes back whole. Break: a limit of the length of 1 MiB.
#[test]
fn a_whole_file_keeps_a_row_of_each_part_at_its_largest_valid_size() {
    let dir = tempfile::tempdir().unwrap();
    let path = whole(dir.path());
    let writer = Connection::open(&path).unwrap();
    for part in PARTS {
        fill(&writer, part);
    }
    drop(writer);
    for part in PARTS {
        largest_rows_copy(dir.path(), &path, part, Source::Whole);
    }
}

/// Each part copies from a whole file of the real steps of the four stores: no text of another
/// part, such as the `'applied'` of a trigger of the ledger, reads as a name of a table of the
/// witness. Break: take every text in single quotes for a name, and the copy of `serials` refuses
/// a healthy file.
#[test]
fn each_part_copies_from_a_healthy_whole_file_of_the_real_steps() {
    let dir = tempfile::tempdir().unwrap();
    let whole = whole(dir.path());
    for part in PARTS {
        let (result, _) = copied(dir.path(), &whole, part, Source::Whole);
        result.unwrap_or_else(|error| panic!("{part}: {error}"));
    }
}

/// A whole file with a trigger of another part that writes a table of this part, by a word, by a
/// name in quotes in another case, or by a text in single quotes where a name stands, refuses the
/// copy of this part, and the copy of the part that the trigger is on. The other parts read.
/// Break: leave out the scan of the text of another part, and the copy of the times takes the file.
#[test]
fn a_whole_file_with_a_trigger_of_another_part_that_names_the_part_refuses() {
    for body in [
        "DELETE FROM points",
        "DELETE FROM \"Times\"",
        "DELETE FROM 'points'",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let source = whole(dir.path());
        Connection::open(&source)
            .unwrap()
            .execute_batch(&format!(
                "CREATE TRIGGER on_accounts AFTER INSERT ON accounts BEGIN {body}; END"
            ))
            .unwrap();
        let problem = unread(&source, Part::RecordTimes, Source::Whole);
        assert!(problem.contains("a table of the part"), "{body}: {problem}");
        unread(&source, Part::Auth, Source::Whole);
        let (control, _) = copied(dir.path(), &source, Part::Control, Source::Whole);
        control.unwrap_or_else(|error| panic!("{body}: {error}"));
    }
}

/// Two parts copied in one read transaction of the caller, as a backup copies `control` and `auth`
/// from one point of the file, into two new files attached beside it, see the file as it was at
/// the first read, whatever a writer commits between the two copies. Break: let the copy commit a
/// transaction of its own inside the one of the caller, and it fails.
#[test]
fn two_parts_copy_from_one_read_of_the_caller() {
    let dir = tempfile::tempdir().unwrap();
    let source = whole(dir.path());
    let writer = Connection::open(&source).unwrap();
    let mode: String = writer
        .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    let connection = Connection::open(&source).unwrap();
    for (name, schema) in [
        ("control-copy.sqlite", "control_copy"),
        ("auth-copy.sqlite", "auth_copy"),
    ] {
        drop(part::make(&dir.path().join(name)).unwrap());
        connection
            .execute(
                "ATTACH DATABASE ?1 AS ?2",
                rusqlite::params![dir.path().join(name).to_str().unwrap(), schema],
            )
            .unwrap();
    }
    connection
        .execute_batch("PRAGMA foreign_keys = OFF; BEGIN")
        .unwrap();
    let accounts: i64 = connection
        .query_row("SELECT count(*) FROM main.accounts", [], |row| row.get(0))
        .unwrap();
    assert_eq!(accounts, 0);
    writer
        .execute(
            "INSERT INTO accounts
                 (id, name, role, display, verifier, created_at, updated_at)
             VALUES ('a1', 'one', 'administrator', NULL, NULL, 1, 1)",
            [],
        )
        .unwrap();
    let plan = |part, into| PartCopy {
        part,
        steps: steps(part),
        from: "main",
        into,
        source: Source::Whole,
    };
    copy(&connection, &plan(Part::Control, "control_copy"), || Ok(())).unwrap();
    writer
        .execute_batch(
            "INSERT INTO accounts
                 (id, name, role, display, verifier, created_at, updated_at)
             VALUES ('a2', 'two', 'administrator', NULL, NULL, 1, 1);
             INSERT INTO commands (id, revision, origin, summary, state, received_at)
               VALUES ('c1', 1, 'api', 's', 'activated', 1)",
        )
        .unwrap();
    copy(&connection, &plan(Part::Auth, "auth_copy"), || Ok(())).unwrap();
    assert!(
        !connection.is_autocommit(),
        "the read of the caller stays open"
    );
    connection.execute_batch("COMMIT").unwrap();
    let count = |table: &str| -> i64 {
        connection
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap()
    };
    assert_eq!(count("auth_copy.accounts"), 0);
    assert_eq!(count("control_copy.commands"), 0);
    assert_eq!(count("main.accounts"), 2);
    let versions: Vec<String> = ["control_copy", "auth_copy"]
        .iter()
        .map(|schema| {
            connection
                .query_row(
                    &format!("SELECT part FROM {schema}.schema_parts"),
                    [],
                    |row| row.get(0),
                )
                .unwrap()
        })
        .collect();
    assert_eq!(versions, ["control", "auth"]);
}

/// The attach of a source reads a path that holds a `?`, a `#` and a `%` as the path, makes no file
/// where none stands, and opens the file to read alone. Break: put the path in the `file:` name
/// as it is, and the attach opens another file.
#[test]
fn the_attach_of_a_source_reads_its_own_path_alone() {
    let dir = tempfile::tempdir().unwrap();
    let odd = dir.path().join("a?b#c%d");
    std::fs::create_dir(&odd).unwrap();
    let source = alone(&odd, Part::RecordTimes);
    let connection = Connection::open_in_memory().unwrap();
    attach(&connection, &source, "source").unwrap();
    let points: i64 = connection
        .query_row("SELECT count(*) FROM source.points", [], |row| row.get(0))
        .unwrap();
    assert_eq!(points, 0);
    let written = connection.execute("DELETE FROM source.points", []);
    assert!(written.is_err(), "the source is read alone");

    let missing = dir.path().join("missing.sqlite");
    let refused = attach(&connection, &missing, "other");
    assert!(refused.is_err());
    assert!(!missing.exists(), "the attach makes no file");
    let refused = attach(&connection, &source, "main");
    assert!(refused.is_err());
}

/// An index of another part whose text names a table of the part refuses the copy of the part
/// from a whole file, as a trigger or a view does. An index whose row names a table of another
/// part while its text puts it on a table of this part never reaches the copy: SQLite refuses that
/// schema at the attach as damage. Break: read the text of the triggers and the views of another
/// part alone, and the copy of the times takes the file.
#[test]
fn a_whole_file_with_an_index_of_another_part_that_names_the_part_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let source = whole(dir.path());
    Connection::open(&source)
        .unwrap()
        .execute_batch(
            "ALTER TABLE accounts ADD COLUMN points TEXT;
             CREATE INDEX crafted ON accounts (points);",
        )
        .unwrap();
    let problem = unread(&source, Part::RecordTimes, Source::Whole);
    assert!(
        problem.contains("\"crafted\"") && problem.contains("points"),
        "{problem}"
    );

    let other = tempfile::tempdir().unwrap();
    let source = whole(other.path());
    Connection::open(&source)
        .unwrap()
        .execute_batch(
            "CREATE INDEX crafted ON points (revision);
             PRAGMA writable_schema = ON;
             UPDATE sqlite_master SET tbl_name = 'accounts' WHERE name = 'crafted';",
        )
        .unwrap();
    let connection = Connection::open_in_memory().unwrap();
    let refused = attach(&connection, &source, "source").unwrap_err();
    assert!(
        matches!(&refused, sqlite_base::StoreError::NotADatabase { .. }),
        "{refused}"
    );
}

/// A cell of the schema of a source past the longest value of the copy refuses at the attach, as a
/// file that does not read, and the connection takes its own limit back. Break: attach with no
/// limit, and SQLite reads the whole cell into memory and the attach takes the source.
#[test]
fn the_attach_refuses_a_schema_cell_past_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let source = alone(dir.path(), Part::RecordTimes);
    let writer = Connection::open(&source).unwrap();
    writer
        .execute_batch(
            "PRAGMA writable_schema = ON;
             UPDATE sqlite_master SET sql = sql || ' /*' || hex(zeroblob(8388609)) || '*/'
              WHERE name = 'points';",
        )
        .unwrap();
    drop(writer);
    let connection = Connection::open_in_memory().unwrap();
    let before = connection
        .limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH)
        .unwrap();
    let refused = attach(&connection, &source, "source").unwrap_err();
    assert!(
        matches!(&refused, sqlite_base::StoreError::NotADatabase { .. }),
        "{refused}"
    );
    assert_eq!(
        connection
            .limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH)
            .unwrap(),
        before
    );
}

/// No object of the steps of a part, at any version that a source can name, names a table of
/// another part in the eyes of the scan: each object that is not a table, of the reference of each
/// part at each prefix of its steps, is read for each other part. So a whole file of a healthy
/// state root at any version never refuses a part by the scan. Break: take every text in single
/// quotes for a name, and the `'applied'` of a trigger of the ledger names the witness.
#[test]
fn no_object_of_any_version_of_a_part_names_a_table_of_another_part() {
    let mut read = 0;
    for part in PARTS {
        for step in steps(part) {
            let reference = crate::part_copy::schema::reference(steps(part), step.version).unwrap();
            let objects = crate::part_copy::schema::objects(&reference, "main").unwrap();
            for object in objects.iter().filter(|object| object.kind != "table") {
                let Some(sql) = object.sql.as_deref() else {
                    continue;
                };
                read += 1;
                for other in PARTS.into_iter().filter(|other| *other != part) {
                    assert_eq!(
                        crate::part_copy::scan::named(sql, other),
                        None,
                        "{part} at version {}: {object} names a table of {other}",
                        step.version
                    );
                }
            }
        }
    }
    assert!(read > 100, "{read} objects read");
}
