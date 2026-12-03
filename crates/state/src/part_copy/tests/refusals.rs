//! The copy refuses a source that is not the part as this build makes it, and runs no text of it.

use std::path::Path;

use rusqlite::Connection;
use sqlite_base::open::Migration;
use sqlite_base::part::Part;

use super::{alone, attached, copied, steps, tables, target};
use crate::part_copy::{CopyError, PartCopy, Source, copy};

/// Replace the text of the object `name` in `sqlite_master` of `path`, as a file of another source
/// can hold any text there.
fn rewrite_text(path: &Path, name: &str, change: impl FnOnce(&str) -> String) {
    let connection = Connection::open(path).unwrap();
    let sql: String = connection
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name = ?1",
            [name],
            |row| row.get(0),
        )
        .unwrap();
    connection
        .execute_batch("PRAGMA writable_schema = ON")
        .unwrap();
    connection
        .execute(
            "UPDATE sqlite_master SET sql = ?2 WHERE name = ?1",
            [name, &change(&sql)],
        )
        .unwrap();
}

/// The copy of `part` from `path` refuses as a part that does not read, and leaves nothing of the
/// part in the new file. Gives the words of the refusal.
pub(super) fn unread(path: &Path, part: Part, shape: Source) -> String {
    let dir = path.parent().unwrap();
    let (found, connection) = copied(dir, path, part, shape);
    let problem = match found {
        Err(CopyError::Unread {
            part: refused,
            problem,
        }) => {
            assert_eq!(refused, part);
            problem
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(
        tables(&connection, "main", part),
        Vec::<String>::new(),
        "{problem}"
    );
    let versions: i64 = connection
        .query_row("SELECT count(*) FROM main.schema_parts", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(versions, 0, "{problem}");
    problem
}

/// A table whose text lost a `CHECK`, an extra trigger on a table of the part, and a view in place
/// of a table each make a part that does not read, with the object named. Break: hold the names
/// of the objects alone, and each copies.
#[test]
fn the_copy_refuses_a_schema_that_is_not_the_one_of_the_part() {
    let dir = tempfile::tempdir().unwrap();
    let source = alone(dir.path(), Part::RecordTimes);
    rewrite_text(&source, "points", |sql| {
        let lost = sql.replace("CHECK (length(version) = 16)", "");
        assert_ne!(lost, sql);
        lost
    });
    let problem = unread(&source, Part::RecordTimes, Source::Alone);
    assert!(problem.contains("\"points\""), "{problem}");

    let source = alone(dir.path(), Part::Auth);
    Connection::open(&source)
        .unwrap()
        .execute_batch("CREATE TRIGGER extra AFTER INSERT ON accounts BEGIN SELECT 1; END")
        .unwrap();
    let problem = unread(&source, Part::Auth, Source::Alone);
    assert!(problem.contains("\"extra\""), "{problem}");

    let other = tempfile::tempdir().unwrap();
    let source = alone(other.path(), Part::RecordTimes);
    Connection::open(&source)
        .unwrap()
        .execute_batch(
            "DROP TABLE times;
             CREATE VIEW times (zone, digest, ttl, off, at) AS SELECT 'z', zeroblob(32), 1, 0, 1",
        )
        .unwrap();
    let problem = unread(&source, Part::RecordTimes, Source::Alone);
    assert!(problem.contains("\"times\""), "{problem}");
}

/// A database of a part alone that holds a table of another part with a trigger on it refuses.
/// Break: pass over an object of no part, and the copy takes the file.
#[test]
fn the_copy_refuses_a_trigger_on_a_table_of_another_part() {
    let dir = tempfile::tempdir().unwrap();
    let source = alone(dir.path(), Part::RecordTimes);
    Connection::open(&source)
        .unwrap()
        .execute_batch(
            "CREATE TABLE accounts (id TEXT);
             CREATE TRIGGER on_accounts AFTER INSERT ON accounts BEGIN DELETE FROM points; END",
        )
        .unwrap();
    let problem = unread(&source, Part::RecordTimes, Source::Alone);
    assert!(problem.contains("no object of the part"), "{problem}");
}

/// Schema text with a trailing statement does not read, and the statement never runs: it would
/// make a table in the new file. SQLite refuses such a schema at the attach, before the copy can
/// read a row of it, and the test holds that refusal and the new file empty. No break of the copy
/// reaches it: the copy makes every object from the reference, and the missing `CHECK` above holds
/// the text of a table that SQLite takes.
#[test]
fn schema_text_with_a_trailing_statement_does_not_read_and_never_runs() {
    let dir = tempfile::tempdir().unwrap();
    let source = alone(dir.path(), Part::RecordTimes);
    rewrite_text(&source, "points", |sql| {
        format!("{sql}; CREATE TABLE main.ran (x)")
    });
    let (connection, attach) = attached(dir.path(), &source);
    let refused = attach.unwrap_err();
    assert_eq!(
        refused.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseCorrupt),
        "{refused}"
    );
    let ran: i64 = connection
        .query_row(
            "SELECT count(*) FROM main.sqlite_master WHERE name = 'ran'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(ran, 0);
    assert_eq!(
        tables(&connection, "main", Part::RecordTimes),
        Vec::<String>::new()
    );
}

/// A version that no step of the build makes is a part that does not read, and a version past the
/// build is no damage: the copy refuses it as from the future. Break: take a version past the
/// build for damage, and a restore of an archive of a newer build would throw its witness away.
#[test]
fn the_copy_tells_an_unknown_version_from_a_version_past_the_build() {
    let dir = tempfile::tempdir().unwrap();
    let source = alone(dir.path(), Part::RecordTimes);
    let writer = Connection::open(&source).unwrap();
    writer
        .execute_batch("UPDATE schema_parts SET version = 2 WHERE part = 'record_times'")
        .unwrap();
    let gap = [
        Migration {
            version: 1,
            statements: steps(Part::RecordTimes)[0].statements,
        },
        Migration {
            version: 3,
            statements: "SELECT 1",
        },
    ];
    let connection = target(dir.path(), &source);
    let plan = PartCopy {
        part: Part::RecordTimes,
        steps: &gap,
        from: "source",
        into: "main",
        source: Source::Alone,
    };
    let found = copy(&connection, &plan, || Ok(()));
    assert!(
        matches!(&found, Err(CopyError::Unread { problem, .. }) if problem.contains("version is 2")),
        "{found:?}"
    );

    writer
        .execute_batch("UPDATE schema_parts SET version = 99 WHERE part = 'record_times'")
        .unwrap();
    let (found, _) = copied(dir.path(), &source, Part::RecordTimes, Source::Alone);
    assert!(
        matches!(
            found,
            Err(CopyError::FromTheFuture {
                part: Part::RecordTimes,
                found: 99,
                known: 1
            })
        ),
        "{found:?}"
    );
}

/// A value past the limit of 16 MiB is a part that does not read, and the copy holds no more of it.
/// Break: no limit, and the copy takes the row.
#[test]
fn the_copy_refuses_a_value_past_its_limit() {
    let dir = tempfile::tempdir().unwrap();
    let source = alone(dir.path(), Part::Control);
    Connection::open(&source)
        .unwrap()
        .execute(
            "INSERT INTO commands (id, revision, origin, summary, state, generation, received_at)
             VALUES ('c1', 1, 'api', 's', 'activated', zeroblob(?1), 1)",
            [super::super::MAX_VALUE_BYTES + 1],
        )
        .unwrap();
    let problem = unread(&source, Part::Control, Source::Alone);
    assert!(problem.contains("too big"), "{problem}");
}
