#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use rusqlite::Connection;
use sqlite_base::open::Migration;
use sqlite_base::part::{self, Part};

use super::{CheckError, Copied, CopyError, PartCopy, Source, copy};

mod fuzzing;
mod property;
mod refusals;
mod whole;

/// The four parts of this crate.
const PARTS: [Part; 4] = [Part::Auth, Part::Control, Part::Serials, Part::RecordTimes];

/// The steps of each part of this crate.
fn steps(part: Part) -> &'static [Migration] {
    match part {
        Part::Auth => crate::auth::MIGRATIONS,
        Part::Control => crate::control::MIGRATIONS,
        Part::Serials => crate::witness::MIGRATIONS,
        Part::RecordTimes => crate::record_times::MIGRATIONS,
        Part::QueryLog => ::query_log::part::MIGRATIONS,
    }
}

/// A state file at `dir/name` that holds `parts` at the newest step of each.
fn file_of(dir: &Path, name: &str, parts: &[Part]) -> PathBuf {
    let path = dir.join(name);
    let connection = part::make(&path).unwrap();
    for &part in parts {
        part::migrate_part(&connection, &path, part, steps(part)).unwrap();
    }
    path
}

/// A database of `part` alone, as an archive carries it.
fn alone(dir: &Path, part: Part) -> PathBuf {
    file_of(dir, &format!("{part}.sqlite"), &[part])
}

/// A new file in `dir`, made as a start makes one, and the source at `source` attached to it as
/// `source`, or the error of SQLite where the attach refuses it.
fn attached(dir: &Path, source: &Path) -> (Connection, rusqlite::Result<usize>) {
    let mut n = 0;
    let path = loop {
        let path = dir.join(format!("new-{n}.sqlite"));
        if !path.exists() {
            break path;
        }
        n += 1;
    };
    let connection = part::make(&path).unwrap();
    let attach = connection.execute("ATTACH DATABASE ?1 AS source", [source.to_str().unwrap()]);
    (connection, attach)
}

/// A new file in `dir`, made as a start makes one, with the source at `source` attached as
/// `source`.
fn target(dir: &Path, source: &Path) -> Connection {
    let (connection, attach) = attached(dir, source);
    attach.unwrap();
    connection
}

/// A copy of `part` from the file `source` into a new file of `dir`, with no check of the part.
fn copied(
    dir: &Path,
    source: &Path,
    part: Part,
    shape: Source,
) -> (Result<Copied, CopyError>, Connection) {
    let connection = target(dir, source);
    let plan = PartCopy {
        part,
        steps: steps(part),
        from: "source",
        into: "main",
        source: shape,
    };
    (copy(&connection, &plan, || Ok(())), connection)
}

/// Every row of `table` in the schema `schema`, with its rowid where it has one, as text, sorted.
fn rows(connection: &Connection, schema: &str, table: &str) -> Vec<String> {
    let mut statement = connection
        .prepare(&format!("SELECT rowid, * FROM {schema}.\"{table}\""))
        .or_else(|_| connection.prepare(&format!("SELECT * FROM {schema}.\"{table}\"")))
        .unwrap();
    let width = statement.column_count();
    let mut found: Vec<String> = statement
        .query_map([], |row| {
            (0..width)
                .map(|at| row.get::<_, rusqlite::types::Value>(at))
                .collect::<rusqlite::Result<Vec<_>>>()
                .map(|row| format!("{row:?}"))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    found.sort();
    found
}

/// The tables of `part` that stand in the schema `schema`.
fn tables(connection: &Connection, schema: &str, part: Part) -> Vec<String> {
    let mut statement = connection
        .prepare(&format!(
            "SELECT name FROM {schema}.sqlite_master WHERE type = 'table' ORDER BY name"
        ))
        .unwrap();
    statement
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .filter(|name| part.holds(name))
        .collect()
}

/// Each table of `part` holds the same rows, with the same rowids, in the source and the new file.
fn same_rows(connection: &Connection, part: Part) {
    let found = tables(connection, "source", part);
    assert_eq!(tables(connection, "main", part), found, "{part}");
    for table in found {
        assert_eq!(
            rows(connection, "main", &table),
            rows(connection, "source", &table),
            "{table}"
        );
    }
}

/// A row of each part at its largest valid size, through a database of the part alone, as the
/// backup and the restore of an archive copy it: a command with a generation of 1 MiB and its
/// changes of 64 KiB, an account with the longest texts, a witness row and the times of a zone.
/// Each comes back whole. Break: a limit of the length of 1 MiB, and the command does not read.
#[test]
fn the_copy_keeps_a_row_of_each_part_at_its_largest_valid_size() {
    let dir = tempfile::tempdir().unwrap();
    for part in PARTS {
        let path = alone(dir.path(), part);
        fill(&Connection::open(&path).unwrap(), part);
        largest_rows_copy(dir.path(), &path, part, Source::Alone);
    }
}

/// The copy of `part` from `path`, which holds its largest valid row, keeps every row.
fn largest_rows_copy(dir: &Path, path: &Path, part: Part, shape: Source) {
    let (result, connection) = copied(dir, path, part, shape);
    let found = result.unwrap_or_else(|error| panic!("{part} {shape:?}: {error}"));
    assert_eq!(found.version, steps(part).last().unwrap().version, "{part}");
    assert!(found.rows >= 1, "{part}");
    same_rows(&connection, part);
}

/// The largest valid row of `part`.
fn fill(connection: &Connection, part: Part) {
    let statements = match part {
        Part::Control => format!(
            "INSERT INTO commands (id, revision, origin, summary, state, generation, received_at,
                                   changes)
             VALUES ('c1', 1, 'api', '{text}', 'activated', randomblob({generation}), 1,
                     '{changes}')",
            text = "s".repeat(4096),
            generation = 1 << 20,
            changes = "c".repeat(64 * 1024),
        ),
        Part::Auth => format!(
            "INSERT INTO accounts (id, name, role, display, verifier, created_at, updated_at)
             VALUES ('a1', '{name}', 'administrator', '{display}', '{verifier}', 1, 1)",
            name = "n".repeat(64),
            display = "d".repeat(4096),
            verifier = "v".repeat(512),
        ),
        Part::Serials => format!(
            "INSERT INTO witness (apex, name, first, serial, digest, digest_version, state,
                                  zone_id, served_at)
             VALUES (x'{apex}', '{name}', 4294967295, 4294967295, randomblob(32), 65535,
                     'served', '{zone}', 1)",
            // A name of 255 octets in wire form, the longest that there is.
            apex = [63, 63, 63, 61]
                .map(|label: usize| format!("{label:02x}{}", "01".repeat(label)))
                .concat()
                + "00",
            name = "n".repeat(1004),
            zone = "z".repeat(40),
        ),
        Part::RecordTimes => String::from(
            "INSERT INTO points (zone, version, revision, record, files, journal, sequence)
             VALUES ('z', randomblob(16), 1, randomblob(32), randomblob(32), randomblob(16), 1);
             INSERT INTO times (zone, digest, ttl, off, at)
             VALUES ('z', randomblob(32), 2147483647, 1, 253402300799)",
        ),
        Part::QueryLog => format!(
            "INSERT INTO query_log_store VALUES (1, randomblob(16), 1, 0);
             INSERT INTO query_log_ids VALUES (1, 1048577);
             INSERT INTO query_log_redactions (job, request, at, column_name, rows, who, deleted)
             VALUES (1, 0, 1, 'name', 3, '{who}', '[]')",
            who = "w".repeat(512),
        ),
    };
    connection.execute_batch(&statements).unwrap();
}

/// The rowids of a table with gaps in them, the key that `sqlite_sequence` holds for `journals`
/// past its largest row, and a settled row of `record_changes`, which the trigger
/// `record_change_starts_unsettled` refuses to insert, all come back. Break: make the triggers
/// before the rows, and the settled row does not copy; leave the rowid out of the columns, and the
/// rowids of `commands` start again at 1.
#[test]
fn the_copy_keeps_the_rowids_the_keys_and_a_row_that_a_trigger_refuses_to_insert() {
    let dir = tempfile::tempdir().unwrap();
    let source = alone(dir.path(), Part::Control);
    let writer = Connection::open(&source).unwrap();
    writer
        .execute_batch(
            "INSERT INTO commands (rowid, id, revision, origin, summary, state, received_at)
               VALUES (7, 'c7', 1, 'api', 's', 'activated', 1),
                      (42, 'c42', 2, 'api', 's', 'activated', 2);
             INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
               SELECT randomblob(16), 'z', 1, randomblob(32), 0, 1
                 FROM (SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3);
             DELETE FROM journals WHERE recorded = 3;",
        )
        .unwrap_or_else(|error| panic!("{error}"));
    settled_row(&writer);
    let keys: i64 = writer
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = 'journals'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(keys, 3);
    drop(writer);

    let (result, connection) = copied(dir.path(), &source, Part::Control, Source::Alone);
    result.unwrap();
    same_rows(&connection, Part::Control);
    assert_eq!(
        rows(&connection, "main", "commands")
            .iter()
            .filter(|row| row.starts_with("[Integer(7)") || row.starts_with("[Integer(42)"))
            .count(),
        2,
        "{:?}",
        rows(&connection, "main", "commands")
    );
    let keys: i64 = connection
        .query_row(
            "SELECT seq FROM main.sqlite_sequence WHERE name = 'journals'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(keys, 3, "the key past the largest row stays");
    let settled: String = connection
        .query_row("SELECT result FROM main.record_changes", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(settled, "failed");
    // The triggers of the reference stand in the new file, after the rows.
    let refused = connection.execute(
        "INSERT INTO main.record_changes SELECT * FROM source.record_changes",
        [],
    );
    assert!(
        refused.is_err(),
        "the trigger refuses a settled row in the new file"
    );
}

/// Put a settled row of `record_changes` in the ledger of `writer`: the trigger that refuses its
/// insert goes, the row goes in, and the trigger comes back with its own text.
fn settled_row(writer: &Connection) {
    let trigger: String = writer
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name = 'record_change_starts_unsettled'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let key = "00112233445566778899aabbccddeeff";
    let command = format!("records:{key}:{}", "0".repeat(32));
    writer
        .execute_batch(&format!(
            "DROP TRIGGER record_change_starts_unsettled;
             INSERT INTO commands (id, origin, summary, state, problem, received_at)
               VALUES ('{command}', 'api', 's', 'failed', 'refused', 1);
             INSERT INTO record_changes (key_id, command, caller, fingerprint, revision, result,
                                         settled_at, journal, sequence, status, body)
               VALUES (x'{key}', '{command}', 'c', randomblob(32), 1, 'failed', 1,
                       randomblob(16), 0, 500, x'00');
             {trigger};"
        ))
        .unwrap_or_else(|error| panic!("{error}"));
}

/// A check of the part that finds a broken rule makes the part a part that does not read, and one
/// whose statement fails with an error of the disk makes the copy fail, so no rule of a loss throws
/// a healthy part away. A read past the end of a cut file is damage, not an error of the disk.
/// Either way nothing of the part stays in the new file. Break: map every error of a check to
/// `Unread`, or every read error of the disk to `Failed`.
#[test]
fn a_check_of_the_part_tells_damage_from_a_failure_of_the_disk() {
    let dir = tempfile::tempdir().unwrap();
    let source = alone(dir.path(), Part::RecordTimes);
    let plan = PartCopy {
        part: Part::RecordTimes,
        steps: steps(Part::RecordTimes),
        from: "source",
        into: "main",
        source: Source::Alone,
    };
    let connection = target(dir.path(), &source);
    let found = copy(&connection, &plan, || {
        Err(CheckError::Damage {
            problem: String::from("a time past its zone"),
        })
    });
    assert!(
        matches!(&found, Err(CopyError::Unread { problem, .. }) if problem == "a time past its zone"),
        "{found:?}"
    );
    assert_eq!(
        tables(&connection, "main", Part::RecordTimes),
        Vec::<String>::new()
    );

    let found = copy(&connection, &plan, || {
        Err(CheckError::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_IOERR_READ),
            None,
        )))
    });
    assert!(matches!(found, Err(CopyError::Failed { .. })), "{found:?}");
    assert_eq!(
        tables(&connection, "main", Part::RecordTimes),
        Vec::<String>::new()
    );

    // A direct read that reaches the end of a file that its header says is longer: the file is
    // cut, and that read gives the same answer at every retry.
    let found = copy(&connection, &plan, || {
        Err(CheckError::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_IOERR_SHORT_READ),
            None,
        )))
    });
    assert!(matches!(found, Err(CopyError::Unread { .. })), "{found:?}");
    assert_eq!(
        tables(&connection, "main", Part::RecordTimes),
        Vec::<String>::new()
    );

    let found = copy(&connection, &plan, || {
        let points: i64 = connection
            .query_row("SELECT count(*) FROM main.points", [], |row| row.get(0))
            .map_err(CheckError::Sqlite)?;
        assert_eq!(points, 0);
        Ok(())
    });
    assert_eq!(found.unwrap().version, 2);
}

/// A change of the source between the hold of its schema and the read of its rows, by a writer
/// that puts a view with the name of a table of the part and a row of its own, is not what the copy
/// reads: the copy reads the schema and the rows from one point of the source. Break: begin the
/// savepoint after the read of the schema, and the copy reads the view.
#[test]
fn the_copy_reads_the_schema_and_the_rows_from_one_point_of_the_source() {
    let dir = tempfile::tempdir().unwrap();
    let source = alone(dir.path(), Part::RecordTimes);
    let writer = Connection::open(&source).unwrap();
    writer
        .execute_batch(
            "PRAGMA journal_mode = WAL;
             INSERT INTO points VALUES ('z', randomblob(16), 1, randomblob(32), randomblob(32), NULL, 0)",
        )
        .unwrap();
    let changed = source.clone();
    super::hooks::on_held(move || {
        Connection::open(&changed)
            .unwrap()
            .execute_batch(
                "DROP TABLE times;
                 CREATE VIEW times (zone, digest, ttl, off, at) AS
                   SELECT 'y', zeroblob(32), 1, 0, 1;",
            )
            .unwrap();
    });
    let (result, connection) = copied(dir.path(), &source, Part::RecordTimes, Source::Alone);
    result.unwrap();
    assert_eq!(rows(&connection, "main", "times"), Vec::<String>::new());
    assert_eq!(rows(&connection, "main", "points").len(), 1);
    // The change was made, and a copy that reads the source again refuses it.
    let (again, _) = copied(dir.path(), &source, Part::RecordTimes, Source::Alone);
    assert!(matches!(again, Err(CopyError::Unread { .. })), "{again:?}");
}

/// An attach of a source whose header page ends inside the file is damage of the source, with the
/// words of the cut, and an attach that the disk fails is not. Breaks: leave 522 out of the sort of
/// the attach, and it is no damage; take every error of the attach as damage.
#[test]
fn an_attach_that_meets_the_end_of_the_file_is_damage() {
    let dir = tempfile::tempdir().unwrap();
    let source = alone(dir.path(), Part::RecordTimes);
    let connection = Connection::open_in_memory().unwrap();
    crate::short_read::hooks::fail_the_next_attach(
        "source",
        rusqlite::ffi::SQLITE_IOERR_SHORT_READ,
    );
    let found = super::attach(&connection, &source, "source");
    assert!(
        matches!(&found, Err(sqlite_base::StoreError::NotADatabase { problem, .. })
            if problem.contains(crate::short_read::CUT)),
        "{found:?}"
    );
    crate::short_read::hooks::fail_the_next_attach("source", rusqlite::ffi::SQLITE_IOERR_READ);
    let found = super::attach(&connection, &source, "source");
    assert!(
        matches!(&found, Err(sqlite_base::StoreError::Unopenable { .. })),
        "{found:?}"
    );
    super::attach(&connection, &source, "source").unwrap();
}
