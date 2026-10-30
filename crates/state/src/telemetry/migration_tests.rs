//! Migration 10 of the query log (`10-web-console/06-query-log.md`, "The identifier of a row"):
//! `queries` copied into a table with `id INTEGER PRIMARY KEY AUTOINCREMENT`, with each row under
//! its old rowid and its name in lower case, the sequence above the watermark, and the repair of a
//! watermark past every row, and the prepare of the step: the objects that depend on `queries`,
//! and the free space of the copy. Each test builds a file at version 9 through the migrations of that
//! version, and writes its rows by SQL, with the rowids it names.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::gate::{self, Gate, Point, Reported, Room};
use super::*;

/// How long a test waits for a signal. Only a hung test meets it.
const OUTER: Duration = Duration::from_secs(60);

/// The wait of a stop that gives up, short so a test does not wait the 5 s of a server.
const SHORT: Duration = Duration::from_millis(300);

/// The start of an hour, in milliseconds since the Unix epoch.
const HOUR: i64 = 400 * 24 * HOUR_MS;

/// The columns of `queries` at version 9, in their order, written out by hand from migrations 1
/// to 9. The copy of migration 10 names each of them, and a test holds the two lists together.
const COLUMNS_AT_9: [&str; 21] = [
    "at",
    "client",
    "name",
    "qtype",
    "rcode",
    "answers",
    "elapsed_us",
    "source",
    "upstream",
    "dnssec",
    "block_group",
    "block_list",
    "block_rule",
    "block_name",
    "chain",
    "policy",
    "client_name",
    "block_origin",
    "extended_errors",
    "via",
    "kind",
];

/// A file at version 9 under `state_root`, with no row.
fn at_nine(state_root: &Path) -> Connection {
    open(
        &state_root.join(FILE),
        Durability::Relaxed,
        &MIGRATIONS[..9],
    )
    .unwrap()
}

/// A row of version 9 at `rowid`, with `name` and every other column at a plain value.
fn add(connection: &Connection, rowid: i64, at: i64, name: Option<&str>) {
    connection
        .execute(
            "INSERT INTO queries (rowid, at, name, qtype, rcode, answers, elapsed_us, source)
             VALUES (?1, ?2, ?3, 1, 0, 1, 10, 'forwarded')",
            params![rowid, at, name],
        )
        .unwrap();
}

fn set_watermark(connection: &Connection, folded: i64) {
    connection
        .execute(
            "INSERT INTO stats_watermark (id, folded_rowid) VALUES (1, ?1)",
            [folded],
        )
        .unwrap();
}

/// Open the file at the newest version, so migration 10 runs, and stop the writer at once.
fn upgrade(state_root: &Path) {
    let telemetry = TelemetryStore::open(state_root, Retention::default()).unwrap();
    drop(telemetry);
}

/// A connection of the test's own, after the writer is gone.
fn raw(state_root: &Path) -> Connection {
    Connection::open(state_root.join(FILE)).unwrap()
}

fn ids(connection: &Connection) -> Vec<i64> {
    let mut statement = connection
        .prepare("SELECT id FROM queries ORDER BY id")
        .unwrap();
    statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn watermark(connection: &Connection) -> Option<i64> {
    connection
        .query_row("SELECT folded_rowid FROM stats_watermark", [], |row| {
            row.get(0)
        })
        .optional()
        .unwrap()
}

/// A row by SQL with no `id`, and the identifier it got.
fn insert_one(connection: &Connection, at: i64) -> i64 {
    connection
        .execute(
            "INSERT INTO queries (at, qtype, rcode, answers, elapsed_us, source)
             VALUES (?1, 1, 0, 1, 10, 'forwarded')",
            [at],
        )
        .unwrap();
    connection.last_insert_rowid()
}

/// A log that may write everything, the way a running server's first commit leaves it.
fn opened(state_root: &Path) -> Telemetry {
    let telemetry = TelemetryStore::open(state_root, Retention::default()).unwrap();
    telemetry.store.reload(Retention::default(), true, true);
    telemetry
}

/// The columns of a table: name, type, not null, default and place in the primary key.
type ColumnInfo = (String, String, bool, Option<String>, i64);

fn columns(connection: &Connection, table: &str) -> Vec<ColumnInfo> {
    let mut statement = connection
        .prepare(&format!("PRAGMA table_info({table})"))
        .unwrap();
    statement
        .query_map([], |row| {
            Ok((
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            ))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn indexed(connection: &Connection, index: &str) -> Vec<String> {
    let mut statement = connection
        .prepare(&format!("PRAGMA index_info({index})"))
        .unwrap();
    statement
        .query_map([], |row| row.get(2))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn has_table(connection: &Connection, name: &str) -> bool {
    connection
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
            [name],
            |row| row.get(0),
        )
        .unwrap()
}

/// An upgraded file and a new one have the same table: `id` first as the primary key, with
/// `AUTOINCREMENT`, then the columns of version 9, and the three indexes on their columns. Break:
/// leave `queries_by_client` out of the migration, and its columns read empty.
#[test]
fn an_upgraded_log_has_the_schema_of_a_new_one() {
    let old = tempfile::tempdir().unwrap();
    {
        let connection = at_nine(old.path());
        add(&connection, 1, 1000, Some("a.example."));
    }
    upgrade(old.path());
    let new = tempfile::tempdir().unwrap();
    upgrade(new.path());

    let (old, new) = (raw(old.path()), raw(new.path()));
    let upgraded = columns(&old, "queries");
    assert_eq!(upgraded, columns(&new, "queries"));
    assert_eq!(
        upgraded[0],
        (String::from("id"), String::from("INTEGER"), false, None, 1)
    );
    let names: Vec<&str> = upgraded[1..]
        .iter()
        .map(|column| column.0.as_str())
        .collect();
    assert_eq!(names, COLUMNS_AT_9);
    for connection in [&old, &new] {
        let sql: String = connection
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'queries'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(sql.contains("AUTOINCREMENT"), "{sql}");
        assert_eq!(indexed(connection, "queries_by_time"), ["at"]);
        assert_eq!(indexed(connection, "queries_by_client"), ["client", "at"]);
        assert_eq!(indexed(connection, "queries_by_name"), ["name", "at"]);
        assert!(!has_table(connection, "queries_new"));
    }
}

/// Every column of version 9 comes through the copy under its own name, with its value, and each
/// row keeps its rowid as its `id`, through a `VACUUM` too. The list of the columns is written out
/// here and held to the file at 9, so it does not come from the migration under test. Break: swap
/// `block_list` and `block_rule` in the `SELECT` of the copy, and two values move. A second break:
/// copy without `id`, and the rows are 1, 2 and 3.
#[test]
fn the_upgrade_keeps_every_column_of_version_9_by_name() {
    // One value per column, each different from the others, so a value in the wrong column shows.
    let values: [(&str, rusqlite::types::Value); 21] = {
        use rusqlite::types::Value::{Integer, Text};
        let text = |value: &str| Text(value.to_string());
        [
            ("at", Integer(1000)),
            ("client", text("192.0.2.1")),
            ("name", text("Mixed.Example.")),
            ("qtype", Integer(28)),
            ("rcode", Integer(2)),
            ("answers", Integer(3)),
            ("elapsed_us", Integer(4567)),
            ("source", text("forwarded")),
            ("upstream", text("192.0.2.53:53")),
            ("dnssec", text("secure")),
            ("block_group", text("kids")),
            ("block_list", text("ads")),
            ("block_rule", text("rule.example.")),
            ("block_name", text("Block.Example.")),
            ("chain", text("a.example. b.example.")),
            ("policy", text("bypassed")),
            ("client_name", text("tablet")),
            ("block_origin", text("list")),
            ("extended_errors", text("15,18")),
            ("via", text("192.0.2.9")),
            ("kind", text("update")),
        ]
    };
    let dir = tempfile::tempdir().unwrap();
    // Each column of version 9 without its place in the primary key: name, type, not null and
    // default.
    let shape = |found: &[ColumnInfo]| -> Vec<(String, String, bool, Option<String>)> {
        found
            .iter()
            .map(|(name, kind, not_null, default, _)| {
                (name.clone(), kind.clone(), *not_null, default.clone())
            })
            .collect()
    };
    let before = {
        let connection = at_nine(dir.path());
        let found = columns(&connection, "queries");
        let at_9: Vec<&str> = found.iter().map(|column| column.0.as_str()).collect();
        assert_eq!(at_9, COLUMNS_AT_9, "the fixture is the schema of version 9");
        let names = COLUMNS_AT_9.join(", ");
        let places = (2..=22)
            .map(|place| format!("?{place}"))
            .collect::<Vec<_>>();
        let sql = format!(
            "INSERT INTO queries (rowid, {names}) VALUES (?1, {})",
            places.join(", ")
        );
        for rowid in 1..=7_i64 {
            let mut bound: Vec<rusqlite::types::Value> = vec![rowid.into()];
            bound.extend(values.iter().map(|(_, value)| value.clone()));
            connection
                .execute(&sql, rusqlite::params_from_iter(bound))
                .unwrap();
        }
        connection
            .execute("DELETE FROM queries WHERE rowid IN (1, 4, 5, 6)", [])
            .unwrap();
        found
    };
    upgrade(dir.path());

    let connection = raw(dir.path());
    let after = columns(&connection, "queries");
    assert_eq!(
        shape(&after[1..]),
        shape(&before),
        "each column of version 9 keeps its type, its rule of not null and its default"
    );
    assert_eq!(ids(&connection), [2, 3, 7]);
    for (column, value) in &values {
        let expected = match *column {
            "name" => rusqlite::types::Value::Text(String::from("mixed.example.")),
            _ => value.clone(),
        };
        let mut statement = connection
            .prepare(&format!("SELECT {column} FROM queries ORDER BY id"))
            .unwrap();
        let found: Vec<rusqlite::types::Value> = statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(found, vec![expected; 3], "{column}");
    }

    connection.execute_batch("VACUUM").unwrap();
    assert_eq!(ids(&connection), [2, 3, 7], "after VACUUM");
}

/// The copy writes each name in lower case, leaves a missing name missing, and keeps the case of
/// every other column that holds a name. Break: copy `name` rather than `lower(name)`.
#[test]
fn the_upgrade_writes_names_in_lower_case() {
    let dir = tempfile::tempdir().unwrap();
    {
        let connection = at_nine(dir.path());
        add(&connection, 1, 1000, Some("WWW.Example.COM."));
        add(&connection, 2, 1001, None);
        connection
            .execute(
                "UPDATE queries SET block_name = 'Ads.Example.' WHERE rowid = 1",
                [],
            )
            .unwrap();
    }
    upgrade(dir.path());

    let connection = raw(dir.path());
    let mut statement = connection
        .prepare("SELECT name, block_name FROM queries ORDER BY id")
        .unwrap();
    let rows: Vec<(Option<String>, Option<String>)> = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        rows,
        [
            (
                Some(String::from("www.example.com.")),
                Some(String::from("Ads.Example."))
            ),
            (None, None),
        ]
    );
}

/// The sequence of the new table stands at the larger of its largest identifier and the
/// watermark, in one row named `queries`, on the SQLite that the binary ships. A new row takes the
/// next one, and a row that a delete removed is not given again. A file with no watermark row
/// gets the largest identifier. Break: leave out the `DELETE` from `sqlite_sequence`, and the
/// rename carries the row of `queries_new` over as a second row named `queries`.
#[test]
fn the_sequence_follows_the_copy_and_the_rename() {
    /// The rows by rowid, the watermark before, the sequence after and the watermark after.
    type SequenceCase = (&'static [i64], Option<i64>, i64, Option<i64>);

    // The rows by rowid and the watermark before, then the sequence and the watermark that the
    // upgrade leaves. A watermark past every row of a table with rows is repaired to 0.
    let cases: [SequenceCase; 5] = [
        (&[], Some(1000), 1000, Some(1000)),
        (&[1, 2, 5], Some(1000), 1000, Some(0)),
        (&[1, 2, 5], Some(3), 5, Some(3)),
        (&[1, 2, 5], Some(5), 5, Some(5)),
        (&[1, 2, 5], None, 5, None),
    ];
    for (rowids, folded, sequence, kept) in cases {
        let dir = tempfile::tempdir().unwrap();
        {
            let connection = at_nine(dir.path());
            for &rowid in rowids {
                add(&connection, rowid, 1000 + rowid, Some("a.example."));
            }
            if let Some(folded) = folded {
                set_watermark(&connection, folded);
            }
        }
        upgrade(dir.path());

        let connection = raw(dir.path());
        assert_eq!(watermark(&connection), kept, "{rowids:?} {folded:?}");
        let mut statement = connection
            .prepare("SELECT name, seq FROM sqlite_sequence ORDER BY name")
            .unwrap();
        let rows: Vec<(String, i64)> = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            rows,
            [(String::from("queries"), sequence)],
            "{rowids:?} {folded:?}"
        );
        let next = insert_one(&connection, 5000);
        assert_eq!(next, sequence + 1, "{rowids:?} {folded:?}");
        connection
            .execute("DELETE FROM queries WHERE id = ?1", [next])
            .unwrap();
        assert_eq!(
            insert_one(&connection, 5001),
            sequence + 2,
            "{rowids:?} {folded:?}"
        );
    }
}

/// An empty table past its watermark gives the next row an identifier past it, and the folding
/// reads that row. Control: at version 9, the same table gives rowid 1, which a watermark of 1000
/// hides from the folding. Break: leave out the `INSERT` into `sqlite_sequence`, and the row gets 1
/// and no bucket.
#[test]
fn an_empty_log_past_its_watermark_gives_identifiers_past_it() {
    let dir = tempfile::tempdir().unwrap();
    {
        let connection = at_nine(dir.path());
        set_watermark(&connection, 1000);
        connection
            .execute(
                "INSERT INTO queries (at, qtype, rcode, answers, elapsed_us, source)
                 VALUES (1000, 1, 0, 1, 10, 'forwarded')",
                [],
            )
            .unwrap();
        assert_eq!(connection.last_insert_rowid(), 1, "the defect at version 9");
        connection.execute("DELETE FROM queries", []).unwrap();
    }
    upgrade(dir.path());
    assert_eq!(
        watermark(&raw(dir.path())),
        Some(1000),
        "no repair of an empty table"
    );

    let telemetry = opened(dir.path());
    telemetry.log.record(QueryRow {
        name: Some(String::from("www.example.com.")),
        ..QueryRow::new(HOUR + 10, 1, 0, Source::Forwarded)
    });
    let reader = telemetry.store.reader().unwrap();
    let began = Instant::now();
    while reader.count().unwrap() < 1 && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(ids(&raw(dir.path())), [1001]);
    telemetry.store.fold_now(&telemetry.log).unwrap();
    let hours = reader.hourly(0, i64::MAX).unwrap();
    assert_eq!(
        hours
            .iter()
            .map(|bucket| (bucket.hour, bucket.queries))
            .collect::<Vec<_>>(),
        [(HOUR, 1)]
    );
}

/// A watermark past every row of a table that has rows goes back to 0, and the folding then
/// builds the hour of those rows. Break: leave out the repair, and the hour has no bucket.
#[test]
fn a_watermark_past_every_row_is_repaired() {
    let dir = tempfile::tempdir().unwrap();
    {
        let connection = at_nine(dir.path());
        for rowid in 1..=5 {
            add(&connection, rowid, HOUR + rowid, Some("a.example."));
        }
        set_watermark(&connection, 1000);
    }
    upgrade(dir.path());
    assert_eq!(watermark(&raw(dir.path())), Some(0));

    let telemetry = opened(dir.path());
    telemetry.store.fold_now(&telemetry.log).unwrap();
    let hours = telemetry
        .store
        .reader()
        .unwrap()
        .hourly(0, i64::MAX)
        .unwrap();
    assert_eq!(
        hours
            .iter()
            .map(|bucket| (bucket.hour, bucket.queries))
            .collect::<Vec<_>>(),
        [(HOUR, 5)]
    );
}

/// A watermark inside the rows stays where it is, and the next row takes the next identifier.
/// Break: the repair without its test of the watermark, and the watermark reads 0.
#[test]
fn a_watermark_inside_the_rows_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    {
        let connection = at_nine(dir.path());
        for rowid in 1..=5 {
            add(&connection, rowid, HOUR + rowid, Some("a.example."));
        }
        set_watermark(&connection, 3);
    }
    upgrade(dir.path());

    let connection = raw(dir.path());
    assert_eq!(watermark(&connection), Some(3));
    assert_eq!(insert_one(&connection, HOUR + 6), 6);
}

/// A prune by age that removes the row with the largest identifier, while older identifiers stay,
/// does not let the next row take it again. Break: `INTEGER PRIMARY KEY` without `AUTOINCREMENT`,
/// and with it the writes to `sqlite_sequence` that need it, and the next row gets 3 again.
#[test]
fn a_prune_by_age_gives_no_identifier_again() {
    let dir = tempfile::tempdir().unwrap();
    upgrade(dir.path());
    let connection = raw(dir.path());
    let now = now_millis();
    assert_eq!(insert_one(&connection, now), 1);
    assert_eq!(insert_one(&connection, now), 2);
    let oldest = insert_one(&connection, now - 2 * 24 * HOUR_MS);
    assert_eq!(oldest, 3);

    let retention = Retention {
        max_age: Duration::from_secs(24 * 60 * 60),
        max_bytes: u64::MAX,
    };
    prune(&connection, retention, &dir.path().join(FILE));
    assert_eq!(
        ids(&connection),
        [1, 2],
        "the prune took the largest identifier"
    );
    assert_eq!(insert_one(&connection, now), 4);
}

/// A stop that gives up while the copy waits for its commit leaves the file at version 9, with its
/// rows and their names as they were, and a later start upgrades it. Break: commit the step without
/// `commit_unless_given_up`, and the version reads 10 after the stop.
#[test]
fn a_stop_during_the_copy_leaves_the_old_log() {
    let dir = tempfile::tempdir().unwrap();
    {
        let connection = at_nine(dir.path());
        add(&connection, 1, 1000, Some("WWW.Example.COM."));
        add(&connection, 2, 1001, Some("b.example."));
    }
    let gate = Gate::hold(dir.path(), Point::InStep).unwrap();
    let Telemetry {
        store, mut writer, ..
    } = TelemetryStore::start(dir.path(), Retention::default());
    assert!(gate.reached(OUTER));
    writer.stop_within(SHORT);
    gate.release();
    assert_eq!(store.stage.wait_while_opening(OUTER), Lifecycle::Failed);
    // The thread holds the stage until it ends, and it ends after its rollback. The handle of the
    // writer holds it too, so it goes first: its stop has run already.
    drop(writer);
    let began = Instant::now();
    while Arc::strong_count(&store.stage) > 1 && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(5));
    }

    assert_eq!(gate::version(dir.path()).unwrap(), 9);
    let connection = raw(dir.path());
    assert!(!has_table(&connection, "queries_new"));
    let mut statement = connection
        .prepare("SELECT rowid, name FROM queries ORDER BY rowid")
        .unwrap();
    let rows: Vec<(i64, String)> = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        rows,
        [
            (1, String::from("WWW.Example.COM.")),
            (2, String::from("b.example."))
        ]
    );
    drop(statement);
    drop(connection);

    let later = TelemetryStore::start(dir.path(), Retention::default());
    assert_eq!(
        later.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    assert_eq!(gate::version(dir.path()).unwrap(), 10);
    assert_eq!(ids(&raw(dir.path())), [1, 2]);
}

/// A file at version 9 with `count` rows, each with a name long enough to fill some pages.
fn at_nine_with_rows(state_root: &Path, count: i64) {
    let connection = at_nine(state_root);
    for rowid in 1..=count {
        add(
            &connection,
            rowid,
            HOUR + rowid,
            Some(&format!("host-{rowid:06}.a-fairly-long-zone-name.example.")),
        );
    }
}

/// The bytes of `queries` and its three indexes, read by the test from `dbstat` itself.
fn table_and_indexes(connection: &Connection) -> u64 {
    connection
        .query_row(
            "SELECT SUM(pgsize) FROM dbstat WHERE aggregate = 1 AND name IN
                 ('queries', 'queries_by_time', 'queries_by_client', 'queries_by_name')",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map(i64::unsigned_abs)
        .unwrap()
}

/// The size of the file and its write-ahead log.
fn on_disk(state_root: &Path) -> u64 {
    file_bytes(&state_root.join(FILE))
}

/// The room that a refusal names, with `Free(0)` reported.
fn needed(state_root: &Path) -> u64 {
    let _room = Room::report(state_root, Reported::Free(0)).unwrap();
    match TelemetryStore::open(state_root, Retention::default()) {
        Err(StoreError::NoRoom { needed, free, .. }) => {
            assert_eq!(free, 0);
            needed
        }
        other => panic!("not a refusal of room: {:?}", other.map(|_| ())),
    }
}

/// An object that depends on `queries`, other than the three indexes of every build, stops the
/// copy before it begins, and the refusal names it. The file stays at version 9 with its rows and
/// the object. Control: the same file with no such object upgrades. Break: leave the views and
/// the triggers on other tables out of the list, and the view case answers the error of SQLite at
/// the rename, which says nothing of what depends on the table.
#[test]
fn an_object_that_depends_on_the_log_stops_the_upgrade() {
    let objects = [
        (
            "t_count",
            "CREATE TRIGGER t_count AFTER INSERT ON queries BEGIN DELETE FROM drops WHERE 0; END",
        ),
        (
            "queries_by_at_name",
            "CREATE INDEX queries_by_at_name ON queries (at, name)",
        ),
        (
            "recent",
            "CREATE VIEW recent AS SELECT at, name FROM queries",
        ),
        (
            "notes",
            "CREATE TABLE notes (query INTEGER REFERENCES queries (rowid))",
        ),
        ("queries_new", "CREATE TABLE queries_new (x INTEGER)"),
        (
            "t_drops",
            "CREATE TRIGGER t_drops AFTER INSERT ON drops BEGIN DELETE FROM queries WHERE 0; END",
        ),
        (
            "Queries_Extra",
            "CREATE INDEX Queries_Extra ON Queries (at)",
        ),
        ("QUERIES_NEW", "CREATE TABLE QUERIES_NEW (x INTEGER)"),
    ];
    for (name, sql) in objects {
        let dir = tempfile::tempdir().unwrap();
        at_nine_with_rows(dir.path(), 3);
        raw(dir.path()).execute_batch(sql).unwrap();

        let refused = TelemetryStore::open(dir.path(), Retention::default()).map(|_| ());
        match &refused {
            Err(StoreError::MigrationFailed {
                version: 10,
                problem,
                ..
            }) => {
                assert!(problem.contains(name), "{problem}");
                assert!(
                    problem.contains("depends on the table queries"),
                    "{problem}"
                );
            }
            other => panic!("{name}: {other:?}"),
        }
        assert_eq!(gate::version(dir.path()).unwrap(), 9, "{name}");
        let connection = raw(dir.path());
        let count: i64 = connection
            .query_row("SELECT COUNT(*) FROM queries", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 3, "{name}");
        let kept: bool = connection
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name = ?1)",
                [name],
                |row| row.get(0),
            )
            .unwrap();
        assert!(kept, "{name}");
    }

    let dir = tempfile::tempdir().unwrap();
    at_nine_with_rows(dir.path(), 3);
    upgrade(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), 10);
}

/// Too little free space stops the copy before it begins: the log is off for the run, the file is
/// at version 9 with its rows, and it is no larger. The refusal names twice the table and its
/// indexes at least. Control: room enough, and the file upgrades. Break: the comparison turned
/// around, and the short space upgrades.
#[test]
fn short_room_leaves_the_log_at_its_old_version() {
    let dir = tempfile::tempdir().unwrap();
    at_nine_with_rows(dir.path(), 500);
    let before = on_disk(dir.path());
    let measured = table_and_indexes(&raw(dir.path()));

    {
        let _room = Room::report(dir.path(), Reported::Free(0)).unwrap();
        let telemetry = TelemetryStore::start(dir.path(), Retention::default());
        assert_eq!(
            telemetry.store.stage.wait_while_opening(OUTER),
            Lifecycle::Failed
        );
        drop(telemetry);
    }
    assert_eq!(gate::version(dir.path()).unwrap(), 9);
    let connection = raw(dir.path());
    assert!(!has_table(&connection, "queries_new"));
    let count: i64 = connection
        .query_row("SELECT COUNT(*) FROM queries", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 500);
    drop(connection);
    let page = 4096;
    assert!(on_disk(dir.path()) <= before + page, "{before}");

    let asked = needed(dir.path());
    assert!(asked > 2 * measured, "{asked} for {measured}");

    let _room = Room::report(dir.path(), Reported::Free(u64::MAX)).unwrap();
    upgrade(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), 10);
}

/// The room that a refusal names is enough, and one byte less is not. Break: `>=` for `>` in the
/// comparison, and the room it names refuses.
#[test]
fn the_room_needed_is_enough_and_one_byte_less_is_not() {
    let dir = tempfile::tempdir().unwrap();
    at_nine_with_rows(dir.path(), 500);
    let asked = needed(dir.path());

    {
        let _room = Room::report(dir.path(), Reported::Free(asked - 1)).unwrap();
        let refused = TelemetryStore::open(dir.path(), Retention::default()).map(|_| ());
        assert!(
            matches!(refused, Err(StoreError::NoRoom { needed, .. }) if needed == asked),
            "{refused:?}"
        );
    }
    let _room = Room::report(dir.path(), Reported::Free(asked)).unwrap();
    upgrade(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), 10);
}

/// Statistics much larger than the log do not refuse a copy that fits: past the bound of the whole
/// file, the check measures the table and its indexes alone. Break: no exact measure after the
/// bound, and it refuses.
#[test]
fn large_statistics_do_not_refuse_a_copy_that_fits() {
    let dir = tempfile::tempdir().unwrap();
    at_nine_with_rows(dir.path(), 20);
    {
        let connection = raw(dir.path());
        connection
            .execute_batch(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20000)
                 INSERT INTO stats_domains (hour, name, queries, blocked)
                 SELECT i, 'a-name-that-fills-the-statistics-' || i || '.example.', i, 0 FROM n",
            )
            .unwrap();
    }
    let connection = raw(dir.path());
    let measured = table_and_indexes(&connection);
    let page_size = pragma_number(&connection, "page_size");
    let whole = (pragma_number(&connection, "page_count")
        - pragma_number(&connection, "freelist_count"))
        * page_size;
    drop(connection);
    // Room for the table twice and the margin, and far less than the whole file twice.
    let free = 2 * measured + room::ROOM_MARGIN;
    assert!(2 * whole + room::ROOM_MARGIN > free, "{whole} {measured}");

    let _room = Room::report(dir.path(), Reported::Free(free)).unwrap();
    upgrade(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), 10);
}

/// A log with no row copies in no time, so it is not measured, and no free space refuses it.
/// Break: no skip of an empty table, and a new file is refused.
#[test]
fn a_log_with_no_row_is_not_measured() {
    let dir = tempfile::tempdir().unwrap();
    drop(at_nine(dir.path()));
    let _room = Room::report(dir.path(), Reported::Free(0)).unwrap();
    upgrade(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), 10);

    let new = tempfile::tempdir().unwrap();
    let _room = Room::report(new.path(), Reported::Free(0)).unwrap();
    upgrade(new.path());
    assert_eq!(gate::version(new.path()).unwrap(), 10);
}

/// A reader that holds the write-ahead log keeps the checkpoint from cutting it. The checkpoint
/// does not wait for it, says the log is held with its size, and the room that the copy needs does
/// not shrink by it. Break: the checkpoint with the wait of the step, and it waits 600 s for the
/// reader. A second break: a busy checkpoint read as `Truncated`.
#[test]
fn a_held_write_ahead_log_gets_no_credit_and_no_wait() {
    let dir = tempfile::tempdir().unwrap();
    at_nine_with_rows(dir.path(), 200);
    let path = dir.path().join(FILE);
    let writer = raw(dir.path());
    writer
        .execute_batch("PRAGMA wal_autocheckpoint = 0; UPDATE queries SET qtype = 28")
        .unwrap();
    // Measured after the change to `queries`, so the two measures see the same table (BA-03).
    let without = needed(dir.path());
    // Frames in the write-ahead log for the reader to hold, in a table that the measure of the
    // copy does not count.
    writer
        .execute(
            "INSERT INTO drops (first_at, last_at, lost) VALUES (1, 2, 3)",
            [],
        )
        .unwrap();
    let reader =
        Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT COUNT(*) FROM queries", [], |row| row.get(0))
        .unwrap();

    writer.busy_timeout(crate::open::MIGRATION_WAIT).unwrap();
    let began = Instant::now();
    let checkpointed = room::checkpoint_now(&writer, &path);
    assert!(
        began.elapsed() < Duration::from_secs(2),
        "{:?}",
        began.elapsed()
    );
    match checkpointed {
        room::Checkpointed::Held { wal_bytes } => assert!(wal_bytes > 0),
        other => panic!("{other:?}"),
    }
    let wait: u64 = writer
        .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
        .unwrap();
    assert_eq!(wait, 600_000, "the wait is set back");

    let began = Instant::now();
    assert_eq!(needed(dir.path()), without);
    assert!(
        began.elapsed() < Duration::from_secs(5),
        "{:?}",
        began.elapsed()
    );
    drop(reader);
}

/// Free space that cannot be read does not stop the copy: it runs with a warning, and a disk that
/// fills rolls it back. Break: refuse on the failure, and the log stays at version 9.
#[test]
fn free_space_that_cannot_be_read_does_not_stop_the_copy() {
    let dir = tempfile::tempdir().unwrap();
    at_nine_with_rows(dir.path(), 50);
    let _room = Room::report(dir.path(), Reported::Failed).unwrap();
    upgrade(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), 10);
}

/// A prune by size that removes the row with the largest identifier, because its time is the
/// oldest, as after the clock stepped back, does not let the next row take it again. Rows 1 to
/// 3000 have times that grow, and row 3001 has the oldest. A limit of one byte under the live
/// size removes the oldest rows, 3001 first, and leaves the newest. Break: `INTEGER PRIMARY KEY`
/// without `AUTOINCREMENT`, and with it the writes to `sqlite_sequence` that need it, and the next
/// row gets 3001 again.
#[test]
fn a_prune_by_size_gives_no_identifier_again() {
    let dir = tempfile::tempdir().unwrap();
    upgrade(dir.path());
    let path = dir.path().join(FILE);
    let connection = raw(dir.path());
    let now = now_millis();
    connection.execute_batch("BEGIN").unwrap();
    for row in 1..=3000 {
        assert_eq!(insert_one(&connection, now + row), row);
    }
    assert_eq!(insert_one(&connection, now - HOUR_MS), 3001);
    connection.execute_batch("COMMIT").unwrap();

    let retention = Retention {
        max_age: Duration::from_secs(365 * 24 * 60 * 60),
        max_bytes: live_bytes(&connection, &path) - 1,
    };
    prune(&connection, retention, &path);
    let left = ids(&connection);
    assert!(
        !left.contains(&3001),
        "the prune took the largest identifier"
    );
    assert_eq!(left.last(), Some(&3000), "the newest rows stay");
    assert_eq!(insert_one(&connection, now), 3002);
}

/// A prepare that refuses reads the version again first. A file that another opener took to
/// version 10 meanwhile is not refused: the prepare answers `Ok`, and the open goes on. Here the
/// file is at 10 already and the room is short, so the check refuses and the read of the version
/// turns it into `Ok`. Control: the same room on a file at 9 refuses. Break: no read of the version
/// before the refusal, and the file at 10 answers `NoRoom` (MB-01).
#[test]
fn a_prepare_that_finds_the_copy_done_does_not_refuse() {
    let dir = tempfile::tempdir().unwrap();
    at_nine_with_rows(dir.path(), 50);
    let path = dir.path().join(FILE);
    let _room = Room::report(dir.path(), Reported::Free(0)).unwrap();
    {
        let connection = raw(dir.path());
        let refused = room::prepare(&connection, &path, 10, &|| false);
        assert!(
            matches!(refused, Err(StoreError::NoRoom { .. })),
            "{refused:?}"
        );
    }

    let upgraded = tempfile::tempdir().unwrap();
    at_nine_with_rows(upgraded.path(), 50);
    upgrade(upgraded.path());
    let path = upgraded.path().join(FILE);
    let _short = Room::report(upgraded.path(), Reported::Free(0)).unwrap();
    let connection = raw(upgraded.path());
    let found = room::prepare(&connection, &path, 10, &|| false);
    assert!(found.is_ok(), "{found:?}");
    let stopped = room::prepare(&connection, &path, 10, &|| true);
    assert!(stopped.is_ok(), "{stopped:?}");
    drop(connection);
    upgrade(upgraded.path());
    assert_eq!(gate::version(upgraded.path()).unwrap(), 10);
}

/// A stop that gave up before the copy refuses the copy at once: the refusal says so, the file
/// stays at version 9 with no `queries_new`, and nothing is measured. Break: no check of
/// `cancelled`, and the prepare answers `Ok`.
#[test]
fn a_stop_that_gave_up_refuses_the_copy() {
    let dir = tempfile::tempdir().unwrap();
    at_nine_with_rows(dir.path(), 20);
    let path = dir.path().join(FILE);
    let connection = raw(dir.path());
    let refused = room::prepare(&connection, &path, 10, &|| true);
    match &refused {
        Err(StoreError::MigrationFailed {
            version: 10,
            problem,
            ..
        }) => assert!(problem.contains("the stop gave up"), "{problem}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(gate::version(dir.path()).unwrap(), 9);
    assert!(!has_table(&connection, "queries_new"));
}
