//! Migrations 10 and 11 of the query log. Migration 10, the identifier of a row: `queries` copied
//! into a table with `id INTEGER PRIMARY KEY AUTOINCREMENT`, with each row under its old rowid and
//! its name in lower case, the sequence above the watermark, and the repair of a watermark past
//! every row, and the prepare of the step: the objects that depend on `queries`, and the free space
//! of the copy. Then the give-back of the free pages after the copy, and a crash inside the copy.
//! Each test builds a file at version 9 through the migrations of that version, and writes its rows
//! by SQL, with the rowids it names. Migration 11: the column `client_group`, and the fold of the
//! names that builds since migration 10 wrote, with the check of its room. Those tests build a file
//! at version 10 the same way. Migration 12: the index of the sort by time taken, the check of its
//! room, and a crash inside it, from a file at version 11. Migration 13: the column `path`, with no
//! check of room, and a crash inside it, from a file at version 12. Migration 14: the columns
//! `transport` and `authoritative`, the same way from a file at version 13. Migration 15: the
//! counts of an hour in `stats_hourly`, the same way from a file at version 14, with a bucket that
//! the older build folded. Migration 19: the count of DoH on HTTP/3, from a file at version 18,
//! with a bucket that the older build folded, a redaction over it, the refusal of a build of 18,
//! and a crash inside the step.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::AtomicU64;

use rusqlite::{OptionalExtension, params};
use tadoru_core::UnixMillis;

use super::gate::{self, Gate, Point, Reported, Room};
use super::*;
use crate::QueryFacts;
use crate::testing as t;

/// How long a test waits for a signal. Only a hung test meets it.
const OUTER: Duration = Duration::from_secs(60);

/// The wait of a stop that gives up, short so a test does not wait the 5 s of a server.
const SHORT: Duration = Duration::from_millis(300);

/// The version of a log that every migration has upgraded.
const LATEST: u32 = MIGRATIONS[MIGRATIONS.len() - 1].version;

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

/// Open the file at version 19, the last before the copy of version 20, through the prepare of the
/// store. The copy of 20 checks a room of its own, so a test of the room of an earlier step gives
/// its room to the steps up to 19 alone, and opens the newest version after it with the room of
/// the file system.
fn upgrade_before_the_copy(state_root: &Path) {
    let path = state_root.join(FILE);
    drop(
        crate::open::open_committing_with(
            &path,
            Durability::Relaxed,
            Freed::ZeroedInPlace,
            &MIGRATIONS[..19],
            &Steps {
                prepare: &|connection, version| {
                    room::prepare(connection, &path, version, &|| false)
                },
                commit: &|commit| commit(),
            },
        )
        .unwrap(),
    );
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
    telemetry
        .store
        .reload(Retention::default(), crate::Privacy::STORE_ALL);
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
/// `AUTOINCREMENT`, then the columns of version 9, then `client_group`, `path`, `transport` and
/// `authoritative`, and the two indexes of version 20 on their columns. A file at 9 and a file at
/// 10 both upgrade to it. Break: leave `queries_by_duration` out of the copy of 20, and its
/// columns read empty. A second: leave an `ALTER` out of migration 11, 13 or 14, and a column is
/// not there.
#[test]
fn an_upgraded_log_has_the_schema_of_a_new_one() {
    let nine = tempfile::tempdir().unwrap();
    {
        let connection = at_nine(nine.path());
        add(&connection, 1, 1000, Some("a.example."));
    }
    upgrade(nine.path());
    let ten = tempfile::tempdir().unwrap();
    {
        let connection = at_ten(ten.path());
        add_at_ten(&connection, 1, 1000, Some("a.example."));
    }
    upgrade(ten.path());
    let new = tempfile::tempdir().unwrap();
    upgrade(new.path());

    let (nine, ten, new) = (raw(nine.path()), raw(ten.path()), raw(new.path()));
    let upgraded = columns(&nine, "queries");
    assert_eq!(upgraded, columns(&new, "queries"));
    assert_eq!(columns(&ten, "queries"), upgraded);
    assert_eq!(
        upgraded[0],
        (String::from("id"), String::from("INTEGER"), false, None, 1)
    );
    let names: Vec<&str> = upgraded[1..]
        .iter()
        .map(|column| column.0.as_str())
        .collect();
    let mut expected = COLUMNS_AT_9.to_vec();
    expected.extend(["client_group", "path", "transport", "authoritative"]);
    assert_eq!(names, expected);
    let added = &upgraded[upgraded.len() - 4..];
    for (column, kind) in added.iter().zip(["TEXT", "TEXT", "TEXT", "INTEGER"]) {
        assert_eq!(
            (column.1.as_str(), column.2, &column.3, column.4),
            (kind, false, &None, 0),
            "{}",
            column.0
        );
    }
    for connection in [&nine, &ten, &new] {
        let sql: String = connection
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'queries'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(sql.contains("AUTOINCREMENT"), "{sql}");
        assert_eq!(indexed(connection, "queries_by_time"), ["at"]);
        assert_eq!(
            indexed(connection, "queries_by_duration"),
            ["elapsed_us", "at"]
        );
        assert!(indexed(connection, "queries_by_client").is_empty());
        assert!(indexed(connection, "queries_by_name").is_empty());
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
        // Past `id`, and before `client_group`, `path`, `transport` and `authoritative`, which
        // later migrations add.
        shape(&after[1..after.len() - 4]),
        // Version 20 keeps each address as its bytes.
        shape(&before)
            .into_iter()
            .map(|(name, kind, not_null, default)| match name.as_str() {
                "client" | "via" => (name, String::from("BLOB"), not_null, default),
                _ => (name, kind, not_null, default),
            })
            .collect::<Vec<_>>(),
        "each column of version 9 keeps its type, its rule of not null and its default"
    );
    assert_eq!(ids(&connection), [2, 3, 7]);
    for (column, value) in &values {
        let expected = match *column {
            "name" => rusqlite::types::Value::Text(String::from("mixed.example.")),
            "client" => rusqlite::types::Value::Blob(vec![192, 0, 2, 1]),
            "via" => rusqlite::types::Value::Blob(vec![192, 0, 2, 9]),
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
    telemetry.log.record(t::row(QueryFacts {
        name: Some(t::name("www.example.com.")),
        ..t::facts(HOUR + 10, 1, 0, Source::Forwarded)
    }));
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
        ..Retention::default()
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
    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
    assert_eq!(ids(&raw(dir.path())), [1, 2]);
}

/// A file at version 10 under `state_root`, with no row: the schema that the builds since migration
/// 10 wrote, before migration 11.
fn at_ten(state_root: &Path) -> Connection {
    open(
        &state_root.join(FILE),
        Durability::Relaxed,
        &MIGRATIONS[..10],
    )
    .unwrap()
}

/// A row of version 10 at `id`, with `name` as a build of then wrote it, in any case.
fn add_at_ten(connection: &Connection, id: i64, at: i64, name: Option<&str>) {
    connection
        .execute(
            "INSERT INTO queries (id, at, name, qtype, rcode, answers, elapsed_us, source)
             VALUES (?1, ?2, ?3, 1, 0, 1, 10, 'forwarded')",
            params![id, at, name],
        )
        .unwrap();
}

/// A file at version 10 with `count` rows, each with a name in mixed case long enough to fill some
/// pages, or in lower case where `folded`.
fn at_ten_with_rows(state_root: &Path, count: i64, folded: bool) {
    let connection = at_ten(state_root);
    for id in 1..=count {
        let name = format!("Host-{id:06}.A-Fairly-Long-Zone-Name.Example.");
        let name = match folded {
            true => name.to_ascii_lowercase(),
            false => name,
        };
        add_at_ten(&connection, id, HOUR + id, Some(&name));
    }
}

/// The names of `queries`, by `id`.
fn names(connection: &Connection) -> Vec<Option<String>> {
    let mut statement = connection
        .prepare("SELECT name FROM queries ORDER BY id")
        .unwrap();
    statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn has_column(connection: &Connection, table: &str, column: &str) -> bool {
    columns(connection, table)
        .iter()
        .any(|found| found.0 == column)
}

/// A file at version 10 gains `client_group`, empty in every row, and its names go to lower case
/// in place: a missing name stays missing, a name that is not ASCII folds its ASCII alone, and
/// `block_name` keeps its case. Each row keeps its `id`, the sequence and the watermark stay, the
/// index finds the folded name, and the file is whole. Breaks: no `UPDATE`, and the first row
/// keeps its case. Fold `block_name` too, and it reads in lower case. Write every row with a
/// `COALESCE`, and the missing name reads empty.
#[test]
fn a_log_at_version_10_gains_the_group_and_folds_its_names() {
    let dir = tempfile::tempdir().unwrap();
    {
        let connection = at_ten(dir.path());
        for (id, name) in [
            (1, Some("WWW.Example.COM.")),
            (2, Some("www.example.com.")),
            (3, None),
            (4, Some("A\\.B.\\195X.")),
            (5, Some("Ünï.Example.")),
            (6, Some("b.example.")),
        ] {
            add_at_ten(&connection, id, HOUR + id, name);
        }
        connection
            .execute(
                "UPDATE queries SET block_name = 'Ads.Example.' WHERE id = 1",
                [],
            )
            .unwrap();
        connection
            .execute("DELETE FROM queries WHERE id = 6", [])
            .unwrap();
        set_watermark(&connection, 3);
    }
    upgrade(dir.path());

    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
    let connection = raw(dir.path());
    assert_eq!(
        names(&connection),
        [
            Some(String::from("www.example.com.")),
            Some(String::from("www.example.com.")),
            None,
            Some(String::from("a\\.b.\\195x.")),
            Some(String::from("Ünï.example.")),
        ]
    );
    let block_name: String = connection
        .query_row("SELECT block_name FROM queries WHERE id = 1", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(block_name, "Ads.Example.");
    let groups: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM queries WHERE client_group IS NOT NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(groups, 0);
    assert_eq!(ids(&connection), [1, 2, 3, 4, 5]);
    assert_eq!(watermark(&connection), Some(3));
    let sequence: i64 = connection
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = 'queries'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(sequence, 6);
    let mut statement = connection
        .prepare("SELECT id FROM queries WHERE name = ?1 ORDER BY id")
        .unwrap();
    let found: Vec<i64> = statement
        .query_map(["www.example.com."], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(found, [1, 2]);
    let check: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(check, "ok");
}

/// The fold writes no row whose name is in lower case already: the step of a log that holds none
/// changes the schema alone, a few pages. Break: drop the `WHERE`, and the step writes the pages
/// of the table and of `queries_by_name` again.
#[test]
fn the_fold_writes_no_row_that_is_already_folded() {
    let dir = tempfile::tempdir().unwrap();
    at_ten_with_rows(dir.path(), 5000, true);
    let path = dir.path().join(FILE);
    let pages: u64 = {
        let connection = raw(dir.path());
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
            .unwrap();
        pragma_number(&connection, "page_count")
    };
    assert!(pages > 100, "{pages}");
    assert_eq!(wal_bytes(&path), 0);

    // The open of `open.rs` alone, so no checkpoint and no give-back runs after the step, and up
    // to the fold, so the index of migration 12 writes no frame of its own.
    let connection = open(&path, Durability::Relaxed, &MIGRATIONS[..11]).unwrap();
    assert!(has_column(&connection, "queries", "client_group"));
    let frames = wal_bytes(&path) / (4096 + 24);
    assert!(frames < 16, "{frames} frames for a step of {pages} pages");
}

/// Too little free space stops the fold before it begins: the log is off for the run, the file
/// stays at version 10 with its names as they were and no `client_group`, and the refusal is
/// `NoRoom`. The room that it names is enough, and one byte less is not. Breaks: no check for
/// version 11 in the prepare, and the short space upgrades. `>=` for `>`, and the room it names
/// refuses.
#[test]
fn short_room_leaves_a_log_at_10_unfolded() {
    let dir = tempfile::tempdir().unwrap();
    at_ten_with_rows(dir.path(), 500, false);
    let before = names(&raw(dir.path()));

    {
        let _room = Room::report(dir.path(), Reported::Free(0)).unwrap();
        let telemetry = TelemetryStore::start(dir.path(), Retention::default());
        assert_eq!(
            telemetry.store.stage.wait_while_opening(OUTER),
            Lifecycle::Failed
        );
        drop(telemetry);
    }
    assert_eq!(gate::version(dir.path()).unwrap(), 10);
    let connection = raw(dir.path());
    assert!(!has_column(&connection, "queries", "client_group"));
    assert_eq!(names(&connection), before);
    drop(connection);

    let asked = needed(dir.path());
    assert!(asked > room::ROOM_MARGIN, "{asked}");
    {
        let _room = Room::report(dir.path(), Reported::Free(asked - 1)).unwrap();
        let refused = TelemetryStore::open(dir.path(), Retention::default()).map(|_| ());
        assert!(
            matches!(refused, Err(StoreError::NoRoom { needed, .. }) if needed == asked),
            "{refused:?}"
        );
    }
    assert_eq!(gate::version(dir.path()).unwrap(), 10);

    {
        let _room = Room::report(dir.path(), Reported::Free(asked)).unwrap();
        upgrade_before_the_copy(dir.path());
    }
    assert_eq!(gate::version(dir.path()).unwrap(), 19);
    upgrade(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
    let folded: Vec<Option<String>> = before
        .iter()
        .map(|name| name.as_deref().map(str::to_ascii_lowercase))
        .collect();
    assert_eq!(names(&raw(dir.path())), folded);
}

/// A log with no name to fold is not measured, and opens with no room at all: a file at 10 whose
/// names are in lower case. A file at 9 in mixed case opens with the room of the copy alone, and no
/// more: the copy writes each name in lower case in the same open, so the fold finds no row and a
/// file at 9 is never measured for it. The index of migration 12 is measured, so with no room the
/// file at 10 stops at 11, and the refusal names the room of the index. Break: measure before the
/// count of the rows, and the file at 10 stays at 10.
#[test]
fn a_log_with_no_name_to_fold_is_not_measured() {
    let ten = tempfile::tempdir().unwrap();
    at_ten_with_rows(ten.path(), 500, true);
    {
        let _room = Room::report(ten.path(), Reported::Free(0)).unwrap();
        let refused = TelemetryStore::open(ten.path(), Retention::default()).map(|_| ());
        assert!(
            matches!(refused, Err(StoreError::NoRoom { needed, .. })
                if needed == index_room_of(ten.path(), 500)),
            "{refused:?}"
        );
    }
    assert_eq!(gate::version(ten.path()).unwrap(), 11);
    upgrade(ten.path());
    assert_eq!(gate::version(ten.path()).unwrap(), LATEST);

    let nine = tempfile::tempdir().unwrap();
    {
        let connection = at_nine(nine.path());
        for rowid in 1..=500 {
            add(&connection, rowid, HOUR + rowid, Some("Mixed.Example."));
        }
    }
    let copy = needed(nine.path());
    {
        let _room = Room::report(nine.path(), Reported::Free(copy)).unwrap();
        upgrade_before_the_copy(nine.path());
    }
    assert_eq!(gate::version(nine.path()).unwrap(), 19);
    upgrade(nine.path());
    assert_eq!(gate::version(nine.path()).unwrap(), LATEST);
}

/// A stop that gives up while the fold waits for its commit leaves the file at version 10, with
/// its names in their case and no `client_group`, and a later start upgrades it. Break: commit the
/// step without `commit_unless_given_up`, and the version reads 11 after the stop.
#[test]
fn a_stop_during_the_fold_leaves_version_10() {
    let dir = tempfile::tempdir().unwrap();
    {
        let connection = at_ten(dir.path());
        add_at_ten(&connection, 1, 1000, Some("WWW.Example.COM."));
    }
    let gate = Gate::hold(dir.path(), Point::InStep).unwrap();
    let Telemetry {
        store, mut writer, ..
    } = TelemetryStore::start(dir.path(), Retention::default());
    assert!(gate.reached(OUTER));
    writer.stop_within(SHORT);
    gate.release();
    assert_eq!(store.stage.wait_while_opening(OUTER), Lifecycle::Failed);
    drop(writer);
    let began = Instant::now();
    while Arc::strong_count(&store.stage) > 1 && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(5));
    }

    assert_eq!(gate::version(dir.path()).unwrap(), 10);
    let connection = raw(dir.path());
    assert!(!has_column(&connection, "queries", "client_group"));
    assert_eq!(names(&connection), [Some(String::from("WWW.Example.COM."))]);
    drop(connection);

    let later = TelemetryStore::start(dir.path(), Retention::default());
    assert_eq!(
        later.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
    assert_eq!(
        names(&raw(dir.path())),
        [Some(String::from("www.example.com."))]
    );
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
    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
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
    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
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
    {
        let _room = Room::report(dir.path(), Reported::Free(asked)).unwrap();
        upgrade_before_the_copy(dir.path());
    }
    assert_eq!(gate::version(dir.path()).unwrap(), 19);
    upgrade(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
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

    {
        let _room = Room::report(dir.path(), Reported::Free(free)).unwrap();
        upgrade_before_the_copy(dir.path());
    }
    assert_eq!(gate::version(dir.path()).unwrap(), 19);
    upgrade(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
}

/// A log with no row copies in no time, so it is not measured, and no free space refuses it.
/// Break: no skip of an empty table, and a new file is refused.
#[test]
fn a_log_with_no_row_is_not_measured() {
    let dir = tempfile::tempdir().unwrap();
    drop(at_nine(dir.path()));
    let _room = Room::report(dir.path(), Reported::Free(0)).unwrap();
    upgrade(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);

    let new = tempfile::tempdir().unwrap();
    let _room = Room::report(new.path(), Reported::Free(0)).unwrap();
    upgrade(new.path());
    assert_eq!(gate::version(new.path()).unwrap(), LATEST);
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
    // Measured after the change to `queries`, so the two measures see the same table.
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
    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
}

/// A prune by size that removes the row with the largest identifier, because its time is the
/// oldest, as after the clock stepped back, does not let the next row take it again. Rows 1 to
/// 3000 have times that grow, and row 3001 has the oldest. A limit of one byte under the data,
/// the pages in use that the prune by size counts, removes the oldest rows, 3001 first,
/// and leaves the newest. Break: `INTEGER PRIMARY KEY`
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
        max_bytes: data_bytes(&connection) - 1,
        ..Retention::default()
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

/// A prepare that refuses reads the version again first. A file that another opener took to version
/// 10 meanwhile is not refused: the prepare answers `Ok`, and the open goes on. Here the file is at
/// 10 already and the room is short, so the check refuses and the read of the version turns it into
/// `Ok`. Control: the same room on a file at 9 refuses. Break: no read of the version before the
/// refusal, and the file at 10 answers `NoRoom`.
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
    assert_eq!(gate::version(upgraded.path()).unwrap(), LATEST);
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

/// A stop that gave up before the fold refuses the fold at once: the refusal names version 11 and
/// says so, the file stays at version 10 with its names in their case and no `client_group`, and
/// nothing is measured. Break: no check of `cancelled` for the fold, and the prepare measures, and
/// with room it answers `Ok`.
#[test]
fn a_stop_that_gave_up_refuses_the_fold() {
    let dir = tempfile::tempdir().unwrap();
    at_ten_with_rows(dir.path(), 20, false);
    let path = dir.path().join(FILE);
    let _room = Room::report(dir.path(), Reported::Free(u64::MAX)).unwrap();
    let connection = raw(dir.path());
    let before = names(&connection);
    let refused = room::prepare(&connection, &path, 11, &|| true);
    match &refused {
        Err(StoreError::MigrationFailed {
            version: 11,
            problem,
            ..
        }) => assert!(problem.contains("the stop gave up"), "{problem}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(gate::version(dir.path()).unwrap(), 10);
    assert!(!has_column(&connection, "queries", "client_group"));
    assert_eq!(names(&connection), before);
}

/// A prepare of the fold that refuses reads the version again first, so a file that another
/// opener took to version 11 meanwhile is not refused. The race is set up by its outcome: a file
/// at 11 with a row in mixed case written by hand, and no room, so the check refuses and the read
/// of the version turns it into `Ok`. Control: the same room on a file at 10 refuses. Break: no
/// read of the version before the refusal, and the file at 11 answers `NoRoom`.
#[test]
fn a_prepare_that_finds_the_fold_done_does_not_refuse() {
    let ten = tempfile::tempdir().unwrap();
    at_ten_with_rows(ten.path(), 50, false);
    let _short = Room::report(ten.path(), Reported::Free(0)).unwrap();
    let refused = room::prepare(&raw(ten.path()), &ten.path().join(FILE), 11, &|| false);
    assert!(
        matches!(refused, Err(StoreError::NoRoom { .. })),
        "{refused:?}"
    );

    let done = tempfile::tempdir().unwrap();
    at_ten_with_rows(done.path(), 50, false);
    upgrade(done.path());
    assert_eq!(gate::version(done.path()).unwrap(), LATEST);
    let connection = raw(done.path());
    connection
        .execute(
            "UPDATE queries SET name = 'Mixed.Example.' WHERE id = 1",
            [],
        )
        .unwrap();
    let _short = Room::report(done.path(), Reported::Free(0)).unwrap();
    let found = room::prepare(&connection, &done.path().join(FILE), 11, &|| false);
    assert!(found.is_ok(), "{found:?}");
}

/// A file at version 9 with 30,000 rows written in one statement, about 4 MiB of the table and its
/// indexes: past the 1000 pages below which no file counts as mostly free.
fn at_nine_with_mebibytes(state_root: &Path) {
    at_nine(state_root)
        .execute_batch(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 30000)
             INSERT INTO queries (rowid, at, name, qtype, rcode, answers, elapsed_us, source)
             SELECT i, 400 * 24 * 3600000 + i,
                    printf('host-%06d.a-fairly-long-zone-name.example.', i),
                    1, 0, 1, 10, 'forwarded'
               FROM n",
        )
        .unwrap();
}

fn free_pages(state_root: &Path) -> u64 {
    pragma_number(&raw(state_root), "freelist_count")
}

/// The copy gives the free pages of the old table back before the log is ready: no page is free,
/// and the file is no larger than it was at version 9, within a tenth. The copy of version 20
/// drops the index by name, so it is smaller. The control, with a stop at the
/// first chunk, is the next test, where the file stays near twice its size. Break: no call of
/// `give_back` in the open, and half the file is free pages.
#[test]
fn the_copy_gives_its_space_back() {
    let dir = tempfile::tempdir().unwrap();
    at_nine_with_mebibytes(dir.path());
    let before = on_disk(dir.path());

    upgrade(dir.path());
    let connection = raw(dir.path());
    assert_eq!(pragma_number(&connection, "freelist_count"), 0);
    assert!(!mostly_free(&connection));
    drop(connection);
    let after = on_disk(dir.path());
    assert!(after * 10 <= before * 11, "{after} for {before}");
}

/// A stop while the log gives back its free pages ends the give-back at its next chunk. The
/// upgrade stays done at version 10, the log is off for the run, and the rows of the queue are
/// counted as lost. The file keeps the free pages of the chunks that did not run, so it stays half
/// as large again as it was or more, and a later start gives the rest back. Break: no check of `stopped` in the
/// loop, and no page is free after the stop.
#[test]
fn a_stop_during_the_give_back_leaves_version_10_and_the_rest_for_the_next_start() {
    let dir = tempfile::tempdir().unwrap();
    at_nine_with_mebibytes(dir.path());
    let before = on_disk(dir.path());

    let gate = Gate::hold(dir.path(), Point::GiveBack).unwrap();
    let Telemetry {
        log,
        store,
        mut writer,
    } = TelemetryStore::start(dir.path(), Retention::default());
    assert!(gate.reached(OUTER), "the give-back never ran");
    // The chunk has committed, so a connection of the test's own reads it.
    let after_one_chunk = free_pages(dir.path());
    assert!(after_one_chunk > 0);
    log.record(t::row(t::facts(1_000, 1, 0, Source::Forwarded)));
    log.record(t::row(t::facts(2_000, 1, 0, Source::Forwarded)));
    writer.stop_within(SHORT);
    gate.release();
    assert_eq!(store.stage.wait_while_opening(OUTER), Lifecycle::Failed);
    // The thread holds the stage until it has counted the queue and closed its file. The store
    // and the log hold it too, and the handle of the writer, whose stop has run, goes first.
    drop(writer);
    let began = Instant::now();
    while Arc::strong_count(&store.stage) > 2 && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(5));
    }

    assert_eq!(log.dropped(), 2);
    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
    assert_eq!(
        free_pages(dir.path()),
        after_one_chunk,
        "a chunk ran after the stop"
    );
    assert!(
        on_disk(dir.path()) * 10 >= before * 14,
        "{} for {before}",
        on_disk(dir.path())
    );

    let later = TelemetryStore::start(dir.path(), Retention::default());
    assert_eq!(
        later.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    drop(later);
    assert_eq!(free_pages(dir.path()), 0);
}

/// A reader that holds the write-ahead log ends the give-back before its first chunk, at once and
/// without waiting for it: the log does not grow, and the free pages stay. Once the reader ends,
/// the next open gives them back, and the log is cut. Here the copy runs through the open of the
/// test's own, which has no give-back, so the give-back is called alone. Breaks: no checkpoint
/// before the first chunk, and one chunk runs; the checkpoint with the wait of the connection, and
/// the give-back waits 5 s for the reader.
#[test]
fn a_reader_held_through_the_give_back_leaves_the_rest_for_the_next_open() {
    let dir = tempfile::tempdir().unwrap();
    at_nine_with_mebibytes(dir.path());
    let before = on_disk(dir.path());
    let path = dir.path().join(FILE);
    // Up to 19, so the free pages are those of the copy of version 10 alone.
    let connection = open(&path, Durability::Relaxed, &MIGRATIONS[..19]).unwrap();
    let free = pragma_number(&connection, "freelist_count");
    assert!(free > 2 * room::GIVE_BACK_PAGES, "{free}");

    let reader =
        Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT COUNT(*) FROM queries", [], |row| row.get(0))
        .unwrap();
    let wal_before = wal_bytes(&path);
    let began = Instant::now();
    let gave_back = room::give_back(&connection, &path, &|| false);
    assert!(
        began.elapsed() < Duration::from_secs(2),
        "{:?}",
        began.elapsed()
    );
    let page_size = pragma_number(&connection, "page_size");
    let left = pragma_number(&connection, "freelist_count");
    match gave_back {
        room::GaveBack::Held { stays_bytes } => assert!(
            stays_bytes >= left * page_size,
            "{stays_bytes} for {left} free pages"
        ),
        other => panic!("{other:?}"),
    }
    assert_eq!(left, free, "a chunk moved while a reader held the log");
    assert_eq!(wal_bytes(&path), wal_before, "the held log grew");

    drop(reader);
    drop(connection);
    upgrade(dir.path());
    assert_eq!(free_pages(dir.path()), 0);
    assert_eq!(wal_bytes(&path), 0);
    let after = on_disk(dir.path());
    assert!(after * 10 <= before * 11, "{after} for {before}");
}

/// A reader that holds the write-ahead log at the checkpoint of the last chunk ends the give-back
/// as `Held`, not `Done`: no page is free, but the checkpoint cannot fold the chunk in, so the file
/// keeps its size. Held at the first chunk, a reader opens and a second connection frees the rest,
/// so that chunk is the last. Break: answer `Done` once no page is free, before the result of the
/// checkpoint, and this gives `Done` with every free page as given back.
#[test]
fn a_reader_held_at_the_last_chunk_is_not_done() {
    let dir = tempfile::tempdir().unwrap();
    at_nine_with_mebibytes(dir.path());
    let path = dir.path().join(FILE);
    let connection = open(&path, Durability::Relaxed, MIGRATIONS).unwrap();
    let free = pragma_number(&connection, "freelist_count");
    assert!(free > 2 * room::GIVE_BACK_PAGES, "{free}");

    let gate = Gate::hold(dir.path(), Point::GiveBack).unwrap();
    let (gave_back, stays) = std::thread::scope(|scope| {
        let giving = scope.spawn({
            let path = &path;
            move || room::give_back(&connection, path, &|| false)
        });
        assert!(gate.reached(OUTER), "the give-back never ran");
        // The reader first, so its snapshot is older than the last chunk, and no checkpoint can
        // fold that chunk in while it reads.
        let reader =
            Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let _: i64 = reader
            .query_row("SELECT COUNT(*) FROM queries", [], |row| row.get(0))
            .unwrap();
        let other = raw(dir.path());
        other.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
        room::incremental_vacuum(&other, free).unwrap();
        assert_eq!(pragma_number(&other, "freelist_count"), 0);
        gate.release();
        let gave_back = giving.join().unwrap();
        // The size that stays while the reader still holds the log.
        let live = pragma_number(&other, "page_count") * pragma_number(&other, "page_size");
        let stays = std::fs::metadata(&path).unwrap().len().saturating_sub(live);
        drop(reader);
        (gave_back, stays)
    });
    assert!(stays > 0, "the file kept no free space");
    match gave_back {
        room::GaveBack::Held { stays_bytes } => assert!(stays_bytes > 0, "{stays_bytes}"),
        other => panic!("{other:?}"),
    }
}

/// A file made without incremental vacuum gets no give-back: it upgrades, `give_back` answers
/// `Skipped`, and its free pages and its `auto_vacuum` stay. Control: a file that a build made
/// reads incremental before the upgrade and after it, and its give-back answers `Done`. Break: no
/// read of `auto_vacuum`, and the first answers `Done` for a chunk that freed nothing.
#[test]
fn a_file_without_incremental_vacuum_gets_no_give_back() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "PRAGMA auto_vacuum = NONE; PRAGMA journal_mode = WAL;
             CREATE TABLE schema_version (version INTEGER NOT NULL)",
        )
        .unwrap();
    at_nine_with_mebibytes(dir.path());
    assert_eq!(pragma_number(&raw(dir.path()), "auto_vacuum"), 0);
    upgrade(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
    let connection = raw(dir.path());
    let free = pragma_number(&connection, "freelist_count");
    assert_eq!(
        room::give_back(&connection, &path, &|| false),
        room::GaveBack::Skipped
    );
    assert_eq!(pragma_number(&connection, "auto_vacuum"), 0);
    assert_eq!(pragma_number(&connection, "freelist_count"), free);

    let made = tempfile::tempdir().unwrap();
    let path = made.path().join(FILE);
    at_nine_with_mebibytes(made.path());
    assert_eq!(pragma_number(&raw(made.path()), "auto_vacuum"), 2);
    let connection = open(&path, Durability::Relaxed, MIGRATIONS).unwrap();
    assert!(matches!(
        room::give_back(&connection, &path, &|| false),
        room::GaveBack::Done { bytes } if bytes > 0
    ));
    assert_eq!(pragma_number(&connection, "auto_vacuum"), 2);
    assert_eq!(pragma_number(&connection, "freelist_count"), 0);
}

/// A file at version 9 with the rows of [`at_nine_with_mebibytes`], folded already, so the first
/// fold of the writer writes no statistics into the free pages.
fn at_nine_folded(state_root: &Path) {
    at_nine_with_mebibytes(state_root);
    set_watermark(&at_nine(state_root), 30_000);
}

/// Bounds that keep every row, so a prune does no more than give space back.
const KEEP_ALL: Retention = Retention {
    max_age: Duration::from_secs(100 * 365 * 24 * 60 * 60),
    max_bytes: u64::MAX,
    stats_max_age: Duration::from_secs(100 * 365 * 24 * 60 * 60),
};

/// The most frames the write-ahead log of a connection held at a commit, for the hook of
/// [`a_prune_after_a_held_give_back_gives_the_rest_back_in_chunks`].
static MOST_FRAMES: AtomicU64 = AtomicU64::new(0);

fn count_frames(_: &mut rusqlite::hooks::Wal, frames: std::ffi::c_int) -> rusqlite::Result<()> {
    MOST_FRAMES.fetch_max(u64::try_from(frames).unwrap_or(0), Ordering::Relaxed);
    Ok(())
}

/// A stop that comes within its wait ends the give-back at its next chunk, and the log still
/// reaches `Ready`: the stop then writes the queue, and no row is lost. The free pages of the
/// chunks that did not run stay. Break: the stop closure without `stopping`, and the give-back
/// runs to its end, so no page is free.
///
/// The scrub that a start owes also gives free pages back, in the first turn of the writer and
/// before it reads the stop, as much as its budget of time allows. On a fast host that is all of
/// them, so the test counts the free pages while a gate holds the scrub at its first chunk. A
/// give-back that ran to its end leaves no free page, and the scrub then never reaches its chunk.
#[test]
fn a_stop_within_its_wait_ends_the_give_back_and_writes_the_queue() {
    let dir = tempfile::tempdir().unwrap();
    at_nine_folded(dir.path());
    let gate = Gate::hold(dir.path(), Point::GiveBack).unwrap();
    let scrub = Gate::hold(dir.path(), Point::ScrubChunk).unwrap();
    let Telemetry { log, store, writer } = TelemetryStore::start(dir.path(), Retention::default());
    assert!(gate.reached(OUTER), "the give-back never ran");
    log.record(t::row(t::facts(1_000, 1, 0, Source::Forwarded)));
    log.record(t::row(t::facts(2_000, 1, 0, Source::Forwarded)));
    let stopping = Arc::clone(&writer.stopping);
    let stop = std::thread::spawn(move || {
        let mut writer = writer;
        writer.stop_within(OUTER);
    });
    let began = Instant::now();
    while !stopping.load(Ordering::Relaxed) && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(5));
    }
    gate.release();
    let scrubbing = scrub.reached(OUTER);
    let free = free_pages(dir.path());
    scrub.release();
    stop.join().unwrap();

    assert!(
        scrubbing,
        "the give-back ran past the stop: the scrub found no free page"
    );
    assert!(free > 0, "the give-back ran past the stop");
    assert_eq!(store.lifecycle(), Lifecycle::Ready);
    assert_eq!(log.dropped(), 0);
    let count: i64 = raw(dir.path())
        .query_row("SELECT COUNT(*) FROM queries", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 30_002);
}

/// The prune gives back what a give-back that a reader cut short left, in chunks, and never
/// rewrites the file whole: the write-ahead log never holds more than a few chunks. Break: the
/// prune with `VACUUM` on a file with incremental vacuum, and the log holds the whole file.
#[test]
fn a_prune_after_a_held_give_back_gives_the_rest_back_in_chunks() {
    let dir = tempfile::tempdir().unwrap();
    at_nine_folded(dir.path());
    let path = dir.path().join(FILE);
    let reader =
        Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT COUNT(*) FROM queries", [], |row| row.get(0))
        .unwrap();
    upgrade(dir.path());
    drop(reader);

    let mut connection = raw(dir.path());
    assert!(mostly_free(&connection), "the give-back was not held");
    let pages = pragma_number(&connection, "page_count");
    // The frames the held reader kept go first, so the hook counts the prune's alone.
    assert_eq!(
        room::checkpoint_now(&connection, &path),
        room::Checkpointed::Truncated
    );
    connection.wal_hook(Some(count_frames)).unwrap();
    prune(&connection, KEEP_ALL, &path);
    assert_eq!(pragma_number(&connection, "freelist_count"), 0);
    let most = MOST_FRAMES.load(Ordering::Relaxed);
    assert!(
        most <= 4 * room::GIVE_BACK_PAGES && most < pages / 4,
        "{most} frames for a file of {pages} pages"
    );
}

/// A prune by size gives back the pages its deletions free, not one page a pass. Break: the
/// pragma through `pragma_update`, which steps it once, and free pages stay.
#[test]
fn a_prune_by_size_gives_back_the_pages_it_frees() {
    let dir = tempfile::tempdir().unwrap();
    at_nine_folded(dir.path());
    upgrade(dir.path());
    let path = dir.path().join(FILE);
    let connection = raw(dir.path());
    assert_eq!(pragma_number(&connection, "freelist_count"), 0);
    let pages = pragma_number(&connection, "page_count");
    let retention = Retention {
        max_bytes: live_bytes(&connection, &path) / 10 * 9,
        ..KEEP_ALL
    };
    prune(&connection, retention, &path);
    assert_eq!(pragma_number(&connection, "freelist_count"), 0);
    let now = pragma_number(&connection, "page_count");
    assert!(now * 10 < pages * 95 / 10, "{now} pages of {pages}");
}

/// A checkpoint that fails is not a reader that holds the log: the give-back ends as `Unfolded`,
/// with what stays in the file, not as `Held`. Here the file has no write-ahead log, so the
/// checkpoint answers that it has none. Break: every checkpoint that does not truncate read as
/// held, and it answers `Held`.
#[test]
fn a_checkpoint_that_fails_is_not_blamed_on_a_reader() {
    let dir = tempfile::tempdir().unwrap();
    at_nine_folded(dir.path());
    let path = dir.path().join(FILE);
    drop(open(&path, Durability::Relaxed, MIGRATIONS).unwrap());
    let connection = raw(dir.path());
    let mode: String = connection
        .query_row("PRAGMA journal_mode = DELETE", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
    let free = pragma_number(&connection, "freelist_count");

    match room::give_back(&connection, &path, &|| false) {
        room::GaveBack::Unfolded { stays_bytes } => assert!(stays_bytes > 0),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        pragma_number(&connection, "freelist_count"),
        free - room::GIVE_BACK_PAGES
    );
}

/// Where the parent test of [`a_crash_inside_the_copy_leaves_version_9_and_a_retry_upgrades`]
/// says, in a child process: the open of the query log under the state root of the gate. Ignored,
/// so it runs only when the parent asks for it.
#[test]
#[cfg(debug_assertions)]
#[ignore = "the child of a_crash_inside_the_copy_leaves_version_9_and_a_retry_upgrades"]
fn child_opens_the_log() {
    if let Some(root) = std::env::var_os(gate::ROOT) {
        let _ = TelemetryStore::open(Path::new(&root), Retention::default());
    }
}

/// A process killed inside the transaction of the copy leaves the file at version 9, with the
/// columns, the rows and the watermark of version 9 and no `queries_new`. A later open copies
/// again. The test binary runs itself as the child, held by the gate across processes inside the
/// step, and kills it there. Break: the gate after the `COMMIT` of the step, and the version reads
/// 10 after the kill.
#[test]
#[cfg(debug_assertions)]
fn a_crash_inside_the_copy_leaves_version_9_and_a_retry_upgrades() {
    let dir = tempfile::tempdir().unwrap();
    at_nine_with_rows(dir.path(), 500);
    set_watermark(&at_nine(dir.path()), 300);
    let place = tempfile::tempdir().unwrap();
    let file = place.path().join("gate");
    std::fs::write(&file, "").unwrap();

    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "migration_tests::child_opens_the_log",
            "--ignored",
            "--test-threads=1",
        ])
        .env(gate::VARIABLE, format!("in-step:{}", file.display()))
        .env(gate::ROOT, dir.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let marker = gate::reached_marker(&file);
    let began = Instant::now();
    while !marker.exists() && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(10));
    }
    let reached = marker.exists();
    let running = child.try_wait().unwrap().is_none();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(reached, "the child never reached the step");
    assert!(running, "the child ended inside the step");

    assert_eq!(gate::version(dir.path()).unwrap(), 9);
    let connection = raw(dir.path());
    let names: Vec<String> = columns(&connection, "queries")
        .into_iter()
        .map(|column| column.0)
        .collect();
    assert_eq!(names, COLUMNS_AT_9);
    assert!(!has_table(&connection, "queries_new"));
    let (count, last): (i64, String) = connection
        .query_row("SELECT COUNT(*), MAX(name) FROM queries", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap();
    assert_eq!(count, 500);
    assert_eq!(last, "host-000500.a-fairly-long-zone-name.example.");
    assert_eq!(watermark(&connection), Some(300));
    drop(connection);

    upgrade(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
    let connection = raw(dir.path());
    assert_eq!(ids(&connection), (1..=500).collect::<Vec<i64>>());
    assert_eq!(watermark(&connection), Some(300));
}

/// A disk that fills during the copy rolls it back: the open answers the full disk of SQLite for
/// version 10, the file stays at version 9 with its rows, and its write-ahead log goes once the
/// connection closes. A later open with room upgrades. It needs a small file system of its own,
/// named by `TADORU_SMALL_DISK`, so it runs by hand (the plan of migration 10, section 7).
#[test]
#[ignore = "needs a small file system, named by TADORU_SMALL_DISK"]
fn a_full_disk_rolls_the_copy_back() {
    let place = std::env::var_os("TADORU_SMALL_DISK").expect("TADORU_SMALL_DISK names a place");
    let dir = tempfile::tempdir_in(place).unwrap();
    at_nine_with_mebibytes(dir.path());
    let path = dir.path().join(FILE);
    // Fill the disk, then free 2 MiB: less than the copy needs, more than the rest of the open. With
    // 1 MiB on APFS, the open itself failed with a disk I/O error, before the copy.
    // The free space that `statvfs` reports is not all a file can take, so the filler is written
    // until the disk refuses it.
    let filler = dir.path().join("filler");
    {
        use std::io::Write as _;
        let mut file = std::fs::File::create(&filler).unwrap();
        let block = vec![0_u8; 1 << 20];
        while file
            .write_all(&block)
            .and_then(|()| file.sync_all())
            .is_ok()
        {}
        let written = file.metadata().unwrap().len();
        file.set_len(written.saturating_sub(2 << 20)).unwrap();
        file.sync_all().unwrap();
    }
    let _room = Room::report(dir.path(), Reported::Free(u64::MAX)).unwrap();

    match TelemetryStore::open(dir.path(), Retention::default()).map(|_| ()) {
        Err(StoreError::MigrationFailed {
            version: 10,
            problem,
            ..
        }) => assert!(problem.contains("full"), "{problem}"),
        other => panic!("not a full disk: {other:?}"),
    }
    assert_eq!(gate::version(dir.path()).unwrap(), 9);
    let count: i64 = raw(dir.path())
        .query_row("SELECT COUNT(*) FROM queries", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 30_000);
    assert_eq!(wal_bytes(&path), 0);

    std::fs::remove_file(&filler).unwrap();
    upgrade(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
}

/// A file at version 11 with the rows of `ids`, each with its own time taken.
fn at_eleven_with_rows(state_root: &Path, ids: impl IntoIterator<Item = i64>) {
    let connection = open(
        &state_root.join(FILE),
        Durability::Relaxed,
        &MIGRATIONS[..11],
    )
    .unwrap();
    for id in ids {
        connection
            .execute(
                "INSERT INTO queries (id, at, name, qtype, rcode, answers, elapsed_us, source)
                 VALUES (?1, ?2, 'a.example.', 1, 0, 1, ?3, 'forwarded')",
                params![id, HOUR + id, (id * 7919) % 1000],
            )
            .unwrap();
    }
}

fn has_index(connection: &Connection, name: &str) -> Option<String> {
    connection
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?1",
            [name],
            |row| row.get(0),
        )
        .optional()
        .unwrap()
}

/// Migration 12 builds `queries_by_duration` on `(elapsed_us, at)`, and changes no row: each keeps
/// its `id`, and the file is whole. A walk of the index gives the rows in the order of the sort.
/// Break: leave `at` out of the index, and the check of its text fails.
#[test]
fn a_log_at_version_11_gains_the_index_of_the_sort() {
    let dir = tempfile::tempdir().unwrap();
    at_eleven_with_rows(dir.path(), 1..=50);
    assert_eq!(has_index(&raw(dir.path()), "queries_by_duration"), None);
    upgrade(dir.path());

    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
    let connection = raw(dir.path());
    let text = has_index(&connection, "queries_by_duration").unwrap();
    assert!(text.ends_with("(elapsed_us, at)"), "{text}");
    assert_eq!(ids(&connection), (1..=50).collect::<Vec<i64>>());
    let mut statement = connection
        .prepare(
            "SELECT elapsed_us, at, id FROM queries INDEXED BY queries_by_duration
             ORDER BY elapsed_us DESC, at DESC, id DESC",
        )
        .unwrap();
    let walked: Vec<(i64, i64, i64)> = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mut sorted = walked.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(walked, sorted);
    let check: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(check, "ok");
}

/// The room that the index of `rows` rows needs in the file under `state_root`, from its pages
/// after a checkpoint, as the prepare reads them.
fn index_room_of(state_root: &Path, rows: u64) -> u64 {
    let connection = raw(state_root);
    connection
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .unwrap();
    room::index_needed(
        rows,
        pragma_number(&connection, "page_size"),
        pragma_number(&connection, "freelist_count"),
    )
}

/// Too little free space stops the index before it begins: the file stays at version 11 with no
/// index, and the refusal is `NoRoom`. The rows are counted, so ids with a gap of a million between
/// them count as the 200 rows that they are. The room that it names is enough, and one byte less is
/// not. Breaks: no check for version 12 in the prepare, and the short space builds the index. Count
/// the span of the ids, and the figure is of a million rows.
#[test]
fn short_room_leaves_a_log_at_11_without_the_index() {
    let dir = tempfile::tempdir().unwrap();
    at_eleven_with_rows(dir.path(), (1..=100).chain(1_000_000..1_000_100));
    let asked = needed(dir.path());
    assert_eq!(asked, index_room_of(dir.path(), 200));
    assert!(asked < room::index_needed(10_000, 4096, 0), "{asked}");
    assert_eq!(gate::version(dir.path()).unwrap(), 11);
    assert_eq!(has_index(&raw(dir.path()), "queries_by_duration"), None);
    {
        let _room = Room::report(dir.path(), Reported::Free(asked - 1)).unwrap();
        let refused = TelemetryStore::open(dir.path(), Retention::default()).map(|_| ());
        assert!(
            matches!(refused, Err(StoreError::NoRoom { needed, .. }) if needed == asked),
            "{refused:?}"
        );
    }
    assert_eq!(gate::version(dir.path()).unwrap(), 11);

    {
        let _room = Room::report(dir.path(), Reported::Free(asked)).unwrap();
        upgrade_before_the_copy(dir.path());
    }
    assert_eq!(gate::version(dir.path()).unwrap(), 19);
    upgrade(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
    assert!(has_index(&raw(dir.path()), "queries_by_duration").is_some());
}

/// The free pages already in the file count toward the room of the index: the checkpoint after the
/// step reuses them before it grows the file. A log at 10 that pruned most of its rows asks less
/// than the same rows in a file with no free page, and opens with that room. Without the credit, a
/// refusal kept the free pages, because the give-back runs only after a good open, and each start
/// refused again. Break: leave `freelist_count` out of the figure, and the open with the room it
/// names refuses.
#[test]
fn the_free_pages_of_the_file_count_toward_the_room_of_the_index() {
    let dir = tempfile::tempdir().unwrap();
    at_ten_with_rows(dir.path(), 5000, true);
    raw(dir.path())
        .execute("DELETE FROM queries WHERE id <= 4000", [])
        .unwrap();
    let free_pages = {
        let connection = raw(dir.path());
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
            .unwrap();
        pragma_number(&connection, "freelist_count")
    };
    assert!(free_pages > 50, "{free_pages}");
    let asked = needed(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), 11);
    assert_eq!(asked, index_room_of(dir.path(), 1000));
    assert!(asked < room::index_needed(1000, 4096, 0), "{asked}");

    {
        let _room = Room::report(dir.path(), Reported::Free(asked)).unwrap();
        upgrade_before_the_copy(dir.path());
    }
    assert_eq!(gate::version(dir.path()).unwrap(), 19);
    upgrade(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
}

/// A stop that gave up before the index refuses it at once, and names version 12. A log with no
/// row is not measured. Break: no check of `cancelled` for the index, and the prepare answers `Ok`.
#[test]
fn a_stop_that_gave_up_refuses_the_index() {
    let dir = tempfile::tempdir().unwrap();
    at_eleven_with_rows(dir.path(), 1..=20);
    let path = dir.path().join(FILE);
    let _room = Room::report(dir.path(), Reported::Free(u64::MAX)).unwrap();
    let refused = room::prepare(&raw(dir.path()), &path, 12, &|| true);
    match &refused {
        Err(StoreError::MigrationFailed {
            version: 12,
            problem,
            ..
        }) => assert!(problem.contains("the stop gave up"), "{problem}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(gate::version(dir.path()).unwrap(), 11);

    let empty = tempfile::tempdir().unwrap();
    at_eleven_with_rows(empty.path(), []);
    let _short = Room::report(empty.path(), Reported::Free(0)).unwrap();
    upgrade(empty.path());
    assert_eq!(gate::version(empty.path()).unwrap(), LATEST);
}

/// Kill a child that opens the log under `state_root` inside the transaction of its first step.
/// The step is held open while the child is killed, so it never commits.
#[cfg(debug_assertions)]
fn killed_inside_a_step(state_root: &Path) {
    let place = tempfile::tempdir().unwrap();
    let file = place.path().join("gate");
    std::fs::write(&file, "").unwrap();

    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "migration_tests::child_opens_the_log",
            "--ignored",
            "--test-threads=1",
        ])
        .env(gate::VARIABLE, format!("in-step:{}", file.display()))
        .env(gate::ROOT, state_root)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let marker = gate::reached_marker(&file);
    let began = Instant::now();
    while !marker.exists() && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(10));
    }
    let reached = marker.exists();
    let running = child.try_wait().unwrap().is_none();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(reached, "the child never reached the step");
    assert!(running, "the child ended inside the step");
}

/// A process killed inside the transaction of the index leaves the file at version 11 with no
/// index, and a later open builds it. Break: the gate after the `COMMIT` of the step, and the
/// version reads 12 after the kill.
#[test]
#[cfg(debug_assertions)]
fn a_crash_inside_the_index_leaves_version_11_and_a_retry_builds_it() {
    let dir = tempfile::tempdir().unwrap();
    at_eleven_with_rows(dir.path(), 1..=500);
    killed_inside_a_step(dir.path());

    assert_eq!(gate::version(dir.path()).unwrap(), 11);
    assert_eq!(has_index(&raw(dir.path()), "queries_by_duration"), None);
    assert_eq!(ids(&raw(dir.path())).len(), 500);

    upgrade(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
    assert!(has_index(&raw(dir.path()), "queries_by_duration").is_some());
}

/// A file at version 12 with the rows of `ids`, with no path.
fn at_twelve_with_rows(state_root: &Path, ids: impl IntoIterator<Item = i64>) {
    let connection = open(
        &state_root.join(FILE),
        Durability::Relaxed,
        &MIGRATIONS[..12],
    )
    .unwrap();
    for id in ids {
        connection
            .execute(
                "INSERT INTO queries (id, at, name, qtype, rcode, answers, elapsed_us, source)
                 VALUES (?1, ?2, 'a.example.', 1, 0, 1, 10, 'recursed')",
                params![id, HOUR + id],
            )
            .unwrap();
    }
}

/// Migration 13 adds `path` to a log at version 12 with no free space at all: `ADD COLUMN` writes
/// no row, so the prepare measures nothing. Each row keeps its `id` and reads with no path. The
/// control is a log at 11 with the same space, which the index of
/// migration 12 refuses. Break: send version 13 to `index_room` in the prepare, and the open
/// refuses with `NoRoom`.
#[test]
fn a_log_at_version_12_gains_the_path_with_no_room_to_spare() {
    let dir = tempfile::tempdir().unwrap();
    at_twelve_with_rows(dir.path(), 1..=50);
    assert!(!has_column(&raw(dir.path()), "queries", "path"));
    {
        {
            let _room = Room::report(dir.path(), Reported::Free(0)).unwrap();
            upgrade_before_the_copy(dir.path());
        }
        let telemetry = opened(dir.path());
        assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
        let rows = telemetry
            .store
            .reader()
            .unwrap()
            .between(0, i64::MAX, None, 100)
            .unwrap()
            .rows;
        assert_eq!(rows.len(), 50);
        assert!(rows.iter().all(|row| row.path.is_none()));
    }
    assert!(has_column(&raw(dir.path()), "queries", "path"));
    assert_eq!(ids(&raw(dir.path())), (1..=50).collect::<Vec<i64>>());

    let eleven = tempfile::tempdir().unwrap();
    at_eleven_with_rows(eleven.path(), 1..=50);
    let _room = Room::report(eleven.path(), Reported::Free(0)).unwrap();
    let refused = TelemetryStore::open(eleven.path(), Retention::default()).map(|_| ());
    assert!(
        matches!(refused, Err(StoreError::NoRoom { .. })),
        "{refused:?}"
    );
    assert_eq!(gate::version(eleven.path()).unwrap(), 11);
}

/// A process killed inside the transaction of migration 13 leaves the file at version 12 with no
/// column `path`, and a later open adds it. Break: the gate after the `COMMIT` of the step, and the
/// version reads 13 after the kill.
#[test]
#[cfg(debug_assertions)]
fn a_crash_inside_the_column_of_the_path_leaves_version_12() {
    let dir = tempfile::tempdir().unwrap();
    at_twelve_with_rows(dir.path(), 1..=20);
    killed_inside_a_step(dir.path());

    assert_eq!(gate::version(dir.path()).unwrap(), 12);
    assert!(!has_column(&raw(dir.path()), "queries", "path"));
    assert_eq!(ids(&raw(dir.path())).len(), 20);

    upgrade(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
    assert!(has_column(&raw(dir.path()), "queries", "path"));
}

/// A file at version 13 with the rows of `ids`, with no transport and no AA bit.
fn at_thirteen_with_rows(state_root: &Path, ids: impl IntoIterator<Item = i64>) {
    let connection = open(
        &state_root.join(FILE),
        Durability::Relaxed,
        &MIGRATIONS[..13],
    )
    .unwrap();
    for id in ids {
        connection
            .execute(
                "INSERT INTO queries (id, at, name, qtype, rcode, answers, elapsed_us, source)
                 VALUES (?1, ?2, 'a.example.', 1, 0, 1, 10, 'recursed')",
                params![id, HOUR + id],
            )
            .unwrap();
    }
}

/// Migration 14 adds `transport` and `authoritative` to a log at version 13 with no free space at
/// all: `ADD COLUMN` writes no row, so the prepare measures nothing. Each row keeps its `id`, and
/// reads with neither, as a row of an older build. A row written after reads both back. The
/// control is a log at 11 with the same space, which the index of migration 12 refuses. Break:
/// send version 14 to `index_room` in the prepare, and the open refuses with `NoRoom`.
#[test]
fn a_log_at_version_13_gains_the_transport_with_no_room_to_spare() {
    let dir = tempfile::tempdir().unwrap();
    at_thirteen_with_rows(dir.path(), 1..=50);
    assert!(!has_column(&raw(dir.path()), "queries", "transport"));
    assert!(!has_column(&raw(dir.path()), "queries", "authoritative"));
    {
        {
            let _room = Room::report(dir.path(), Reported::Free(0)).unwrap();
            upgrade_before_the_copy(dir.path());
        }
        let telemetry = opened(dir.path());
        assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
        telemetry.log.record(t::row(QueryFacts {
            transport: Some(Transport::Tls),
            authoritative: Some(true),
            ..t::facts(HOUR + 100, 1, 0, Source::Local)
        }));
        let reader = telemetry.store.reader().unwrap();
        let deadline = Instant::now() + OUTER;
        while reader.count().unwrap() < 51 {
            assert!(Instant::now() < deadline, "the row was never written");
            std::thread::sleep(Duration::from_millis(10));
        }
        let rows = reader.between(0, i64::MAX, None, 100).unwrap().rows;
        assert_eq!(rows.len(), 51);
        let (new, old): (Vec<_>, Vec<_>) = rows.iter().partition(|row| row.at == HOUR + 100);
        assert_eq!(new[0].transport, Some(Transport::Tls));
        assert_eq!(new[0].authoritative, Some(true));
        assert!(
            old.iter()
                .all(|row| row.transport.is_none() && row.authoritative.is_none())
        );
    }
    assert!(has_column(&raw(dir.path()), "queries", "transport"));
    assert!(has_column(&raw(dir.path()), "queries", "authoritative"));
    assert_eq!(ids(&raw(dir.path()))[..50], (1..=50).collect::<Vec<i64>>());

    let eleven = tempfile::tempdir().unwrap();
    at_eleven_with_rows(eleven.path(), 1..=50);
    let _room = Room::report(eleven.path(), Reported::Free(0)).unwrap();
    let refused = TelemetryStore::open(eleven.path(), Retention::default()).map(|_| ());
    assert!(
        matches!(refused, Err(StoreError::NoRoom { .. })),
        "{refused:?}"
    );
    assert_eq!(gate::version(eleven.path()).unwrap(), 11);
}

/// A process killed inside the transaction of migration 14 leaves the file at version 13 with
/// neither column, and a later open adds both. The two `ALTER` statements are one step, so the
/// file never holds one of them alone. Break: the gate after the `COMMIT` of the step, and the
/// version reads 14 after the kill.
#[test]
#[cfg(debug_assertions)]
fn a_crash_inside_the_columns_of_the_transport_leaves_version_13() {
    let dir = tempfile::tempdir().unwrap();
    at_thirteen_with_rows(dir.path(), 1..=20);
    killed_inside_a_step(dir.path());

    assert_eq!(gate::version(dir.path()).unwrap(), 13);
    assert!(!has_column(&raw(dir.path()), "queries", "transport"));
    assert!(!has_column(&raw(dir.path()), "queries", "authoritative"));
    assert_eq!(ids(&raw(dir.path())).len(), 20);

    upgrade(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
    assert!(has_column(&raw(dir.path()), "queries", "transport"));
    assert!(has_column(&raw(dir.path()), "queries", "authoritative"));
}

/// The columns that migration 15 adds to `stats_hourly`, in order.
const COUNTS_OF_15: [&str; 13] = [
    "devices",
    "authoritative",
    "forwarded",
    "recursed",
    "local",
    "stale",
    "synthesized",
    "failures",
    "udp",
    "tcp",
    "tls",
    "https",
    "quic",
];

/// A file at version 14 with three questions in `HOUR`, folded by that build: a bucket of three
/// questions with none of the counts of migration 15, and the watermark past the rows.
fn at_fourteen_folded(state_root: &Path) {
    let connection = open(
        &state_root.join(FILE),
        Durability::Relaxed,
        &MIGRATIONS[..14],
    )
    .unwrap();
    connection
        .execute_batch(&format!(
            "INSERT INTO queries (id, at, client, qtype, rcode, answers, elapsed_us, source)
                 VALUES (1, {HOUR} + 1, '192.0.2.1', 1, 0, 1, 10, 'forwarded'),
                        (2, {HOUR} + 2, '192.0.2.2', 1, 0, 1, 10, 'local'),
                        (3, {HOUR} + 3, '192.0.2.3', 1, 2, 1, 10, 'recursed');
             INSERT INTO stats_hourly
                 (hour, queries, blocked, cached, failed, p50_us, p95_us, p99_us)
                 VALUES ({HOUR}, 3, 0, 0, 1, 10, 10, 10);
             INSERT INTO stats_watermark (id, folded_rowid) VALUES (1, 3);"
        ))
        .unwrap();
}

/// Migration 15 adds the counts of an hour, and the empty table of what a redaction keeps, to a log
/// at version 14 with no free space at all: the step rewrites no row, so the prepare measures
/// nothing. Each column is a nullable
/// integer, and the bucket that the older build folded keeps NULL in each, with its `queries`,
/// while no new row lands in its hour. A row of the next hour gives that hour every count, and a
/// row of the old hour rebuilds it from its rows: the rows of the older build have no transport,
/// so the transports sum to less than its questions. The control is a log at 11 with the same
/// space, which the index of migration 12 refuses. Break: send version 15 to `index_room` in the
/// prepare, and the open refuses with `NoRoom`. A second: fold every hour of the file again at the
/// upgrade, and the old bucket reads counts.
#[test]
fn a_log_at_version_14_gains_the_counts_of_an_hour_with_no_room_to_spare() {
    let dir = tempfile::tempdir().unwrap();
    at_fourteen_folded(dir.path());
    assert!(!has_column(&raw(dir.path()), "stats_hourly", "devices"));
    {
        {
            let _room = Room::report(dir.path(), Reported::Free(0)).unwrap();
            upgrade_before_the_copy(dir.path());
        }
        let telemetry = opened(dir.path());
        assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
        let hourly = |telemetry: &Telemetry| {
            telemetry
                .store
                .reader()
                .unwrap()
                .hourly(0, i64::MAX)
                .unwrap()
        };
        let old = hourly(&telemetry);
        assert_eq!(old.len(), 1);
        assert_eq!(
            (old[0].queries, old[0].devices, old[0].breakdown),
            (3, None, None)
        );

        telemetry.log.record(t::row(QueryFacts {
            client: Some(IpAddr::from([192, 0, 2, 9])),
            transport: Some(Transport::Udp),
            authoritative: Some(false),
            ..t::facts(HOUR + HOUR_MS + 1, 1, 0, Source::Forwarded)
        }));
        telemetry.store.fold_now(&telemetry.log).unwrap();
        let both = hourly(&telemetry);
        assert_eq!(both.len(), 2);
        assert_eq!((both[0].devices, both[0].breakdown), (None, None));
        assert_eq!(both[1].devices, Some(1));
        assert_eq!(
            both[1]
                .breakdown
                .map(|parts| (parts.forwarded, parts.transports.udp)),
            Some((1, 1))
        );

        telemetry.log.record(t::row(QueryFacts {
            client: Some(IpAddr::from([192, 0, 2, 9])),
            transport: Some(Transport::Tcp),
            authoritative: Some(false),
            ..t::facts(HOUR + 4, 1, 0, Source::Forwarded)
        }));
        telemetry.store.fold_now(&telemetry.log).unwrap();
        let rebuilt = hourly(&telemetry).swap_remove(0);
        assert_eq!((rebuilt.queries, rebuilt.devices), (4, Some(4)));
        let parts = rebuilt.breakdown.unwrap();
        assert_eq!(
            (parts.forwarded, parts.local, parts.recursed, parts.failures),
            (2, 1, 1, 1)
        );
        assert_eq!(parts.transports.tcp, 1);
        assert_eq!(parts.transports.udp, 0);
    }
    let added: Vec<ColumnInfo> = columns(&raw(dir.path()), "stats_hourly")
        .into_iter()
        .skip(8)
        .take(COUNTS_OF_15.len())
        .collect();
    assert_eq!(
        added
            .iter()
            .map(|column| column.0.as_str())
            .collect::<Vec<_>>(),
        COUNTS_OF_15
    );
    for column in &added {
        assert_eq!(
            (column.1.as_str(), column.2, &column.3, column.4),
            ("INTEGER", false, &None, 0),
            "{}",
            column.0
        );
    }
    assert!(has_table(&raw(dir.path()), "stats_kept"));

    let eleven = tempfile::tempdir().unwrap();
    at_eleven_with_rows(eleven.path(), 1..=50);
    let _room = Room::report(eleven.path(), Reported::Free(0)).unwrap();
    let refused = TelemetryStore::open(eleven.path(), Retention::default()).map(|_| ());
    assert!(
        matches!(refused, Err(StoreError::NoRoom { .. })),
        "{refused:?}"
    );
    assert_eq!(gate::version(eleven.path()).unwrap(), 11);
}

/// A process killed inside the transaction of migration 15 leaves the file at version 14 with
/// none of the counts and no `stats_kept`, and its bucket as it was, and a later open adds them
/// all. The statements are one step, so the file never holds some of them alone. Break: the gate
/// after the `COMMIT` of the step, and the version reads 15 after the kill.
#[test]
#[cfg(debug_assertions)]
fn a_crash_inside_the_counts_of_an_hour_leaves_version_14() {
    let dir = tempfile::tempdir().unwrap();
    at_fourteen_folded(dir.path());
    killed_inside_a_step(dir.path());

    assert_eq!(gate::version(dir.path()).unwrap(), 14);
    let connection = raw(dir.path());
    for column in COUNTS_OF_15 {
        assert!(!has_column(&connection, "stats_hourly", column), "{column}");
    }
    assert!(!has_table(&connection, "stats_kept"));
    let queries: i64 = connection
        .query_row("SELECT queries FROM stats_hourly", [], |row| row.get(0))
        .unwrap();
    assert_eq!(queries, 3);
    drop(connection);

    upgrade(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
    let connection = raw(dir.path());
    for column in COUNTS_OF_15 {
        assert!(has_column(&connection, "stats_hourly", column), "{column}");
    }
    assert!(has_table(&connection, "stats_kept"));
}

/// The three tables of migration 16, with their columns in order.
const LISTS_OF_16: [(&str, [&str; 3]); 3] = [
    ("stats_qtypes", ["hour", "qtype", "queries"]),
    ("stats_rcodes", ["hour", "rcode", "queries"]),
    ("stats_blocked", ["hour", "name", "blocked"]),
];

/// The rows of the three lists of `hour`, as text, in the order of the key.
fn lists_of(connection: &Connection, hour: i64) -> Vec<(String, String, i64)> {
    let mut found = Vec::new();
    for (table, [_, key, count]) in LISTS_OF_16 {
        let mut statement = connection
            .prepare(&format!(
                "SELECT CAST({key} AS TEXT), {count} FROM {table} WHERE hour = ?1 ORDER BY {key}"
            ))
            .unwrap();
        let rows = statement
            .query_map([hour], |row| {
                Ok((table.to_owned(), row.get(0)?, row.get(1)?))
            })
            .unwrap();
        found.extend(rows.map(Result::unwrap));
    }
    found
}

/// A file at version 15 with three questions in `HOUR`, one of them blocked, folded by that
/// build: a bucket with every count of migration 15, and the watermark past the rows.
fn at_fifteen_folded(state_root: &Path) {
    let connection = open(
        &state_root.join(FILE),
        Durability::Relaxed,
        &MIGRATIONS[..15],
    )
    .unwrap();
    connection
        .execute_batch(&format!(
            "INSERT INTO queries (id, at, client, name, qtype, rcode, answers, elapsed_us, source)
                 VALUES (1, {HOUR} + 1, '192.0.2.1', 'a.example.', 1, 0, 1, 10, 'forwarded'),
                        (2, {HOUR} + 2, '192.0.2.2', 'b.example.', 28, 0, 1, 10, 'blocked'),
                        (3, {HOUR} + 3, '192.0.2.3', 'c.example.', 1, 2, 1, 10, 'recursed');
             INSERT INTO stats_hourly
                 (hour, queries, blocked, cached, failed, p50_us, p95_us, p99_us, devices,
                  authoritative, forwarded, recursed, local, stale, synthesized, failures,
                  udp, tcp, tls, https, quic)
                 VALUES ({HOUR}, 3, 1, 0, 1, 10, 10, 10, 3, 0, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0);
             INSERT INTO stats_watermark (id, folded_rowid) VALUES (1, 3);"
        ))
        .unwrap();
}

/// Migration 16 adds three empty tables to a log at version 15 with no free space at all: the
/// step writes no row, so the prepare measures nothing. Each table has its columns, its types,
/// `NOT NULL` on each, its key of two columns, and `STRICT`. The hour that the older build folded
/// keeps no list while no new row lands in it, and keeps its bucket. A row of the next hour gives
/// that hour its three lists, and a row of the old hour rebuilds it with its lists from its rows.
/// Break: send version 16 to `index_room` in the prepare, and the open refuses with `NoRoom`.
#[test]
fn a_log_at_version_15_gains_the_lists_of_an_hour_with_no_room_to_spare() {
    let dir = tempfile::tempdir().unwrap();
    at_fifteen_folded(dir.path());
    for (table, _) in LISTS_OF_16 {
        assert!(!has_table(&raw(dir.path()), table), "{table}");
    }
    {
        {
            let _room = Room::report(dir.path(), Reported::Free(0)).unwrap();
            upgrade_before_the_copy(dir.path());
        }
        let telemetry = opened(dir.path());
        assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
        assert!(lists_of(&raw(dir.path()), HOUR).is_empty());
        let old = telemetry
            .store
            .reader()
            .unwrap()
            .hourly(0, i64::MAX)
            .unwrap();
        assert_eq!((old.len(), old[0].queries, old[0].blocked), (1, 3, 1));

        telemetry.log.record(t::row(QueryFacts {
            name: Some(t::name("d.example.")),
            ..t::facts(HOUR + HOUR_MS + 1, 16, 3, Source::Blocked)
        }));
        telemetry.store.fold_now(&telemetry.log).unwrap();
        assert!(lists_of(&raw(dir.path()), HOUR).is_empty());
        let next = |text: &str, count| (String::from(text), count);
        assert_eq!(
            lists_of(&raw(dir.path()), HOUR + HOUR_MS)
                .into_iter()
                .map(|(table, key, count)| (format!("{table} {key}"), count))
                .collect::<Vec<_>>(),
            [
                next("stats_qtypes 16", 1),
                next("stats_rcodes 3", 1),
                next("stats_blocked d.example.", 1),
            ]
        );

        telemetry.log.record(t::row(QueryFacts {
            name: Some(t::name("b.example.")),
            ..t::facts(HOUR + 4, 28, 0, Source::Blocked)
        }));
        telemetry.store.fold_now(&telemetry.log).unwrap();
        assert_eq!(
            lists_of(&raw(dir.path()), HOUR)
                .into_iter()
                .map(|(table, key, count)| (format!("{table} {key}"), count))
                .collect::<Vec<_>>(),
            [
                next("stats_qtypes 1", 2),
                next("stats_qtypes 28", 2),
                next("stats_rcodes 0", 3),
                next("stats_rcodes 2", 1),
                next("stats_blocked b.example.", 2),
            ]
        );
    }

    let connection = raw(dir.path());
    for (table, names) in LISTS_OF_16 {
        let found = columns(&connection, table);
        let kind = |column: &str| if column == "name" { "TEXT" } else { "INTEGER" };
        let want: Vec<ColumnInfo> = names
            .iter()
            .zip([1, 2, 0])
            .map(|(column, key)| {
                (
                    (*column).to_owned(),
                    kind(column).to_owned(),
                    true,
                    None,
                    key,
                )
            })
            .collect();
        assert_eq!(found, want, "{table}");
        let sql: String = connection
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |row| row.get(0),
            )
            .unwrap();
        // Migration 18 moves the types and the codes to tables without a rowid.
        let options = match table {
            "stats_blocked" => "STRICT",
            _ => "STRICT, WITHOUT ROWID",
        };
        assert!(sql.trim_end().ends_with(options), "{sql}");
    }
}

/// A process killed inside the transaction of migration 16 leaves the file at version 15 with
/// none of the three tables and its bucket as it was, and a later open adds all three. Break: the
/// gate after the `COMMIT` of the step, and the version reads 16 after the kill.
#[test]
#[cfg(debug_assertions)]
fn a_crash_inside_the_lists_of_an_hour_leaves_version_15() {
    let dir = tempfile::tempdir().unwrap();
    at_fifteen_folded(dir.path());
    killed_inside_a_step(dir.path());

    assert_eq!(gate::version(dir.path()).unwrap(), 15);
    let connection = raw(dir.path());
    for (table, _) in LISTS_OF_16 {
        assert!(!has_table(&connection, table), "{table}");
    }
    let queries: i64 = connection
        .query_row("SELECT queries FROM stats_hourly", [], |row| row.get(0))
        .unwrap();
    assert_eq!(queries, 3);
    drop(connection);

    upgrade(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
    let connection = raw(dir.path());
    for (table, _) in LISTS_OF_16 {
        assert!(has_table(&connection, table), "{table}");
    }
}

/// A file at version 17 with three questions in `HOUR` of 10, 200 and 20,000 µs, folded by that
/// build: a bucket with its exact percentiles and no bands.
fn at_seventeen_folded(state_root: &Path) {
    let connection = open(
        &state_root.join(FILE),
        Durability::Relaxed,
        &MIGRATIONS[..17],
    )
    .unwrap();
    connection
        .execute_batch(&format!(
            "INSERT INTO queries (id, at, client, qtype, rcode, answers, elapsed_us, source)
                 VALUES (1, {HOUR} + 1, '192.0.2.1', 1, 0, 1, 10, 'forwarded'),
                        (2, {HOUR} + 2, '192.0.2.2', 1, 0, 1, 200, 'forwarded'),
                        (3, {HOUR} + 3, '192.0.2.3', 1, 0, 1, 20000, 'forwarded');
             INSERT INTO stats_hourly
                 (hour, queries, blocked, cached, failed, p50_us, p95_us, p99_us)
                 VALUES ({HOUR}, 3, 0, 0, 0, 200, 20000, 20000);
             INSERT INTO stats_watermark (id, folded_rowid) VALUES (1, 3);"
        ))
        .unwrap();
}

/// The blob of the bands of `hour`, as the file holds it.
fn bands_blob(connection: &Connection, hour: i64) -> Option<Vec<u8>> {
    connection
        .query_row(
            "SELECT bands FROM stats_hourly WHERE hour = ?1",
            [hour],
            |row| row.get(0),
        )
        .unwrap()
}

/// Migration 18 adds the bands of time to a log at version 17 with no type and no code, with no
/// free space at all: one nullable blob, and tallies with no row to copy, so nothing is measured. The bucket that the older build folded keeps no
/// bands, and its counts and its exact percentiles, while no new row lands in its hour. A row of
/// that hour rebuilds it from its rows, bands too. Break: fold every hour of the file again at the
/// upgrade, and the old bucket reads bands. A second: send version 18 to `index_room` in the
/// prepare, and the open refuses with `NoRoom`.
#[test]
fn a_log_at_version_17_gains_the_bands_of_time_with_no_room_to_spare() {
    let dir = tempfile::tempdir().unwrap();
    at_seventeen_folded(dir.path());
    assert!(!has_column(&raw(dir.path()), "stats_hourly", "bands"));
    {
        {
            let _room = Room::report(dir.path(), Reported::Free(0)).unwrap();
            upgrade_before_the_copy(dir.path());
        }
        let telemetry = opened(dir.path());
        assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
        let old = telemetry
            .store
            .reader()
            .unwrap()
            .hourly(0, i64::MAX)
            .unwrap();
        assert_eq!(
            (old[0].queries, old[0].p50_us, old[0].p95_us, old[0].p99_us),
            (3, 200, 20_000, 20_000)
        );
        assert_eq!(bands_blob(&raw(dir.path()), HOUR), None);

        telemetry.log.record(t::row(QueryFacts {
            elapsed: std::time::Duration::from_micros(5),
            ..t::facts(HOUR + 4, 1, 0, Source::Cache)
        }));
        telemetry.store.fold_now(&telemetry.log).unwrap();
        let blob = bands_blob(&raw(dir.path()), HOUR).expect("the rebuilt hour has bands");
        let mut counts = [0; bands::BANDS];
        counts[0] = 2;
        counts[bands::band_of(200)] = 1;
        counts[bands::band_of(20_000)] = 1;
        assert_eq!(
            bands::Bands::decode(&blob),
            Ok(bands::Bands::new(counts).unwrap())
        );
    }
    let column = columns(&raw(dir.path()), "stats_hourly")
        .into_iter()
        .find(|column| column.0 == "bands")
        .unwrap();
    assert_eq!(
        (column.1.as_str(), column.2, &column.3, column.4),
        ("BLOB", false, &None, 0)
    );
}

/// The types and the codes of a file at version 17, as `(table, hour, key, queries)`.
fn tallies(connection: &Connection) -> Vec<(String, i64, i64, i64)> {
    let mut found = Vec::new();
    for (table, column) in [("stats_qtypes", "qtype"), ("stats_rcodes", "rcode")] {
        let mut statement = connection
            .prepare(&format!(
                "SELECT hour, {column}, queries FROM {table} ORDER BY hour, {column}"
            ))
            .unwrap();
        found.extend(
            statement
                .query_map([], |row| {
                    Ok((table.to_owned(), row.get(0)?, row.get(1)?, row.get(2)?))
                })
                .unwrap()
                .map(Result::unwrap),
        );
    }
    found
}

/// Migration 18 copies the types and the codes into tables without a rowid, every row with its
/// count, and checks the room of the copy first, as migration 10 does: twice the pages of the two
/// tables and their indexes, and the margin. With one byte less, the open refuses with `NoRoom`
/// and the file stays at 17 with its rowid tables. The control is the same file with that room.
/// Break: send version 18 to no check in the prepare, and the copy runs with no room at all. A
/// second: leave a table out of the copy, and its rows are gone.
#[test]
fn a_log_at_version_17_copies_its_tallies_with_the_room_of_the_copy() {
    let dir = tempfile::tempdir().unwrap();
    at_seventeen_folded(dir.path());
    {
        let connection = raw(dir.path());
        for hour in 0..200 {
            let at = HOUR + hour * HOUR_MS;
            connection
                .execute_batch(&format!(
                    "INSERT INTO stats_qtypes (hour, qtype, queries)
                         VALUES ({at}, 1, 9), ({at}, 28, 4), ({at}, -1, 1);
                     INSERT INTO stats_rcodes (hour, rcode, queries)
                         VALUES ({at}, 0, 12), ({at}, 3, 2);"
                ))
                .unwrap();
        }
    }
    let before = tallies(&raw(dir.path()));
    assert_eq!(before.len(), 1000);
    let bytes: i64 = raw(dir.path())
        .query_row(
            "SELECT SUM(pgsize) FROM dbstat WHERE aggregate = 1 AND name IN
                 ('stats_qtypes', 'sqlite_autoindex_stats_qtypes_1',
                  'stats_rcodes', 'sqlite_autoindex_stats_rcodes_1')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let asked = bytes.unsigned_abs() * 2 + room::ROOM_MARGIN;
    {
        let _room = Room::report(dir.path(), Reported::Free(asked - 1)).unwrap();
        let refused = TelemetryStore::open(dir.path(), Retention::default()).map(|_| ());
        assert!(
            matches!(refused, Err(StoreError::NoRoom { needed, .. }) if needed == asked),
            "{refused:?}"
        );
    }
    assert_eq!(gate::version(dir.path()).unwrap(), 17);
    assert_eq!(tallies(&raw(dir.path())), before);

    {
        let _room = Room::report(dir.path(), Reported::Free(asked)).unwrap();
        upgrade_before_the_copy(dir.path());
    }
    assert_eq!(gate::version(dir.path()).unwrap(), 19);
    upgrade(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
    let connection = raw(dir.path());
    assert_eq!(tallies(&connection), before);
    for table in ["stats_qtypes", "stats_rcodes"] {
        let sql: String = connection
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |row| row.get(0),
            )
            .unwrap();
        assert!(sql.trim_end().ends_with("STRICT, WITHOUT ROWID"), "{sql}");
        assert!(!has_table(&connection, &format!("{table}_new")));
    }
}

/// A file at version 18 with three questions in `HOUR` from three clients, two over DoH and one
/// over UDP, folded by that build with every count of migration 15, and the watermark past the
/// rows. A build of version 18 counted DoH on HTTP/3 in `https`.
fn at_eighteen_folded(state_root: &Path) {
    let connection = open(
        &state_root.join(FILE),
        Durability::Relaxed,
        &MIGRATIONS[..18],
    )
    .unwrap();
    connection
        .execute_batch(&format!(
            "INSERT INTO queries
                 (id, at, client, qtype, rcode, answers, elapsed_us, source, transport)
                 VALUES (1, {HOUR} + 1, '192.0.2.1', 1, 0, 1, 10, 'forwarded', 'https'),
                        (2, {HOUR} + 2, '192.0.2.2', 1, 0, 1, 10, 'forwarded', 'https'),
                        (3, {HOUR} + 3, '192.0.2.3', 1, 0, 1, 10, 'forwarded', 'udp');
             INSERT INTO stats_hourly
                 (hour, queries, blocked, cached, failed, p50_us, p95_us, p99_us, devices,
                  authoritative, forwarded, recursed, local, stale, synthesized, failures,
                  udp, tcp, tls, https, quic)
                 VALUES ({HOUR}, 3, 0, 0, 0, 10, 10, 10, 3, 0, 3, 0, 0, 0, 0, 0, 1, 0, 0, 2, 0);
             INSERT INTO stats_watermark (id, folded_rowid) VALUES (1, 3);"
        ))
        .unwrap();
}

/// The count of DoH on HTTP/3 of `hour` in `stats_hourly`, as the file holds it.
fn h3_of(connection: &Connection, hour: i64) -> Option<i64> {
    connection
        .query_row(
            "SELECT h3 FROM stats_hourly WHERE hour = ?1",
            [hour],
            |row| row.get(0),
        )
        .unwrap()
}

/// Migration 19 adds the count of DoH on HTTP/3 to a log at version 18 with no free space at all:
/// the step writes no row. The bucket that the older build folded keeps NULL, and reads 0 of
/// HTTP/3 with its `https` as it was, because that build counted HTTP/3 there. Its row over DoH
/// keeps `https`. A new row over HTTP/3 in the hour rebuilds it with `h3` 1 and the rest from its
/// rows. `stats_hourly.h3` is a nullable integer, and `stats_kept.h3` an integer of 0 by default.
/// Breaks: read the NULL as an absent breakdown, and the old bucket reads none; send version 19 to
/// `index_room` in the prepare, and the open refuses with `NoRoom`.
#[test]
fn a_log_at_version_18_gains_the_count_of_http3_with_no_room_to_spare() {
    let dir = tempfile::tempdir().unwrap();
    at_eighteen_folded(dir.path());
    assert!(!has_column(&raw(dir.path()), "stats_hourly", "h3"));
    {
        {
            let _room = Room::report(dir.path(), Reported::Free(0)).unwrap();
            upgrade_before_the_copy(dir.path());
        }
        let telemetry = opened(dir.path());
        assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
        assert_eq!(h3_of(&raw(dir.path()), HOUR), None);
        let hourly = |telemetry: &Telemetry| {
            telemetry
                .store
                .reader()
                .unwrap()
                .hourly(0, i64::MAX)
                .unwrap()
        };
        let old = hourly(&telemetry);
        assert_eq!(
            old[0].breakdown.map(|parts| parts.transports),
            Some(Transports {
                udp: 1,
                https: 2,
                ..Transports::default()
            })
        );
        let transport: String = raw(dir.path())
            .query_row("SELECT transport FROM queries WHERE id = 1", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(transport, "https", "an old row keeps its word");

        telemetry.log.record(t::row(QueryFacts {
            client: Some(IpAddr::from([192, 0, 2, 9])),
            transport: Some(Transport::Http3),
            authoritative: Some(false),
            ..t::facts(HOUR + 4, 1, 0, Source::Forwarded)
        }));
        telemetry.store.fold_now(&telemetry.log).unwrap();
        let rebuilt = hourly(&telemetry).swap_remove(0);
        assert_eq!(
            rebuilt.breakdown.map(|parts| parts.transports),
            Some(Transports {
                udp: 1,
                https: 2,
                h3: 1,
                ..Transports::default()
            })
        );
    }
    assert_eq!(h3_of(&raw(dir.path()), HOUR), Some(1));
    let find = |table: &str| {
        columns(&raw(dir.path()), table)
            .into_iter()
            .find(|column| column.0 == "h3")
            .unwrap()
    };
    let hourly = find("stats_hourly");
    assert_eq!(
        (hourly.1.as_str(), hourly.2, hourly.3, hourly.4),
        ("INTEGER", false, None, 0)
    );
    let kept = find("stats_kept");
    assert_eq!(
        (kept.1.as_str(), kept.2, kept.3.as_deref(), kept.4),
        ("INTEGER", true, Some("0"), 0)
    );
}

/// A redaction of `client` over an hour that a build of version 18 folded copies 0 for its count
/// of HTTP/3, which the bucket holds as NULL and `stats_kept` refuses as NULL. Before the
/// redaction the bucket holds NULL and no row waits for a fold, so the fold of the redaction does
/// not rebuild the bucket first. Its `https` stays. Break: copy `h3` with no `COALESCE`, and the
/// redaction fails on the `NOT NULL` of `stats_kept`.
#[test]
fn a_redaction_over_an_hour_of_version_18_keeps_no_count_of_http3() {
    let dir = tempfile::tempdir().unwrap();
    at_eighteen_folded(dir.path());
    upgrade(dir.path());
    {
        let connection = raw(dir.path());
        assert_eq!(h3_of(&connection, HOUR), None);
        let newest: i64 = connection
            .query_row("SELECT MAX(id) FROM queries", [], |row| row.get(0))
            .unwrap();
        assert_eq!(watermark(&connection), Some(newest), "no row waits");
    }
    let telemetry = opened(dir.path());
    telemetry.store.reload(
        Retention::default(),
        crate::Privacy {
            store_names: true,
            store_clients: false,
        },
    );
    telemetry
        .log
        .redact(Column::Client, false, "alice", UnixMillis::new(5000))
        .unwrap();
    drop(telemetry);
    let kept: (i64, i64, i64) = raw(dir.path())
        .query_row(
            "SELECT udp, https, h3 FROM stats_kept WHERE hour = ?1",
            [HOUR],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(kept, (1, 2, 0));
}

/// A file that a build of version 19 wrote is from the future for a build of version 18, which
/// refuses it and changes nothing: neither its version, its rows nor its columns. Break: let the
/// open take a version it does not know, and it opens.
#[test]
fn a_log_at_version_19_is_refused_by_a_build_of_18() {
    let dir = tempfile::tempdir().unwrap();
    at_eighteen_folded(dir.path());
    upgrade_before_the_copy(dir.path());
    let refused = open(
        &dir.path().join(FILE),
        Durability::Relaxed,
        &MIGRATIONS[..18],
    )
    .map(|_| ());
    assert!(
        matches!(refused, Err(StoreError::SchemaFromTheFuture { .. })),
        "{refused:?}"
    );
    assert_eq!(gate::version(dir.path()).unwrap(), 19);
    let connection = raw(dir.path());
    assert_eq!(ids(&connection), [1, 2, 3]);
    assert!(has_column(&connection, "stats_hourly", "h3"));
    assert!(has_column(&connection, "stats_kept", "h3"));
}

/// A process killed inside the transaction of migration 19 leaves the file at version 18 with
/// neither column, and a later open adds both. The two statements are one step, so the file never
/// holds one alone. Break: the gate after the `COMMIT` of the step, and the version reads 19 after
/// the kill.
#[test]
#[cfg(debug_assertions)]
fn a_crash_inside_the_count_of_http3_leaves_version_18() {
    let dir = tempfile::tempdir().unwrap();
    at_eighteen_folded(dir.path());
    killed_inside_a_step(dir.path());

    assert_eq!(gate::version(dir.path()).unwrap(), 18);
    let connection = raw(dir.path());
    assert!(!has_column(&connection, "stats_hourly", "h3"));
    assert!(!has_column(&connection, "stats_kept", "h3"));
    drop(connection);

    upgrade(dir.path());
    assert_eq!(gate::version(dir.path()).unwrap(), LATEST);
    let connection = raw(dir.path());
    assert!(has_column(&connection, "stats_hourly", "h3"));
    assert!(has_column(&connection, "stats_kept", "h3"));
}
