//! The plain store of the tests of the rewrite: a table with a rowid and no key of its own, a table
//! without rowid, and a table with an `AUTOINCREMENT` key, with rows that stay and rows deleted with
//! no zeroing.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use rusqlite::Connection;

use super::{Check, Spec, Versions, hooks};

/// The name of the plain store of these tests.
pub(super) const FILE: &str = "t.sqlite";

/// An application ID that no store writes, so the test sees it kept.
pub(super) const APPLICATION_ID: i64 = 0x5441_4452;

/// The plain store: a table with a rowid and no key of its own, a table without rowid, and a table
/// with an `AUTOINCREMENT` key, so `sqlite_sequence` is copied too.
pub(super) const SPEC: Spec = Spec {
    file: FILE,
    versions: Versions::Store(1),
    tables: &["things", "keyed", "counted"],
    application_id: APPLICATION_ID,
    check: Check::Integrity,
    lists: false,
    blockers: &[],
};

/// A plain store under `root`, with `auto_vacuum` and `page_size`, in write-ahead logging where
/// `wal`, with rows that stay (`LIVE-`) and rows deleted with no zeroing (`DROPPED-`), so their
/// bytes stay in the unused space of pages in use and in free pages. Its connection flushes no
/// commit to the disk: the tests read the file through the page cache, and a flush of each of its
/// 1,800 commits took most of the time of a test.
pub(super) fn make(root: &Path, auto_vacuum: &str, page_size: u32, wal: bool) {
    let connection = Connection::open(root.join(FILE)).unwrap();
    connection
        .execute_batch(&format!(
            "PRAGMA page_size = {page_size}; PRAGMA auto_vacuum = {auto_vacuum};
             PRAGMA secure_delete = OFF; PRAGMA synchronous = OFF;"
        ))
        .unwrap();
    if wal {
        let mode: String = connection
            .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
    }
    connection
        .execute_batch(&format!(
            "PRAGMA user_version = 7; PRAGMA application_id = {APPLICATION_ID};
             CREATE TABLE schema_version (version INTEGER NOT NULL);
             INSERT INTO schema_version (version) VALUES (1);
             CREATE TABLE things (name TEXT NOT NULL, payload BLOB);
             CREATE INDEX things_by_name ON things (name);
             CREATE TABLE keyed (k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID;
             CREATE TABLE counted (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);"
        ))
        .unwrap();
    for i in 0..600 {
        let word = if i % 3 == 0 { "LIVE" } else { "DROPPED" };
        connection
            .execute(
                "INSERT INTO things (name, payload) VALUES (?1, ?2)",
                rusqlite::params![
                    format!("{word}-name-{i:04}"),
                    format!("{word}-blob-{i:04}").repeat(8)
                ],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO keyed (k, v) VALUES (?1, ?2)",
                rusqlite::params![format!("{word}-key-{i:04}"), format!("{word}-value-{i:04}")],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO counted (v) VALUES (?1)",
                [format!("{word}-count-{i:04}")],
            )
            .unwrap();
    }
    connection
        .execute_batch(
            "DELETE FROM things WHERE name LIKE 'DROPPED-%';
             DELETE FROM keyed WHERE k LIKE 'DROPPED-%';
             DELETE FROM counted WHERE v LIKE 'DROPPED-%';
             UPDATE things SET payload = NULL WHERE rowid % 2 = 0;",
        )
        .unwrap();
    if wal {
        connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
    }
}

/// Every row of the plain store, each with its rowid or its key, and the two numbers of its header.
pub(super) fn dump(path: &Path) -> Vec<String> {
    let connection =
        Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut rows = Vec::new();
    for query in [
        "SELECT rowid, name, payload FROM things ORDER BY rowid",
        "SELECT k, v FROM keyed ORDER BY k",
        "SELECT id, v FROM counted ORDER BY id",
        "SELECT name, seq FROM sqlite_sequence ORDER BY name",
        "SELECT rowid, version FROM schema_version ORDER BY rowid",
    ] {
        let mut statement = connection.prepare(query).unwrap();
        let width = statement.column_count();
        let found: Vec<String> = statement
            .query_map([], |row| {
                Ok(format!(
                    "{query}: {:?}",
                    (0..width)
                        .map(|i| row.get::<_, rusqlite::types::Value>(i).unwrap())
                        .collect::<Vec<_>>()
                ))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        rows.extend(found);
    }
    for pragma in ["user_version", "application_id"] {
        let value: i64 = connection
            .query_row(&format!("PRAGMA {pragma}"), [], |row| row.get(0))
            .unwrap();
        rows.push(format!("{pragma} {value}"));
    }
    rows
}

/// Whether the file at `path`, its log or its shared memory hold `marker`.
pub(super) fn holds(path: &Path, marker: &str) -> bool {
    ["", "-wal", "-shm"].iter().any(|side| {
        std::fs::read(format!("{}{side}", path.display())).is_ok_and(|bytes| {
            bytes
                .windows(marker.len())
                .any(|window| window == marker.as_bytes())
        })
    })
}

/// The side files of `FILE` and of its copy that stand in `root`.
pub(super) fn sides(root: &Path) -> Vec<String> {
    [
        "-wal",
        "-shm",
        "-journal",
        ".rewrite",
        ".rewrite-journal",
        ".rewrite-wal",
        ".rewrite-shm",
    ]
    .iter()
    .map(|side| format!("{FILE}{side}"))
    .filter(|name| root.join(name).exists())
    .collect()
}

/// A number from a pragma of the file at `path`.
pub(super) fn header(path: &Path, pragma: &str) -> i64 {
    let connection =
        Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    connection
        .query_row(&format!("PRAGMA {pragma}"), [], |row| row.get(0))
        .unwrap()
}

/// What `PRAGMA quick_check` answers of the file at `path`.
pub(super) fn quick(path: &Path) -> String {
    let connection =
        Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    connection
        .query_row("PRAGMA quick_check", [], |row| row.get(0))
        .unwrap()
}

/// A store, made and checked to hold its stale bytes.
pub(super) fn fixture(
    auto_vacuum: &str,
    page_size: u32,
    wal: bool,
) -> (tempfile::TempDir, PathBuf) {
    hooks::clear();
    let dir = tempfile::tempdir().unwrap();
    make(dir.path(), auto_vacuum, page_size, wal);
    let path = dir.path().join(FILE);
    assert!(
        holds(&path, "DROPPED-"),
        "the store holds no stale byte, so this tests nothing"
    );
    assert!(holds(&path, "LIVE-"));
    (dir, path)
}
