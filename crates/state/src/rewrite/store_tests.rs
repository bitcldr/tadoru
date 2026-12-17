//! The tests of the stores of the rewrite: each store made by its
//! own open, at the newest schema of this build.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::Path;

use rusqlite::Connection;

use super::hooks;
use super::*;

/// Make `store` under `root` through its own open, at the newest schema.
fn made(root: &Path, store: Store) {
    match store {
        Store::State => drop(
            crate::state_file::open_at_start(root, &mut |_| {})
                .unwrap()
                .record_times()
                .unwrap(),
        ),
        Store::Telemetry => {
            drop(query_log::TelemetryStore::open(root, query_log::Retention::default()).unwrap())
        }
    }
}

/// The statement that writes one row with `marker` in a column of text of a real table of
/// `store`, and the statement that deletes the rows of the markers that start with `dropped-`.
fn marked(store: Store) -> (&'static str, &'static str) {
    match store {
        Store::State => (
            "INSERT INTO points (zone, version, revision, record, files, journal, sequence)
             VALUES (substr(?1, 1, 40), zeroblob(16), ?2, zeroblob(32), zeroblob(32), NULL, 0)",
            "DELETE FROM points WHERE zone LIKE 'dropped-%'",
        ),
        Store::Telemetry => (
            "INSERT INTO queries (at, name, qtype, rcode, answers, elapsed_us, source)
             VALUES (?2, ?1, 1, 0, 1, 10, 'forwarded')",
            "DELETE FROM queries WHERE name LIKE 'dropped-%'",
        ),
    }
}

/// The rows of the parts that an older build kept in files of their own, which the state file
/// holds now: three of the history of the accounts, two commands of the ledger and two rows of the
/// serial witness. Each is written by its own statement here, so the test of the rewrite counts them
/// by what it wrote, and not by what a dump finds.
const MOVED_PARTS: [(&str, &str, i64); 3] = [
    (
        "account_changes",
        "INSERT INTO account_changes (at, actor, actor_name, action, account, name, detail)
         VALUES (?1, 'cli', 'cli', 'created', 'a', 'kept-account', 'kept-account')",
        3,
    ),
    (
        "commands",
        "INSERT INTO commands (id, revision, origin, summary, state, received_at)
         VALUES ('kept-command-' || ?1, ?1, 'api', 'kept-command', 'failed', 1)",
        2,
    ),
    (
        "witness",
        "INSERT INTO witness (apex, name, first, serial, digest_version, state, served_at)
         VALUES (CASE ?1 WHEN 1 THEN X'076578616d706c6503636f6d00' ELSE X'047465737400' END,
                 CASE ?1 WHEN 1 THEN 'example.com.' ELSE 'test.' END, 1, ?1, 0, 'served', 1)",
        2,
    ),
];

/// Write the rows of [`MOVED_PARTS`] into the state file at `connection`.
fn moved_parts(connection: &Connection) {
    for (_, insert, count) in MOVED_PARTS {
        for i in 1..=count {
            connection.execute(insert, [i]).unwrap();
        }
    }
}

/// The rows of each table of [`MOVED_PARTS`] in the file at `path`.
fn moved_counts(path: &Path) -> Vec<(&'static str, i64)> {
    let connection = Connection::open(path).unwrap();
    MOVED_PARTS
        .iter()
        .map(|(table, _, _)| {
            let rows: i64 = connection
                .query_row(&format!("SELECT COUNT(*) FROM \"{table}\""), [], |row| {
                    row.get(0)
                })
                .unwrap();
            (*table, rows)
        })
        .collect()
}

/// `store` under `root`, with rows that stay (`live-`) and rows that a build with no zeroing
/// deleted (`dropped-`), whose bytes stay in the file.
fn fixture(root: &Path, store: Store) {
    hooks::clear();
    made(root, store);
    let connection = Connection::open(root.join(store.file())).unwrap();
    connection
        .execute_batch("PRAGMA secure_delete = OFF; PRAGMA foreign_keys = OFF;")
        .unwrap();
    let (insert, delete) = marked(store);
    for i in 0..300_i64 {
        let word = if i % 3 == 0 { "live" } else { "dropped" };
        connection
            .execute(
                insert,
                rusqlite::params![format!("{word}-mark-{i:04}"), i + 1],
            )
            .unwrap();
    }
    connection.execute_batch(delete).unwrap();
    if store == Store::State {
        moved_parts(&connection);
    }
    connection
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
}

/// Every row of every table of the file at `path`, each with its rowid or its whole key, and the
/// two numbers of its header.
fn dump(path: &Path) -> Vec<String> {
    let connection =
        Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let tables: Vec<(String, bool)> = connection
        .prepare("SELECT name, wr FROM pragma_table_list WHERE schema = 'main' AND type = 'table' AND name NOT LIKE 'sqlite_schema' ORDER BY name")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut rows = Vec::new();
    for (table, without_rowid) in tables {
        let query = match without_rowid {
            true => format!("SELECT * FROM \"{table}\" ORDER BY 1, 2"),
            false => format!("SELECT rowid, * FROM \"{table}\" ORDER BY rowid"),
        };
        let mut statement = connection.prepare(&query).unwrap();
        let width = statement.column_count();
        let found: Vec<String> = statement
            .query_map([], |row| {
                Ok(format!(
                    "{table}: {:?}",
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
fn holds(path: &Path, marker: &str) -> bool {
    ["", "-wal", "-shm"].iter().any(|side| {
        std::fs::read(format!("{}{side}", path.display())).is_ok_and(|bytes| {
            bytes
                .windows(marker.len())
                .any(|window| window == marker.as_bytes())
        })
    })
}

/// The whole rewrite of `store` under `root`, as the command runs it.
fn rewrite_in(root: &Path, store: Store) -> Result<Rewritten, StoreError> {
    let root = Root::open(root)?.expect("the root is there");
    sweep(&root, store)?;
    let look = look(&root, store)?.expect("the store is there");
    rewrite(&root, store, &look)
}

fn left_of(result: &Result<Rewritten, StoreError>) -> Option<Left> {
    match result {
        Err(StoreError::NotRewritten { left, .. }) => Some(*left),
        _ => None,
    }
}

/// The dump of the query log as a rewrite leaves it: the count of the pages of the lists
/// forgotten, with its epoch one higher.
fn forgotten(mut rows: Vec<String>) -> Vec<String> {
    for row in &mut rows {
        if let Some(rest) = row.strip_prefix("stats_lists_pages: ") {
            let values: Vec<&str> = rest.trim_matches(['[', ']']).split(", ").collect();
            let epoch: i64 = values[4]
                .trim_start_matches("Integer(")
                .trim_end_matches(')')
                .parse()
                .unwrap();
            *row = format!(
                "stats_lists_pages: [{}, {}, {}, Integer(0), Integer({})]",
                values[0],
                values[1],
                values[2],
                epoch + 1
            );
        }
    }
    rows
}

/// Each store keeps its rows, each with its rowid or its key, and loses the bytes of what it
/// deleted. The query log forgets the count of the pages of its lists, with its epoch one higher,
/// and nothing else changes. The state file keeps the rows of the parts that an older build kept
/// apart: the history of the accounts, the commands and the serial witness, counted by what the
/// fixture wrote. Breaks: the copy not renamed; the forget left out (the dump of the query log
/// differs); the forget on another row; the fixture without the inserts of one moved part (each
/// of the three fails on its count).
#[test]
fn each_store_keeps_its_rows_and_loses_what_it_dropped() {
    for store in Store::ALL {
        let dir = tempfile::tempdir().unwrap();
        fixture(dir.path(), store);
        let path = dir.path().join(store.file());
        assert!(
            holds(&path, "dropped-mark-"),
            "{store:?}: this tests nothing"
        );
        let before = dump(&path);
        if store == Store::State {
            // The rows of the moved parts, as the fixture wrote them and not as a dump finds them,
            // so a fixture that leaves a part out fails here and not later.
            let wanted: Vec<_> = MOVED_PARTS
                .iter()
                .map(|(table, _, count)| (*table, *count))
                .collect();
            assert_eq!(
                moved_counts(&path),
                wanted,
                "the fixture of the moved parts"
            );
            assert_eq!(
                wanted,
                [("account_changes", 3), ("commands", 2), ("witness", 2)]
            );
        }
        let expected = match store {
            Store::Telemetry => forgotten(before.clone()),
            _ => before.clone(),
        };
        if store == Store::Telemetry {
            assert_ne!(expected, before, "the query log has no count of its lists");
        }
        rewrite_in(dir.path(), store).unwrap();
        assert!(!holds(&path, "dropped-mark-"), "{store:?}");
        assert!(holds(&path, "live-mark-"), "{store:?}");
        assert_eq!(dump(&path), expected, "{store:?}");
        if store == Store::State {
            let wanted: Vec<_> = MOVED_PARTS
                .iter()
                .map(|(table, _, count)| (*table, *count))
                .collect();
            assert_eq!(
                moved_counts(&path),
                wanted,
                "the moved parts after the rewrite"
            );
        }
        // The store opens as it always does afterwards, back in write-ahead logging.
        made(dir.path(), store);
        assert_eq!(dump(&path), expected, "{store:?}: after its open");
    }
}

/// A rewrite of a query log at version 19 keeps the count of DoH on HTTP/3 of each hour as it is:
/// NULL for a bucket that a build of version 18 folded, and the count of a bucket folded since,
/// with what a redaction kept. The schema limit of the rewrite is the newest version of the log,
/// so the build does not refuse its own file. Break: `TELEMETRY_NEWEST` of 18, and the rewrite
/// refuses the file as of another schema.
#[test]
fn a_rewrite_keeps_the_counts_of_http3() {
    let dir = tempfile::tempdir().unwrap();
    made(dir.path(), Store::Telemetry);
    let path = dir.path().join(query_log::FILE);
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch(
            "INSERT INTO stats_hourly
                 (hour, queries, blocked, cached, failed, p50_us, p95_us, p99_us, devices,
                  authoritative, forwarded, recursed, local, stale, synthesized, failures,
                  udp, tcp, tls, https, quic)
                 VALUES (3600000, 2, 0, 0, 0, 10, 10, 10, 2, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0);
             INSERT INTO stats_hourly
                 (hour, queries, blocked, cached, failed, p50_us, p95_us, p99_us, devices,
                  authoritative, forwarded, recursed, local, stale, synthesized, failures,
                  udp, tcp, tls, https, quic, h3)
                 VALUES (7200000, 4, 0, 0, 0, 10, 10, 10, 4, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 3);
             INSERT INTO stats_kept (hour, devices, udp, tcp, tls, https, quic, h3)
                 VALUES (7200000, 1, 0, 0, 0, 0, 0, 2);",
        )
        .unwrap();
    connection
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    drop(connection);
    let expected = forgotten(dump(&path));
    rewrite_in(dir.path(), Store::Telemetry).unwrap();
    assert_eq!(dump(&path), expected);
    let counts: Vec<(i64, Option<i64>)> = Connection::open(&path)
        .unwrap()
        .prepare("SELECT hour, h3 FROM stats_hourly ORDER BY hour")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(counts, [(3_600_000, None), (7_200_000, Some(3))]);
}

/// A refusal of the query log after its hold leaves the source with its rows and its count of the
/// lists as they were, known and with its epoch, folded from a log that held frames: the forget is
/// in the copy alone. Break: the forget on the source.
#[test]
fn a_refused_query_log_keeps_its_count_of_the_lists() {
    let dir = tempfile::tempdir().unwrap();
    fixture(dir.path(), Store::Telemetry);
    let path = dir.path().join(query_log::FILE);
    let held = tempfile::tempdir().unwrap();
    {
        let writer = Connection::open(&path).unwrap();
        writer
            .execute_batch(
                "PRAGMA wal_autocheckpoint = 0;
                 UPDATE stats_lists_pages SET known = 1, epoch = 5, pages = 3 WHERE id = 1;",
            )
            .unwrap();
        for side in ["", "-wal"] {
            std::fs::copy(
                format!("{}{side}", path.display()),
                held.path().join(format!("{}{side}", query_log::FILE)),
            )
            .unwrap();
        }
    }
    let path = held.path().join(query_log::FILE);
    assert!(
        std::fs::metadata(format!("{}-wal", path.display()))
            .unwrap()
            .len()
            > 0
    );
    hooks::give_free(1024);
    let result = rewrite_in(held.path(), Store::Telemetry);
    hooks::clear();
    assert_eq!(left_of(&result), Some(Left::SameRows), "{result:?}");
    let row: (i64, i64, i64) = Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT pages, known, epoch FROM stats_lists_pages",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(row, (3, 1, 5));
}

/// A store at an older schema, at a newer one, and a state file that holds the tables but another
/// application id: each refused, with its rows. The state file with a part past the build, and
/// with a part that this build does not know, as a later build writes it, too. Breaks: no list of tables; no
/// check of the application id; no check of each part.
#[test]
fn a_store_of_another_schema_is_refused() {
    type Change = fn(&Connection);
    let cases: [(Store, Change, &str); 5] = [
        (
            Store::Telemetry,
            |c| {
                c.execute_batch(
                    "DELETE FROM schema_version WHERE version = (SELECT MAX(version) FROM schema_version)",
                )
                .unwrap();
            },
            "Start the server once",
        ),
        (
            Store::Telemetry,
            |c| {
                c.execute_batch("INSERT INTO schema_version (version) VALUES (99)")
                    .unwrap();
            },
            "a later build wrote",
        ),
        (
            Store::State,
            |c| c.execute_batch("PRAGMA application_id = 0").unwrap(),
            "not a database of this server",
        ),
        (
            Store::State,
            |c| {
                c.execute_batch("UPDATE schema_parts SET version = 9 WHERE part = 'record_times'")
                    .unwrap();
            },
            "its part record_times is at schema version 9, which a later build wrote",
        ),
        (
            Store::State,
            |c| {
                c.execute_batch(
                    "INSERT INTO schema_parts (part, version) VALUES ('signing_keys', 1)",
                )
                .unwrap();
            },
            "it holds the part signing_keys, which this build does not know",
        ),
    ];
    for (store, change, words) in cases {
        let dir = tempfile::tempdir().unwrap();
        fixture(dir.path(), store);
        let path = dir.path().join(store.file());
        change(&Connection::open(&path).unwrap());
        let before = dump(&path);
        let result = rewrite_in(dir.path(), store);
        assert_eq!(
            left_of(&result),
            Some(Left::SameRows),
            "{store:?}: {result:?}"
        );
        let said = result.unwrap_err().to_string();
        assert!(said.contains(words), "{store:?}: {said}");
        assert_eq!(dump(&path), before, "{store:?}");
        assert!(holds(&path, "dropped-mark-"), "{store:?}");
    }
}

/// The files of a start that did not finish refuse their store, which stays as it was. Break: no
/// check of them (the next start would rename its new store over the rewritten one, or move the
/// wrong file aside).
#[test]
fn the_files_of_a_start_refuse_their_store() {
    for (store, blocker) in [
        (Store::State, crate::publish::NEW_FILE),
        (Store::State, crate::publish::RESTORE_FILE),
        (Store::State, sqlite_base::part::MARKER),
        (Store::State, sqlite_base::part::MARKER_NEW),
    ] {
        let dir = tempfile::tempdir().unwrap();
        fixture(dir.path(), store);
        std::fs::write(dir.path().join(blocker), b"").unwrap();
        let path = dir.path().join(store.file());
        let before = std::fs::read(&path).unwrap();
        let root = Root::open(dir.path()).unwrap().unwrap();
        let looked = look(&root, store);
        assert!(
            matches!(&looked, Err(StoreError::NotRewritten { left: Left::Unchanged, problem, .. }) if problem.contains(blocker)),
            "{blocker}: {looked:?}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before, "{blocker}");
    }
}

/// Every file of the crates of the stores, `state` and `query-log`, named like a store is a store
/// of the rewrite or is named left. Break: a new store with neither.
#[test]
fn every_store_is_rewritten_or_named_left() {
    let mut found = BTreeSet::new();
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut walk = vec![
        crate_dir.join("src"),
        crate_dir.join("../query-log/src"),
        crate_dir.join("../sqlite-base/src"),
    ];
    while let Some(directory) = walk.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk.push(path);
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            for line in text.lines() {
                if let Some(rest) = line.trim().strip_prefix("pub const FILE: &str = \"")
                    && let Some(name) = rest.strip_suffix("\";")
                    && name.ends_with(".sqlite")
                {
                    found.insert(name.to_owned());
                }
            }
        }
    }
    assert!(
        found.contains("state.sqlite"),
        "the scan found nothing: {found:?}"
    );
    let named: BTreeSet<String> = Store::ALL
        .iter()
        .map(|store| store.file().to_owned())
        .chain(LEFT.iter().map(|name| (*name).to_owned()))
        .collect();
    assert_eq!(found, named);
}

/// Each store's newest version and its tables are those that its own open makes, so a migration
/// that adds a version or a table makes this fail until the rewrite knows it. The query log holds
/// its migrations private, so this is what keeps [`TELEMETRY_NEWEST`] true.
#[test]
fn each_store_names_its_newest_version_and_its_tables() {
    for store in Store::ALL {
        let dir = tempfile::tempdir().unwrap();
        made(dir.path(), store);
        let connection = Connection::open(dir.path().join(store.file())).unwrap();
        let tables: BTreeSet<String> = connection
            .prepare(
                "SELECT name FROM sqlite_schema WHERE type = 'table'
                  AND name NOT IN ('schema_version', 'sqlite_sequence') AND name NOT LIKE 'sqlite_stat%'",
            )
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let spec = store.spec();
        match spec.versions {
            Versions::Store(newest) => {
                let version: u32 = connection
                    .query_row("SELECT MAX(version) FROM schema_version", [], |row| {
                        row.get(0)
                    })
                    .unwrap();
                assert_eq!(newest, version, "{store:?}");
            }
            Versions::Parts(parts) => {
                let found: BTreeSet<(String, u32)> = connection
                    .prepare("SELECT part, version FROM schema_parts")
                    .unwrap()
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                let wanted: BTreeSet<(String, u32)> = parts
                    .iter()
                    .map(|(part, steps)| {
                        let newest = steps.iter().map(|step| step.version).max().unwrap();
                        (part.name().to_owned(), newest)
                    })
                    .collect();
                assert_eq!(found, wanted, "{store:?}");
            }
        }
        let named: BTreeSet<String> = spec.tables.iter().map(|t| (*t).to_owned()).collect();
        assert_eq!(named, tables, "{store:?}");
        let id: i64 = connection
            .query_row("PRAGMA application_id", [], |row| row.get(0))
            .unwrap();
        assert_eq!(spec.application_id, id, "{store:?}");
    }
}

/// The sweep of a start deletes the copy of each store that it sweeps and its side files, and
/// nothing else. Break: a store left out of the sweep.
#[test]
fn the_sweep_of_a_start_deletes_every_copy() {
    let dir = tempfile::tempdir().unwrap();
    let mut expected = Vec::new();
    for store in Store::SWEPT {
        for side in ["", "-journal"] {
            let name = format!("{}{COPY_SUFFIX}{side}", store.file());
            std::fs::write(dir.path().join(&name), b"a copy").unwrap();
            expected.push(Swept::Deleted(name));
        }
    }
    // The old file of a store that a publication held aside, as a crash after the exchange left
    // it: its name holds its own identity, so the sweep of a start deletes it too.
    let held = dir
        .path()
        .join(format!("{}.rewrite-aside-held", Store::State.file()));
    std::fs::write(&held, b"the old file").unwrap();
    let identity = {
        use std::os::unix::fs::MetadataExt as _;
        let metadata = std::fs::metadata(&held).unwrap();
        (metadata.dev(), metadata.ino())
    };
    let aside = aside_name(
        Store::State.file(),
        identity,
        (identity.0, identity.1 + 1),
        &"0".repeat(64),
    );
    std::fs::rename(&held, dir.path().join(&aside)).unwrap();
    expected.insert(2, Swept::Deleted(aside));
    std::fs::write(dir.path().join(crate::older_build::AUTH), b"kept").unwrap();
    let deleted = sweep_all(dir.path()).unwrap();
    assert_eq!(deleted, expected);
    let mut left: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    // The sweep of the state file takes the lock of the accounts, which makes its files, and
    // leaves the file of an older build as it was.
    assert_eq!(
        left,
        [
            crate::auth_lock::GATE,
            crate::auth_lock::FILE,
            crate::older_build::AUTH
        ]
    );
    assert_eq!(
        sweep_all(&dir.path().join("none")).unwrap(),
        Vec::<Swept>::new()
    );
}

/// The sweep of a start sorts out a file aside of `state.sqlite` under the lock of the accounts: it
/// waits for an account command that holds it, which can be writing the copy. Break: the sweep of a
/// start with no lock of the accounts.
#[test]
fn the_sweep_of_a_start_waits_for_an_account_command() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(Store::State.file()), b"a store").unwrap();
    let stranger = format!("state.sqlite{COPY_SUFFIX}-aside-1-2-3-{}", "0".repeat(64));
    std::fs::write(dir.path().join(&stranger), b"rows of somebody").unwrap();
    let held = match crate::auth_lock::AuthLock::share_now(dir.path()).unwrap() {
        crate::auth_lock::Shared::Held(held) => held,
        crate::auth_lock::Shared::Busy => panic!("the lock is free"),
    };
    let root = dir.path().to_path_buf();
    let (blocked, told) = std::sync::mpsc::channel();
    let sweep = std::thread::spawn(move || {
        crate::flock::BLOCKED.with(|hook| *hook.borrow_mut() = Some(blocked));
        sweep_all(&root)
    });
    told.recv_timeout(std::time::Duration::from_secs(10))
        .expect("the sweep waits for the account command");
    drop(held);
    let swept = sweep.join().unwrap().unwrap();
    assert!(swept.contains(&Swept::Kept(stranger)), "{swept:?}");
}

/// The names of the old query log that a rewrite or a start could leave in the state root: the
/// store, its side files, the copy of a rewrite with its side files, and a file that a publication
/// held aside.
fn old_log_names() -> Vec<String> {
    let file = Store::Telemetry.file();
    let mut names = Vec::new();
    for base in [file.to_owned(), format!("{file}{COPY_SUFFIX}")] {
        for side in ["", "-wal", "-shm", "-journal"] {
            names.push(format!("{base}{side}"));
        }
    }
    names.push(aside_name(file, (1, 2), (1, 3), &"0".repeat(64)));
    names
}

/// Plant each of [`old_log_names`] in `dir`, each with bytes and a mode of its own.
fn plant_old_log(dir: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    for (at, name) in old_log_names().iter().enumerate() {
        let path = dir.join(name);
        std::fs::write(&path, format!("{name}, of the old query log")).unwrap();
        let mode = [0o600, 0o640, 0o400][at % 3];
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
}

/// The bytes and the mode of a file.
type Found = (Vec<u8>, u32);

/// The name, the bytes and the mode of each of [`old_log_names`] in `dir`, `None` for a name that
/// is not there.
fn old_log_in(dir: &Path) -> Vec<(String, Option<Found>)> {
    use std::os::unix::fs::MetadataExt as _;
    old_log_names()
        .into_iter()
        .map(|name| {
            let path = dir.join(&name);
            let found = std::fs::symlink_metadata(&path)
                .ok()
                .map(|metadata| (std::fs::read(&path).unwrap(), metadata.mode()));
            (name, found)
        })
        .collect()
}

/// The sweep of a start leaves every name of the old query log byte for byte, with its mode,
/// wherever `telemetry.place` puts the log: the query log is a log of segments, and no start opens
/// the old store. Break: `Store::ALL` in the sweep, which deletes the copy of a rewrite and its side
/// files where the file names the state root or is missing.
#[test]
fn the_sweep_of_a_start_leaves_the_old_query_log() {
    use std::os::unix::fs::MetadataExt as _;

    use query_log::place_file::{self, Recorded};
    use query_log::{Place, Root as Placed, StoreId};

    for place in [Some(Placed::Runtime), Some(Placed::State), None] {
        let dir = tempfile::tempdir().unwrap();
        plant_old_log(dir.path());
        if let Some(root) = place {
            let metadata = std::fs::metadata(dir.path()).unwrap();
            let identity = (metadata.dev(), metadata.ino());
            let recorded = Recorded {
                place: Place::new(root, StoreId::from_bytes([0x42; 16])),
                identity,
                boot: None,
                runtime_root: None,
                state_root: (root == Placed::Runtime).then_some(identity),
                cleanup: None,
            };
            place_file::write(dir.path(), &recorded).unwrap();
        }
        let before = old_log_in(dir.path());
        assert!(before.iter().all(|(_, found)| found.is_some()));
        assert_eq!(
            sweep_all(dir.path()).unwrap(),
            Vec::<Swept>::new(),
            "{place:?}"
        );
        assert_eq!(old_log_in(dir.path()), before, "{place:?}");
    }
}
