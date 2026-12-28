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
    }
}

/// The rows of the parts that an older build kept in files of their own, which the state file
/// holds now: three of the history of the accounts, two accounts in two groups with rights of each
/// kind, two acts of a session, two commands and two acts of the ledger and two rows of the serial
/// witness. Each is written by its own statement here, so the test of the rewrite counts them
/// by what it wrote, and not by what a dump finds.
const MOVED_PARTS: [(&str, &str, i64); 18] = [
    (
        "account_changes",
        "INSERT INTO account_changes (at, actor, actor_name, action, account, name, detail,
                                      how, credential, client)
         VALUES (?1, 'cli', 'cli', 'created', 'a', 'kept-account', 'kept-account',
                 'session', 's-1', '192.0.2.7')",
        3,
    ),
    (
        "accounts",
        "INSERT INTO accounts (id, name, role, created_at, updated_at)
         VALUES ('kept-' || ?1, 'kept-' || ?1, 'viewer', 1, 1)",
        2,
    ),
    (
        "account_groups",
        "INSERT INTO account_groups (id, name, role, created_at, updated_at)
         VALUES ('kept-' || ?1, 'kept-' || ?1, 'limited', 1, 1)",
        2,
    ),
    (
        "group_members",
        "INSERT INTO group_members (account_group, account) VALUES ('kept-' || ?1, 'kept-' || ?1)",
        2,
    ),
    (
        "section_rights",
        "INSERT INTO section_rights (account, section, level) VALUES ('kept-' || ?1, 'cache', 'view')",
        2,
    ),
    (
        "zone_rights",
        "INSERT INTO zone_rights (account_group, apex, level)
         VALUES ('kept-' || ?1, 'kept.lan.', 'modify')",
        2,
    ),
    (
        "commands",
        "INSERT INTO commands (id, revision, origin, summary, state, received_at,
                               actor_id, how, credential, client, actor_name)
         VALUES ('kept-command-' || ?1, ?1, 'api', 'kept-command', 'failed', 1,
                 'a-1', 'session', 's-1', '192.0.2.7', 'alice')",
        2,
    ),
    (
        "command_values",
        "INSERT INTO command_values (command, content) VALUES ('kept-command-' || ?1, 'kept-1')",
        2,
    ),
    // The clock is one row.
    (
        "audit_clock",
        "INSERT INTO audit_clock (one, seen_at, waited) VALUES (?1, 1000, 60)",
        1,
    ),
    (
        "session_acts",
        "INSERT INTO session_acts (at, action, object, detail, actor, actor_name, how)
         VALUES (?1, 'login', 'kept-1', 's-1', 'kept-1', 'kept-1', 'session')",
        2,
    ),
    (
        "second_factors",
        "INSERT INTO second_factors (account, id, sealed, confirmed_at, last_step, created_at)
         VALUES ('kept-' || ?1, zeroblob(16), zeroblob(61), 2, 3, 1)",
        2,
    ),
    (
        "recovery_codes",
        "INSERT INTO recovery_codes (account, verifier) VALUES ('kept-1', printf('%064d', ?1))",
        2,
    ),
    // The settings of the provider are one row.
    (
        "sign_in_state",
        "INSERT INTO sign_in_state VALUES (?1, zeroblob(16), zeroblob(32), 1, 2, 'kept-1', 30)",
        1,
    ),
    (
        "outside_identities",
        "INSERT INTO outside_identities
         VALUES ('kept-' || ?1, 'oidc', 'kept-1', 'kept-' || ?1, 'kept-' || ?1, 1, 2)",
        2,
    ),
    (
        "group_map",
        "INSERT INTO group_map VALUES (?1, 'oidc', 'kept-1', 'kept-' || ?1, 'kept-' || ?1)",
        2,
    ),
    (
        "outside_members",
        "INSERT INTO outside_members VALUES ('kept-1', ?1)",
        2,
    ),
    (
        "acts",
        "INSERT INTO acts (at, action, outcome, actor, actor_name, how)
         VALUES (?1, 'cache-flush', 'started', 'kept-1', 'kept-1', 'session')",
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
        // A row in each table of the signing, with frames in overflow pages.
        crate::part_copy::fuzzing::fill_signing(&connection);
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

/// A file whose groups, rights, second factors or people of a provider no write of the store made is not
/// rewritten, and stays as it is: a row that names something that is not there, and one group, one
/// recovery code or one line of the map too many. Break: hold the copy to its source alone.
#[test]
fn a_file_with_broken_groups_is_not_rewritten() {
    for (fault, wanted) in [
        (
            "PRAGMA foreign_keys = OFF;
             INSERT INTO group_members (account_group, account) VALUES ('gone', 'kept-1')",
            "a row of group_members names",
        ),
        (
            "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 255)
             INSERT INTO account_groups SELECT 'x' || i, 'x' || i, 'limited', 1, 1 FROM n",
            "257 groups",
        ),
        (
            "PRAGMA foreign_keys = OFF;
             INSERT INTO second_factors (account, id, sealed, created_at)
             VALUES ('gone', zeroblob(16), zeroblob(61), 1)",
            "a row of second_factors names",
        ),
        (
            "PRAGMA foreign_keys = OFF;
             INSERT INTO recovery_codes (account, verifier) VALUES ('gone', printf('%064d', 1))",
            "a row of recovery_codes names",
        ),
        (
            "WITH RECURSIVE n (i) AS (SELECT 11 UNION ALL SELECT i + 1 FROM n WHERE i < 21)
             INSERT INTO recovery_codes SELECT 'kept-2', printf('%064d', i), NULL FROM n",
            "11 recovery codes",
        ),
        (
            "PRAGMA foreign_keys = OFF;
             INSERT INTO outside_identities VALUES ('x', 'oidc', 'x', 'x', 'gone', 1, 2)",
            "a row of outside_identities names",
        ),
        (
            "PRAGMA foreign_keys = OFF;
             INSERT INTO group_map VALUES (3, 'oidc', 'x', 'x', 'gone')",
            "a row of group_map names",
        ),
        (
            "PRAGMA foreign_keys = OFF;
             INSERT INTO outside_members VALUES ('gone', 1)",
            "a row of outside_members names",
        ),
        (
            "WITH RECURSIVE n (i) AS (SELECT 3 UNION ALL SELECT i + 1 FROM n WHERE i < 257)
             INSERT INTO group_map SELECT i, 'oidc', 'kept-1', 'x' || i, 'kept-1' FROM n",
            "257 lines of the map",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        fixture(dir.path(), Store::State);
        let path = dir.path().join(Store::State.file());
        Connection::open(&path)
            .unwrap()
            .execute_batch(fault)
            .unwrap();
        let before = moved_counts(&path);
        let refused = rewrite_in(dir.path(), Store::State);
        assert!(left_of(&refused).is_some(), "{refused:?}");
        let words = refused.unwrap_err().to_string();
        assert!(words.contains(wanted), "{words}");
        assert_eq!(moved_counts(&path), before, "{fault}");
    }
}

/// Each store keeps its rows, each with its rowid or its key, and loses the bytes of what it
/// deleted, and nothing else changes. The state file keeps the rows of the parts that an older
/// build kept apart: the history of the accounts, the commands and the serial witness, counted by
/// what the fixture wrote. Breaks: the copy not renamed; the fixture without the inserts of one
/// moved part (each of the three fails on its count).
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
                [
                    ("account_changes", 3),
                    ("accounts", 2),
                    ("account_groups", 2),
                    ("group_members", 2),
                    ("section_rights", 2),
                    ("zone_rights", 2),
                    ("commands", 2),
                    ("command_values", 2),
                    ("audit_clock", 1),
                    ("session_acts", 2),
                    ("second_factors", 2),
                    ("recovery_codes", 2),
                    ("sign_in_state", 1),
                    ("outside_identities", 2),
                    ("group_map", 2),
                    ("outside_members", 2),
                    ("acts", 2),
                    ("witness", 2)
                ]
            );
        }
        let expected = before.clone();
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

/// A state file that holds the tables but another application id: refused, with its rows. The
/// state file with a part before the build, with a part past the build, and with a part that this
/// build does not know, as a later build writes it, too. Breaks: no check of the application id;
/// no check of each part; a part before the build taken as the newest.
#[test]
fn a_store_of_another_schema_is_refused() {
    type Change = fn(&Connection);
    let cases: [(Store, Change, &str); 4] = [
        (
            Store::State,
            |c| c.execute_batch("PRAGMA application_id = 0").unwrap(),
            "not a database of this server",
        ),
        (
            Store::State,
            |c| {
                // A part one step before the newest of this build: a part of two steps or more,
                // since no part is at a version below 1.
                let lowered = c
                    .execute(
                        "UPDATE schema_parts SET version = version - 1
                          WHERE part = (SELECT part FROM schema_parts WHERE version > 1 LIMIT 1)",
                        [],
                    )
                    .unwrap();
                assert_eq!(lowered, 1, "a part of two steps or more");
            },
            ", and this build writes",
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
/// that adds a version or a table makes this fail until the rewrite knows it.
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
            Versions::Store(_) => panic!("{store:?} keeps no table schema_version of its own"),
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
    let file = query_log::FILE;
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
/// the old store. Break: the sweep of a start takes `query_log::FILE` as a store, which deletes the
/// copy of a rewrite and its side files.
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
