//! The build of the state file of a restore: each part from its source over a file of the node
//! that is absent, valid, damaged, older, past the build, with a hot journal or with a log and no
//! index, each name beside the node the same byte for byte, and no folder of a build left by a
//! failure or a stopped run.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags, OptionalExtension as _};
use sqlite_base::part::{self, FILE, Part};
use tadoru_core::UnixSeconds;

use super::build::hooks;
use super::{
    AccountsRestored, BUILD_PREFIX, BuildSources, Built, PARTS, RestoreWitness, StateFileError,
    WitnessRestored, accounts_snapshot, restore_build, restore_built, testing,
};
use crate::error::StoreError;
use crate::publish::RESTORE_FILE;

/// The names and the bytes of each name in `root`, less the folders of a build.
fn bytes_of(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut found: Vec<(String, Vec<u8>)> = std::fs::read_dir(root)
        .unwrap()
        .map(Result::unwrap)
        .filter(|entry| {
            !entry
                .file_name()
                .to_string_lossy()
                .starts_with(BUILD_PREFIX)
        })
        .map(|entry| {
            let bytes = match entry.file_type().unwrap().is_file() {
                true => std::fs::read(entry.path()).unwrap(),
                false => Vec::new(),
            };
            (entry.file_name().to_string_lossy().into_owned(), bytes)
        })
        .collect();
    found.sort();
    found
}

/// The folders of a build in `root`.
fn builds(root: &Path) -> Vec<String> {
    std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(BUILD_PREFIX))
        .collect()
}

/// A state file of the node in `root`, made as a start makes it, with the account `zone` and one
/// session of it.
fn node(root: &Path, zone: &str) {
    testing::state_file(root).unwrap();
    let connection = Connection::open(root.join(FILE)).unwrap();
    connection
        .execute(
            "INSERT INTO accounts
                 (id, name, role, display, verifier, created_at, updated_at)
             VALUES (?1, ?1, 'viewer', NULL, NULL, 1, 1)",
            [zone],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO sessions (id, verifier, account, csrf, created_at, expires_at)
             VALUES (?1, 'verifier', ?1, 'csrf', 1, 4102444800)",
            [zone],
        )
        .unwrap();
    connection.close().unwrap();
}

/// The sessions of the file at `path`, by their account.
fn sessions(path: &Path) -> Vec<String> {
    let connection = read(path);
    let mut statement = connection
        .prepare("SELECT account FROM sessions ORDER BY account")
        .unwrap();
    statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// The database of the part `auth` alone that a backup of a node with the account `zone` writes
/// into `staging`, as a restore stages it from its archive.
fn archive_accounts(staging: &Path, zone: &str) -> PathBuf {
    let other = tempfile::tempdir().unwrap();
    node(other.path(), zone);
    accounts_snapshot(other.path(), staging).unwrap().unwrap()
}

fn read(path: &Path) -> Connection {
    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
}

/// The version of `part` that the file at `path` holds, 0 for none.
fn version(path: &Path, part: Part) -> u32 {
    read(path)
        .query_row(
            "SELECT version FROM schema_parts WHERE part = ?1",
            [part.name()],
            |row| row.get(0),
        )
        .optional()
        .unwrap()
        .unwrap_or(0)
}

fn newest(part: Part) -> u32 {
    let steps = PARTS.iter().find(|(each, _)| *each == part).unwrap().1;
    steps.iter().map(|step| step.version).max().unwrap()
}

fn accounts(path: &Path) -> Vec<String> {
    let connection = read(path);
    let mut statement = connection
        .prepare("SELECT name FROM accounts ORDER BY name")
        .unwrap();
    statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// The mark of a lost history of the witness in the file at `path`.
fn history_lost(path: &Path) -> Option<i64> {
    read(path)
        .query_row("SELECT history_lost FROM store WHERE one = 1", [], |row| {
            row.get(0)
        })
        .unwrap()
}

/// The mark that the facts of the signing are lost of the witness in the file at `path`.
fn signing_lost(path: &Path) -> Option<i64> {
    read(path)
        .query_row("SELECT signing_lost FROM store WHERE one = 1", [], |row| {
            row.get(0)
        })
        .unwrap()
}

/// Build over the node of `node_root` into `target`, check the build, and place it.
fn built(
    target: &Path,
    node_root: &Path,
    sources: &BuildSources<'_>,
) -> Result<Built, StateFileError> {
    let build = restore_build(target, node_root, sources)?;
    assert_eq!(
        std::fs::metadata(build.folder())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let ledger = ledger_file();
    restore_built(build, &ledger.1)
}

/// A state file with the ledger alone, made by its steps, as the restore closes the ledger that
/// it puts in place: the source of the ledger of each build here.
fn ledger_file() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    crate::state_file::scratch_ledger(dir.path(), &crate::state_file::LedgerScratch::Steps)
        .unwrap();
    let file = dir.path().join(FILE);
    (dir, file)
}

const LOST: RestoreWitness = RestoreWitness::Lost {
    at: UnixSeconds::new(77),
};
const UNOWNED: RestoreWitness = RestoreWitness::Unowned {
    at: UnixSeconds::new(77),
};

/// With no file of the node, the build holds empty accounts and the witness of a node with none:
/// no part where the restore decided none, and the mark where it read one or decided a loss. With
/// the accounts of the archive, it holds them and says that it made the file. A run places it in
/// the state root, and a dry run in its staging directory, with the state root left as it was.
/// Breaks: copy the accounts from the node where no file stands, and the build fails. Say `Put`
/// where no file stands, and the archive case fails.
#[test]
fn a_build_over_an_absent_node_file_holds_the_parts_of_a_node_with_none() {
    for witness in [RestoreWitness::Unmade, LOST, UNOWNED, RestoreWitness::Kept] {
        for dry in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let staging = tempfile::tempdir().unwrap();
            let target = match dry {
                true => staging.path(),
                false => root.path(),
            };
            let sources = BuildSources {
                accounts: None,
                witness,
                query_log: super::QueryLogSource::Node,
            };
            let made = built(target, root.path(), &sources).unwrap();
            assert_eq!(made.file, target.join(RESTORE_FILE));
            assert_eq!(made.accounts, AccountsRestored::Kept);
            assert_eq!(sessions(&made.file), Vec::<String>::new());
            assert!(builds(target).is_empty(), "{witness:?}");
            assert_eq!(accounts(&made.file), Vec::<String>::new());
            assert_eq!(version(&made.file, Part::Auth), newest(Part::Auth));
            assert_eq!(
                version(&made.file, Part::RecordTimes),
                newest(Part::RecordTimes)
            );
            match witness {
                RestoreWitness::Unmade => {
                    assert_eq!(version(&made.file, Part::Serials), 0);
                    assert_eq!(made.witness, WitnessRestored::Unmade);
                }
                RestoreWitness::Lost { .. } => {
                    assert_eq!(history_lost(&made.file), Some(77));
                    assert_eq!(signing_lost(&made.file), Some(77));
                }
                // The node never had a witness, so it lost no fact of a signing.
                RestoreWitness::Unowned { .. } => {
                    assert_eq!(history_lost(&made.file), Some(77));
                    assert_eq!(signing_lost(&made.file), None);
                }
                RestoreWitness::Kept => {
                    assert!(history_lost(&made.file).is_some());
                    assert!(signing_lost(&made.file).is_some());
                }
            }
            let left: Vec<String> = bytes_of(root.path()).into_iter().map(|(n, _)| n).collect();
            match dry {
                true => assert_eq!(left, Vec::<String>::new()),
                false => assert_eq!(left, [RESTORE_FILE]),
            }
        }
    }
    let root = tempfile::tempdir().unwrap();
    let staging = tempfile::tempdir().unwrap();
    let archive = archive_accounts(staging.path(), "archive");
    let sources = BuildSources {
        accounts: Some(&archive),
        witness: RestoreWitness::Unmade,
        query_log: super::QueryLogSource::Node,
    };
    let made = built(root.path(), root.path(), &sources).unwrap();
    assert_eq!(made.accounts, AccountsRestored::Made);
    assert_eq!(accounts(&made.file), ["archive"]);
    assert_eq!(sessions(&made.file), Vec::<String>::new());
}

/// Over a valid file of the node, the build keeps its accounts with their sessions and copies its
/// witness whole, or takes the accounts of the archive, whose sessions end. The file of the node
/// stays the same byte for byte. Breaks: open the node part with a writer, and the node file
/// changes. Copy the accounts of the archive whole, and its session stays.
#[test]
fn a_build_over_a_valid_node_file_copies_its_parts_and_leaves_it_as_it_was() {
    let root = tempfile::tempdir().unwrap();
    node(root.path(), "node");
    let staging = tempfile::tempdir().unwrap();
    let archive = archive_accounts(staging.path(), "archive");
    assert_eq!(
        sessions(&archive),
        ["archive"],
        "the archive carries a session"
    );
    let before = bytes_of(root.path());
    for (from, zone) in [(None, "node"), (Some(archive.as_path()), "archive")] {
        let target = tempfile::tempdir().unwrap();
        let sources = BuildSources {
            accounts: from,
            witness: RestoreWitness::Kept,
            query_log: super::QueryLogSource::Node,
        };
        let made = built(target.path(), root.path(), &sources).unwrap();
        assert_eq!(accounts(&made.file), [zone]);
        let kept: &[&str] = match from {
            Some(_) => &[],
            None => &["node"],
        };
        assert_eq!(sessions(&made.file), kept, "{zone}");
        let accounts_restored = match from {
            Some(_) => AccountsRestored::Put,
            None => AccountsRestored::Kept,
        };
        assert_eq!(made.accounts, accounts_restored);
        assert_eq!(made.witness, WitnessRestored::Kept);
        assert_eq!(history_lost(&made.file), None);
        assert_eq!(bytes_of(root.path()), before, "{zone}");
    }
}

/// A file of the node that is no database refuses a build that keeps its accounts, with the part
/// named, and leaves no build. A build that takes the accounts of the archive needs no read of
/// them, but one that keeps the part of the query log of the node refuses with that part named,
/// and says that no start salvages the file. A build that takes the accounts of the archive and
/// makes the part of the query log empty, as a restore of a tree with no part, reads nothing of the
/// node, and its witness comes back with the mark of a lost history. The node file stays the same
/// byte for byte. Breaks: take a header that does not read as no part; make the part of the query
/// log empty in place of the part of the node; say that a start salvages a file whose accounts do
/// not copy.
#[test]
fn a_build_over_a_damaged_node_file_refuses_or_marks_and_leaves_it_as_it_was() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join(FILE), b"no database, ".repeat(400)).unwrap();
    let before = bytes_of(root.path());
    let sources = BuildSources {
        accounts: None,
        witness: RestoreWitness::Kept,
        query_log: super::QueryLogSource::Node,
    };
    let refused = built(root.path(), root.path(), &sources).unwrap_err();
    assert!(
        matches!(&refused, StateFileError::PartDamaged { part: Part::Auth, path, .. }
            if path == &root.path().join(FILE)),
        "{refused}"
    );
    assert!(builds(root.path()).is_empty());
    assert_eq!(bytes_of(root.path()), before);

    let staging = tempfile::tempdir().unwrap();
    let archive = archive_accounts(staging.path(), "archive");
    let sources = BuildSources {
        accounts: Some(&archive),
        witness: RestoreWitness::Kept,
        query_log: super::QueryLogSource::Node,
    };
    let refused = built(root.path(), root.path(), &sources).unwrap_err();
    assert!(
        matches!(&refused, StateFileError::KeptQueryLogDamaged { salvaged: false, path, .. }
            if path == &root.path().join(FILE)),
        "{refused}"
    );
    assert!(builds(root.path()).is_empty());
    assert_eq!(bytes_of(root.path()), before);
    let sources = BuildSources {
        query_log: super::QueryLogSource::Empty,
        ..sources
    };
    let made = built(root.path(), root.path(), &sources).unwrap();
    assert_eq!(accounts(&made.file), ["archive"]);
    assert!(
        matches!(&made.witness, WitnessRestored::Marked { problem: Some(_), moved } if moved.is_empty()),
        "{:?}",
        made.witness
    );
    assert!(history_lost(&made.file).is_some());
    let mut after = bytes_of(root.path());
    after.retain(|(name, _)| name != RESTORE_FILE);
    assert_eq!(after, before);
}

/// A kept part of the query log of the node whose row breaks its rule, in a file whose accounts
/// and ledger copy whole, refuses the build, leaves no build and keeps every byte of the node file,
/// and says that a start salvages the file. The advice ends: a start salvages it, and the same
/// build then holds the part empty. Breaks: say that no start salvages a file whose accounts and
/// ledger copy; make the part empty in place of the refusal.
#[test]
fn a_kept_part_of_the_query_log_whose_row_does_not_read_refuses_until_a_start_salvages_it() {
    let root = tempfile::tempdir().unwrap();
    node(root.path(), "node");
    let connection = Connection::open(root.path().join(FILE)).unwrap();
    connection
        .execute_batch(
            "PRAGMA ignore_check_constraints = ON; \
             INSERT INTO query_log_ids (one, reserved) VALUES (1, 0);",
        )
        .unwrap();
    connection.close().unwrap();
    let before = bytes_of(root.path());
    let sources = BuildSources {
        accounts: None,
        witness: RestoreWitness::Kept,
        query_log: super::QueryLogSource::Node,
    };
    let target = tempfile::tempdir().unwrap();
    let refused = built(target.path(), root.path(), &sources).unwrap_err();
    assert!(
        matches!(&refused, StateFileError::KeptQueryLogDamaged { salvaged: true, path, .. }
            if path == &root.path().join(FILE)),
        "{refused}"
    );
    assert!(
        refused.to_string().contains("Start the server once"),
        "{refused}"
    );
    assert!(builds(target.path()).is_empty());
    assert_eq!(bytes_of(root.path()), before);

    drop(crate::state_file::open_at_start(root.path(), &mut |_| {}).unwrap());
    let made = built(target.path(), root.path(), &sources).unwrap();
    assert_eq!(accounts(&made.file), ["node"]);
    let ids: i64 = read(&made.file)
        .query_row("SELECT count(*) FROM query_log_ids", [], |row| row.get(0))
        .unwrap();
    assert_eq!(ids, 0);
}

/// A part of the node at an older version is copied at its version and migrated in the build
/// alone: the build holds it at the version of this build, the node keeps its version, and the node
/// file stays the same byte for byte. Break: open the part of the node with a writer before the
/// copy, which migrates it in the node file.
#[test]
fn a_build_over_an_older_node_part_migrates_the_build_alone() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join(FILE);
    let connection = part::make(&file).unwrap();
    for (part, steps) in PARTS {
        let steps = match part {
            Part::Serials => &steps[..1],
            _ => steps,
        };
        part::migrate_part(&connection, &file, part, steps).unwrap();
    }
    connection.close().unwrap();
    assert!(newest(Part::Serials) > 1);
    let before = bytes_of(root.path());
    let target = tempfile::tempdir().unwrap();
    let sources = BuildSources {
        accounts: None,
        witness: RestoreWitness::Kept,
        query_log: super::QueryLogSource::Node,
    };
    let made = built(target.path(), root.path(), &sources).unwrap();
    assert_eq!(made.witness, WitnessRestored::Kept);
    assert_eq!(version(&made.file, Part::Serials), newest(Part::Serials));
    assert_eq!(version(&file, Part::Serials), 1);
    assert_eq!(bytes_of(root.path()), before);
}

/// A state file of four parts, as an earlier build wrote it, with no part of the query log, at
/// `root`.
fn four_parts(root: &Path) {
    let file = root.join(FILE);
    let connection = part::make(&file).unwrap();
    for (part, steps) in PARTS {
        if part != Part::QueryLog {
            part::migrate_part(&connection, &file, part, steps).unwrap();
        }
    }
    connection.close().unwrap();
}

/// The rows of `sqlite_master` of the part of the query log, by their type, name and text, its
/// version, and the count of the rows of each of its three tables.
type QueryLogShape = (Vec<(String, String, Option<String>)>, u32, [i64; 3]);

/// The [`QueryLogShape`] of the part of the query log in the file at `path`.
fn query_log_shape(path: &Path) -> QueryLogShape {
    let connection = read(path);
    let schema = connection
        .prepare(
            "SELECT type, name, sql FROM sqlite_master WHERE tbl_name LIKE 'query_log%' \
             ORDER BY type, name",
        )
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    let count = |table: &str| -> i64 {
        connection
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap()
    };
    let rows = [
        count("query_log_store"),
        count("query_log_ids"),
        count("query_log_redactions"),
    ];
    (schema, version(path, Part::QueryLog), rows)
}

/// A node of four parts, before its first start of this build, holds no part of the query log. The
/// build makes the part by its steps, empty, where the copy of the node finds none, and the check of
/// the build then finds it made. That part agrees with the one that step 7 of a start makes in the
/// same file: the same rows of the schema, the newest version, and no row. The node file stays the
/// same byte for byte. Breaks: refuse a node with no part; make the part at another version.
#[test]
fn a_build_over_a_node_of_four_parts_makes_the_part_as_a_start_makes_it() {
    let root = tempfile::tempdir().unwrap();
    four_parts(root.path());
    let before = bytes_of(root.path());
    let target = tempfile::tempdir().unwrap();
    let sources = BuildSources {
        accounts: None,
        witness: RestoreWitness::Kept,
        query_log: super::QueryLogSource::Node,
    };
    let made = built(target.path(), root.path(), &sources).unwrap();
    assert_eq!(bytes_of(root.path()), before);

    let started = tempfile::tempdir().unwrap();
    four_parts(started.path());
    drop(crate::state_file::open_at_start(started.path(), &mut |_| {}).unwrap());
    let by_the_start = query_log_shape(&started.path().join(FILE));
    assert_eq!(by_the_start.1, newest(Part::QueryLog));
    assert!(!by_the_start.0.is_empty());
    assert_eq!(query_log_shape(&made.file), by_the_start);
}

/// A failure of the build at each part leaves no folder of a build, no build placed, and the node
/// file the same byte for byte. So does a connection of this process that holds the build at its
/// check. Break: build in the file of the node, and a failure leaves it changed.
#[test]
fn a_failure_in_the_build_leaves_no_build_and_the_node_as_it_was() {
    let root = tempfile::tempdir().unwrap();
    node(root.path(), "node");
    let before = bytes_of(root.path());
    let sources = BuildSources {
        accounts: None,
        witness: RestoreWitness::Kept,
        query_log: super::QueryLogSource::Node,
    };
    for (part, _) in PARTS {
        hooks::fail_at(Some(part));
        let failed = restore_build(root.path(), root.path(), &sources).unwrap_err();
        hooks::fail_at(None);
        assert!(
            matches!(&failed, StateFileError::Store(StoreError::Failed { problem, .. })
                if problem == hooks::FAILED),
            "{part}: {failed}"
        );
        assert!(builds(root.path()).is_empty(), "{part}");
        assert_eq!(bytes_of(root.path()), before, "{part}");
    }

    let build = restore_build(root.path(), root.path(), &sources).unwrap();
    let holder = Connection::open(build.file()).unwrap();
    let ledger = ledger_file();
    let refused = restore_built(build, &ledger.1).unwrap_err();
    drop(holder);
    assert!(
        matches!(&refused, StateFileError::Store(StoreError::Refused { problem })
            if problem.contains("holds the build")),
        "{refused}"
    );
    assert!(builds(root.path()).is_empty());
    assert_eq!(bytes_of(root.path()), before);
}

/// A node file with a hot `-journal`, as a crash in the middle of a write leaves it: the rows of
/// the write that the journal undoes, and the file with the journal beside it.
fn hot_journal(root: &Path) {
    let made = tempfile::tempdir().unwrap();
    node(made.path(), "node");
    let live = Connection::open(made.path().join(FILE)).unwrap();
    live.execute_batch(
        "PRAGMA cache_size = 1;
         BEGIN;
         WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 3000)
         INSERT INTO accounts
                 (id, name, role, display, verifier, created_at, updated_at)
             SELECT hex(randomblob(16)), hex(randomblob(16)), 'viewer', NULL,
                                     NULL, 1, 1 FROM n;",
    )
    .unwrap();
    for name in [FILE, "state.sqlite-journal"] {
        std::fs::copy(made.path().join(name), root.join(name)).unwrap();
    }
    drop(live);
    let journal = std::fs::read(root.join("state.sqlite-journal")).unwrap();
    assert!(journal.len() > 512 && journal[0] != 0, "the journal is hot");
}

/// A node file in write-ahead logging mode with an account `walled` only in its `-wal`, and no
/// `-shm`, as a copy of the files of a running node leaves them.
fn log_with_no_index(root: &Path) {
    let made = tempfile::tempdir().unwrap();
    node(made.path(), "node");
    let live = Connection::open(made.path().join(FILE)).unwrap();
    live.execute_batch(
        "PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;
         INSERT INTO accounts
                 (id, name, role, display, verifier, created_at, updated_at)
             VALUES ('walled', 'walled', 'viewer', NULL, NULL, 1, 1);",
    )
    .unwrap();
    for name in [FILE, "state.sqlite-wal"] {
        std::fs::copy(made.path().join(name), root.join(name)).unwrap();
    }
    drop(live);
    assert!(!root.join("state.sqlite-shm").exists());
}

/// A node file with a hot journal, and one with a log and no index, build whole: the build reads a
/// copy that recovers in the folder of the build, with the rows that the node holds once it
/// recovers, and each name beside the node stays the same byte for byte, with no `-shm` made.
/// Break: attach the node file in place, and the hot journal refuses the attach, and the log makes
/// a `-shm` beside the node.
#[test]
fn a_build_over_a_hot_journal_or_a_log_with_no_index_reads_a_copy() {
    for (make, zones) in [
        (hot_journal as fn(&Path), &["node"][..]),
        (log_with_no_index, &["node", "walled"][..]),
    ] {
        let root = tempfile::tempdir().unwrap();
        make(root.path());
        let before = bytes_of(root.path());
        let target = tempfile::tempdir().unwrap();
        let sources = BuildSources {
            accounts: None,
            witness: RestoreWitness::Kept,
            query_log: super::QueryLogSource::Node,
        };
        let made = built(target.path(), root.path(), &sources)
            .unwrap_or_else(|error| panic!("{zones:?}: {error}"));
        assert_eq!(accounts(&made.file), zones);
        assert_eq!(made.witness, WitnessRestored::Kept);
        assert_eq!(bytes_of(root.path()), before, "{zones:?}");
        assert_eq!(
            bytes_of(target.path())
                .into_iter()
                .map(|(name, _)| name)
                .collect::<Vec<_>>(),
            [RESTORE_FILE]
        );
    }
}

/// Accounts of the node past the build refuse the build as a part that a later build wrote, with
/// the node file named, and the node file stays the same byte for byte. Break: take such a part
/// as damage, and the refusal says to restore an archive.
#[test]
fn accounts_of_the_node_past_the_build_refuse_as_a_later_build() {
    let root = tempfile::tempdir().unwrap();
    node(root.path(), "node");
    let connection = Connection::open(root.path().join(FILE)).unwrap();
    connection
        .execute(
            "UPDATE schema_parts SET version = 999 WHERE part = 'auth'",
            [],
        )
        .unwrap();
    connection.close().unwrap();
    let before = bytes_of(root.path());
    let sources = BuildSources {
        accounts: None,
        witness: RestoreWitness::Unmade,
        query_log: super::QueryLogSource::Node,
    };
    let refused = restore_build(root.path(), root.path(), &sources).unwrap_err();
    assert!(
        matches!(&refused, StateFileError::Store(StoreError::PartFromTheFuture { part: "auth", found: 999, path, .. })
            if path == &root.path().join(FILE)),
        "{refused}"
    );
    assert!(builds(root.path()).is_empty());
    assert_eq!(bytes_of(root.path()), before);
}

/// A node with a witness of one row, and the mark of a lost history at `mark` where it holds one.
fn node_with_witness(root: &Path, mark: Option<i64>) {
    node(root, "node");
    let witness = testing::witness(root).unwrap();
    witness
        .record(&[crate::witness::WitnessWrite::Serve(
            crate::witness::WitnessRow {
                apex: b"\x04home\x04arpa\x00".to_vec(),
                first: dns_proto::Serial::new(40),
                serial: dns_proto::Serial::new(40),
                digest: Some([7; 32]),
                digest_version: 1,
                state: crate::witness::WitnessState::Served,
                zone_id: None,
                served_at: UnixSeconds::new(1),
                max_expire: Some(604_800),
                spent_at: None,
            },
        )])
        .unwrap();
    drop(witness);
    let connection = Connection::open(root.join(FILE)).unwrap();
    connection
        .execute("UPDATE store SET history_lost = ?1 WHERE one = 1", [mark])
        .unwrap();
    connection.close().unwrap();
}

fn witness_rows(path: &Path) -> i64 {
    read(path)
        .query_row("SELECT count(*) FROM witness", [], |row| row.get(0))
        .unwrap()
}

/// The lineage of the witness in the file at `path`.
fn lineage(path: &Path) -> Vec<u8> {
    read(path)
        .query_row("SELECT lineage FROM store WHERE one = 1", [], |row| {
            row.get(0)
        })
        .unwrap()
}

/// A witness that the restore found lost, over a node witness that reads, keeps its rows and its
/// lineage. Where it holds the mark of a lost history already, its first mark stays. Where it holds
/// none, it takes the mark of this restore. Breaks: make the part again with the mark of the
/// restore where it holds a mark, and the first mark and the rows go. Drop the copy and make the
/// part again where it holds none, and the rows go.
#[test]
fn a_lost_witness_keeps_the_rows_and_the_first_mark_of_the_node() {
    for (mark, kept) in [(Some(55), true), (None, false)] {
        let root = tempfile::tempdir().unwrap();
        node_with_witness(root.path(), mark);
        let before = bytes_of(root.path());
        let target = tempfile::tempdir().unwrap();
        let sources = BuildSources {
            accounts: None,
            witness: LOST,
            query_log: super::QueryLogSource::Node,
        };
        let made = built(target.path(), root.path(), &sources).unwrap();
        match kept {
            true => {
                assert_eq!(made.witness, WitnessRestored::Kept);
                assert_eq!(history_lost(&made.file), Some(55));
                assert_eq!(witness_rows(&made.file), 1);
            }
            false => {
                assert!(
                    matches!(&made.witness, WitnessRestored::Marked { problem: None, .. }),
                    "{:?}",
                    made.witness
                );
                assert_eq!(history_lost(&made.file), Some(77));
                assert_eq!(witness_rows(&made.file), 1);
            }
        }
        assert_eq!(bytes_of(root.path()), before, "{mark:?}");
        assert_eq!(
            lineage(&made.file),
            lineage(&root.path().join(FILE)),
            "{mark:?}"
        );
    }
}

/// Where the recovery of the copy of the node file fails, the refusal of the copy names the node
/// file, which a person knows, and keeps the error of the recovery: the copy is gone when the
/// error prints. Break: leave the path of the copy in the error.
#[test]
fn a_copy_that_does_not_recover_names_the_node_file() {
    let root = tempfile::tempdir().unwrap();
    hot_journal(root.path());
    let before = bytes_of(root.path());
    let target = tempfile::tempdir().unwrap();
    let sources = BuildSources {
        accounts: None,
        witness: RestoreWitness::Kept,
        query_log: super::QueryLogSource::Node,
    };
    hooks::fail_recovery();
    let refused = restore_build(target.path(), root.path(), &sources).unwrap_err();
    assert!(
        matches!(&refused, StateFileError::Store(StoreError::Unopenable { path, problem })
            if path == &root.path().join(FILE) && problem.contains(hooks::RECOVERY_FAILED)),
        "{refused:?}"
    );
    assert!(builds(target.path()).is_empty());
    assert_eq!(bytes_of(root.path()), before);
}

/// The build that `restore_build` gives back holds its state file alone in its folder: the copy of
/// the node is gone, with the accounts that it holds. Break: keep the copy, and its folder stands
/// beside the build.
#[test]
fn the_build_holds_no_copy_of_the_node() {
    let root = tempfile::tempdir().unwrap();
    node(root.path(), "node");
    let target = tempfile::tempdir().unwrap();
    let sources = BuildSources {
        accounts: None,
        witness: RestoreWitness::Kept,
        query_log: super::QueryLogSource::Node,
    };
    let build = restore_build(target.path(), root.path(), &sources).unwrap();
    let held: Vec<String> = std::fs::read_dir(build.folder())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(held, [FILE]);
}

/// A build deletes each folder of a build that a stopped run left in its target, and anything
/// else at such a name, a link as a link, with nothing that the link names read or deleted.
/// Break: leave the leftovers, and a copy of the accounts stays in the state root.
#[test]
fn a_build_deletes_the_folders_that_a_stopped_build_left() {
    let root = tempfile::tempdir().unwrap();
    node(root.path(), "node");
    let left = root.path().join(format!("{BUILD_PREFIX}stopped"));
    std::fs::create_dir(&left).unwrap();
    std::fs::write(left.join(FILE), b"a build that a crash cut short").unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    std::fs::write(elsewhere.path().join("kept"), b"kept").unwrap();
    std::os::unix::fs::symlink(
        elsewhere.path(),
        root.path().join(format!("{BUILD_PREFIX}link")),
    )
    .unwrap();
    let sources = BuildSources {
        accounts: None,
        witness: RestoreWitness::Kept,
        query_log: super::QueryLogSource::Node,
    };
    let build = restore_build(root.path(), root.path(), &sources).unwrap();
    assert_eq!(
        builds(root.path()),
        [build.folder().file_name().unwrap().to_string_lossy()]
    );
    assert_eq!(
        std::fs::read(elsewhere.path().join("kept")).unwrap(),
        b"kept"
    );
    let ledger = ledger_file();
    restore_built(build, &ledger.1).unwrap();
    assert!(builds(root.path()).is_empty());
}

/// The part `query_log` alone of a state file of `root`, with the reserved end `reserved` and one
/// record of `who`, by the snapshot of a backup into `staging`.
fn archive_query_log(staging: &Path, who: &str, reserved: i64) -> PathBuf {
    let other = tempfile::tempdir().unwrap();
    testing::state_file(other.path()).unwrap();
    testing::query_log_logged(other.path(), reserved, &[(1, 0, who)]).unwrap();
    match super::query_log_snapshot(other.path(), staging).unwrap() {
        super::QueryLogSnapshot::Copied(copy) => copy,
        super::QueryLogSnapshot::LeftOut(why) => panic!("{why}"),
    }
}

/// The source of the part `query_log` of a build: the part of the archive, empty, or the part of
/// the node, each with its rows in the built file. Breaks: take the part of the node for every
/// source; make the part of the archive empty.
#[test]
fn a_build_takes_the_part_of_the_query_log_from_its_source() {
    use super::QueryLogSource;
    let staging = tempfile::tempdir().unwrap();
    let archive = archive_query_log(staging.path(), "archive", 1 << 20);
    for (source, wanted) in [
        (
            QueryLogSource::Archive(&archive),
            Some((Some(1 << 20), vec![(1, 0, String::from("archive"))])),
        ),
        (QueryLogSource::Empty, Some((None, Vec::new()))),
        (
            QueryLogSource::Node,
            Some((Some(1 << 22), vec![(1, 0, String::from("node"))])),
        ),
    ] {
        let root = tempfile::tempdir().unwrap();
        node(root.path(), "node");
        testing::query_log_logged(root.path(), 1 << 22, &[(1, 0, "node")]).unwrap();
        let sources = BuildSources {
            accounts: None,
            witness: RestoreWitness::Unmade,
            query_log: source,
        };
        let made = built(root.path(), root.path(), &sources).unwrap();
        assert_eq!(
            testing::query_log_read(&made.file).unwrap(),
            wanted,
            "{source:?}"
        );
    }
}

/// 23c: a part of the archive that does not read refuses the build with the words of an archive
/// part, never as a part that a start salvages, and leaves no folder of a build. Break: make the
/// part empty.
#[test]
fn an_archive_part_that_does_not_read_refuses_before_the_mark() {
    let staging = tempfile::tempdir().unwrap();
    let archive = archive_query_log(staging.path(), "archive", 1 << 20);
    Connection::open(&archive)
        .unwrap()
        .execute(
            "UPDATE query_log_redactions SET who = CAST(x'c328ff' AS TEXT)",
            [],
        )
        .unwrap();
    let root = tempfile::tempdir().unwrap();
    node(root.path(), "node");
    let before = bytes_of(root.path());
    let sources = BuildSources {
        accounts: None,
        witness: RestoreWitness::Unmade,
        query_log: super::QueryLogSource::Archive(&archive),
    };
    let refused = built(root.path(), root.path(), &sources)
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains("the part query_log of the archive, does not read")
            && refused.contains("not one to restore")
            && !refused.contains("Start the server once"),
        "{refused}"
    );
    assert_eq!(builds(root.path()), Vec::<String>::new());
    assert_eq!(bytes_of(root.path()), before);
}

/// 23: a part of the node that the build keeps and that does not read refuses the build, with the
/// node file named, no byte of it changed, and the word that a start salvages the file, whose
/// accounts and ledger copy. A node file of four parts gives the part at its steps, empty. Breaks:
/// make the part empty in place of the part that does not read; a check of the rows with no gate
/// on the version; say that no start salvages it.
#[test]
fn a_kept_part_of_the_query_log_of_the_node_that_does_not_read_refuses() {
    let sources = BuildSources {
        accounts: None,
        witness: RestoreWitness::Unmade,
        query_log: super::QueryLogSource::Node,
    };
    let root = tempfile::tempdir().unwrap();
    node(root.path(), "node");
    testing::query_log_page_damaged(root.path()).unwrap();
    let before = bytes_of(root.path());
    let refused = built(root.path(), root.path(), &sources).unwrap_err();
    assert!(
        matches!(&refused, StateFileError::KeptQueryLogDamaged { path, salvaged: true, .. }
            if *path == root.path().join(FILE)),
        "{refused}"
    );
    assert_eq!(builds(root.path()), Vec::<String>::new());
    assert_eq!(bytes_of(root.path()), before);
    let root = tempfile::tempdir().unwrap();
    node(root.path(), "node");
    testing::query_log_dropped(root.path()).unwrap();
    let made = built(root.path(), root.path(), &sources).unwrap();
    assert_eq!(
        testing::query_log_read(&made.file).unwrap(),
        Some((None, Vec::new()))
    );
}
