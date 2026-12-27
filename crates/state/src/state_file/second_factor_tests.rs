//! The second factors in the state file as a whole: a file and an archive of a version before them, their copy by
//! a backup, a restore, a salvage and a rewrite, and an archive that no store of this build made.

use std::path::Path;

use rusqlite::Connection;
use sqlite_base::part::FILE;

use super::*;
use crate::state_file::testing::{command_store, state_file};

fn run(path: &Path, sql: &str) {
    Connection::open(path).unwrap().execute_batch(sql).unwrap();
}

/// The version of the part `auth` in the database `path`.
fn version_of(path: &Path) -> u32 {
    let sql = "SELECT version FROM schema_parts WHERE part = 'auth'";
    let connection = Connection::open(path).unwrap();
    connection.query_row(sql, [], |row| row.get(0)).unwrap()
}

/// The rows of the two tables in the state file of `root`, with the name of the account of each.
fn rows_of(root: &Path) -> Vec<String> {
    let connection = Connection::open(root.join(FILE)).unwrap();
    let mut statement = connection
        .prepare(
            "SELECT name || ' ' || hex(second_factors.id) || ' ' || hex(sealed) || ' '
                 || coalesce(confirmed_at, 'waits') || ' ' || last_step
             FROM second_factors JOIN accounts ON accounts.id = account
             UNION ALL
             SELECT name || ' ' || recovery_codes.verifier || ' ' || coalesce(used_at, 'new')
             FROM recovery_codes JOIN accounts ON accounts.id = account
             ORDER BY 1",
        )
        .unwrap();
    let rows = statement.query_map([], |row| row.get(0)).unwrap();
    rows.map(Result::unwrap).collect()
}

/// A state root with the account `alice`, whose factor is on, and `bob`, whose seed waits. No key opens the seals.
fn root_with_factors() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    accounts_tests::with_a_session(root.path(), "alice");
    accounts_tests::with_a_session(root.path(), "bob");
    run(
        &root.path().join(FILE),
        "INSERT INTO second_factors
             SELECT id, zeroblob(16), zeroblob(61), 120, 4, 100 FROM accounts WHERE name = 'alice';
         INSERT INTO second_factors
             SELECT id, x'0102030405060708090a0b0c0d0e0f10', zeroblob(61), NULL, 0, 100
             FROM accounts WHERE name = 'bob';
         INSERT INTO recovery_codes
             SELECT id, printf('%064d', 1), 130 FROM accounts WHERE name = 'alice';
         INSERT INTO recovery_codes
             SELECT id, printf('%064d', 2), NULL FROM accounts WHERE name = 'alice'",
    );
    root
}

fn restored(root: &Path, accounts: &Path) {
    let unmade = crate::state_file::RestoreWitness::Unmade;
    crate::state_file::testing::restored_in_place(root, Some(accounts), unmade, false).unwrap();
}

/// A file and an archive of the version before the second factors come up with the two tables empty, and every
/// account stays. Break: count the new tables for an older version too.
#[test]
fn a_file_and_an_archive_of_the_version_before_come_up() {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    accounts_tests::with_a_session(root.path(), "alice");
    accounts_tests::as_version_8(root.path());
    let directory = tempfile::tempdir().unwrap();
    let archive = accounts_snapshot(root.path(), directory.path())
        .unwrap()
        .unwrap();
    assert_eq!(version_of(&archive), 8);
    accounts_can_restore(&archive).unwrap();
    let new = tempfile::tempdir().unwrap();
    restored(new.path(), &archive);
    for root in [root.path(), new.path()] {
        drop(open_at_start(root, &mut |_| {}).unwrap());
        assert_eq!(version_of(&root.join(FILE)), crate::auth::newest());
        let store = command_store(root).unwrap();
        let alice = store.account_named("alice").unwrap().unwrap();
        assert_eq!(store.second_factor(&alice.id).unwrap(), None);
        assert!(!store.factor_is_on(&alice.id).unwrap());
        assert!(rows_of(root).is_empty());
    }
}

/// A backup with a restore, a salvage and a rewrite keep each row of a second factor and each recovery code, and
/// a start takes a factor whose seal no key opens. The factor is still on after each. Break: leave one of the
/// two tables out of the part, or refuse a file with such a row.
#[test]
fn the_second_factors_live_through_a_restore_a_salvage_and_a_rewrite() {
    let root = root_with_factors();
    let wanted = rows_of(root.path());
    assert_eq!(wanted.len(), 4);
    let same = |root: &Path, what: &str| {
        drop(open_at_start(root, &mut |_| {}).unwrap());
        assert_eq!(rows_of(root), wanted, "{what}");
        let store = command_store(root).unwrap();
        for (name, on) in [("alice", true), ("bob", false)] {
            let account = store.account_named(name).unwrap().unwrap();
            assert!(store.second_factor(&account.id).unwrap().is_some());
            assert_eq!(
                store.factor_is_on(&account.id).unwrap(),
                on,
                "{what}: {name}"
            );
        }
    };
    same(root.path(), "a start");

    let directory = tempfile::tempdir().unwrap();
    let archive = accounts_snapshot(root.path(), directory.path())
        .unwrap()
        .unwrap();
    accounts_can_restore(&archive).unwrap();
    let new = tempfile::tempdir().unwrap();
    restored(new.path(), &archive);
    same(new.path(), "a restore");

    let held = crate::rewrite::Root::open(new.path()).unwrap().unwrap();
    let store = crate::rewrite::Store::State;
    let look = crate::rewrite::look(&held, store).unwrap().unwrap();
    crate::rewrite::rewrite(&held, store, &look).unwrap();
    drop(held);
    same(new.path(), "a rewrite");

    // The times do not read, so the next start copies each other part into a new file.
    run(&root.path().join(FILE), "DROP TABLE times");
    same(root.path(), "a salvage");
}

/// An archive with a row that no store of this build makes is refused: a factor or a code of an account that is
/// not there, eleven codes of one account, and a table that is missing. Ten codes go in. Break: leave the
/// check of the rows out of the copy.
#[test]
fn an_archive_with_rows_of_no_store_is_refused() {
    let root = root_with_factors();
    let directory = tempfile::tempdir().unwrap();
    let archive = accounts_snapshot(root.path(), directory.path())
        .unwrap()
        .unwrap();
    // Two codes are there already.
    let codes = |rows: usize| {
        format!(
            "WITH RECURSIVE n (i) AS (SELECT 3 UNION ALL SELECT i + 1 FROM n WHERE i < {rows})
             INSERT INTO recovery_codes
             SELECT (SELECT id FROM accounts WHERE name = 'alice'), printf('%064d', i), NULL FROM n"
        )
    };
    for (sql, wanted) in [
        (codes(10), None),
        (codes(11), Some("11 recovery codes")),
        (
            String::from(
                "PRAGMA foreign_keys = OFF; UPDATE second_factors SET account = 'gone'
                 WHERE confirmed_at IS NULL",
            ),
            Some("second_factors"),
        ),
        (
            String::from(
                "PRAGMA foreign_keys = OFF; UPDATE recovery_codes SET account = 'gone'
                 WHERE used_at IS NULL",
            ),
            Some("recovery_codes"),
        ),
        (
            String::from("DROP TABLE recovery_codes"),
            Some("recovery_codes"),
        ),
    ] {
        let changed = directory.path().join("changed.sqlite");
        std::fs::copy(&archive, &changed).unwrap();
        run(&changed, &sql);
        match (accounts_can_restore(&changed), wanted) {
            (Ok(()), None) => {}
            (Err(error), Some(wanted)) => {
                assert!(error.to_string().contains(wanted), "{wanted}: {error}");
            }
            (answer, wanted) => panic!("{wanted:?}: {answer:?}"),
        }
        std::fs::remove_file(&changed).unwrap();
    }
}
