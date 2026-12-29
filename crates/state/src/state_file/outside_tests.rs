//! What a login from outside left in the state file, as a whole: a file and an archive of the version before it,
//! its copy by a backup, each kind of restore, a salvage and a rewrite, and an archive that no store of this
//! build made.

use std::path::{Path, PathBuf};

use rusqlite::Connection;
use sqlite_base::part::FILE;

use super::*;
use crate::state_file::testing::{command_store, state_file};

const ISSUER: &str = "https://id.example/o/tadoru/";

fn run(path: &Path, sql: &str) {
    Connection::open(path).unwrap().execute_batch(sql).unwrap();
}

fn version_of(path: &Path) -> u32 {
    let sql = "SELECT version FROM schema_parts WHERE part = 'auth'";
    let connection = Connection::open(path).unwrap();
    connection.query_row(sql, [], |row| row.get(0)).unwrap()
}

/// Each row of the four tables in the state file of `root`, each column with its type, but for the mark.
fn rows_of(root: &Path) -> Vec<String> {
    let connection = Connection::open(root.join(FILE)).unwrap();
    let mut rows = Vec::new();
    for (table, columns) in [
        (
            "sign_in_state",
            "one, settings, secret_at, secret_changed, issuer, login_days",
        ),
        ("outside_identities", "*"),
        ("group_map", "*"),
        ("outside_members", "*"),
    ] {
        let mut statement = connection
            .prepare(&format!("SELECT {columns} FROM {table} ORDER BY 1, 2"))
            .unwrap();
        let count = statement.column_count();
        let read = statement.query_map([], |row| {
            let cells = (0..count).map(|at| format!("{:?}", row.get_ref(at).unwrap()));
            Ok(format!("{table}: {}", cells.collect::<Vec<_>>().join(", ")))
        });
        rows.extend(read.unwrap().map(Result::unwrap));
    }
    rows
}

/// The mark in the state file of `root`.
fn mark_of(root: &Path) -> Option<Vec<u8>> {
    let connection = Connection::open(root.join(FILE)).unwrap();
    let sql = "SELECT mark FROM sign_in_state";
    connection.query_row(sql, [], |row| row.get(0)).unwrap()
}

fn sessions_of(root: &Path) -> usize {
    let connection = Connection::open(root.join(FILE)).unwrap();
    let sql = "SELECT count(*) FROM sessions";
    connection.query_row(sql, [], |row| row.get(0)).unwrap()
}

/// A state root with the settings of a provider, and `alice` and `bob`, who came through it. Alice is in two
/// groups of the provider, and `bob` has a link of a directory too.
fn root_with_people() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    accounts_tests::with_a_session(root.path(), "alice");
    accounts_tests::with_a_session(root.path(), "bob");
    run(
        &root.path().join(FILE),
        &format!(
            "PRAGMA foreign_keys = ON;
             INSERT INTO sign_in_state
                 VALUES (1, x'0102030405060708090a0b0c0d0e0f10', zeroblob(32), 7, 8, '{ISSUER}', 30);
             INSERT INTO account_groups VALUES ('g-1', 'family', 'limited', 1, 1);
             INSERT INTO account_groups VALUES ('g-2', 'guests', 'limited', 1, 1);
             INSERT INTO outside_identities
                 SELECT 'o-alice', 'oidc', '{ISSUER}', 'sub-1', id, 120, 3 FROM accounts WHERE name = 'alice';
             INSERT INTO outside_identities
                 SELECT 'o-bob', 'oidc', '{ISSUER}', 'sub-2', id, NULL, 4 FROM accounts WHERE name = 'bob';
             INSERT INTO outside_identities
                 SELECT 'l-bob', 'ldap', 'ldaps://dir.example', 'sub-2', id, 90, 0
                 FROM accounts WHERE name = 'bob';
             INSERT INTO group_map VALUES (1, 'oidc', '{ISSUER}', 'family', 'g-1');
             INSERT INTO group_map VALUES (2, 'oidc', '{ISSUER}', 'guests', 'g-2');
             INSERT INTO group_map VALUES (3, 'ldap', 'ldaps://dir.example', 'cn=guests', 'g-2');
             INSERT INTO outside_members VALUES ('o-alice', 1);
             INSERT INTO outside_members VALUES ('o-alice', 2);
             INSERT INTO outside_members VALUES ('l-bob', 3);"
        ),
    );
    root
}

fn restored(root: &Path, accounts: Option<&Path>) {
    let unmade = crate::state_file::RestoreWitness::Unmade;
    crate::state_file::testing::restored_in_place(root, accounts, unmade, false).unwrap();
}

/// The accounts of `root` as a backup carries them.
fn archived(root: &Path, directory: &Path) -> PathBuf {
    accounts_snapshot(root, directory).unwrap().unwrap()
}

/// A file and an archive of the version before come up with the four tables empty, and every account stays.
/// Break: count the new tables for an older version too.
#[test]
fn a_file_and_an_archive_of_the_version_before_come_up() {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    accounts_tests::with_a_session(root.path(), "alice");
    accounts_tests::as_version_9(root.path());
    let directory = tempfile::tempdir().unwrap();
    let archive = archived(root.path(), directory.path());
    assert_eq!(version_of(&archive), 9);
    accounts_can_restore(&archive).unwrap();
    let new = tempfile::tempdir().unwrap();
    restored(new.path(), Some(&archive));
    for root in [root.path(), new.path()] {
        drop(open_at_start(root, &mut |_| {}).unwrap());
        assert_eq!(version_of(&root.join(FILE)), crate::auth::newest());
        let store = command_store(root).unwrap();
        assert!(store.account_named("alice").unwrap().is_some());
        assert!(rows_of(root).is_empty());
    }
}

/// A file of this version that lost one of the four tables does not open, and the words name the table. Break: ask
/// for the tables of the version before alone.
#[test]
fn a_file_without_one_of_the_tables_does_not_open() {
    for table in [
        "sign_in_state",
        "outside_identities",
        "group_map",
        "outside_members",
    ] {
        let root = tempfile::tempdir().unwrap();
        state_file(root.path()).unwrap();
        run(
            &root.path().join(FILE),
            &format!("PRAGMA foreign_keys = OFF; DROP TABLE {table}"),
        );
        let refused = AuthStore::open(root.path()).unwrap_err().to_string();
        assert!(refused.contains(table), "{table}: {refused}");
        let refused = open_at_start(root.path(), &mut |_| {}).unwrap_err();
        assert!(refused.to_string().contains(table), "{table}: {refused}");
    }
}

/// A start, a salvage and a rewrite keep every row with the mark, so nobody has to log in again.
/// Break: leave one of the four tables out of the part.
#[test]
fn a_start_a_salvage_and_a_rewrite_keep_the_mark_and_each_row() {
    let root = root_with_people();
    let (wanted, mark) = (rows_of(root.path()), mark_of(root.path()));
    assert_eq!(wanted.len(), 10);
    assert!(mark.is_some());
    let same = |what: &str| {
        drop(open_at_start(root.path(), &mut |_| {}).unwrap());
        assert_eq!(rows_of(root.path()), wanted, "{what}");
        assert_eq!(mark_of(root.path()), mark, "{what}");
        assert_eq!(sessions_of(root.path()), 2, "{what}");
    };
    same("a start");

    let held = crate::rewrite::Root::open(root.path()).unwrap().unwrap();
    let store = crate::rewrite::Store::State;
    let look = crate::rewrite::look(&held, store).unwrap().unwrap();
    crate::rewrite::rewrite(&held, store, &look).unwrap();
    drop(held);
    same("a rewrite");

    // The times do not read, so the next start copies each other part into a new file.
    run(&root.path().join(FILE), "DROP TABLE times");
    same("a salvage");
}

/// A backup carries each row. A restore of its accounts, and a restore that keeps the accounts of the machine,
/// keep each row and empty the mark: the settings that come with a restore are not those that the mark stands
/// for. An empty mark comes in too. The numbers of the answers begin at zero again. Breaks: keep the mark or the numbers in
/// one of the two.
#[test]
fn both_kinds_of_restore_empty_the_mark_and_keep_the_rest() {
    let root = root_with_people();
    // The number of the newest answer is the last column of a person.
    let mut wanted = rows_of(root.path());
    for row in &mut wanted {
        if row.starts_with("outside_identities") {
            let (rest, _) = row.rsplit_once(", ").unwrap();
            *row = format!("{rest}, Integer(0)");
        }
    }
    assert_ne!(rows_of(root.path()), wanted);
    let directory = tempfile::tempdir().unwrap();
    let archive = archived(root.path(), directory.path());
    let carried: Option<Vec<u8>> = Connection::open(&archive)
        .unwrap()
        .query_row("SELECT mark FROM sign_in_state", [], |row| row.get(0))
        .unwrap();
    assert_eq!(carried, mark_of(root.path()));

    let new = tempfile::tempdir().unwrap();
    restored(new.path(), Some(&archive));
    assert_eq!(rows_of(new.path()), wanted, "the accounts of the archive");
    assert_eq!(mark_of(new.path()), None, "the accounts of the archive");
    assert_eq!(sessions_of(new.path()), 0);

    restored(root.path(), None);
    assert_eq!(rows_of(root.path()), wanted, "the accounts of the machine");
    assert_eq!(mark_of(root.path()), None, "the accounts of the machine");
    assert_eq!(sessions_of(root.path()), 2);

    let directory = tempfile::tempdir().unwrap();
    let archive = archived(root.path(), directory.path());
    let new = tempfile::tempdir().unwrap();
    restored(new.path(), Some(&archive));
    assert_eq!(rows_of(new.path()), wanted, "an empty mark");
    assert_eq!(mark_of(new.path()), None, "an empty mark");
}

/// `count` groups from the number `from` on, each with a line of the map that has the number of the group.
fn groups(from: usize, count: usize) -> String {
    let last = from + count - 1;
    format!(
        "WITH RECURSIVE n (i) AS (SELECT {from} UNION ALL SELECT i + 1 FROM n WHERE i < {last})
         INSERT INTO account_groups SELECT 'g-' || i, 'group-' || i, 'limited', 1, 1 FROM n;
         WITH RECURSIVE n (i) AS (SELECT {from} UNION ALL SELECT i + 1 FROM n WHERE i < {last})
         INSERT INTO group_map SELECT i, 'oidc', '{ISSUER}', 'group-' || i, 'g-' || i FROM n;"
    )
}

/// Bob in the groups from `from` to `last` by hand.
fn by_hand(from: usize, last: usize) -> String {
    format!(
        "WITH RECURSIVE n (i) AS (SELECT {from} UNION ALL SELECT i + 1 FROM n WHERE i < {last})
         INSERT INTO group_members (account_group, account)
             SELECT 'g-' || i, accounts.id FROM n, accounts WHERE name = 'bob';"
    )
}

/// Bob in the groups from `from` to `last` by the provider.
fn from_outside(from: usize, last: usize) -> String {
    format!(
        "WITH RECURSIVE n (i) AS (SELECT {from} UNION ALL SELECT i + 1 FROM n WHERE i < {last})
         INSERT INTO outside_members SELECT 'o-bob', i FROM n;"
    )
}

/// An archive that breaks a reference, a bound of a table or a bound of the store is refused, and the file at
/// each bound comes in. A group counts once, by whatever way an account is in it. Breaks: leave the check of
/// the rows out of the copy, count each way to a group, and count one of the two tables alone.
#[test]
fn an_archive_with_rows_of_no_store_is_refused() {
    let root = root_with_people();
    let directory = tempfile::tempdir().unwrap();
    let archive = archived(root.path(), directory.path());
    let gone = |table: &str, column: &str| {
        format!("PRAGMA foreign_keys = OFF; UPDATE {table} SET {column} = 'gone'")
    };
    let unchecked =
        |sql: &str| format!("PRAGMA ignore_check_constraints = ON; UPDATE sign_in_state SET {sql}");
    let lines = |last: usize| {
        format!(
            "WITH RECURSIVE n (i) AS (SELECT 3 UNION ALL SELECT i + 1 FROM n WHERE i < {last})
             INSERT INTO group_map SELECT i + 1, 'oidc', '{ISSUER}', 'line ' || i, 'g-1' FROM n"
        )
    };
    // The first one has lines before. The line of the directory is of another kind, so it takes no place.
    let providers = |last: usize| {
        format!(
            "WITH RECURSIVE n (i) AS (SELECT 2 UNION ALL SELECT i + 1 FROM n WHERE i < {last})
             INSERT INTO group_map SELECT 1000 + i, 'oidc', 'https://p-' || i || '.example', 'one', 'g-1' FROM n"
        )
    };
    // Bob has two of them.
    let links = |last: usize| {
        format!(
            "WITH RECURSIVE n (i) AS (SELECT 3 UNION ALL SELECT i + 1 FROM n WHERE i < {last})
             INSERT INTO outside_identities
                 SELECT 'old-' || i, 'oidc', 'https://old-' || i || '.example', 's', accounts.id, NULL, 0
                 FROM n, accounts WHERE name = 'bob'"
        )
    };
    for (what, sql, wanted) in [
        (
            "an identity of nobody",
            gone("outside_identities", "account") + " WHERE id = 'o-alice'",
            Some("a row of outside_identities names"),
        ),
        (
            "a line to no group",
            gone("group_map", "account_group") + " WHERE id = 1",
            Some("a row of group_map names"),
        ),
        (
            "a membership of no identity",
            gone("outside_members", "identity") + " WHERE map_line = 1",
            Some("a row of outside_members names"),
        ),
        (
            "a membership of no line",
            String::from(
                "PRAGMA foreign_keys = OFF; UPDATE outside_members SET map_line = 99
                 WHERE map_line = 1",
            ),
            Some("a row of outside_members names"),
        ),
        (
            "a line of another source",
            String::from("UPDATE group_map SET source = 'ldap' WHERE id = 1"),
            Some("another provider"),
        ),
        (
            "a line of another issuer",
            String::from("UPDATE group_map SET issuer = 'https://other.example' WHERE id = 1"),
            Some("another provider"),
        ),
        ("8 links of an account", links(8), None),
        (
            "9 links of an account",
            links(9),
            Some("9 links of one account"),
        ),
        ("256 lines of an issuer", lines(256), None),
        (
            "257 lines of an issuer",
            lines(257),
            Some("257 lines of the map"),
        ),
        ("16 providers with lines", providers(16), None),
        (
            "17 providers with lines",
            providers(17),
            Some("17 login providers with lines"),
        ),
        (
            "40 groups by hand and the same from outside",
            groups(10, 40) + &by_hand(10, 49) + &from_outside(10, 49),
            None,
        ),
        (
            "a group by two lines",
            groups(10, 64)
                + &from_outside(10, 73)
                + &format!(
                    "INSERT INTO group_map VALUES (200, 'oidc', '{ISSUER}', 'twice', 'g-10');
                     INSERT INTO outside_members VALUES ('o-bob', 200);
                     DELETE FROM outside_members WHERE identity = 'l-bob';"
                ),
            None,
        ),
        // One more comes from the directory.
        (
            "63 groups by both ways, and one of the directory",
            groups(10, 63) + &by_hand(10, 40) + &from_outside(41, 72),
            None,
        ),
        (
            "64 groups by both ways, and one of the directory",
            groups(10, 64) + &by_hand(10, 40) + &from_outside(41, 73),
            Some("65 groups of one account"),
        ),
        (
            "a mark of 15 octets",
            unchecked("mark = zeroblob(15)"),
            Some("CHECK constraint failed"),
        ),
        (
            "one time of the two",
            unchecked("secret_changed = NULL"),
            Some("CHECK constraint failed"),
        ),
        (
            "a table that is missing",
            String::from("DROP TABLE outside_members"),
            Some("outside_members"),
        ),
    ] {
        let changed = directory.path().join("changed.sqlite");
        std::fs::copy(&archive, &changed).unwrap();
        run(&changed, &sql);
        match (accounts_can_restore(&changed), wanted) {
            (Ok(()), None) => {}
            (Err(error), Some(wanted)) => {
                assert!(
                    error.to_string().contains(wanted),
                    "{what}: {wanted}: {error}"
                );
            }
            (answer, _) => panic!("{what}: {answer:?}"),
        }
        std::fs::remove_file(&changed).unwrap();
    }
}
