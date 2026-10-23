//! The prune of the ledger where it fails, and beside another store of the same file (ADR-157,
//! task L1b): a batch commits whole or not at all.

#![allow(clippy::unwrap_used)]

use super::super::{ControlStore, FILE};
use super::tests::{NOW, OLD, command, filled, fresh, snapshot};
use crate::error::StoreError;

/// An abort at each delete of a batch, of the row of ACME, of the command, and of each of its
/// zones and places that the cascades take, fails the batch and leaves every table as it was. A
/// second batch, once the abort goes, deletes the rows. Break: the row of ACME deleted after its
/// command, which its foreign key refuses.
#[test]
fn an_abort_at_any_statement_writes_nothing() {
    for table in [
        "acme_records",
        "commands",
        "command_zones",
        "journal_places",
    ] {
        let (_dir, store) = fresh();
        filled(&store);
        store
            .lock_for_tests()
            .execute_batch(&format!(
                "CREATE TRIGGER abort_here BEFORE DELETE ON {table}
                 BEGIN SELECT RAISE(ABORT, 'aborted for the test'); END;"
            ))
            .unwrap();
        let before = snapshot(&store.lock_for_tests());
        let pruned = store.prune_journal_commands(NOW, 100);
        assert!(
            matches!(&pruned, Err(StoreError::Failed { problem, .. })
                if problem.contains("aborted for the test")),
            "{table}: {pruned:?}"
        );
        assert_eq!(snapshot(&store.lock_for_tests()), before, "{table}");
        store
            .lock_for_tests()
            .execute_batch("DROP TRIGGER abort_here")
            .unwrap();
        assert_eq!(
            store.prune_journal_commands(NOW, 100).unwrap(),
            2,
            "{table}"
        );
    }
}

/// A failure at the commit itself, after every delete went through: a trigger writes the id of
/// each deleted command into a table whose foreign key is checked at the commit, so `COMMIT`
/// fails on it (review LPP-008). Every table is as it was, the connection is out of the
/// transaction, and a batch after the table goes deletes the rows. Break: a commit whose failure
/// answers success.
#[test]
fn a_failure_at_the_commit_writes_nothing() {
    let (_dir, store) = fresh();
    filled(&store);
    store
        .lock_for_tests()
        .execute_batch(
            "CREATE TABLE deleted (command TEXT REFERENCES commands (id)
                                   DEFERRABLE INITIALLY DEFERRED);
             CREATE TRIGGER note_the_delete AFTER DELETE ON commands
             BEGIN INSERT INTO deleted VALUES (OLD.id); END;",
        )
        .unwrap();
    let before = snapshot(&store.lock_for_tests());
    let pruned = store.prune_journal_commands(NOW, 100);
    assert!(
        matches!(&pruned, Err(StoreError::Failed { problem, .. })
            if problem.contains("FOREIGN KEY")),
        "{pruned:?}"
    );
    assert_eq!(snapshot(&store.lock_for_tests()), before);
    assert!(
        store.lock_for_tests().is_autocommit(),
        "the batch rolled back"
    );
    store
        .lock_for_tests()
        .execute_batch("DROP TRIGGER note_the_delete; DROP TABLE deleted;")
        .unwrap();
    assert_eq!(store.prune_journal_commands(NOW, 100).unwrap(), 2);
}

/// Two stores of one file prune at once, as the server and the command line beside it can: the
/// two together delete each row once, and neither fails while the other holds the file.
#[test]
fn two_stores_of_one_file_prune_each_row_once() {
    let (dir, store) = fresh();
    {
        let connection = store.lock_for_tests();
        connection
            .execute_batch("PRAGMA synchronous = OFF; BEGIN")
            .unwrap();
        for index in 0..2_500 {
            connection
                .execute(
                    "INSERT INTO commands (id, origin, summary, state, received_at, finished_at)
                     VALUES (?1, 'dynamic-update', 'an update', 'activated', ?2, ?2)",
                    rusqlite::params![format!("update:{index:05}"), OLD],
                )
                .unwrap();
        }
        connection.execute_batch("COMMIT").unwrap();
    }
    command(
        &store,
        "update:young",
        ("dynamic-update", None, "activated", Some(NOW)),
        1,
    );
    let other = ControlStore::open(dir.path()).unwrap();
    let drain = |store: &ControlStore| {
        let mut total = 0;
        loop {
            match store.prune_journal_commands(NOW, usize::MAX) {
                Ok(0) => return total,
                Ok(deleted) => total += deleted,
                Err(error) => panic!("{error}"),
            }
        }
    };
    let (one, two) = std::thread::scope(|scope| {
        let one = scope.spawn(|| drain(&store));
        let two = scope.spawn(|| drain(&other));
        (one.join().unwrap(), two.join().unwrap())
    });
    assert_eq!(one + two, 2_500);
    let left: i64 = store
        .lock_for_tests()
        .query_row("SELECT count(*) FROM commands", [], |row| row.get(0))
        .unwrap();
    assert_eq!(left, 1, "the young update stays");
}

/// A batch that starts while another connection holds the write lock waits for it, and then reads
/// its ids after that commit: the other connection deletes one of three old updates, and the
/// batch takes the two left (reviews L1C-004, L1N-007). Break: a deferred transaction, which
/// reads its ids before it holds the lock and then fails on a snapshot gone stale.
#[test]
fn a_batch_waits_for_another_writer_and_reads_after_it() {
    let (dir, store) = fresh();
    for (id, journal) in [("update:a", 1), ("update:b", 2), ("update:c", 3)] {
        command(
            &store,
            id,
            ("dynamic-update", None, "activated", Some(OLD)),
            journal,
        );
    }
    let other = rusqlite::Connection::open(dir.path().join(FILE)).unwrap();
    other
        .execute_batch(
            "PRAGMA foreign_keys = ON;
             BEGIN IMMEDIATE;
             DELETE FROM commands WHERE id = 'update:a';",
        )
        .unwrap();
    std::thread::scope(|scope| {
        let batch = scope.spawn(|| store.prune_journal_commands(NOW, 100));
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!batch.is_finished(), "the batch waits for the lock");
        other.execute_batch("COMMIT").unwrap();
        assert_eq!(batch.join().unwrap().unwrap(), 2);
    });
    let left: i64 = store
        .lock_for_tests()
        .query_row("SELECT count(*) FROM commands", [], |row| row.get(0))
        .unwrap();
    assert_eq!(left, 0);
}
