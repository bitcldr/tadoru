//! The prune of the ledger where it fails, and beside another store of the same file (ADR-157,
//! ADR-166, tasks L1b and L2d4d): a batch commits whole or not at all. The failures at each step
//! and at the commit, and the order of the locks, are in `rewrites.rs`.

#![allow(clippy::unwrap_used)]

use std::time::Instant;

use super::super::ControlStore;
use super::batch::{frame, past_hold};
use super::tests::{command, filled, fresh, snapshot};
use crate::error::StoreError;

/// An abort at each delete of a batch, of the row of ACME, of the command, and of each of its
/// zones and places that the cascades take, fails the batch and leaves every table as it was. A
/// second batch, once the abort goes, deletes the rows. Break: the row of ACME deleted after its
/// command, which its foreign key refuses.
#[test]
fn an_abort_at_any_delete_writes_nothing() {
    let start = Instant::now();
    let (past, _) = past_hold(start);
    for table in [
        "acme_records",
        "commands",
        "command_zones",
        "journal_places",
    ] {
        let (_dir, store) = fresh();
        filled(&store);
        assert_eq!(
            store.ledger_batch(frame(start), &|| start).unwrap().stamped,
            3
        );
        store
            .lock_for_tests()
            .execute_batch(&format!(
                "CREATE TRIGGER abort_here BEFORE DELETE ON {table}
                 BEGIN SELECT RAISE(ABORT, 'aborted for the test'); END;"
            ))
            .unwrap();
        let before = snapshot(&store.lock_for_tests());
        let pruned = store.ledger_batch(frame(start), &|| past);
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
        let counts = store.ledger_batch(frame(start), &|| past).unwrap();
        assert_eq!(counts.deleted, 2, "{table}");
    }
}

/// Two stores of one file run batches at once, with one frame: the two together delete each row
/// once, and neither fails while the other holds the file. A row stamped after the cutoff stays.
/// Only the server runs batches, under the owner lock of the state root, so two processes with
/// two frames never do (review L2SN-007): the cap of one would lower the stamps of the other.
#[test]
fn two_stores_of_one_file_prune_each_row_once() {
    let (dir, store) = fresh();
    let start = Instant::now();
    let (past, time) = past_hold(start);
    {
        let connection = store.lock_for_tests();
        connection
            .execute_batch("PRAGMA synchronous = OFF; BEGIN")
            .unwrap();
        for index in 0..2_500 {
            connection
                .execute(
                    "INSERT INTO commands (id, origin, summary, state, received_at, finished_at)
                     VALUES (?1, 'dynamic-update', 'an update', 'activated', 1, 1)",
                    [format!("update:{index:05}")],
                )
                .unwrap();
        }
        connection
            .execute_batch("UPDATE commands SET kept_from = 0; COMMIT")
            .unwrap();
    }
    command(
        &store,
        "update:young",
        ("dynamic-update", None, "activated", Some(1)),
        1,
    );
    store
        .lock_for_tests()
        .execute(
            "UPDATE commands SET kept_from = ?1 WHERE id = 'update:young'",
            [time],
        )
        .unwrap();
    let other = ControlStore::open(dir.path()).unwrap();
    let drain = |store: &ControlStore| {
        let mut total = 0;
        loop {
            match store.ledger_batch(frame(start), &|| past) {
                Ok(counts) if counts.deleted == 0 => return total,
                Ok(counts) => total += counts.deleted,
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
