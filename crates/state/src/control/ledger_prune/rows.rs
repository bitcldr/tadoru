//! The rows of the ledger batch that the matrix and the order of L1a1 held for the first prune
//! (ADR-157, ADR-166; task L2d4d of `10-dynamic-updates-later.md`, reviews L2S-002 and L2SN-003):
//! the kinds of row that stay or go together with their zones and places, held adds that hold
//! back no delete, and the order of the delete.

#![allow(clippy::unwrap_used)]

use std::time::Instant;

use rusqlite::params;

use super::super::ControlStore;
use super::batch::{frame, past_hold, present, stamp};
use super::tests::{NOW, command, fresh, snapshot};

fn count(store: &ControlStore, sql: &str, id: &str) -> i64 {
    store
        .lock_for_tests()
        .query_row(sql, [id], |row| row.get(0))
        .unwrap()
}

/// The kinds of row of the matrix of L1a1 that the batch had no test of, each stamped long before
/// the cutoff, past the hold: a row at `staged`, rows of the origins `filesystem` and `cluster`,
/// and a held add that failed stay; a removal goes with its zone, its place and its row of
/// `acme_records`, as an update does. `journal_highest`, an old command of the audit of record
/// changes and the count of that audit stay as they were. Break: a held add of `failed` taken.
#[test]
fn the_batch_keeps_the_rows_of_the_matrix_that_are_not_its_own() {
    let (_dir, store) = fresh();
    let start = Instant::now();
    let (at, _) = past_hold(start);
    let rows = [
        ("update:staged", "dynamic-update", "staged", true, None),
        ("filesystem:old", "filesystem", "activated", true, None),
        ("cluster:old", "cluster", "failed", true, None),
        (
            "acme:held",
            "acme",
            "failed",
            true,
            Some(("add", None, true)),
        ),
        (
            "acme:removal",
            "acme",
            "failed",
            false,
            Some(("remove", Some("acme:gone"), false)),
        ),
        ("update:old", "dynamic-update", "activated", false, None),
    ];
    for (journal, (id, origin, state, _, acme)) in (1u8..).zip(rows) {
        command(&store, id, (origin, None, state, Some(1)), journal);
        stamp(&store, id, Some(1));
        if let Some((action, removes, held)) = acme {
            store
                .lock_for_tests()
                .execute(
                    "INSERT INTO acme_records (command, action, digest, removes, held)
                     VALUES (?1, ?2, zeroblob(32), ?3, ?4)",
                    params![id, action, removes, held],
                )
                .unwrap();
        }
    }
    let audit = format!("records:{}:{}", "01".repeat(16), "02".repeat(16));
    command(&store, &audit, ("api", None, "failed", Some(1)), 200);
    let table = |name: &str| {
        snapshot(&store.lock_for_tests())
            .into_iter()
            .find(|(table, _)| table == name)
    };
    let (highest, audit_count) = (table("journal_highest"), table("record_audit"));
    let deleted = store.ledger_batch(frame(start), &|| at).unwrap().deleted;
    assert_eq!(deleted, 2);
    for (id, _, _, stays, acme) in rows {
        let kept = i64::from(stays);
        for (sql, rows) in [
            ("SELECT count(*) FROM commands WHERE id = ?1", kept),
            (
                "SELECT count(*) FROM command_zones WHERE command = ?1",
                kept,
            ),
            (
                "SELECT count(*) FROM journal_places WHERE command = ?1",
                kept,
            ),
            (
                "SELECT count(*) FROM acme_records WHERE command = ?1",
                kept * i64::from(acme.is_some()),
            ),
        ] {
            assert_eq!(count(&store, sql, id), rows, "{id}: {sql}");
        }
    }
    assert!(present(&store, &audit));
    assert_eq!(table("journal_highest"), highest);
    assert_eq!(table("record_audit"), audit_count);
}

/// 100 held adds with the oldest stamps hold back no delete: one batch past the hold deletes the
/// update stamped after them, alone, and says no more (review L2SN-003). Break: the held check
/// after the limit, which fills the 100 deletes with held adds and deletes nothing, forever.
#[test]
fn held_adds_hold_back_no_delete() {
    let (_dir, store) = fresh();
    let start = Instant::now();
    let (at, _) = past_hold(start);
    {
        let connection = store.lock_for_tests();
        connection.execute_batch("BEGIN").unwrap();
        for index in 0..100 {
            let id = format!("acme:{index:03}");
            connection
                .execute(
                    "INSERT INTO commands (id, origin, summary, state, received_at, finished_at)
                     VALUES (?1, 'acme', 'an add', 'activated', 1, 1)",
                    [&id],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO acme_records (command, action, digest, held)
                     VALUES (?1, 'add', zeroblob(32), 1)",
                    [&id],
                )
                .unwrap();
        }
        connection
            .execute_batch("UPDATE commands SET kept_from = 1; COMMIT")
            .unwrap();
    }
    command(
        &store,
        "update:a",
        ("dynamic-update", None, "activated", Some(NOW)),
        1,
    );
    stamp(&store, "update:a", Some(2));
    let counts = store.ledger_batch(frame(start), &|| at).unwrap();
    assert_eq!((counts.deleted, counts.full), (1, false), "{counts:?}");
    assert!(!present(&store, "update:a"));
    let held: i64 = store
        .lock_for_tests()
        .query_row("SELECT count(*) FROM commands", [], |row| row.get(0))
        .unwrap();
    assert_eq!(held, 100);
}

/// The delete takes the oldest stamp first, then the lower id, and no more than 100: of 150 rows
/// that can go, two to a stamp, with the ids in the other order to the stamps, the batch deletes
/// the 100 with the lowest stamp and id, and the next batch the other 50 (review L2S-002). Break:
/// the delete in the order of the ids alone.
#[test]
fn the_delete_takes_the_oldest_stamp_then_the_id() {
    let (_dir, store) = fresh();
    let start = Instant::now();
    let (at, _) = past_hold(start);
    let rows: Vec<(String, i64)> = (0..150_i64)
        .map(|index| (format!("update:{index:03}"), 10 + (149 - index) / 2))
        .collect();
    {
        let connection = store.lock_for_tests();
        connection.execute_batch("BEGIN").unwrap();
        for (id, kept) in &rows {
            connection
                .execute(
                    "INSERT INTO commands (id, origin, summary, state, received_at, finished_at)
                     VALUES (?1, 'dynamic-update', 'an update', 'activated', 1, 1)",
                    [id],
                )
                .unwrap();
            connection
                .execute(
                    "UPDATE commands SET kept_from = ?2 WHERE id = ?1",
                    params![id, kept],
                )
                .unwrap();
        }
        connection.execute_batch("COMMIT").unwrap();
    }
    let mut order = rows.clone();
    order.sort_by(|a, b| (a.1, &a.0).cmp(&(b.1, &b.0)));
    let counts = store.ledger_batch(frame(start), &|| at).unwrap();
    assert_eq!((counts.deleted, counts.full), (100, true));
    for (rank, (id, _)) in order.iter().enumerate() {
        assert_eq!(present(&store, id), rank >= 100, "{id}");
    }
    let rest = store.ledger_batch(frame(start), &|| at).unwrap();
    assert_eq!((rest.deleted, rest.full), (50, false));
}
