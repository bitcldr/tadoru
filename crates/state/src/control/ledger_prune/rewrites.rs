//! The stamp of the prune against the writers of a terminal state, failures inside a batch, and
//! another connection that holds the writer lock.

#![allow(clippy::unwrap_used)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use tadoru_core::{Revision, UnixSeconds};

use tadoru_core::{CommandId, CommandState};

use super::super::{ControlStore, JournalPlace};
use super::batch::{WALL, frame, kept_from, later, stamp};
use super::tests::{command, fresh, snapshot};
use crate::error::StoreError;
use crate::state_file::STATE_FILE as FILE;

fn id(text: &str) -> CommandId {
    CommandId::new(text).unwrap()
}

/// Each write of a terminal state clears the stamp, so the next batch stamps the row at its own F:
/// terminal to terminal, terminal to `received` to terminal, the finish in the journals, and the
/// failures of ACME that release or not. Break: a writer that keeps the stamp.
#[test]
fn a_terminal_state_written_again_is_stamped_again() {
    let (_dir, store) = fresh();
    let start = Instant::now();
    for (journal, name) in (1u8..).zip(["update:a", "update:b", "update:c"]) {
        command(
            &store,
            name,
            ("dynamic-update", None, "activated", Some(1)),
            journal,
        );
        stamp(&store, name, Some(5));
    }
    store
        .set_state(
            &id("update:a"),
            CommandState::Failed,
            Some("again"),
            UnixSeconds::new(10),
        )
        .unwrap();
    store
        .set_state(
            &id("update:b"),
            CommandState::Received,
            None,
            UnixSeconds::new(10),
        )
        .unwrap();
    assert_eq!(kept_from(&store, "update:b"), None);
    let counts = store
        .ledger_batch(frame(start), &|| later(start, 30))
        .unwrap();
    assert_eq!(
        counts.stamped, 1,
        "update:a, and not update:b, which is not terminal"
    );
    assert_eq!(kept_from(&store, "update:a"), Some(WALL + 30));
    store
        .set_state(
            &id("update:b"),
            CommandState::Activated,
            None,
            UnixSeconds::new(20),
        )
        .unwrap();
    let place = JournalPlace {
        journal: [3; 16],
        sequence: 9,
    };
    store
        .lock_for_tests()
        .execute(
            "UPDATE commands SET state = 'received', finished_at = NULL, kept_from = NULL
             WHERE id = 'update:c'",
            [],
        )
        .unwrap();
    store
        .finish_in_journals(
            &id("update:c"),
            CommandState::Activated,
            None,
            UnixSeconds::new(20),
            &[place],
        )
        .unwrap();
    assert_eq!(kept_from(&store, "update:c"), None);
    store
        .ledger_batch(frame(start), &|| later(start, 90))
        .unwrap();
    for name in ["update:b", "update:c"] {
        assert_eq!(kept_from(&store, name), Some(WALL + 90), "{name}");
    }
    assert_eq!(
        kept_from(&store, "update:a"),
        Some(WALL + 30),
        "a stamp stays"
    );

    for (journal, name) in (10u8..).zip(["acme:add", "acme:removal", "acme:unwritten"]) {
        command(&store, name, ("acme", None, "activated", Some(1)), journal);
        stamp(&store, name, Some(5));
    }
    store
        .lock_for_tests()
        .execute_batch(
            "INSERT INTO acme_records (command, action, digest, removes, held)
             VALUES ('acme:add', 'add', zeroblob(32), NULL, 1),
                    ('acme:removal', 'remove', zeroblob(32), 'acme:add', 0),
                    ('acme:unwritten', 'add', zeroblob(32), NULL, 1);",
        )
        .unwrap();
    store
        .fail_releasing(&id("acme:removal"), "not held", UnixSeconds::new(30))
        .unwrap();
    store
        .fail_unwritten(&id("acme:unwritten"), "refused", UnixSeconds::new(30))
        .unwrap();
    assert_eq!(kept_from(&store, "acme:removal"), None);
    assert_eq!(kept_from(&store, "acme:unwritten"), None);
    assert_eq!(
        kept_from(&store, "acme:add"),
        Some(5),
        "a release writes acme_records alone, and the add keeps its stamp"
    );
}

/// Where to abort a batch, and the trigger that does it.
const ABORTS: [(&str, &str); 3] = [
    (
        "the cap",
        "CREATE TRIGGER abort_here BEFORE UPDATE OF kept_from ON commands
         WHEN OLD.kept_from IS NOT NULL
         BEGIN SELECT RAISE(ABORT, 'aborted for the test'); END;",
    ),
    (
        "the stamp",
        "CREATE TRIGGER abort_here BEFORE UPDATE OF kept_from ON commands
         WHEN OLD.kept_from IS NULL
         BEGIN SELECT RAISE(ABORT, 'aborted for the test'); END;",
    ),
    (
        "the delete",
        "CREATE TRIGGER abort_here BEFORE DELETE ON commands
         BEGIN SELECT RAISE(ABORT, 'aborted for the test'); END;",
    ),
];

/// A ledger where one batch past the hold caps, stamps and deletes: a stamp in the future, a row
/// with no stamp, and an old stamp.
fn every_step(store: &ControlStore) {
    command(
        store,
        "update:future",
        ("dynamic-update", None, "activated", Some(1)),
        1,
    );
    stamp(store, "update:future", Some(i64::MAX));
    command(
        store,
        "update:none",
        ("dynamic-update", None, "activated", Some(1)),
        2,
    );
    command(
        store,
        "update:old",
        ("dynamic-update", None, "activated", Some(1)),
        3,
    );
    stamp(store, "update:old", Some(0));
}

/// An abort at the cap, at the stamp or at the delete, and a failure at the commit itself by a
/// deferred key, each fail the whole batch: every table, and so every stamp, is as it was. The
/// batch that follows, with the fault gone, does all three. Break: a commit between the steps,
/// which keeps the steps before the fault.
#[test]
fn a_failure_at_any_step_or_at_the_commit_writes_nothing() {
    let start = Instant::now();
    let at = later(start, 608_400 + 86_400);
    let faults = ABORTS.into_iter().chain([(
        "the commit",
        "CREATE TABLE deleted (command TEXT REFERENCES commands (id)
                               DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER abort_here AFTER DELETE ON commands
         BEGIN INSERT INTO deleted VALUES (OLD.id); END;",
    )]);
    for (step, fault) in faults {
        let (_dir, store) = fresh();
        every_step(&store);
        store.lock_for_tests().execute_batch(fault).unwrap();
        let before = snapshot(&store.lock_for_tests());
        let failed = store.ledger_batch(frame(start), &|| at);
        assert!(
            matches!(&failed, Err(StoreError::Failed { .. })),
            "{step}: {failed:?}"
        );
        assert_eq!(snapshot(&store.lock_for_tests()), before, "{step}");
        assert!(store.lock_for_tests().is_autocommit(), "{step}");
        store
            .lock_for_tests()
            .execute_batch("DROP TRIGGER abort_here; DROP TABLE IF EXISTS deleted;")
            .unwrap();
        let counts = store.ledger_batch(frame(start), &|| at).unwrap();
        assert_eq!(
            (counts.capped, counts.stamped, counts.deleted),
            (1, 1, 1),
            "{step}"
        );
    }
}

/// Another connection holds the writer lock and commits a terminal row while a batch waits for it:
/// the batch reads its instant after the lock, so the row's stamp is the frame time of a moment
/// after its commit. The clock says when it is read, and the test waits for that before it commits,
/// so a read before the lock is seen at once. Break: the instant read before BEGIN IMMEDIATE.
#[test]
fn a_batch_reads_its_instant_after_the_writer_lock() {
    let (dir, store) = fresh();
    let start = Instant::now();
    command(
        &store,
        "update:waits",
        ("dynamic-update", None, "received", None),
        1,
    );
    let other = rusqlite::Connection::open(dir.path().join(FILE)).unwrap();
    other
        .execute_batch(
            "BEGIN IMMEDIATE;
             UPDATE commands SET state = 'activated', finished_at = 1 WHERE id = 'update:waits';",
        )
        .unwrap();
    let committed = AtomicBool::new(false);
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let (called, reads) = std::sync::mpsc::channel();
    let now = || {
        calls.fetch_add(1, Ordering::SeqCst);
        called.send(()).unwrap();
        match committed.load(Ordering::SeqCst) {
            true => later(start, 500),
            false => later(start, 100),
        }
    };
    let ready = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let batch = scope.spawn(|| {
            ready.wait();
            store.ledger_batch(frame(start), &now)
        });
        ready.wait();
        // The batch is at its call now. A clock read before the lock comes at once.
        let early = reads.recv_timeout(std::time::Duration::from_millis(300));
        assert!(early.is_err(), "the clock was read before the writer lock");
        committed.store(true, Ordering::SeqCst);
        other.execute_batch("COMMIT").unwrap();
        let counts = batch.join().unwrap().unwrap();
        assert_eq!(counts.stamped, 1);
    });
    assert_eq!(calls.load(Ordering::SeqCst), 1, "the clock is read once");
    assert_eq!(kept_from(&store, "update:waits"), Some(WALL + 500));
}

/// A write of the state of a command that keeps its stamp is refused, from this connection and from
/// another one, with its time or alone, and a new row with a stamp is refused. A write of the time
/// alone, or of another column, passes and keeps the stamp. A write through the store, which clears
/// the stamp, passes, and the next batch stamps the row again. Breaks: either trigger left out of
/// migration 14, and a trigger on any update.
#[test]
fn a_write_of_state_that_keeps_a_stamp_is_refused() {
    let (dir, store) = fresh();
    let start = Instant::now();
    command(
        &store,
        "update:a",
        ("dynamic-update", None, "activated", Some(1)),
        1,
    );
    stamp(&store, "update:a", Some(5));
    let trigger = |done: rusqlite::Result<usize>| match done {
        Err(rusqlite::Error::SqliteFailure(_, Some(message))) => message,
        other => panic!("no trigger refused it: {other:?}"),
    };
    let raw = "UPDATE commands SET state = 'failed', finished_at = 2 WHERE id = 'update:a'";
    let here = trigger(store.lock_for_tests().execute(raw, []));
    assert!(here.contains("clears its stamp"), "{here}");
    let other = rusqlite::Connection::open(dir.path().join(FILE)).unwrap();
    let there = trigger(other.execute(raw, []));
    assert!(there.contains("clears its stamp"), "{there}");
    let alone = "UPDATE commands SET state = 'failed' WHERE id = 'update:a'";
    let alone = trigger(store.lock_for_tests().execute(alone, []));
    assert!(alone.contains("clears its stamp"), "{alone}");
    for control in [
        "UPDATE commands SET finished_at = 3 WHERE id = 'update:a'",
        "UPDATE commands SET summary = 'renamed' WHERE id = 'update:a'",
    ] {
        assert_eq!(store.lock_for_tests().execute(control, []).unwrap(), 1);
    }
    let inserted = trigger(store.lock_for_tests().execute(
        "INSERT INTO commands (id, origin, summary, state, received_at, finished_at, kept_from)
         VALUES ('update:b', 'dynamic-update', 'an update', 'activated', 1, 1, 5)",
        [],
    ));
    assert!(inserted.contains("no stamp"), "{inserted}");
    assert_eq!(kept_from(&store, "update:a"), Some(5), "nothing moved");
    store
        .set_state(
            &id("update:a"),
            CommandState::Failed,
            Some("again"),
            UnixSeconds::new(2),
        )
        .unwrap();
    assert_eq!(kept_from(&store, "update:a"), None);
    store
        .ledger_batch(frame(start), &|| later(start, 40))
        .unwrap();
    assert_eq!(kept_from(&store, "update:a"), Some(WALL + 40));
}

/// The store takes the origin that fits each writer, so the prune can trust an origin of a row, a
/// rule older than the stamp: a command with no revision cannot take the origin of ACME without its
/// entry, an ACME record cannot take another origin, and a journal command cannot take the origin
/// of an update or of ACME. Each refusal writes no command, no zone, no ACME row and no journal.
/// Breaks: each check left out.
#[test]
fn each_writer_takes_the_origin_that_fits_it() {
    let (_dir, store) = fresh();
    let acme = tadoru_core::ChangeOrigin::Acme {
        zone: "example-test".into(),
    };
    let update = tadoru_core::ChangeOrigin::DynamicUpdate {
        zone: "example-test".into(),
    };
    let refused = |done: Result<(), StoreError>, what: &str| {
        assert!(
            matches!(done, Err(StoreError::Refused { .. })),
            "{what}: {done:?}"
        );
    };
    refused(
        store
            .record_without_revision(
                &id("acme:a"),
                &acme,
                crate::control::tests::tester(),
                "a record",
                &["example-test"],
                UnixSeconds::new(1),
            )
            .map(|_| ()),
        "an ACME origin with no entry",
    );
    let entry = super::super::AcmeEntry {
        action: super::super::AcmeAction::Add,
        digest: [7; 32],
    };
    let txt = super::super::AcmeTxt {
        zone: "example-test".into(),
        owner: "_acme-challenge.example.test.".into(),
        value: String::from("value"),
    };
    refused(
        store
            .record_acme(
                &id("update:a"),
                &update,
                crate::control::tests::tester(),
                "an update",
                &entry,
                &txt,
                UnixSeconds::new(1),
            )
            .map(|_| ()),
        "an ACME entry of another origin",
    );
    for origin in [&acme, &update] {
        let command = super::super::JournalCommand {
            id: &id("cut:a"),
            origin,
            by: crate::control::tests::tester(),
            summary: "zone journal cut",
            now: UnixSeconds::new(1),
        };
        refused(
            store.record_journal_command(
                &command,
                [4; 16],
                "example-test",
                0,
                [0; 32],
                Revision::new(1),
                super::super::Replacement::Remake { from: None },
                crate::FreezeRead::Unread,
            ),
            "a journal command of the prune's origins",
        );
    }
    let connection = store.lock_for_tests();
    for table in ["commands", "command_zones", "acme_records", "journals"] {
        let rows: i64 = connection
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(rows, 0, "{table}");
    }
}
