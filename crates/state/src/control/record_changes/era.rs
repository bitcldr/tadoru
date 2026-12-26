//! Tests of the era of record changes and of migration 11.

#![allow(clippy::unwrap_used)]

use dns_proto::Serial;
use tadoru_core::CommandId;
use tadoru_core::{Revision, UnixSeconds};

use super::super::{ControlStore, Durability, JournalPlace, MIGRATIONS, open};
use super::insert::{RecordRequest, RecordStart, RecordStarted};
use super::kinds::{
    AnswerBody, RECORD_CHANGE_WINDOW, RecordKey, RecordList, RecordOutcome, RecordOutcomes,
    RecordPlace, RecordResult, RecordsVersion,
};
use super::settle::{RecordSettlement, SettledRecordChange};
use crate::error::StoreError;
use crate::state_file::STATE_FILE as FILE;

/// Limits that no test of this module reaches.
const WIDE: super::insert::RecordLimits = super::insert::RecordLimits {
    caller_journal: std::num::NonZeroU64::MAX,
    caller_quiet: std::num::NonZeroU64::MAX,
    zone_journal: std::num::NonZeroU64::MAX,
    server_journal: std::num::NonZeroU64::MAX,
    audit_rows: std::num::NonZeroU64::MAX,
    audit_seconds: std::num::NonZeroU64::MAX,
    zone_pinned: std::num::NonZeroU64::MAX,
    server_pinned: std::num::NonZeroU64::MAX,
};

fn request(octet: u8, shared: bool) -> RecordRequest<'static> {
    RecordRequest {
        key: RecordKey::new([octet; 16]),
        caller: "alice",
        fingerprint: [0x11; 32],
        precondition: None,
        revision: Revision::new(4),
        zone: "a-test",
        user: "operator",
        by: crate::control::tests::tester(),
        summary: "zone records: 1 line",
        counts_shared_quotas: shared,
        kind: crate::RecordKind::Change,
    }
}

fn outcomes(acted: bool) -> RecordOutcomes {
    let line = RecordOutcome {
        list: RecordList::Add,
        acted,
    };
    RecordOutcomes::new(vec![line], Serial::new(1)).unwrap()
}

fn pending(octet: u8) -> RecordStart {
    RecordStart::Pending {
        place: RecordPlace::new(JournalPlace {
            journal: [octet; 16],
            sequence: 3,
        })
        .unwrap(),
        outcomes: outcomes(true),
    }
}

fn unchanged() -> RecordStart {
    RecordStart::Unchanged {
        outcomes: outcomes(false),
        version: RecordsVersion::new([5; 16]),
        body: AnswerBody::new(b"{}".to_vec()).unwrap(),
    }
}

fn start(store: &ControlStore, octet: u8, at: i64, start: RecordStart) -> CommandId {
    let started = store.start_record_change(
        &request(octet, true),
        &WIDE,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(at),
        |_| start,
    );
    let Ok(RecordStarted::New(command)) = started else {
        panic!("{started:?}")
    };
    command
}

fn fresh() -> (tempfile::TempDir, ControlStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    (dir, store)
}

/// Move the era of record changes up, as a restore does.
fn next_era(store: &ControlStore) {
    store
        .lock_for_tests()
        .execute("UPDATE record_change_era SET era = era + 1", [])
        .unwrap();
}

fn era_of(store: &ControlStore) -> i64 {
    store
        .lock_for_tests()
        .query_row("SELECT era FROM record_change_era", [], |row| row.get(0))
        .unwrap()
}

/// Every row of the tables of a change, each column quoted, in a fixed order.
fn rows(store: &ControlStore) -> Vec<String> {
    let connection = store.lock_for_tests();
    let mut found = Vec::new();
    for query in [
        "SELECT quote(id) || quote(state) || quote(problem) FROM commands ORDER BY id",
        "SELECT quote(command) || quote(zone) FROM command_zones ORDER BY command",
        "SELECT quote(key_id) || quote(result) || quote(settled_at) || quote(era) ||
                quote(counts_shared_quotas) FROM record_changes ORDER BY key_id",
        "SELECT quote(command) || quote(journal) || quote(sequence) FROM journal_places
         ORDER BY journal, sequence",
        "SELECT quote(journal) || quote(sequence) FROM journal_highest ORDER BY journal",
        "SELECT quote(era) FROM record_change_era",
    ] {
        let mut statement = connection.prepare(query).unwrap();
        found.extend(
            statement
                .query_map([], |row| row.get::<_, String>(0))
                .unwrap()
                .map(Result::unwrap),
        );
    }
    found
}

/// A row of an earlier era answers no more: a settled one is replaced by a start, and a pending
/// one refuses a start of its key with `RecoveryOwed` and stays, until the recovery settles it,
/// which reaches it, as the owed list does. Then a start replaces it too.
#[test]
fn a_row_of_an_earlier_era_answers_no_more() {
    let (_dir, store) = fresh();
    start(&store, 1, 100, unchanged());
    let waiting = start(&store, 2, 100, pending(2));
    next_era(&store);
    let key = |octet: u8| RecordKey::new([octet; 16]);
    assert_eq!(
        store
            .stored_record_change(&key(1), UnixSeconds::new(100))
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .stored_record_change(&key(2), UnixSeconds::new(100))
            .unwrap(),
        None
    );
    let replaced = store.start_record_change(
        &request(1, true),
        &WIDE,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(100),
        |_| unchanged(),
    );
    assert!(
        matches!(replaced, Ok(RecordStarted::New(_))),
        "{replaced:?}"
    );
    let before = rows(&store);
    let owed = store.start_record_change(
        &request(2, true),
        &WIDE,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(100),
        |_| -> RecordStart { panic!("the builder runs for a pending row of an earlier era") },
    );
    assert!(
        matches!(&owed, Err(StoreError::RecoveryOwed { key }) if key == &"02".repeat(16)),
        "{owed:?}"
    );
    assert_eq!(rows(&store), before, "the pending row stays");
    let listed: Vec<RecordKey> = store
        .owed_record_changes()
        .unwrap()
        .into_iter()
        .map(|row| row.unwrap().key())
        .collect();
    assert_eq!(listed, [key(2)]);
    let settled = store.settle_record_change(&key(2), &waiting, UnixSeconds::new(200), |_| {
        RecordSettlement::Unknown {
            problem: "the server stopped".into(),
            body: AnswerBody::new(b"{}".to_vec()).unwrap(),
        }
    });
    assert!(
        matches!(settled, Ok(SettledRecordChange::Now(_))),
        "{settled:?}"
    );
    let started = store.start_record_change(
        &request(2, true),
        &WIDE,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(200),
        |_| unchanged(),
    );
    assert!(matches!(started, Ok(RecordStarted::New(_))), "{started:?}");
}

/// Migration 11 keeps the rows of migration 10: each counts against the shared quotas and is of
/// era 1, the current era is 1, and the row answers as before.
#[test]
fn migration_11_keeps_the_rows_of_migration_10() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    {
        let connection = open(&path, Durability::Flush, &MIGRATIONS[..10]).unwrap();
        connection
            .execute_batch(&format!(
                "INSERT INTO commands (id, origin, actor, summary, state, received_at,
                                       finished_at)
                 VALUES ('records:{key}:{tail}', 'api', 'operator', 'old', 'activated', 1, 1);
                 INSERT INTO command_zones VALUES ('records:{key}:{tail}', 'a-test');
                 INSERT INTO record_changes (key_id, command, caller, fingerprint, revision,
                   result, settled_at, outcomes, serial, version, status, body)
                 VALUES (x'{key}', 'records:{key}:{tail}', 'alice', x'{fingerprint}', 4,
                         'unchanged', 1, x'00', 1, x'{version}', 200, x'7b7d');",
                key = "01".repeat(16),
                tail = "ab".repeat(16),
                fingerprint = "11".repeat(32),
                version = "05".repeat(16),
            ))
            .unwrap();
    }
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let found: (i64, i64, i64) = store
        .lock_for_tests()
        .query_row(
            "SELECT r.counts_shared_quotas, r.era, e.era FROM record_changes r, record_change_era e",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(found, (1, 1, 1));
    let row = store
        .stored_record_change(&RecordKey::new([1; 16]), UnixSeconds::new(1))
        .unwrap()
        .unwrap();
    assert!(matches!(row.result(), RecordResult::Settled { .. }));
}

/// The triggers of migration 11: a row keeps its era and what it counts against, through a
/// settlement too; a row goes in at the current era alone; and the current era moves up alone,
/// in its one row, whether a statement updates, deletes, inserts or replaces it.
#[test]
fn the_era_of_a_row_and_the_current_era_hold() {
    let (_dir, store) = fresh();
    let command = start(&store, 1, 100, pending(1));
    let refused = |sql: &str| {
        let found = store.lock_for_tests().execute_batch(sql);
        assert!(
            matches!(&found, Err(rusqlite::Error::SqliteFailure(_, Some(message)))
                if message.contains("era")),
            "{sql}: {found:?}"
        );
    };
    refused("UPDATE record_changes SET era = 2");
    refused("UPDATE record_changes SET counts_shared_quotas = 0");
    refused("UPDATE record_change_era SET era = 1");
    refused("UPDATE record_change_era SET era = 0");
    refused("UPDATE record_change_era SET id = 2, era = 2");
    refused("DELETE FROM record_change_era");
    refused("INSERT INTO record_change_era (id, era) VALUES (2, 2)");
    store
        .settle_record_change(
            &RecordKey::new([1; 16]),
            &command,
            UnixSeconds::new(200),
            |_| RecordSettlement::Unknown {
                problem: "a test".into(),
                body: AnswerBody::new(b"{}".to_vec()).unwrap(),
            },
        )
        .unwrap();
    next_era(&store);
    // A start copies the current era, and the flag of its request.
    let later = request(2, false);
    store
        .start_record_change(
            &later,
            &WIDE,
            &crate::JournalBases::new(Revision::new(4)),
            UnixSeconds::new(300),
            |_| unchanged(),
        )
        .unwrap();
    let eras: Vec<(i64, i64)> = {
        let connection = store.lock_for_tests();
        let mut statement = connection
            .prepare("SELECT era, counts_shared_quotas FROM record_changes ORDER BY key_id")
            .unwrap();
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(eras, [(1, 1), (2, 0)]);
    // A replace of the era fires no trigger of a delete, so the insert trigger holds it.
    for replace in [
        "INSERT OR REPLACE INTO record_change_era (id, era) VALUES (1, 1)",
        "REPLACE INTO record_change_era (id, era) VALUES (1, 1)",
        "INSERT INTO record_change_era (id, era) VALUES (1, 1)
         ON CONFLICT (id) DO UPDATE SET era = excluded.era",
    ] {
        refused(replace);
        assert_eq!(era_of(&store), 2, "{replace}");
        assert!(
            store
                .stored_record_change(&later.key, UnixSeconds::new(300))
                .unwrap()
                .is_some()
        );
        assert_eq!(
            store
                .stored_record_change(&RecordKey::new([1; 16]), UnixSeconds::new(300))
                .unwrap(),
            None
        );
    }
    let connection = store.lock_for_tests();
    connection
        .execute_batch("DROP TRIGGER record_change_starts_unsettled")
        .unwrap();
    let old = connection.execute(
        "INSERT INTO record_changes (key_id, command, caller, fingerprint, revision, result,
           settled_at, outcomes, serial, version, status, body, era)
         SELECT x'03030303030303030303030303030303', command, caller, fingerprint, revision,
                result, settled_at, outcomes, serial, version, status, body, 1
         FROM record_changes WHERE era = 2",
        [],
    );
    assert!(
        matches!(&old, Err(rusqlite::Error::SqliteFailure(_, Some(message)))
            if message.contains("current era")),
        "{old:?}"
    );
}

/// Write `sql` on the row of the key of `octet` past the `CHECK`s and the triggers that hold the
/// era and the settled row, as a damaged ledger would hold it.
fn damage(store: &ControlStore, octet: u8, sql: &str) {
    let connection = store.lock_for_tests();
    connection
        .execute_batch(
            "PRAGMA ignore_check_constraints = ON;
             DROP TRIGGER IF EXISTS record_change_keeps_its_era;
             DROP TRIGGER IF EXISTS record_change_settles_once;",
        )
        .unwrap();
    connection
        .execute(
            &format!("UPDATE record_changes SET {sql} WHERE key_id = ?1"),
            [[octet; 16].as_slice()],
        )
        .unwrap();
    connection
        .execute_batch("PRAGMA ignore_check_constraints = OFF;")
        .unwrap();
}

/// The read and the start hold the era and the flag of a row: an era of 0 or past the current
/// one, or a flag that is neither 0 nor 1, is unreadable to the read, to the start of its key,
/// which writes nothing, and to the owed list. A settled row past its window with such an era is
/// none to the read, and a start replaces it.
#[test]
fn a_row_with_an_era_or_a_flag_it_cannot_have_does_not_read() {
    let (_dir, store) = fresh();
    for (octet, sql) in [
        (1, "era = 0"),
        (2, "era = 2"),
        (3, "counts_shared_quotas = 2"),
        (4, "counts_shared_quotas = -1"),
    ] {
        start(&store, octet, 100, unchanged());
        damage(&store, octet, sql);
        let key = RecordKey::new([octet; 16]);
        let read = store.stored_record_change(&key, UnixSeconds::new(100));
        assert!(
            matches!(read, Err(StoreError::Unreadable { .. })),
            "{sql}: {read:?}"
        );
        let before = rows(&store);
        let again = store.start_record_change(
            &request(octet, true),
            &WIDE,
            &crate::JournalBases::new(Revision::new(4)),
            UnixSeconds::new(100),
            |_| unchanged(),
        );
        assert!(
            matches!(again, Err(StoreError::Unreadable { .. })),
            "{sql}: {again:?}"
        );
        assert_eq!(rows(&store), before, "{sql}");
    }
    // Past its window, the row is none and goes.
    for octet in [1, 2] {
        let key = RecordKey::new([octet; 16]);
        let past = 100 + RECORD_CHANGE_WINDOW;
        assert_eq!(
            store
                .stored_record_change(&key, UnixSeconds::new(past))
                .unwrap(),
            None
        );
        let replaced = store.start_record_change(
            &request(octet, true),
            &WIDE,
            &crate::JournalBases::new(Revision::new(4)),
            UnixSeconds::new(past),
            |_| unchanged(),
        );
        assert!(
            matches!(replaced, Ok(RecordStarted::New(_))),
            "{replaced:?}"
        );
    }
    // A pending row has no window, so a damaged era or flag is unreadable at every time, and the
    // owed list names it.
    start(&store, 5, 100, pending(5));
    damage(&store, 5, "era = 9");
    start(&store, 6, 100, pending(6));
    damage(&store, 6, "counts_shared_quotas = 7");
    let later = 100 + 10 * RECORD_CHANGE_WINDOW;
    for octet in [5, 6] {
        let key = RecordKey::new([octet; 16]);
        let read = store.stored_record_change(&key, UnixSeconds::new(later));
        assert!(
            matches!(read, Err(StoreError::Unreadable { .. })),
            "{octet}: {read:?}"
        );
        let again = store.start_record_change(
            &request(octet, true),
            &WIDE,
            &crate::JournalBases::new(Revision::new(4)),
            UnixSeconds::new(later),
            |_| unchanged(),
        );
        assert!(
            matches!(again, Err(StoreError::Unreadable { .. })),
            "{octet}: {again:?}"
        );
    }
    // The rows of keys 3 and 4 do not read either, though settled, so the list names them too.
    let owed: Vec<String> = store
        .owed_record_changes()
        .unwrap()
        .into_iter()
        .map(|row| match row {
            Err(StoreError::Unreadable { id, .. }) => id,
            other => panic!("{other:?}"),
        })
        .collect();
    let named: Vec<String> = [3u8, 4, 5, 6]
        .iter()
        .map(|octet| format!("{octet:02x}").repeat(16))
        .collect();
    assert_eq!(owed, named);
}

/// Take `STRICT`, and the integer type and `NOT NULL` of `era` and `counts_shared_quotas`, off
/// `record_changes`, through the schema, so a test writes a value of another class there, or a
/// NULL, as a damaged file can hold one. A column of type `BLOB` keeps each value in the class it
/// is written in.
pub(super) fn loosen(store: &ControlStore) {
    loosen_at(&store.lock_for_tests());
}

/// [`loosen`], on a connection to a ledger at any version from migration 11 on.
pub(super) fn loosen_at(connection: &rusqlite::Connection) {
    let version: i64 = connection
        .query_row("PRAGMA schema_version", [], |row| row.get(0))
        .unwrap();
    connection
        .execute_batch(&format!(
            "PRAGMA writable_schema = ON;
             UPDATE sqlite_master
                SET sql = replace(replace(replace(sql, ') STRICT', ')'),
                                  'era INTEGER NOT NULL', 'era BLOB'),
                                  'counts_shared_quotas INTEGER NOT NULL',
                                  'counts_shared_quotas BLOB')
              WHERE type = 'table' AND name = 'record_changes';
             PRAGMA writable_schema = OFF;
             PRAGMA schema_version = {};",
            version + 1
        ))
        .unwrap();
    let sql: String = connection
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name = 'record_changes'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!sql.contains("STRICT") && sql.contains("era BLOB"), "{sql}");
}

/// An era or a flag of another class than an integer: a text or a real era in the window is
/// unreadable to the read and to the start, which writes nothing, and past the window it is none
/// and a start replaces it. A real era of 1.0 or a real flag of 1.0, which pass every bound by
/// value, are unreadable by their class, to the read and to the owed list.
#[test]
fn an_era_or_a_flag_of_another_class_does_not_read() {
    let (_dir, store) = fresh();
    loosen(&store);
    for (octet, sql) in [
        (1, "era = 'x'"),
        (2, "era = 1.5"),
        (3, "era = 1.0"),
        (4, "counts_shared_quotas = 1.0"),
        (5, "counts_shared_quotas = 'x'"),
        (6, "counts_shared_quotas = x'01'"),
        (9, "counts_shared_quotas = 0.0"),
        (10, "counts_shared_quotas = NULL"),
        (11, "era = NULL"),
    ] {
        start(&store, octet, 100, unchanged());
        damage(&store, octet, sql);
        let class: String = store
            .lock_for_tests()
            .query_row(
                "SELECT typeof(era) || typeof(counts_shared_quotas) FROM record_changes
                 WHERE key_id = ?1",
                [[octet; 16].as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert_ne!(class, "integerinteger", "{sql}");
        let key = RecordKey::new([octet; 16]);
        let read = store.stored_record_change(&key, UnixSeconds::new(100));
        assert!(
            matches!(read, Err(StoreError::Unreadable { .. })),
            "{sql}: {read:?}"
        );
        let before = rows(&store);
        let again = store.start_record_change(
            &request(octet, true),
            &WIDE,
            &crate::JournalBases::new(Revision::new(4)),
            UnixSeconds::new(100),
            |_| unchanged(),
        );
        assert!(
            matches!(again, Err(StoreError::Unreadable { .. })),
            "{sql}: {again:?}"
        );
        assert_eq!(rows(&store), before, "{sql}");
    }
    let past = 100 + RECORD_CHANGE_WINDOW;
    for octet in [1, 2, 3, 11] {
        let key = RecordKey::new([octet; 16]);
        assert_eq!(
            store
                .stored_record_change(&key, UnixSeconds::new(past))
                .unwrap(),
            None
        );
        let replaced = store.start_record_change(
            &request(octet, true),
            &WIDE,
            &crate::JournalBases::new(Revision::new(4)),
            UnixSeconds::new(past),
            |_| unchanged(),
        );
        assert!(
            matches!(replaced, Ok(RecordStarted::New(_))),
            "{replaced:?}"
        );
    }
    // A pending row reaches the raw read through the owed list, which holds the class too.
    start(&store, 7, 100, pending(7));
    damage(&store, 7, "era = 1.0");
    start(&store, 8, 100, pending(8));
    damage(&store, 8, "counts_shared_quotas = 1.0");
    let owed: Vec<String> = store
        .owed_record_changes()
        .unwrap()
        .into_iter()
        .filter_map(|row| match row {
            Err(StoreError::Unreadable { id, .. }) => Some(id),
            Ok(_) => None,
            Err(other) => panic!("{other:?}"),
        })
        .collect();
    for octet in [7u8, 8] {
        assert!(
            owed.contains(&format!("{octet:02x}").repeat(16)),
            "{owed:?}"
        );
    }
}
