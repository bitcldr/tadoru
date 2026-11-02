use rusqlite::params;

use super::super::{ControlStore, Durability, FILE, MIGRATIONS, open};
use crate::error::StoreError;
use crate::witness::{
    IntendedQuarantine, IntendedRow, IntentVersion, QuarantineContent, WitnessCommandKind,
    WitnessContent, WitnessIntent, WitnessState,
};

/// The intent of a raise of `home.arpa` to F and W at 40, in the form `version`.
fn intent(version: IntentVersion) -> WitnessIntent {
    let (stated, quarantine) = match version {
        IntentVersion::One => (None, None),
        IntentVersion::Two => (
            Some(604_800),
            Some(IntendedQuarantine {
                old: None,
                new: QuarantineContent {
                    until: 1_800_000_000,
                    max_expire: Some(604_800),
                },
            }),
        ),
    };
    WitnessIntent {
        kind: WitnessCommandKind::Raise,
        rows: vec![IntendedRow {
            apex: b"\x04home\x04arpa\x00".to_vec(),
            old: None,
            new: Some(WitnessContent {
                first: 40,
                serial: 40,
                digest: None,
                digest_version: 1,
                state: WitnessState::Served,
            }),
            stated,
            quarantine,
        }],
        version,
    }
}

/// The names of the indexes on `witness_commands`.
fn indexes(connection: &rusqlite::Connection) -> Vec<String> {
    let mut statement = connection
        .prepare(
            "SELECT name FROM sqlite_schema
             WHERE type = 'index' AND tbl_name = 'witness_commands' AND sql IS NOT NULL
             ORDER BY name",
        )
        .unwrap();
    statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// A ledger of migration 19 that holds an audit row of version 1 keeps it whole through migration
/// 20: the row, the rows of its intent and its fingerprint read back, the index of the rows at
/// `received` stands again, and the key of `witness_command_rows` still deletes with its command.
/// The control: a fresh ledger at 20 has the same index and takes a row of version 2. Break: drop
/// the old table with foreign keys on, which deletes the rows of the intent, or leave out the
/// index.
#[test]
fn migration_20_keeps_every_audit_row_and_the_index() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let one = intent(IntentVersion::One);
    {
        let connection = open(&path, Durability::Flush, &MIGRATIONS[..19]).unwrap();
        connection
            .execute(
                "INSERT INTO witness_commands (command, kind, actor, lineage, history_lost,
                     intent_version, fingerprint, summary, state, received_at, settled_at)
                 VALUES (?1, 'raise', 'uid:1000', ?2, NULL, 1, ?3, 'raise', 'received', 10,
                     NULL)",
                params![
                    [1u8; 16].as_slice(),
                    [7u8; 16].as_slice(),
                    one.fingerprint().as_slice()
                ],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO witness_command_rows (command, position, apex, new_first,
                     new_serial, new_digest, new_version, new_state)
                 VALUES (?1, 0, ?2, 40, 40, NULL, 1, 'served')",
                params![[1u8; 16].as_slice(), one.rows[0].apex],
            )
            .unwrap();
    }
    let store = ControlStore::open(dir.path()).unwrap();
    let read = store.witness_command([1; 16]).unwrap().unwrap();
    assert_eq!(read.intent, one);
    assert_eq!(store.received_witness_commands().unwrap().len(), 1);
    {
        let connection = store.lock_for_tests();
        assert_eq!(indexes(&connection), ["witness_commands_received"]);
        connection.execute("PRAGMA foreign_keys = ON", []).unwrap();
        connection
            .execute("DELETE FROM witness_commands", [])
            .unwrap();
        let left: i64 = connection
            .query_row("SELECT COUNT(*) FROM witness_command_rows", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(left, 0);
    }

    let fresh = tempfile::tempdir().unwrap();
    let store = ControlStore::open(fresh.path()).unwrap();
    assert_eq!(
        indexes(&store.lock_for_tests()),
        ["witness_commands_received"]
    );
    let file = crate::WitnessFile {
        made_at: 1,
        lineage: [7; 16],
        history_lost: None,
    };
    let two = intent(IntentVersion::Two);
    store
        .record_witness_command([2; 16], &two, "uid:1000", &file, 10)
        .unwrap();
    assert_eq!(store.witness_command([2; 16]).unwrap().unwrap().intent, two);
}

/// A row of version 1 with a value in a column of version 2 does not read, nor does a quarantine
/// row before with none after. The control: the same rows with those columns empty read.
#[test]
fn a_row_out_of_its_form_does_not_read() {
    let file = crate::WitnessFile {
        made_at: 1,
        lineage: [7; 16],
        history_lost: None,
    };
    for (version, column) in [
        (IntentVersion::One, "stated_expire = 5"),
        (IntentVersion::One, "q_new_until = 5"),
        (
            IntentVersion::Two,
            "q_new_until = NULL, q_new_expire = NULL",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let mut written = intent(version);
        if version == IntentVersion::Two {
            // A quarantine row before, so that the case leaves a side before with none after.
            written.rows[0].quarantine = Some(IntendedQuarantine {
                old: Some(QuarantineContent {
                    until: 5,
                    max_expire: None,
                }),
                ..written.rows[0].quarantine.unwrap()
            });
        }
        store
            .record_witness_command([1; 16], &written, "uid:1000", &file, 10)
            .unwrap();
        assert_eq!(
            store.witness_command([1; 16]).unwrap().unwrap().intent,
            written
        );
        store
            .lock_for_tests()
            .execute(&format!("UPDATE witness_command_rows SET {column}"), [])
            .unwrap();
        assert!(
            matches!(
                store.witness_command([1; 16]),
                Err(StoreError::Unreadable { .. })
            ),
            "{column}"
        );
    }
}

/// After migration 20, a build that knows migration 19 alone refuses the ledger as a newer schema,
/// as after any migration (W13P-002). The control: this build opens it.
#[test]
fn a_build_of_migration_19_refuses_a_ledger_of_this_build() {
    let dir = tempfile::tempdir().unwrap();
    drop(ControlStore::open(dir.path()).unwrap());
    let refused = open(&dir.path().join(FILE), Durability::Flush, &MIGRATIONS[..19]);
    assert!(
        matches!(
            refused,
            Err(StoreError::SchemaFromTheFuture {
                found: 20,
                known: 19,
                ..
            })
        ),
        "{refused:?}"
    );
    ControlStore::open(dir.path()).unwrap();
}
