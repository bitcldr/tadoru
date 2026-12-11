use dns_proto::Serial;
use rusqlite::params;
use tadoru_core::UnixSeconds;

use super::super::{Durability, MIGRATIONS, open};
use crate::error::StoreError;
use crate::state_file::STATE_FILE as FILE;
use crate::witness::{
    IntendedQuarantine, IntendedRow, IntentVersion, OldSerials, QuarantineContent,
    WitnessCommandKind, WitnessContent, WitnessIntent, WitnessState,
};

/// The intent of a raise of `home.arpa` to F and W at 40, in the form `version`. Version 3 states
/// the arc from 10 to 39.
fn intent(version: IntentVersion) -> WitnessIntent {
    let quarantine = |old| {
        Some(IntendedQuarantine {
            old: None,
            new: QuarantineContent {
                until: UnixSeconds::new(1_800_000_000),
                max_expire: Some(604_800),
                old,
            },
        })
    };
    let (stated, quarantine, stated_old) = match version {
        IntentVersion::One => (None, None, None),
        IntentVersion::Two => (Some(604_800), quarantine(None), None),
        IntentVersion::Three => {
            let arc = OldSerials::new(Serial::new(10), Serial::new(39));
            (Some(604_800), quarantine(Some(arc)), Some(arc))
        }
    };
    WitnessIntent {
        kind: WitnessCommandKind::Raise,
        rows: vec![IntendedRow {
            apex: b"\x04home\x04arpa\x00".to_vec(),
            old: None,
            new: Some(WitnessContent {
                first: Serial::new(40),
                serial: Serial::new(40),
                digest: None,
                digest_version: 1,
                state: WitnessState::Served,
            }),
            stated,
            quarantine,
            stated_old,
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
    let store = crate::state_file::testing::control(dir.path()).unwrap();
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
    let store = crate::state_file::testing::control(fresh.path()).unwrap();
    assert_eq!(
        indexes(&store.lock_for_tests()),
        ["witness_commands_received"]
    );
    let file = crate::WitnessFile {
        made_at: UnixSeconds::new(1),
        lineage: [7; 16],
        history_lost: None,
    };
    let two = intent(IntentVersion::Two);
    store
        .record_witness_command([2; 16], &two, "uid:1000", &file, UnixSeconds::new(10))
        .unwrap();
    assert_eq!(store.witness_command([2; 16]).unwrap().unwrap().intent, two);
}

/// A row of version 1 with a value in a column of version 2 does not read, nor does a quarantine
/// row before with none after. Neither does a row of version 2 with an arc, nor one of version 3
/// whose quarantine row lacks its arc, whose arc has one end, or with an arc of a quarantine row
/// before that it has not. The control: the same rows with those columns as written read.
#[test]
fn a_row_out_of_its_form_does_not_read() {
    let file = crate::WitnessFile {
        made_at: UnixSeconds::new(1),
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
        (IntentVersion::Two, "q_new_first = 1, q_new_last = 1"),
        (
            IntentVersion::Two,
            "stated_old_first = 1, stated_old_last = 1",
        ),
        (
            IntentVersion::Three,
            "q_new_first = NULL, q_new_last = NULL",
        ),
        (IntentVersion::Three, "q_new_last = NULL"),
        (IntentVersion::Three, "stated_old_first = NULL"),
        (IntentVersion::Three, "q_old_first = 1, q_old_last = 1"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        let mut written = intent(version);
        if version == IntentVersion::Two && column.starts_with("q_new_until") {
            // A quarantine row before, so that the case leaves a side before with none after.
            written.rows[0].quarantine = Some(IntendedQuarantine {
                old: Some(QuarantineContent {
                    until: UnixSeconds::new(5),
                    max_expire: None,
                    old: None,
                }),
                ..written.rows[0].quarantine.unwrap()
            });
        }
        store
            .record_witness_command([1; 16], &written, "uid:1000", &file, UnixSeconds::new(10))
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

/// A row of version 3 whose quarantine side holds no arc does not read, though its fingerprint is
/// that of the intent as it was written: the check of the form refuses it, not the fingerprint. The
/// control: the same intent with its arc reads. Break: let a side of version 3 read with no arc,
/// and the first case reads.
#[test]
fn a_row_of_version_3_with_no_arc_does_not_read() {
    let file = crate::WitnessFile {
        made_at: UnixSeconds::new(1),
        lineage: [7; 16],
        history_lost: None,
    };
    for arc in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        let mut written = intent(IntentVersion::Three);
        if !arc {
            let quarantine = written.rows[0].quarantine.unwrap();
            written.rows[0].quarantine = Some(IntendedQuarantine {
                new: QuarantineContent {
                    old: None,
                    ..quarantine.new
                },
                ..quarantine
            });
        }
        store
            .record_witness_command([1; 16], &written, "uid:1000", &file, UnixSeconds::new(10))
            .unwrap();
        let read = store.witness_command([1; 16]);
        match arc {
            true => assert_eq!(read.unwrap().unwrap().intent, written),
            false => assert!(
                matches!(read, Err(StoreError::Unreadable { .. })),
                "{read:?}"
            ),
        }
    }
}

/// After migration 20, a build that knows migration 19 alone refuses the ledger as a newer schema,
/// as after any migration, and so does one that knows migration 21 alone. The control: this build
/// opens it.
#[test]
fn a_build_of_migration_19_refuses_a_ledger_of_this_build() {
    let dir = tempfile::tempdir().unwrap();
    drop(crate::state_file::testing::control(dir.path()).unwrap());
    let refused = open(&dir.path().join(FILE), Durability::Flush, &MIGRATIONS[..19]);
    assert!(
        matches!(
            refused,
            Err(StoreError::PartFromTheFuture {
                found: 24,
                known: 19,
                ..
            })
        ),
        "{refused:?}"
    );
    let refused = open(&dir.path().join(FILE), Durability::Flush, &MIGRATIONS[..21]);
    assert!(
        matches!(
            refused,
            Err(StoreError::PartFromTheFuture {
                found: 24,
                known: 21,
                ..
            })
        ),
        "{refused:?}"
    );
    crate::state_file::testing::control(dir.path()).unwrap();
}

/// A ledger of migration 21 that holds an audit row of version 2 keeps it whole through migration
/// 22: the row and the rows of its intent read back with their fingerprint, the index of the rows
/// at `received` stands again, and the key of `witness_command_rows` still deletes with its
/// command. The control: a fresh ledger takes a row of version 3, whose arcs read back, and whose
/// summary names them. Break: leave the index out of the migration, the arcs out of the write of
/// the rows, or the arc out of the summary.
#[test]
fn migration_22_keeps_every_audit_row_and_takes_version_3() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let two = intent(IntentVersion::Two);
    let file = crate::WitnessFile {
        made_at: UnixSeconds::new(1),
        lineage: [7; 16],
        history_lost: None,
    };
    {
        let connection = open(&path, Durability::Flush, &MIGRATIONS[..21]).unwrap();
        connection
            .execute(
                "INSERT INTO witness_commands (command, kind, actor, lineage, history_lost,
                     intent_version, fingerprint, summary, state, received_at, settled_at)
                 VALUES (?1, 'raise', 'uid:1000', ?2, NULL, 2, ?3, 'raise', 'received', 10,
                     NULL)",
                params![
                    [1u8; 16].as_slice(),
                    [7u8; 16].as_slice(),
                    two.fingerprint().as_slice()
                ],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO witness_command_rows (command, position, apex, new_first,
                     new_serial, new_digest, new_version, new_state, stated_expire, q_new_until,
                     q_new_expire)
                 VALUES (?1, 0, ?2, 40, 40, NULL, 1, 'served', 604800, 1800000000, 604800)",
                params![[1u8; 16].as_slice(), two.rows[0].apex],
            )
            .unwrap();
    }
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    assert_eq!(store.witness_command([1; 16]).unwrap().unwrap().intent, two);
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
    let three = intent(IntentVersion::Three);
    store
        .record_witness_command([2; 16], &three, "uid:1000", &file, UnixSeconds::new(10))
        .unwrap();
    let read = store.witness_command([2; 16]).unwrap().unwrap();
    assert_eq!(read.intent, three);
    assert_eq!(
        read.intent.rows[0].stated_old,
        Some(OldSerials::new(Serial::new(10), Serial::new(39)))
    );
    assert!(
        read.summary.contains("stated old serials 10..39"),
        "{}",
        read.summary
    );
    assert!(read.summary.contains("and past 10..39"), "{}", read.summary);
}
