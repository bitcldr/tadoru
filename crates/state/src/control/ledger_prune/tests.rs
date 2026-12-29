#![allow(clippy::unwrap_used)]

use dns_proto::Serial;
use rusqlite::{OptionalExtension, params};
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use super::super::ControlStore;
use crate::error::StoreError;
use crate::state_file::STATE_FILE as FILE;

/// Two times of the rows of the tests, a time of finish and a later one, which the prune does not
/// read.
pub(super) const NOW: i64 = 1_800_000_000;
pub(super) const OLD: i64 = 1_799_395_199;

pub(super) fn fresh() -> (tempfile::TempDir, ControlStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    (dir, store)
}

/// Every row of every table but `schema_parts`, as text, each table sorted, so two reads of one
/// ledger are equal and a changed, a lost or an added row is not.
pub(super) fn snapshot(connection: &rusqlite::Connection) -> Vec<(String, Vec<String>)> {
    let mut tables = connection
        .prepare(
            "SELECT name FROM sqlite_schema WHERE type = 'table'
               AND name NOT LIKE 'sqlite_%' AND name <> 'schema_parts' ORDER BY name",
        )
        .unwrap();
    let names: Vec<String> = tables
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    names
        .into_iter()
        .map(|name| {
            let mut statement = connection
                .prepare(&format!("SELECT * FROM \"{name}\""))
                .unwrap();
            let columns = statement.column_count();
            let mut rows: Vec<String> = statement
                .query_map([], |row| {
                    let values: Vec<rusqlite::types::Value> = (0..columns)
                        .map(|at| row.get(at))
                        .collect::<Result<_, _>>()?;
                    Ok(format!("{values:?}"))
                })
                .unwrap()
                .map(Result::unwrap)
                .collect();
            rows.sort();
            (name, rows)
        })
        .collect()
}

/// A command with one zone and one place in a journal of its own, whose highest sequence is past
/// the place.
pub(super) fn command(
    store: &ControlStore,
    id: &str,
    (origin, revision, state, finished): (&str, Option<i64>, &str, Option<i64>),
    journal: u8,
) {
    // The actor that the server writes with the origin: the user of the API, or the zone.
    let actor = match origin {
        "filesystem" => None,
        "api" => Some("operator"),
        _ => Some("example-test"),
    };
    let connection = store.lock_for_tests();
    connection
        .execute(
            "INSERT INTO commands
               (id, revision, origin, actor, summary, state, received_at, finished_at)
             VALUES (?1, ?2, ?3, ?4, 'a change', ?5, ?6, ?7)",
            params![
                id,
                revision,
                origin,
                actor,
                state,
                finished.unwrap_or(OLD),
                finished
            ],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO command_zones VALUES (?1, 'example-test')",
            [id],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO journal_places VALUES (?1, ?2, ?3)",
            params![id, [journal; 16].as_slice(), i64::from(journal)],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO journal_highest VALUES (?1, ?2)",
            params![[journal; 16].as_slice(), i64::from(journal) + 10],
        )
        .unwrap();
}

/// Without either of its indexes, the ledger batch fails and writes nothing: `INDEXED BY` refuses a
/// plan with no index rather than scan the ledger. Break: a query with no `INDEXED BY`.
#[test]
fn without_its_indexes_the_batch_fails_and_writes_nothing() {
    for index in ["commands_ledger_kept", "commands_ledger_unstamped"] {
        let (_dir, store) = fresh();
        command(
            &store,
            "update:a",
            ("dynamic-update", None, "activated", Some(OLD)),
            1,
        );
        store
            .lock_for_tests()
            .execute_batch(&format!("DROP INDEX {index}"))
            .unwrap();
        let before = snapshot(&store.lock_for_tests());
        let start = std::time::Instant::now();
        let frame = super::LedgerFrame {
            wall: UnixSeconds::new(NOW),
            at: start,
        };
        let batch = store.ledger_batch(frame, &|| start);
        assert!(
            matches!(&batch, Err(StoreError::Failed { problem, .. }) if problem.contains(index)),
            "{index}: {batch:?}"
        );
        assert_eq!(snapshot(&store.lock_for_tests()), before, "{index}");
    }
}

/// Fill a ledger of the current schema with a row in every table, as a ledger that the server
/// used holds them.
pub(super) fn filled(store: &ControlStore) {
    command(
        store,
        "update:a",
        ("dynamic-update", None, "activated", Some(OLD)),
        1,
    );
    command(
        store,
        "update:b",
        ("dynamic-update", None, "received", None),
        2,
    );
    command(
        store,
        "fs:1",
        ("filesystem", Some(1), "activated", Some(OLD)),
        3,
    );
    command(store, "acme:a", ("acme", None, "activated", Some(OLD)), 4);
    command(store, "acme:r", ("acme", None, "failed", Some(OLD)), 5);
    let audit = format!("records:{}:{}", "01".repeat(16), "02".repeat(16));
    command(store, &audit, ("api", None, "failed", Some(OLD)), 6);
    let connection = store.lock_for_tests();
    connection
        .execute_batch(
            "INSERT INTO acme_records (command, action, digest, removes, held, zone, owner, value)
               VALUES ('acme:a', 'add', zeroblob(32), NULL, 1, 'example-test', 'a', 'v'),
                      ('acme:r', 'remove', zeroblob(32), 'acme:a', 0, 'example-test', 'a', 'v');
             INSERT INTO journal_first_revision VALUES (x'01010101010101010101010101010101', 1);
             INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
               VALUES (x'01010101010101010101010101010101', 'example-test', 0, zeroblob(32), 0, 1),
                      (x'02020202020202020202020202020202', 'example-test', 4, zeroblob(32), 0, 1);
             INSERT INTO journal_links VALUES
               (x'02020202020202020202020202020202', 0, x'01010101010101010101010101010101', 4);",
        )
        .unwrap();
}

/// The record changes of a ledger that the server used, in an era that a restore moved: one
/// settled, as a zone not held settles at once, and one pending at its place in a journal.
fn with_record_changes(store: &ControlStore) {
    use crate::{JournalPlace, RecordKey, RecordLimits, RecordRequest, RecordStart};
    let most = std::num::NonZeroU64::MAX;
    let limits = RecordLimits {
        caller_journal: most,
        caller_quiet: most,
        zone_journal: most,
        server_journal: most,
        audit_rows: most,
        audit_seconds: most,
        zone_pinned: most,
        server_pinned: most,
    };
    assert_eq!(store.advance_record_change_era().unwrap(), 2);
    for (octet, pending) in [(3_u8, false), (4, true)] {
        let request = RecordRequest {
            key: RecordKey::new([octet; 16]),
            caller: "alice",
            fingerprint: [0x11; 32],
            precondition: None,
            revision: Revision::new(1),
            zone: "example-test",
            user: "operator",
            by: crate::control::tests::tester(),
            summary: "zone records",
            counts_shared_quotas: true,
            kind: crate::RecordKind::Change,
        };
        let body = crate::AnswerBody::new(b"{}".to_vec()).unwrap();
        let start = |_: &tadoru_core::CommandId| match pending {
            true => RecordStart::Pending {
                place: crate::RecordPlace::new(JournalPlace {
                    journal: [9; 16],
                    sequence: 7,
                })
                .unwrap(),
                outcomes: crate::RecordOutcomes::new(
                    vec![crate::RecordOutcome {
                        list: crate::RecordList::Add,
                        acted: true,
                    }],
                    Serial::new(1),
                )
                .unwrap(),
            },
            false => RecordStart::NotHeld {
                problem: String::from("the zone is not held"),
                body,
            },
        };
        let bases = crate::JournalBases::new(Revision::new(1));
        store
            .start_record_change(&request, &limits, &bases, UnixSeconds::new(NOW), start)
            .unwrap();
    }
}

/// Each object of `sqlite_schema` with its SQL, the runs of white space made one space.
fn schema(connection: &rusqlite::Connection) -> Vec<String> {
    let mut statement = connection
        .prepare("SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name")
        .unwrap();
    statement
        .query_map([], |row| {
            let sql: Option<String> = row.get(3)?;
            let sql = sql.map(|sql| sql.split_whitespace().collect::<Vec<_>>().join(" "));
            Ok(format!(
                "{} {} {} {sql:?}",
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?
            ))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// A ledger that the server used: a row in every table, a staged command, a settled and a
/// pending record change in era 2, and the count of their audit.
fn used(dir: &std::path::Path) -> ControlStore {
    let store = crate::state_file::testing::control(dir).unwrap();
    filled(&store);
    let id = tadoru_core::CommandId::new("fs:2").unwrap();
    let origin = tadoru_core::ChangeOrigin::Filesystem;
    store
        .record(
            &id,
            &origin,
            crate::control::tests::tester(),
            "a change",
            UnixSeconds::new(NOW),
        )
        .unwrap();
    store.stage(&id, b"a generation").unwrap();
    with_record_changes(&store);
    let counted: i64 = store
        .lock_for_tests()
        .query_row(
            "SELECT count(*) FROM record_changes WHERE era = 2",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(counted, 2);
    store
}

/// What undoes each migration of the prune, newest first, to take a ledger back to `version`.
fn back_to(connection: &rusqlite::Connection, version: usize) {
    if version < 34 {
        connection
            .execute_batch("UPDATE schema_parts SET version = 33 WHERE part = 'control';")
            .unwrap();
    }
    if version < 33 {
        // The overrides keep the later `CHECK`, which refuses no row of an older build.
        connection
            .execute_batch("UPDATE schema_parts SET version = 32 WHERE part = 'control';")
            .unwrap();
    }
    if version < 32 {
        connection
            .execute_batch("UPDATE schema_parts SET version = 31 WHERE part = 'control';")
            .unwrap();
    }
    if version < 31 {
        connection
            .execute_batch(
                "ALTER TABLE signing_overrides DROP COLUMN actor_name;
                 ALTER TABLE signing_overrides DROP COLUMN client;
                 ALTER TABLE signing_overrides DROP COLUMN credential;
                 ALTER TABLE signing_overrides DROP COLUMN how;
                 ALTER TABLE signing_overrides DROP COLUMN actor_id;
                 UPDATE schema_parts SET version = 30 WHERE part = 'control';",
            )
            .unwrap();
    }
    if version < 30 {
        connection
            .execute_batch(
                "DROP TABLE audit_clock;
                 DROP INDEX acts_by_action;
                 DROP INDEX commands_words;
                 DROP INDEX commands_words_by_row;
                 DROP INDEX commands_words_by_revision;
                 DROP INDEX commands_refused_changes;
                 CREATE INDEX commands_refused_changes ON commands (state, received_at, revision)
              WHERE revision IS NOT NULL;
                 ALTER TABLE commands DROP COLUMN cleared_at;
                 UPDATE schema_parts SET version = 29 WHERE part = 'control';",
            )
            .unwrap();
    }
    if version < 29 {
        connection
            .execute_batch(
                "DROP TRIGGER command_values_of_a_failure;
                 DROP TABLE command_values;
                 UPDATE schema_parts SET version = 28 WHERE part = 'control';",
            )
            .unwrap();
    }
    if version < 28 {
        connection
            .execute_batch(
                "DROP TABLE acts;
                 UPDATE schema_parts SET version = 27 WHERE part = 'control';",
            )
            .unwrap();
    }
    if version < 27 {
        connection
            .execute_batch(
                "ALTER TABLE commands DROP COLUMN client;
                 ALTER TABLE commands DROP COLUMN credential;
                 ALTER TABLE commands DROP COLUMN how;
                 ALTER TABLE commands DROP COLUMN actor_id;
                 ALTER TABLE commands DROP COLUMN actor_name;
                 UPDATE schema_parts SET version = 26 WHERE part = 'control';",
            )
            .unwrap();
    }
    if version < 26 {
        // The overrides keep the later `CHECK`, which refuses no row of an older build, and their
        // indexes, which go with the table.
        connection
            .execute_batch(
                "DROP INDEX commands_signing_acts_by_apex;
                 DROP INDEX commands_signing_acts;
                 ALTER TABLE commands DROP COLUMN signing_apex;
                 ALTER TABLE commands DROP COLUMN signing_act;
                 DROP TABLE signing_cleared;
                 UPDATE schema_parts SET version = 25 WHERE part = 'control';",
            )
            .unwrap();
    }
    if version < 25 {
        connection
            .execute_batch(
                "DROP TABLE signing_overrides;
                 UPDATE schema_parts SET version = 24 WHERE part = 'control';",
            )
            .unwrap();
    }
    if version < 24 {
        connection
            .execute_batch(&format!(
                "DROP INDEX commands_ledger_kept;
                 DROP INDEX commands_ledger_unstamped;
                 {}
                 UPDATE schema_parts SET version = 23 WHERE part = 'control';",
                &super::MIGRATION_18[super::MIGRATION_18.find("CREATE INDEX").unwrap()..]
            ))
            .unwrap();
    }
    if version < 23 {
        // The table of record changes as migrations 9 and 11 wrote it, the five columns of
        // migration 23 gone, with the triggers and the indexes of migrations 10 and 11 on it.
        let record_changes = super::super::record_changes::MIGRATION_9;
        let migration_10 = super::super::record_changes::MIGRATION_10;
        let migration_11 = super::super::record_changes::MIGRATION_11;
        let at = |text: &str| migration_11.find(text).unwrap();
        let columns = &migration_11[..at("CREATE TABLE record_change_era")];
        let indexes = &migration_11
            [at("CREATE INDEX record_changes_caller")..at("CREATE INDEX commands_records_audit")];
        let triggers = &migration_11[at("CREATE TRIGGER record_change_keeps_its_era")
            ..at("CREATE TRIGGER record_change_era_starts_once")];
        let drops: String = migration_10
            .lines()
            .filter_map(|line| line.trim().strip_prefix("CREATE TRIGGER "))
            .map(|name| format!("DROP TRIGGER {name};\n"))
            .collect();
        let kept =
            "key_id, command, caller, fingerprint, precondition, revision, result, settled_at,
            journal, sequence, outcomes, serial, version, rule, list, line, excerpt, status, body,
            counts_shared_quotas, era";
        connection
            .execute_batch(&format!(
                "PRAGMA foreign_keys = OFF;
                 PRAGMA legacy_alter_table = ON;
                 {drops}
                 ALTER TABLE record_changes RENAME TO record_changes_gone;
                 {record_changes}
                 {columns}
                 INSERT INTO record_changes (rowid, {kept})
                   SELECT rowid, {kept} FROM record_changes_gone;
                 DROP TABLE record_changes_gone;
                 PRAGMA legacy_alter_table = OFF;
                 {indexes}
                 {migration_10}
                 {triggers}
                 UPDATE schema_parts SET version = 22 WHERE part = 'control';
                 PRAGMA foreign_keys = ON;"
            ))
            .unwrap();
    }
    if version < 22 {
        // The table of the audit rows as migration 20 wrote it, and the six columns of migration
        // 22 gone.
        let migration_20 = super::super::witness_commands::MIGRATION_20;
        let start = migration_20
            .find("CREATE TABLE witness_commands_next (")
            .unwrap();
        let end = start + migration_20[start..].find(") STRICT;").unwrap() + ") STRICT;".len();
        connection
            .execute_batch(&format!(
                "PRAGMA foreign_keys = OFF;
                 PRAGMA legacy_alter_table = ON;
                 ALTER TABLE witness_commands RENAME TO witness_commands_gone;
                 {}
                 INSERT INTO witness_commands SELECT * FROM witness_commands_gone;
                 DROP TABLE witness_commands_gone;
                 CREATE INDEX witness_commands_received ON witness_commands (state, received_at);
                 PRAGMA legacy_alter_table = OFF;
                 ALTER TABLE witness_command_rows DROP COLUMN q_new_last;
                 ALTER TABLE witness_command_rows DROP COLUMN q_new_first;
                 ALTER TABLE witness_command_rows DROP COLUMN q_old_last;
                 ALTER TABLE witness_command_rows DROP COLUMN q_old_first;
                 ALTER TABLE witness_command_rows DROP COLUMN stated_old_last;
                 ALTER TABLE witness_command_rows DROP COLUMN stated_old_first;
                 UPDATE schema_parts SET version = 21 WHERE part = 'control';
                 PRAGMA foreign_keys = ON;",
                migration_20[start..end].replace(
                    "CREATE TABLE witness_commands_next (",
                    "CREATE TABLE witness_commands ("
                )
            ))
            .unwrap();
    }
    if version < 21 {
        connection
            .execute_batch(
                "DROP TABLE freeze_statements;
                 UPDATE schema_parts SET version = 20 WHERE part = 'control';",
            )
            .unwrap();
    }
    if version < 20 {
        // The table of the audit rows as migration 17 wrote it, with its own text, and the five
        // columns of migration 20 gone. The rename keeps the key of `witness_command_rows`, which
        // names the table by its name.
        let migration_17 = super::super::witness_commands::MIGRATION_17;
        let start = migration_17
            .find("CREATE TABLE witness_commands (")
            .unwrap();
        let end = start + migration_17[start..].find(") STRICT;").unwrap() + ") STRICT;".len();
        connection
            .execute_batch(&format!(
                "PRAGMA foreign_keys = OFF;
                 PRAGMA legacy_alter_table = ON;
                 ALTER TABLE witness_commands RENAME TO witness_commands_gone;
                 {}
                 INSERT INTO witness_commands SELECT * FROM witness_commands_gone;
                 DROP TABLE witness_commands_gone;
                 CREATE INDEX witness_commands_received ON witness_commands (state, received_at);
                 PRAGMA legacy_alter_table = OFF;
                 ALTER TABLE witness_command_rows DROP COLUMN q_new_expire;
                 ALTER TABLE witness_command_rows DROP COLUMN q_new_until;
                 ALTER TABLE witness_command_rows DROP COLUMN q_old_expire;
                 ALTER TABLE witness_command_rows DROP COLUMN q_old_until;
                 ALTER TABLE witness_command_rows DROP COLUMN stated_expire;
                 UPDATE schema_parts SET version = 19 WHERE part = 'control';
                 PRAGMA foreign_keys = ON;",
                &migration_17[start..end]
            ))
            .unwrap();
    }
    if version < 19 {
        connection
            .execute_batch(
                "ALTER TABLE journals DROP COLUMN freeze_read;
                 UPDATE schema_parts SET version = 18 WHERE part = 'control';",
            )
            .unwrap();
    }
    if version < 18 {
        connection
            .execute_batch(&format!(
                "DROP INDEX commands_ledger_kept;
                 DROP INDEX commands_ledger_unstamped;
                 {}
                 UPDATE schema_parts SET version = 17 WHERE part = 'control';",
                MIGRATION_14_INDEXES
            ))
            .unwrap();
    }
    if version < 17 {
        connection
            .execute_batch(
                "DROP TABLE witness_command_rows;
                 DROP TABLE witness_commands;
                 DROP TABLE witness_since;
                 UPDATE schema_parts SET version = 16 WHERE part = 'control';",
            )
            .unwrap();
    }
    if version < 16 {
        connection
            .execute_batch(
                "ALTER TABLE commands DROP COLUMN changes;
                 UPDATE schema_parts SET version = 15 WHERE part = 'control';",
            )
            .unwrap();
    }
    if version < 15 {
        connection.execute_batch(super::MIGRATION_13).unwrap();
        connection
            .execute(
                "UPDATE schema_parts SET version = 14 WHERE part = 'control'",
                [],
            )
            .unwrap();
    }
    if version < 14 {
        connection
            .execute_batch(
                "DROP TRIGGER ledger_stamp_goes_with_a_state;
                 DROP TRIGGER ledger_stamp_starts_null;
                 DROP INDEX commands_ledger_kept;
                 DROP INDEX commands_ledger_unstamped;
                 ALTER TABLE commands DROP COLUMN kept_from;
                 UPDATE schema_parts SET version = 13 WHERE part = 'control';",
            )
            .unwrap();
    }
    if version < 13 {
        connection
            .execute_batch(
                "DROP INDEX commands_ledger_prune;
                 UPDATE schema_parts SET version = 12 WHERE part = 'control';",
            )
            .unwrap();
    }
}

/// The two partial indexes as migration 14 made them, written out, which migration 18 makes
/// again with the origin `witness`.
const MIGRATION_14_INDEXES: &str = "
    CREATE INDEX commands_ledger_kept ON commands (kept_from, id)
      WHERE kept_from IS NOT NULL
        AND revision IS NULL
        AND origin IN ('dynamic-update', 'acme', 'aging')
        AND state IN ('activated', 'failed');
    CREATE INDEX commands_ledger_unstamped ON commands (id)
      WHERE kept_from IS NULL
        AND revision IS NULL
        AND origin IN ('dynamic-update', 'acme', 'aging')
        AND state IN ('activated', 'failed');
";

/// The schema of a new state file whose ledger the first `version` migrations made.
fn schema_of_version(version: usize) -> Vec<String> {
    let other = tempfile::tempdir().unwrap();
    let connection = super::super::open(
        &other.path().join(FILE),
        super::super::Durability::Flush,
        &super::super::MIGRATIONS[..version],
    )
    .unwrap();
    schema(&connection)
}

/// The steps that the ledger holds, from the first to the version of the part.
fn versions(connection: &rusqlite::Connection) -> Vec<i64> {
    let version: i64 = connection
        .query_row(
            "SELECT version FROM schema_parts WHERE part = 'control'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    (1..=version).collect()
}

/// An index of `sqlite_schema` as [`schema`] gives it, from SQL written out in the test.
fn index_entry(name: &str, sql: &str) -> String {
    format!(
        "index {name} commands {:?}",
        Some(sql.split_whitespace().collect::<Vec<_>>().join(" "))
    )
}

/// Migration 13 adds the index of the prune and changes no row of any table. Taken back to version
/// 12, the used ledger has the schema that migrations 1 to 12 make on a new file, SQL and all.
/// After migration 13, every table reads the same, the part takes version 13 alone, and
/// `sqlite_schema` gains one object: the index with the condition of the query. Breaks: a migration
/// that deletes the record changes, and an index with no condition.
#[test]
fn migration_13_adds_the_index_alone() {
    let dir = tempfile::tempdir().unwrap();
    let (rows, objects) = {
        let store = used(dir.path());
        let connection = store.lock_for_tests();
        back_to(&connection, 12);
        (snapshot(&connection), schema(&connection))
    };
    assert_eq!(
        schema_of_version(12),
        objects,
        "the ledger is at version 12"
    );
    let connection = super::super::open(
        &dir.path().join(FILE),
        super::super::Durability::Flush,
        &super::super::MIGRATIONS[..13],
    )
    .unwrap();
    assert_eq!(snapshot(&connection), rows);
    // Written out, not read from the migration, so an index with another condition fails.
    let mut grown = objects;
    grown.push(index_entry(
        "commands_ledger_prune",
        "CREATE INDEX commands_ledger_prune ON commands (finished_at, id) \
         WHERE revision IS NULL AND origin IN ('dynamic-update', 'acme', 'aging') \
         AND state IN ('activated', 'failed')",
    ));
    grown.sort();
    let mut after = schema(&connection);
    after.sort();
    assert_eq!(after, grown);
    assert_eq!(versions(&connection), (1..=13).collect::<Vec<i64>>());
}

/// Migration 14 adds the column `kept_from`, null on every row, and its two partial indexes, and
/// changes nothing else. Taken back to version 13, the used ledger has the schema of migrations 1
/// to 13. After migration 14, every table but `commands` reads the same, each row of `commands`
/// reads the same with a null `kept_from` after it, and `sqlite_schema` gains the two indexes with
/// their literal SQL and the two triggers that hold the stamp to the state. Breaks: an index with
/// another condition, a column with a default, and a migration that stamps rows.
#[test]
fn migration_14_adds_the_stamp_alone() {
    let dir = tempfile::tempdir().unwrap();
    let (rows, objects) = {
        let store = used(dir.path());
        let connection = store.lock_for_tests();
        back_to(&connection, 13);
        (snapshot(&connection), schema(&connection))
    };
    assert_eq!(
        schema_of_version(13),
        objects,
        "the ledger is at version 13"
    );
    let connection = super::super::open(
        &dir.path().join(FILE),
        super::super::Durability::Flush,
        &super::super::MIGRATIONS[..14],
    )
    .unwrap();
    let expected: Vec<(String, Vec<String>)> = rows
        .into_iter()
        .map(|(table, rows)| {
            let rows = match table.as_str() {
                "commands" => {
                    let mut rows: Vec<String> = rows
                        .into_iter()
                        .map(|row| format!("{}, Null]", row.trim_end_matches(']')))
                        .collect();
                    rows.sort();
                    rows
                }
                _ => rows,
            };
            (table, rows)
        })
        .collect();
    assert_eq!(snapshot(&connection), expected);
    let after = schema(&connection);
    let added: Vec<&String> = after
        .iter()
        .filter(|entry| !objects.contains(entry))
        .collect();
    let gone: Vec<&String> = objects
        .iter()
        .filter(|entry| !after.contains(entry))
        .collect();
    let kept = index_entry(
        "commands_ledger_kept",
        "CREATE INDEX commands_ledger_kept ON commands (kept_from, id) \
         WHERE kept_from IS NOT NULL AND revision IS NULL \
         AND origin IN ('dynamic-update', 'acme', 'aging') AND state IN ('activated', 'failed')",
    );
    let unstamped = index_entry(
        "commands_ledger_unstamped",
        "CREATE INDEX commands_ledger_unstamped ON commands (id) \
         WHERE kept_from IS NULL AND revision IS NULL \
         AND origin IN ('dynamic-update', 'acme', 'aging') AND state IN ('activated', 'failed')",
    );
    // The table of commands is the fifth: its SQL gains the column.
    assert_eq!(added.len(), 5, "{added:?}");
    for trigger in [
        "trigger ledger_stamp_goes_with_a_state commands",
        "trigger ledger_stamp_starts_null commands",
    ] {
        assert!(
            added.iter().any(|entry| entry.starts_with(trigger)),
            "{trigger}: {added:?}"
        );
    }
    assert!(
        added.contains(&&kept) && added.contains(&&unstamped),
        "{added:?}"
    );
    assert!(
        added
            .iter()
            .any(|entry| entry.starts_with("table commands commands")
                && entry.contains("kept_from INTEGER")),
        "{added:?}"
    );
    assert_eq!(gone.len(), 1, "{gone:?}");
    assert!(gone[0].starts_with("table commands commands"), "{gone:?}");
    assert_eq!(versions(&connection), (1..=14).collect::<Vec<i64>>());
}

/// Migration 15 drops the index of 13 and changes nothing else: taken back to version 14, the used
/// ledger has the schema of migrations 1 to 14, and after migration 15 every table reads the same
/// and `sqlite_schema` loses that index alone. Breaks: a migration 15 that drops another index, and
/// one that keeps the index of 13.
#[test]
fn migration_15_drops_the_index_of_13_alone() {
    let dir = tempfile::tempdir().unwrap();
    let (rows, mut objects) = {
        let store = used(dir.path());
        let connection = store.lock_for_tests();
        back_to(&connection, 14);
        (snapshot(&connection), schema(&connection))
    };
    assert_eq!(
        schema_of_version(14),
        objects,
        "the ledger is at version 14"
    );
    let connection = super::super::open(
        &dir.path().join(FILE),
        super::super::Durability::Flush,
        &super::super::MIGRATIONS[..15],
    )
    .unwrap();
    assert_eq!(snapshot(&connection), rows);
    let old = objects
        .iter()
        .position(|entry| entry.starts_with("index commands_ledger_prune commands"))
        .unwrap();
    objects.remove(old);
    assert_eq!(schema(&connection), objects);
    assert_eq!(versions(&connection), (1..=15).collect::<Vec<i64>>());
}

/// Migration 18 makes the two partial indexes of the prune again with the origin `witness`, and
/// changes nothing else: taken back to version 17, the used ledger has the schema of migrations 1
/// to 17, and after migration 18 every table reads the same and `sqlite_schema` changes the SQL of
/// those two indexes alone, to the SQL written out here. Breaks: a migration that leaves out the
/// origin, and one that drops another index.
#[test]
fn migration_18_adds_the_origin_witness_to_the_two_indexes_alone() {
    let dir = tempfile::tempdir().unwrap();
    let (rows, objects) = {
        let store = used(dir.path());
        let connection = store.lock_for_tests();
        back_to(&connection, 17);
        (snapshot(&connection), schema(&connection))
    };
    assert_eq!(
        schema_of_version(17),
        objects,
        "the ledger is at version 17"
    );
    let connection = super::super::open(
        &dir.path().join(FILE),
        super::super::Durability::Flush,
        &super::super::MIGRATIONS[..18],
    )
    .unwrap();
    assert_eq!(snapshot(&connection), rows);
    let after = schema(&connection);
    let added: Vec<&String> = after
        .iter()
        .filter(|entry| !objects.contains(entry))
        .collect();
    let gone: Vec<&String> = objects
        .iter()
        .filter(|entry| !after.contains(entry))
        .collect();
    let kept = index_entry(
        "commands_ledger_kept",
        "CREATE INDEX commands_ledger_kept ON commands (kept_from, id) \
         WHERE kept_from IS NOT NULL AND revision IS NULL \
         AND origin IN ('dynamic-update', 'acme', 'aging', 'witness') \
         AND state IN ('activated', 'failed')",
    );
    let unstamped = index_entry(
        "commands_ledger_unstamped",
        "CREATE INDEX commands_ledger_unstamped ON commands (id) \
         WHERE kept_from IS NULL AND revision IS NULL \
         AND origin IN ('dynamic-update', 'acme', 'aging', 'witness') \
         AND state IN ('activated', 'failed')",
    );
    let mut added: Vec<String> = added.into_iter().cloned().collect();
    added.sort();
    let mut expected = vec![kept, unstamped];
    expected.sort();
    assert_eq!(added, expected);
    assert_eq!(gone.len(), 2, "{gone:?}");
    assert!(
        gone.iter()
            .all(|entry| entry.starts_with("index commands_ledger_")),
        "{gone:?}"
    );
    assert_eq!(versions(&connection), (1..=18).collect::<Vec<i64>>());
}

/// Migration 24 makes the two partial indexes again with the origin `expiry`, and changes no row
/// of any table. Taken back to version 23, the used ledger has the
/// schema that migrations 1 to 23 make on a new file. After migration 24 every table reads the
/// same, `journal_highest`, `journals`, `journal_links` and the places of the used ledger among
/// them, the part takes version 24 alone, and the two indexes name the five
/// origins. Break: a migration 24 that leaves the indexes of migration 18.
#[test]
fn migration_24_adds_the_origin_expiry_to_the_two_indexes_alone() {
    let dir = tempfile::tempdir().unwrap();
    let (rows, objects) = {
        let store = used(dir.path());
        let connection = store.lock_for_tests();
        back_to(&connection, 23);
        (snapshot(&connection), schema(&connection))
    };
    assert_eq!(
        schema_of_version(23),
        objects,
        "the ledger is at version 23"
    );
    let connection = super::super::open(
        &dir.path().join(FILE),
        super::super::Durability::Flush,
        &super::super::MIGRATIONS[..24],
    )
    .unwrap();
    assert_eq!(snapshot(&connection), rows);
    let after = schema(&connection);
    let mut added: Vec<String> = after
        .iter()
        .filter(|entry| !objects.contains(entry))
        .cloned()
        .collect();
    added.sort();
    let gone: Vec<&String> = objects
        .iter()
        .filter(|entry| !after.contains(entry))
        .collect();
    let mut expected = vec![
        index_entry(
            "commands_ledger_kept",
            "CREATE INDEX commands_ledger_kept ON commands (kept_from, id) \
             WHERE kept_from IS NOT NULL AND revision IS NULL \
             AND origin IN ('dynamic-update', 'acme', 'aging', 'witness', 'expiry') \
             AND state IN ('activated', 'failed')",
        ),
        index_entry(
            "commands_ledger_unstamped",
            "CREATE INDEX commands_ledger_unstamped ON commands (id) \
             WHERE kept_from IS NULL AND revision IS NULL \
             AND origin IN ('dynamic-update', 'acme', 'aging', 'witness', 'expiry') \
             AND state IN ('activated', 'failed')",
        ),
    ];
    expected.sort();
    assert_eq!(added, expected);
    assert_eq!(gone.len(), 2, "{gone:?}");
    assert!(
        gone.iter()
            .all(|entry| entry.starts_with("index commands_ledger_")),
        "{gone:?}"
    );
    assert_eq!(versions(&connection), (1..=24).collect::<Vec<i64>>());
}

/// A build that knows migration 23 alone refuses a ledger of this build, and changes nothing of it: no row
/// and no object of its schema.
#[test]
fn a_build_before_24_refuses_a_ledger_of_this_build_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (rows, objects) = {
        let store = used(dir.path());
        let connection = store.lock_for_tests();
        (snapshot(&connection), schema(&connection))
    };
    let refused = super::super::open(
        &dir.path().join(FILE),
        super::super::Durability::Flush,
        &super::super::MIGRATIONS[..23],
    );
    assert!(
        matches!(
            refused,
            Err(StoreError::PartFromTheFuture {
                found: 34,
                known: 23,
                ..
            })
        ),
        "{refused:?}"
    );
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let connection = store.lock_for_tests();
    assert_eq!(snapshot(&connection), rows);
    assert_eq!(schema(&connection), objects);
}

/// A build that knows migration 13 alone refuses a ledger of this build, so no older binary
/// misreads the column of the stamp.
#[test]
fn a_build_before_14_refuses_a_ledger_of_this_build() {
    let dir = tempfile::tempdir().unwrap();
    drop(crate::state_file::testing::control(dir.path()).unwrap());
    let refused = super::super::open(
        &dir.path().join(FILE),
        super::super::Durability::Flush,
        &super::super::MIGRATIONS[..13],
    );
    assert!(
        matches!(
            refused,
            Err(StoreError::PartFromTheFuture {
                found: 34,
                known: 13,
                ..
            })
        ),
        "{refused:?}"
    );
}

/// The time of the migrations of the prune on a large ledger, and the disk and the memory they take
/// for a while. A measurement, run by hand in a release build:
///
/// `TADORU_LEDGER_ROWS=1000000 TADORU_LEDGER_FROM=13 SQLITE_TMPDIR=<an empty directory> cargo test
/// --release -p state migrations_of_the_prune_on_a_large_ledger -- --ignored --nocapture`
///
/// The ledger starts at the version `TADORU_LEDGER_FROM` (12 or 13, by default 13), so the open
/// runs the migrations after it. It holds that many finished updates, each with a zone and a
/// place. The test prints
/// the time of each step of the runner, the index, the check of the keys and the commit, with the
/// default page cache and with the cache of the runner, on a copy of the file. Then it times the
/// open that migrates the file itself, which has no free pages, and prints the size of the file
/// before and after the close. A thread reads every 2 ms, through the open and the close and its
/// checkpoint, the sum of the file, its WAL, its shared memory and the temporary files of SQLite.
/// SQLite unlinks a temporary file once it opens it, so the thread finds them among the open
/// descriptors of the process. The test prints the peak of that sum, its peak of temporary files
/// alone, the peak memory of the process during the open (`VmHWM`, reset before it), and the
/// device of each directory.
#[test]
#[ignore = "a measurement, run by hand"]
fn migrations_of_the_prune_on_a_large_ledger() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    let rows: u64 = std::env::var("TADORU_LEDGER_ROWS")
        .ok()
        .and_then(|rows| rows.parse().ok())
        .unwrap_or(100_000);
    let from: usize = std::env::var("TADORU_LEDGER_FROM")
        .ok()
        .and_then(|from| from.parse().ok())
        .unwrap_or(13);
    let dir = tempfile::tempdir().unwrap();
    {
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        let connection = store.lock_for_tests();
        back_to(&connection, from);
        connection
            .execute_batch("PRAGMA synchronous = OFF; BEGIN;")
            .unwrap();
        let journal = [7_u8; 16];
        for index in 0..rows {
            let id = format!(
                "update:{:032x}",
                u128::from(index).wrapping_mul(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835)
            );
            let at = 1_790_000_000 + i64::try_from(index).unwrap();
            connection
                .prepare_cached(
                    "INSERT INTO commands (id, origin, summary, state, received_at, finished_at)
                     VALUES (?1, 'dynamic-update', 'an update of example.test', 'activated',
                             ?2, ?2)",
                )
                .unwrap()
                .execute(params![id, at])
                .unwrap();
            connection
                .prepare_cached("INSERT INTO command_zones VALUES (?1, 'example-test')")
                .unwrap()
                .execute([&id])
                .unwrap();
            connection
                .prepare_cached("INSERT INTO journal_places VALUES (?1, ?2, ?3)")
                .unwrap()
                .execute(params![id, journal.as_slice(), at])
                .unwrap();
        }
        connection
            .execute_batch("COMMIT; PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }
    let path = dir.path().join(FILE);
    for cache in [-2_000, crate::open::MIGRATION_CACHE_KIB] {
        let copy = tempfile::tempdir_in(dir.path()).unwrap();
        std::fs::copy(&path, copy.path().join(FILE)).unwrap();
        let connection = rusqlite::Connection::open(copy.path().join(FILE)).unwrap();
        connection
            .execute_batch(&format!(
                "PRAGMA synchronous = FULL; PRAGMA cache_size = {cache}; BEGIN IMMEDIATE;"
            ))
            .unwrap();
        let started = std::time::Instant::now();
        for migration in &super::super::MIGRATIONS[from..] {
            connection.execute_batch(migration.statements).unwrap();
        }
        let index = started.elapsed();
        let broken: Option<String> = connection
            .query_row(
                r#"SELECT "table" FROM pragma_foreign_key_check LIMIT 1"#,
                [],
                |row| row.get(0),
            )
            .optional()
            .unwrap();
        assert_eq!(broken, None);
        let check = started.elapsed();
        connection.execute_batch("COMMIT").unwrap();
        let commit = started.elapsed();
        println!(
            "cache={cache}KiB statements={:.2}s key_check={:.2}s commit={:.2}s",
            index.as_secs_f64(),
            (check - index).as_secs_f64(),
            (commit - check).as_secs_f64()
        );
    }
    let temp = std::env::var_os("SQLITE_TMPDIR").map(std::path::PathBuf::from);
    let files = {
        let dir = dir.path().to_path_buf();
        move || -> (u64, u64) {
            let size =
                |name: &str| std::fs::metadata(dir.join(name)).map_or(0, |found| found.len());
            let ledger = size(FILE) + size(&format!("{FILE}-wal")) + size(&format!("{FILE}-shm"));
            let mut temporary = 0;
            for entry in std::fs::read_dir("/proc/self/fd")
                .into_iter()
                .flatten()
                .flatten()
            {
                let Ok(link) = std::fs::read_link(entry.path()) else {
                    continue;
                };
                let text = link.to_string_lossy();
                let ours = match &temp {
                    Some(temp) => link.starts_with(temp),
                    None => text.contains("etilqs_"),
                };
                if ours {
                    temporary += std::fs::metadata(entry.path()).map_or(0, |found| found.len());
                }
            }
            (ledger + temporary, temporary)
        }
    };
    let (before, _) = files();
    let stop = Arc::new(AtomicBool::new(false));
    let peaks = Arc::new((AtomicU64::new(0), AtomicU64::new(0)));
    let poll = {
        let (stop, peaks) = (Arc::clone(&stop), Arc::clone(&peaks));
        let files = files.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                let (total, temporary) = files();
                peaks.0.fetch_max(total, Ordering::SeqCst);
                peaks.1.fetch_max(temporary, Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        })
    };
    // A reset of the peak of the memory of the process, where the kernel takes one.
    std::fs::write("/proc/self/clear_refs", "5").ok();
    let started = std::time::Instant::now();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let took = started.elapsed();
    let memory = std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .map(|line| line.trim_start_matches("VmHWM:").trim().to_owned())
        .unwrap_or_default();
    drop(store);
    stop.store(true, Ordering::SeqCst);
    poll.join().unwrap();
    let (after, _) = files();
    let device = |path: &std::path::Path| {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).map_or(0, |found| found.dev())
    };
    let temp_device = std::env::var_os("SQLITE_TMPDIR").map(|temp| device(temp.as_ref()));
    let mb = |bytes: u64| bytes as f64 / 1e6;
    println!(
        "rows={rows} open={:.2}s files_before={:.1}MB files_after={:.1}MB peak_files={:.1}MB \
         peak_growth={:.1}MB peak_temporary={:.1}MB peak_memory={memory} \
         device={} temp_device={temp_device:?}",
        took.as_secs_f64(),
        mb(before),
        mb(after),
        mb(peaks.0.load(Ordering::SeqCst)),
        mb(peaks.0.load(Ordering::SeqCst).saturating_sub(before)),
        mb(peaks.1.load(Ordering::SeqCst)),
        device(dir.path()),
    );
    // One batch of 1,000 stamps of the backlog, then one of 100 deletes past the hold, with the
    // size of the WAL after each.
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let start = std::time::Instant::now();
    let frame = super::LedgerFrame {
        wall: UnixSeconds::new(1_800_000_000),
        at: start,
    };
    let wal = |dir: &std::path::Path| {
        std::fs::metadata(dir.join(format!("{FILE}-wal"))).map_or(0, |found| found.len())
    };
    let timed = std::time::Instant::now();
    let stamped = store.ledger_batch(frame, &|| start).unwrap();
    let stamp_took = timed.elapsed();
    let stamp_wal = wal(dir.path());
    store
        .lock_for_tests()
        .execute_batch("UPDATE commands SET kept_from = 0; PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
    let past = start + super::LEDGER_HOLD + std::time::Duration::from_secs(60);
    let timed = std::time::Instant::now();
    let deleted = store.ledger_batch(frame, &|| past).unwrap();
    let delete_took = timed.elapsed();
    println!(
        "batch_stamp={:.3}s stamped={} wal_after_stamp={:.1}MB batch_delete={:.3}s deleted={} \
         capped={} wal_after_delete={:.1}MB",
        stamp_took.as_secs_f64(),
        stamped.stamped,
        mb(stamp_wal),
        delete_took.as_secs_f64(),
        deleted.deleted,
        deleted.capped,
        mb(wal(dir.path())),
    );
}
