#![allow(clippy::unwrap_used)]

use rusqlite::{OptionalExtension, params};

use super::super::{ControlStore, FILE};
use super::LEDGER_PRUNE_IDS;
use crate::error::StoreError;

/// The time of the prune, its cutoff 7 days of 86,400 s before it, and a second before the cutoff,
/// written out rather than computed from the constants of the prune, so a wrong keep fails.
pub(super) const NOW: i64 = 1_800_000_000;
pub(super) const CUT: i64 = 1_799_395_200;
pub(super) const OLD: i64 = 1_799_395_199;

pub(super) fn fresh() -> (tempfile::TempDir, ControlStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = ControlStore::open(dir.path()).unwrap();
    (dir, store)
}

pub(super) fn count(store: &ControlStore, sql: &str, id: &str) -> i64 {
    store
        .lock_for_tests()
        .query_row(sql, [id], |row| row.get(0))
        .unwrap()
}

/// Every row of every table but `schema_version`, as text, each table sorted, so two reads of
/// one ledger are equal and a changed, a lost or an added row is not.
pub(super) fn snapshot(connection: &rusqlite::Connection) -> Vec<(String, Vec<String>)> {
    let mut tables = connection
        .prepare(
            "SELECT name FROM sqlite_schema WHERE type = 'table'
               AND name NOT LIKE 'sqlite_%' AND name <> 'schema_version' ORDER BY name",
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
    let connection = store.lock_for_tests();
    connection
        .execute(
            "INSERT INTO commands (id, revision, origin, summary, state, received_at, finished_at)
             VALUES (?1, ?2, ?3, 'a change', ?4, ?5, ?6)",
            params![
                id,
                revision,
                origin,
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

/// The keep matrix: the origin, the revision, the state, when it finished (`old` is a second
/// before the cutoff, `cut` the cutoff, `new` a second after, `-` never), its row of
/// `acme_records` (`add`, `held`, `remove` or `-`), and whether the prune at `NOW` takes it.
const MATRIX: &str = "
    dynamic-update | - | activated | old | -      | goes
    dynamic-update | - | failed    | old | -      | goes
    acme           | - | activated | old | add    | goes
    acme           | - | failed    | old | add    | goes
    acme           | - | activated | old | remove | goes
    aging          | - | activated | old | -      | goes
    aging          | - | failed    | old | -      | goes
    dynamic-update | - | received  | old | -      | stays
    dynamic-update | - | staged    | old | -      | stays
    acme           | - | received  | old | add    | stays
    aging          | - | received  | old | -      | stays
    dynamic-update | - | activated | cut | -      | stays
    acme           | - | failed    | cut | remove | stays
    aging          | - | activated | cut | -      | stays
    dynamic-update | - | activated | new | -      | stays
    dynamic-update | - | activated | -   | -      | stays
    dynamic-update | 1 | activated | old | -      | stays
    acme           | - | activated | old | held   | stays
    acme           | - | failed    | old | held   | stays
    api            | - | activated | old | -      | stays
    api            | - | failed    | old | -      | stays
    api            | 2 | activated | old | -      | stays
    filesystem     | - | activated | old | -      | stays
    filesystem     | 3 | failed    | old | -      | stays
    cluster        | - | activated | old | -      | stays
    cluster        | 4 | activated | old | -      | stays
";

/// Each row of [`MATRIX`] (ADR-157 point 2, review LPP-011). For every row, the command, its
/// zone, its place and its row of `acme_records` go together or stay together, each counted
/// apart; `journal_highest` stays whole, and so do an old finished command of the audit of record
/// changes and the count of that audit. Breaks: the cutoff taken as closed; a row at `received`
/// or `staged` taken; a held add taken; another origin or a row with a revision taken.
#[test]
fn the_prune_takes_exactly_the_rows_that_adr_157_names() {
    let (_dir, store) = fresh();
    let mut cases = Vec::new();
    for (line, journal) in MATRIX
        .lines()
        .filter(|line| !line.trim().is_empty())
        .zip(1u8..)
    {
        let parts: Vec<&str> = line.split('|').map(str::trim).collect();
        let [origin, revision, state, finished, acme, result] = parts[..] else {
            panic!("{line}");
        };
        let finished = match finished {
            "old" => Some(OLD),
            "cut" => Some(CUT),
            "new" => Some(CUT + 1),
            _ => None,
        };
        let id = format!("{origin}:{journal:02}");
        let revision = revision.parse::<i64>().ok();
        command(&store, &id, (origin, revision, state, finished), journal);
        let row = match acme {
            "add" => Some(("add", None, false)),
            "held" => Some(("add", None, true)),
            "remove" => Some(("remove", Some("acme:gone"), false)),
            _ => None,
        };
        if let Some((action, removes, held)) = row {
            store
                .lock_for_tests()
                .execute(
                    "INSERT INTO acme_records (command, action, digest, removes, held)
                     VALUES (?1, ?2, zeroblob(32), ?3, ?4)",
                    params![id, action, removes, held],
                )
                .unwrap();
        }
        cases.push((id, row.is_some(), result == "goes"));
    }
    let audit = format!("records:{}:{}", "01".repeat(16), "02".repeat(16));
    command(&store, &audit, ("api", None, "failed", Some(OLD)), 200);
    let audit_count = "SELECT commands FROM record_audit WHERE id = ?1";
    let audit_before = count(&store, audit_count, "1");
    let highest = |store: &ControlStore| {
        snapshot(&store.lock_for_tests())
            .into_iter()
            .find(|(name, _)| name == "journal_highest")
    };
    let highest_before = highest(&store);

    let goes = cases.iter().filter(|case| case.2).count();
    assert_eq!(store.prune_journal_commands(NOW, 100).unwrap(), goes);
    for (id, acme, goes) in &cases {
        let kept = i64::from(!goes);
        for (table, column, rows) in [
            ("commands", "id", kept),
            ("command_zones", "command", kept),
            ("journal_places", "command", kept),
            ("acme_records", "command", kept * i64::from(*acme)),
        ] {
            let sql = format!("SELECT count(*) FROM {table} WHERE {column} = ?1");
            assert_eq!(count(&store, &sql, id), rows, "{id} {table}");
        }
    }
    let commands = "SELECT count(*) FROM commands WHERE id = ?1";
    assert_eq!(count(&store, commands, &audit), 1);
    assert_eq!(count(&store, audit_count, "1"), audit_before);
    assert_eq!(highest(&store), highest_before);
    assert_eq!(store.prune_journal_commands(NOW, 100).unwrap(), 0);
}

/// A batch takes the oldest first, then by id, at most its limit and never more than
/// 1,000. A held add passes over and counts against nothing. A limit of 0, and a
/// cutoff that does not fit, delete nothing.
#[test]
fn a_batch_takes_the_oldest_first_up_to_its_limit() {
    let (_dir, store) = fresh();
    for (id, finished, journal) in [
        ("update:c", OLD - 5, 1),
        ("update:e", OLD - 9, 2),
        ("update:a", OLD - 5, 3),
        ("update:d", OLD, 4),
    ] {
        command(
            &store,
            id,
            ("dynamic-update", None, "activated", Some(finished)),
            journal,
        );
    }
    command(
        &store,
        "acme:x",
        ("acme", None, "activated", Some(OLD - 20)),
        5,
    );
    store
        .lock_for_tests()
        .execute(
            "INSERT INTO acme_records (command, action, digest, held)
             VALUES ('acme:x', 'add', zeroblob(32), 1)",
            [],
        )
        .unwrap();
    let left = |store: &ControlStore| -> Vec<String> {
        let connection = store.lock_for_tests();
        let mut statement = connection
            .prepare("SELECT id FROM commands ORDER BY id")
            .unwrap();
        statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(store.prune_journal_commands(NOW, 0).unwrap(), 0);
    assert_eq!(store.prune_journal_commands(i64::MIN, 10).unwrap(), 0);
    assert_eq!(store.prune_journal_commands(i64::MIN + 5, 10).unwrap(), 0);
    assert_eq!(store.prune_journal_commands(NOW, 2).unwrap(), 2);
    assert_eq!(left(&store), ["acme:x", "update:c", "update:d"]);
    assert_eq!(store.prune_journal_commands(NOW, 2).unwrap(), 2);
    assert_eq!(left(&store), ["acme:x"]);

    let (_dir, store) = fresh();
    {
        let connection = store.lock_for_tests();
        connection
            .execute_batch("PRAGMA synchronous = OFF; BEGIN")
            .unwrap();
        for index in 0..1_002 {
            connection
                .execute(
                    "INSERT INTO commands (id, origin, summary, state, received_at, finished_at)
                     VALUES (?1, 'dynamic-update', 'an update', 'activated', 1, 1)",
                    [format!("update:{index:05}")],
                )
                .unwrap();
        }
        connection.execute_batch("COMMIT").unwrap();
    }
    assert_eq!(
        store.prune_journal_commands(NOW, usize::MAX).unwrap(),
        1_000
    );
    assert_eq!(store.prune_journal_commands(NOW, usize::MAX).unwrap(), 2);
}

/// The query of the batch, the very constant that the prune runs, reads the index of the prune
/// in its order, with no scan of a table and no sort, and the check of a held add is a search by
/// key (review LPP-006).
#[test]
fn the_prune_reads_its_index() {
    let (_dir, store) = fresh();
    let connection = store.lock_for_tests();
    let mut statement = connection
        .prepare(&format!("EXPLAIN QUERY PLAN {LEDGER_PRUNE_IDS}"))
        .unwrap();
    let details: Vec<String> = statement
        .query_map(params![CUT, 1000], |row| row.get::<_, String>(3))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(
        details
            .iter()
            .any(|detail| detail.starts_with("SEARCH c USING INDEX commands_ledger_prune")),
        "{details:?}"
    );
    assert!(
        details
            .iter()
            .any(|detail| detail.starts_with("SEARCH a USING INDEX sqlite_autoindex_acme_records")),
        "{details:?}"
    );
    assert!(
        !details
            .iter()
            .any(|detail| detail.contains("TEMP B-TREE") || detail.starts_with("SCAN")),
        "{details:?}"
    );
}

/// Without its index, the prune fails and writes nothing: `INDEXED BY` refuses a plan with no
/// index rather than scan the ledger (review LPP-006). Break: the query with no `INDEXED BY`.
#[test]
fn without_its_index_the_prune_fails_and_writes_nothing() {
    let (_dir, store) = fresh();
    command(
        &store,
        "update:a",
        ("dynamic-update", None, "activated", Some(OLD)),
        1,
    );
    store
        .lock_for_tests()
        .execute_batch("DROP INDEX commands_ledger_prune")
        .unwrap();
    let before = snapshot(&store.lock_for_tests());
    let pruned = store.prune_journal_commands(NOW, 10);
    assert!(
        matches!(&pruned, Err(StoreError::Failed { problem, .. })
            if problem.contains("commands_ledger_prune")),
        "{pruned:?}"
    );
    assert_eq!(snapshot(&store.lock_for_tests()), before);
}

/// Without either of its indexes, the ledger batch fails and writes nothing: `INDEXED BY` refuses a
/// plan with no index rather than scan the ledger (review LPP-006). Break: a query with no
/// `INDEXED BY`.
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
            wall: NOW,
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
            revision: 1,
            zone: "example-test",
            user: "operator",
            summary: "zone records",
            counts_shared_quotas: true,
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
                    1,
                )
                .unwrap(),
            },
            false => RecordStart::NotHeld {
                problem: String::from("the zone is not held"),
                body,
            },
        };
        let bases = crate::JournalBases::new(1);
        store
            .start_record_change(&request, &limits, &bases, NOW, start)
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
    let store = ControlStore::open(dir).unwrap();
    filled(&store);
    let id = tadoru_core::CommandId::new("fs:2").unwrap();
    let origin = tadoru_core::ChangeOrigin::Filesystem;
    store.record(&id, &origin, "a change", NOW).unwrap();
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
    if version < 14 {
        connection
            .execute_batch(
                "DROP TRIGGER ledger_stamp_goes_with_a_state;
                 DROP TRIGGER ledger_stamp_starts_null;
                 DROP INDEX commands_ledger_kept;
                 DROP INDEX commands_ledger_unstamped;
                 ALTER TABLE commands DROP COLUMN kept_from;
                 DELETE FROM schema_version WHERE version = 14;",
            )
            .unwrap();
    }
    if version < 13 {
        connection
            .execute_batch(
                "DROP INDEX commands_ledger_prune;
                 DELETE FROM schema_version WHERE version = 13;",
            )
            .unwrap();
    }
}

/// The schema of a new file made by the first `version` migrations.
fn schema_of_version(version: usize) -> Vec<String> {
    let other = tempfile::tempdir().unwrap();
    let connection = super::super::open(
        &other.path().join("old.sqlite"),
        super::super::Durability::Flush,
        &super::super::MIGRATIONS[..version],
    )
    .unwrap();
    schema(&connection)
}

fn versions(connection: &rusqlite::Connection) -> Vec<i64> {
    connection
        .prepare("SELECT version FROM schema_version ORDER BY version")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// An index of `sqlite_schema` as [`schema`] gives it, from SQL written out in the test.
fn index_entry(name: &str, sql: &str) -> String {
    format!(
        "index {name} commands {:?}",
        Some(sql.split_whitespace().collect::<Vec<_>>().join(" "))
    )
}

/// Migration 13 adds the index of the prune and changes no row of any table (reviews LPP-005,
/// L1C-001, L1C-005). Taken back to version 12, the used ledger has the schema that migrations 1
/// to 12 make on a new file, SQL and all. After migration 13, every table reads the same,
/// `schema_version` gains 13 alone, and `sqlite_schema` gains one object: the index with the
/// condition of the query. Breaks: a migration that deletes the record changes, and an index with
/// no condition.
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
/// changes nothing else (ADR-166, task L2d1). Taken back to version 13, the used ledger has the
/// schema of migrations 1 to 13. After migration 14, every table but `commands` reads the same,
/// each row of `commands` reads the same with a null `kept_from` after it, and `sqlite_schema`
/// gains the two indexes with their literal SQL and the two triggers that hold the stamp to the
/// state (review L2R-001). Breaks: an index with another condition, a column with a default, and a
/// migration that stamps rows.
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
    let store = ControlStore::open(dir.path()).unwrap();
    let connection = store.lock_for_tests();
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

/// A build that knows migration 13 alone refuses a ledger at 14, so no older binary misreads the
/// column of the stamp (L2K-010).
#[test]
fn a_build_before_14_refuses_a_ledger_at_14() {
    let dir = tempfile::tempdir().unwrap();
    drop(ControlStore::open(dir.path()).unwrap());
    let refused = super::super::open(
        &dir.path().join(FILE),
        super::super::Durability::Flush,
        &super::super::MIGRATIONS[..13],
    );
    assert!(
        matches!(
            refused,
            Err(StoreError::SchemaFromTheFuture {
                found: 14,
                known: 13,
                ..
            })
        ),
        "{refused:?}"
    );
}

/// The time of the migrations of the prune on a large ledger, and the disk and the memory they
/// take for a while (reviews LPP-004, L1C-002, L1N-005, L2K-008). A measurement, run by hand in a
/// release build, whose numbers go to `docs/99-reference/benchmarks.md`:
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
        let store = ControlStore::open(dir.path()).unwrap();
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
    let store = ControlStore::open(dir.path()).unwrap();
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
    // size of the WAL after each (review L2K-005).
    let store = ControlStore::open(dir.path()).unwrap();
    let start = std::time::Instant::now();
    let frame = super::LedgerFrame {
        wall: 1_800_000_000,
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
