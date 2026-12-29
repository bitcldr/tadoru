//! The words of a rollover, and the step of the ledger that brings them.

use super::*;

/// What a person says of a rollover.
const OF_A_ROLLOVER: [OverrideWay; 5] = [
    OverrideWay::Finish,
    OverrideWay::CancelRollover,
    OverrideWay::StateServer,
    OverrideWay::StateParent,
    OverrideWay::StateList,
];

/// Each word of a rollover goes in and reads back. It has the one open row of its apex, as each other
/// word, and it opens and clears no end of a signing. The words of its first end stay.
/// Breaks: a word is left out of the table, or reads as another one. A later call changes the words.
#[test]
fn each_word_of_a_rollover_is_an_override_of_its_own() {
    for asked in OF_A_ROLLOVER {
        let (_dir, ledger) = ledger();
        let [ended, name, other] = ["e", "c", "o"].map(command);
        let applied = OverrideEnd::Applied("done");
        let leave = NewOverride {
            asked: OverrideWay::Leave,
            ..new(&ended, 1, APEX)
        };
        ledger.end_override(&leave, applied, AT).unwrap();
        let open = ledger.open_ends(APEX).unwrap();
        assert_eq!(open.as_ref().unwrap().rows.len(), 1);

        let said = NewOverride {
            asked,
            ..new(&name, 2, APEX)
        };
        ledger.record_override(&said, AT).unwrap();
        let row = ledger.signing_override(&name).unwrap().unwrap();
        assert_eq!(words(&row), (asked, said.actor, said.shown, said.said));
        assert_eq!(ledger.received_overrides().unwrap(), [row]);
        let second = ledger.record_override(&new(&other, 3, APEX), AT);
        assert!(
            matches!(second, Err(StoreError::OverrideOpen { .. })),
            "{asked:?}: {second:?}"
        );
        let first = ledger.end_override(&said, applied, LATER).unwrap();
        assert_eq!(first.result.as_deref(), Some("done"));
        let later = ledger.end_override(&said, OverrideEnd::Applied("more"), LATER);
        assert_eq!(later.unwrap(), first, "{asked:?}");
        assert_eq!(ledger.open_ends(APEX).unwrap(), open, "{asked:?}");
    }
}

/// The table takes the words of this build, and no other.
/// Break: the table has no list of words.
#[test]
fn the_table_takes_only_the_words_that_it_lists() {
    let (_dir, ledger) = ledger();
    let connection = ledger.lock_for_tests();
    let put = |word: &str| {
        connection.execute(
            "INSERT INTO signing_overrides (audit, command, apex, asked, actor, shown, said, state,
                 received_at, settled_at)
             VALUES (randomblob(16), hex(randomblob(8)), x'0161', ?1, 'x', '', '', 'unknown', 9, 9)",
            [word],
        )
    };
    let known = ["serve", "leave", "delete", "resume"];
    for word in known
        .into_iter()
        .chain(OF_A_ROLLOVER.map(OverrideWay::word))
    {
        assert!(put(word).is_ok(), "{word}");
    }
    for word in ["", "cancel", "Finish", "state"] {
        assert!(put(word).is_err(), "{word}");
    }
}

/// Rows of version 32 with a value in each column that is not its default. The order of the writes is
/// neither the one of the ids nor the one of the times, and the places have gaps.
const ROWS_OF_32: &str = "
    INSERT INTO signing_overrides
        (rowid, audit, command, apex, asked, actor, shown, said, state, result, received_at,
         settled_at, proofs, actor_id, how, credential, client, actor_name)
    VALUES
        (3, x'09090909090909090909090909090909', 'left', x'04686f6d65046172706100', 'leave', 'a-1',
         's1', 'w1', 'applied', 'r1', 90, 91, 3, 'i1', 'session', 'c1', '2001:db8::1', 'n1'),
        (4, x'05050505050505050505050505050505', 'gone', x'04686f6d65046172706100', 'delete', 'a-2',
         's2', 'w2', 'unknown', NULL, 80, 81, 2, 'i2', 'token', 'c2', '192.0.2.2', 'n2'),
        (7, x'07070707070707070707070707070707', 'again', x'04686f6d65046172706100', 'resume', 'a-3',
         's3', 'w3', 'applied', 'r3', 70, 71, 4, 'i3', 'socket', 'c3', '192.0.2.3', 'n3'),
        (8, x'02020202020202020202020202020202', 'held', x'047465737400', 'serve', 'a-4',
         's4', 'w4', 'received', NULL, 60, NULL, 1, 'i4', 'cli', 'c4', '192.0.2.4', 'n4'),
        (20, x'01010101010101010101010101010101', 'no', x'047465737400', 'serve', 'a-5',
         's5', 'w5', 'failed', 'r5', 50, 51, 5, NULL, NULL, NULL, NULL, NULL);
    INSERT INTO signing_cleared (resume, cleared) VALUES
        (x'07070707070707070707070707070707', x'09090909090909090909090909090909'),
        (x'07070707070707070707070707070707', x'05050505050505050505050505050505');";

/// Each value of each row of the two tables, and each row of `schema_parts`.
fn dump(connection: &Connection) -> Vec<String> {
    let mut found = Vec::new();
    for table in ["signing_overrides", "signing_cleared", "schema_parts"] {
        let place = match table {
            "signing_overrides" => "rowid, ",
            _ => "",
        };
        let mut statement = connection
            .prepare(&format!("SELECT {place}* FROM {table} ORDER BY 1, 2"))
            .unwrap();
        let names: Vec<String> = statement.column_names().map(String::from).collect();
        let mut rows = statement.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            let values = names.iter().enumerate();
            let values = values.map(|(at, name)| format!("{name}={:?}", row.get_ref(at).unwrap()));
            found.push(format!("{table}: {}", values.collect::<Vec<_>>().join(" ")));
        }
    }
    found
}

/// The text of each table and index.
fn schema(connection: &Connection) -> Vec<String> {
    let mut statement = connection
        .prepare("SELECT name || ': ' || coalesce(sql, '') FROM sqlite_schema ORDER BY name")
        .unwrap();
    let found = statement.query_map([], |row| row.get(0)).unwrap();
    found.collect::<Result<_, _>>().unwrap()
}

/// The rows of the two tables alone.
fn rows(connection: &Connection) -> Vec<String> {
    let mut rows = dump(connection);
    rows.retain(|row| !row.starts_with("schema_parts"));
    rows
}

fn ledger_at_32() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = open(&path, Durability::Flush, &MIGRATIONS[..32]).unwrap();
    connection.execute_batch(ROWS_OF_32).unwrap();
    (dir, path)
}

/// A ledger at version 32 keeps each value of each row and its place in the order of the writes. A
/// `resume` from before the step still clears its ends, and a new end is open beside them. A build
/// that knows 32 refuses the ledger after it, and changes nothing.
/// Breaks: a column is left out of the move. The rows get new places. The references name another
/// table. An index is not made again.
#[test]
fn a_ledger_of_version_32_keeps_each_value() {
    let (dir, path) = ledger_at_32();
    let before = rows(&Connection::open(&path).unwrap());
    assert_eq!(before.len(), 7);

    let ledger = crate::state_file::testing::control(dir.path()).unwrap();
    assert_eq!(rows(&ledger.lock_for_tests()), before);
    let names = |sql: &str| -> Vec<String> {
        let connection = ledger.lock_for_tests();
        let mut statement = connection.prepare(sql).unwrap();
        let found = statement.query_map([], |row| row.get(0)).unwrap();
        found.collect::<Result<_, _>>().unwrap()
    };
    assert_eq!(
        names("SELECT \"table\" FROM pragma_foreign_key_list('signing_cleared')"),
        ["signing_overrides"; 2]
    );
    assert_eq!(
        names("SELECT \"table\" FROM pragma_foreign_key_check"),
        [""; 0]
    );
    assert_eq!(
        names(
            "SELECT name FROM sqlite_schema WHERE type = 'index' AND sql IS NOT NULL
                 AND tbl_name = 'signing_overrides' ORDER BY name"
        ),
        [
            "signing_overrides_by_apex",
            "signing_overrides_by_time",
            "signing_overrides_received"
        ]
    );
    let commands = || -> Vec<String> {
        let page = ledger.overrides_page(i64::MAX, 10).unwrap();
        page.into_iter().map(|row| row.command).collect()
    };
    assert_eq!(commands(), ["no", "held", "again", "gone", "left"]);
    assert_eq!(ledger.open_ends(APEX).unwrap(), None);

    let name = command("new");
    let leave = NewOverride {
        asked: OverrideWay::Leave,
        ..new(&name, 4, APEX)
    };
    let done = OverrideEnd::Applied("done");
    ledger.end_override(&leave, done, AT).unwrap();
    let left = ledger.open_ends(APEX).unwrap().unwrap();
    assert_eq!(left.rows.len(), 1);
    assert_eq!(left.rows[0].command, name);
    assert_eq!(commands()[0], "new");
    drop(ledger);

    let after = dump(&Connection::open(&path).unwrap());
    let refused = open(&path, Durability::Flush, &MIGRATIONS[..32]).unwrap_err();
    assert!(
        matches!(
            refused,
            StoreError::PartFromTheFuture {
                part: "control",
                found: 34,
                known: 32,
                ..
            }
        ),
        "{refused:?}"
    );
    assert_eq!(dump(&Connection::open(&path).unwrap()), after);
}

/// A ledger at version 33 opens here with each row and each table as it was, and it takes a stated list
/// then. A build that knows 33 refuses the ledger after that, so it never meets a word that it does not
/// read.
/// Breaks: the step is left out, and the older build takes the ledger. The step changes a table.
#[test]
fn a_ledger_with_a_stated_list_is_not_for_a_build_of_version_33() {
    let (dir, path) = ledger_at_32();
    let connection = open(&path, Durability::Flush, &MIGRATIONS[..33]).unwrap();
    let (kept, before) = (rows(&connection), schema(&connection));
    drop(connection);
    let connection = open(&path, Durability::Flush, MIGRATIONS).unwrap();
    assert_eq!(schema(&connection), before);
    drop(connection);

    let ledger = crate::state_file::testing::control(dir.path()).unwrap();
    assert_eq!(rows(&ledger.lock_for_tests()), kept);
    let name = command("list");
    let list = NewOverride {
        asked: OverrideWay::StateList,
        ..new(&name, 4, APEX)
    };
    ledger
        .end_override(&list, OverrideEnd::Applied("done"), AT)
        .unwrap();
    drop(ledger);

    let refused = open(&path, Durability::Flush, &MIGRATIONS[..33]).unwrap_err();
    assert!(
        matches!(
            refused,
            StoreError::PartFromTheFuture {
                part: "control",
                found: 34,
                known: 33,
                ..
            }
        ),
        "{refused:?}"
    );
}

/// A row that damage made against a `CHECK` comes across the step as it is, and the ledger opens. Each
/// later write keeps to the checks again.
/// Breaks: the copy checks its rows. The checks stay off after the copy.
#[test]
fn a_damaged_row_of_version_32_does_not_stop_the_step() {
    for damage in [
        "result = NULL WHERE command = 'left'",
        "settled_at = 5 WHERE command = 'held'",
        "asked = 'other' WHERE command = 'gone'",
        "proofs = -1 WHERE command = 'no'",
    ] {
        let (dir, path) = ledger_at_32();
        let connection = Connection::open(&path).unwrap();
        let sql = format!("UPDATE signing_overrides SET {damage}");
        connection.execute_batch(&sql).unwrap_err();
        connection
            .execute_batch("PRAGMA ignore_check_constraints = ON")
            .unwrap();
        connection.execute_batch(&sql).unwrap();
        let before = rows(&connection);
        drop(connection);

        let ledger = crate::state_file::testing::control(dir.path()).unwrap();
        assert_eq!(rows(&ledger.lock_for_tests()), before, "{damage}");
        let again = "UPDATE signing_overrides SET proofs = -2 WHERE command = 'again'";
        let refused = ledger.lock_for_tests().execute_batch(again).unwrap_err();
        assert!(refused.to_string().contains("CHECK"), "{refused}");
    }
}

/// A fault in the step leaves version 32 whole, with each row, and the next start does the step.
/// Break: the step runs with no transaction.
#[test]
fn a_cut_step_leaves_version_32_whole() {
    // A name that the first statement needs, and one that the last statement needs.
    for (way, out, fault) in [
        (
            "CREATE TABLE signing_overrides_new (in_the_way INTEGER) STRICT",
            "DROP TABLE signing_overrides_new;",
            "table signing_overrides_new already exists",
        ),
        (
            "DROP INDEX signing_overrides_by_apex;
             CREATE INDEX signing_overrides_by_apex ON signing_cleared (resume)",
            "DROP INDEX signing_overrides_by_apex;",
            "index signing_overrides_by_apex already exists",
        ),
    ] {
        let (dir, path) = ledger_at_32();
        let connection = Connection::open(&path).unwrap();
        // A start compares the text of each index with its version, so it comes back as it was.
        let index: String = connection
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE name = 'signing_overrides_by_apex'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        connection.execute_batch(way).unwrap();
        let before = (dump(&connection), schema(&connection));
        drop(connection);
        let cut = open(&path, Durability::Flush, MIGRATIONS).unwrap_err();
        assert!(
            matches!(&cut, StoreError::MigrationFailed { version: 33, problem, .. }
                if problem.contains(fault)),
            "{way}: {cut:?}"
        );
        let connection = Connection::open(&path).unwrap();
        assert_eq!((dump(&connection), schema(&connection)), before, "{way}");
        let out = match way.contains("INDEX") {
            true => format!("{out} {index};"),
            false => String::from(out),
        };
        connection.execute_batch(&out).unwrap();
        let kept = rows(&connection);
        drop(connection);
        let ledger = crate::state_file::testing::control(dir.path()).unwrap();
        assert_eq!(rows(&ledger.lock_for_tests()), kept, "{way}");
        assert_eq!(ledger.open_ends(APEX).unwrap(), None);
    }
}
