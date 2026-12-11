#![allow(clippy::unwrap_used)]

use super::super::super::{ControlStore, JournalPlace};
use super::super::kinds::{
    AnswerBody, Excerpt, ProblemStatus, RECORD_CHANGE_WINDOW, RecordCounts, RecordKey, RecordKind,
    RecordList, RecordOutcome, RecordOutcomes, RecordPlace, RecordRefusal, RecordResult,
    RecordSettled, RecordsVersion, RefusedLine,
};
use super::super::tests::{
    command_of, insert_command, key, row_sql, whole, without_the_prefix_rule,
};
use crate::error::StoreError;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

/// Write the row of `octet` at `result` through SQL, after its command, as the triggers let
/// it in: a result past pending goes in pending, then settles with its witnesses in one
/// transaction. `extra` are columns beside those that the result needs.
fn written(store: &ControlStore, octet: u8, result: &str, extra: &[(&str, &str)]) {
    written_of(store, "change", octet, result, extra);
}

/// [`written`] for a row of `kind`. A count of `extra` goes in with the row, because the
/// triggers keep the counts of a pending row, and `failed` and `unknown` clear them.
fn written_of(store: &ControlStore, kind: &str, octet: u8, result: &str, extra: &[(&str, &str)]) {
    let id = command_of(key(octet));
    let (state, problem) = match result {
        "pending" | "applied" | "failed" | "unknown" => ("received", None),
        "unchanged" => ("activated", None),
        _ => ("failed", Some("refused")),
    };
    insert_command(store, &id, state, problem);
    let start = if state == "received" {
        "pending"
    } else {
        result
    };
    let journal = format!("{octet:02x}").repeat(16);
    let mut columns = super::super::tests::whole_of(kind, start);
    if start == "pending" {
        columns.push(("journal", format!("x'{journal}'")));
    }
    let counts = ["added", "removed", "in_effect", "skipped"];
    type Columns<'a> = Vec<(&'a str, String)>;
    let (early, late): (Columns<'_>, Columns<'_>) = extra
        .iter()
        .map(|(name, value)| (*name, value.to_string()))
        .partition(|(name, _)| counts.contains(name));
    columns.extend(early);
    if start != "pending" {
        columns.extend(late.iter().cloned());
    }
    let mut connection = store.lock_for_tests();
    let transaction = connection.transaction().unwrap();
    transaction
        .execute(&row_sql(octet, start, &columns), [])
        .unwrap();
    let answer = "settled_at = 100, body = x'7b7d'";
    let more: String = late
        .iter()
        .map(|(name, value)| format!(", {name} = {value}"))
        .collect();
    let (settle, state, problem) = match result {
        "applied" => {
            transaction
                .execute_batch(&format!(
                    "INSERT INTO journal_places VALUES ('{id}', x'{journal}', 3);
                         INSERT OR REPLACE INTO journal_highest VALUES (x'{journal}', 3);"
                ))
                .unwrap();
            let settle = format!("result = 'applied', status = 200, {answer}{more}");
            (settle, "activated", None)
        }
        "failed" | "unknown" => (
            format!(
                "result = '{result}', outcomes = NULL, serial = NULL, added = NULL,
                     removed = NULL, in_effect = NULL, skipped = NULL, status = 500, {answer}"
            ),
            "failed",
            Some("the outcome is not known: a test"),
        ),
        _ => (String::new(), "", None),
    };
    if !settle.is_empty() {
        transaction
            .execute(
                &format!("UPDATE record_changes SET {settle} WHERE command = ?1"),
                [&id],
            )
            .unwrap();
        transaction
            .execute(
                "UPDATE commands SET state = ?2, problem = ?3, finished_at = 100 WHERE id = ?1",
                rusqlite::params![id, state, problem],
            )
            .unwrap();
    }
    transaction.commit().unwrap();
}

fn record_key(octet: u8) -> RecordKey {
    RecordKey::new(key(octet))
}

/// Each result reads back as the ledger holds it, with the request of its row: `applied`
/// with a version and with none, a refusal with its line and one at `409` with none. A settled
/// row answers inside its window and not past it, a pending row has no end, and a key with no
/// row reads as none.
#[test]
fn each_result_reads_back_in_its_window() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let place = |octet: u8| {
        RecordPlace::new(JournalPlace {
            journal: [octet; 16],
            sequence: 3,
        })
        .unwrap()
    };
    let outcomes = || {
        let lines = vec![
            RecordOutcome {
                list: RecordList::Add,
                acted: false,
            },
            RecordOutcome {
                list: RecordList::Add,
                acted: true,
            },
        ];
        RecordOutcomes::new(lines, dns_proto::Serial::new(2026102001)).unwrap()
    };
    let settled = |settled| RecordResult::Settled {
        at: 100,
        body: AnswerBody::new(b"{}".to_vec()).unwrap(),
        settled,
    };
    let problem = |status| ProblemStatus::new(status).unwrap();
    let version = RecordsVersion::new([5; 16]);
    let line = RefusedLine::new(
        RecordList::SetTtl,
        999,
        Excerpt::new("www IN A 192.0.2.1").unwrap(),
    );
    let refusal = |line| RecordRefusal::new("lifetime-differs", line).unwrap();
    let five = format!("x'{}'", "05".repeat(16));
    type Case<'a> = (u8, &'a str, Vec<(&'a str, &'a str)>, RecordResult);
    let cases: Vec<Case<'_>> = vec![
        (
            1,
            "pending",
            vec![],
            RecordResult::Pending {
                place: place(1),
                outcomes: outcomes(),
            },
        ),
        (
            2,
            "applied",
            vec![],
            settled(RecordSettled::Applied {
                place: place(2),
                outcomes: outcomes(),
                version: None,
            }),
        ),
        (
            3,
            "applied",
            vec![("version", &five)],
            settled(RecordSettled::Applied {
                place: place(3),
                outcomes: outcomes(),
                version: Some(version),
            }),
        ),
        (
            4,
            "unchanged",
            vec![],
            settled(RecordSettled::Unchanged {
                outcomes: outcomes(),
                version,
            }),
        ),
        (5, "not_held", vec![], settled(RecordSettled::NotHeld)),
        (
            6,
            "refused",
            vec![
                ("list", "'set_ttl'"),
                ("line", "999"),
                ("excerpt", "'www IN A 192.0.2.1'"),
            ],
            settled(RecordSettled::Refused {
                refusal: refusal(line),
                status: problem(422),
            }),
        ),
        (
            7,
            "refused",
            vec![("status", "409")],
            settled(RecordSettled::Refused {
                refusal: refusal(None),
                status: problem(409),
            }),
        ),
        (
            8,
            "failed",
            vec![],
            settled(RecordSettled::Failed {
                place: place(8),
                status: problem(500),
            }),
        ),
        (
            9,
            "unknown",
            vec![],
            settled(RecordSettled::Unknown { place: place(9) }),
        ),
    ];
    let end = 100 + RECORD_CHANGE_WINDOW;
    for (octet, result, extra, expected) in cases {
        written(&store, octet, result, &extra);
        let row = store
            .stored_record_change(&record_key(octet), UnixSeconds::new(100))
            .unwrap()
            .unwrap();
        assert_eq!(row.result(), &expected, "{result} {extra:?}");
        assert_eq!(row.command().as_str(), command_of(key(octet)));
        assert_eq!(
            (
                row.caller(),
                row.fingerprint(),
                row.precondition(),
                row.revision()
            ),
            ("account-1", [0x11; 32], None, Revision::new(4))
        );
        let late = store
            .stored_record_change(&record_key(octet), UnixSeconds::new(end - 1))
            .unwrap();
        assert!(late.is_some(), "{result}");
        let past = store
            .stored_record_change(&record_key(octet), UnixSeconds::new(end))
            .unwrap();
        assert_eq!(past.is_some(), result == "pending", "{result}");
    }
    assert_eq!(
        store
            .stored_record_change(&record_key(10), UnixSeconds::new(100))
            .unwrap(),
        None
    );

    // A precondition reads back as the row keeps it.
    let id = command_of(key(11));
    insert_command(&store, &id, "activated", None);
    let mut columns = whole("unchanged");
    columns.push(("precondition", "'\"5f0c\", \"77aa\"'".to_string()));
    store
        .lock_for_tests()
        .execute(&row_sql(11, "unchanged", &columns), [])
        .unwrap();
    let row = store
        .stored_record_change(&record_key(11), UnixSeconds::new(100))
        .unwrap()
        .unwrap();
    assert_eq!(row.precondition(), Some("\"5f0c\", \"77aa\""));
}

/// A row that the `CHECK`s and the triggers would refuse, written past them, is unreadable
/// inside its window, and none past it, before any other column is read. Each case breaks one
/// rule of the read: a column that its result does not hold or lacks, a status, a request, a
/// bound or an encoding.
#[test]
fn a_row_that_breaks_a_rule_is_unreadable_and_none_past_its_window() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    store
        .lock_for_tests()
        .execute_batch(
            "PRAGMA ignore_check_constraints = ON;
                 PRAGMA foreign_keys = OFF;
                 DROP TRIGGER record_change_starts_unsettled;",
        )
        .unwrap();
    // The result, the column, its value as SQL, and the start of the problem that the read
    // names. `B<n>` is a blob of `n` zero octets, and `K` the command id of another key.
    let cases = "
            refused | list | 'add' | a part of the line
            refused | status | 429 | a status that a refusal
            refused | rule | 'Lifetime' | a rule that is no token
            refused | excerpt | 'AAAAA' | a column past its bound
            not_held | journal | B16 | a column that its result
            not_held | status | 200 | a status that its result
            unchanged | status | 201 | a status that its result
            unknown | status | 503 | a status that its result
            failed | status | 503 | a status that a refusal
            unchanged | version | B15 | a version that is not 16
            unchanged | outcomes | x'0e' | an outcome that no line has
            unchanged | outcomes | B1001 | a column past its bound
            unchanged | serial | 4294967296 | a serial past its range
            unchanged | body | B16385 | a column past its bound
            unchanged | revision | 0 | a revision below 1
            unchanged | command | K | a command id
            unchanged | caller | '' | a caller
            unchanged | caller | 'a' || char(0) | a caller
            unchanged | precondition | '\"a\"' || char(10) | a precondition
            unchanged | fingerprint | B31 | a fingerprint
            unchanged | result | 'other' | a command, a zone or a witness
            failed | journal | B15 | a broken place
            failed | sequence | -1 | a broken place
        ";
    let value = |text: &str| match text {
        "K" => format!("'{}'", command_of(key(99))),
        "'AAAAA'" => format!("'{}'", "a".repeat(201)),
        blob if blob.starts_with('B') => {
            format!("x'{}'", "00".repeat(blob[1..].parse::<usize>().unwrap()))
        }
        other => other.to_string(),
    };
    let cases: Vec<(&str, &str, String, &str)> = cases
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| {
            let parts: Vec<&str> = line.split(" | ").collect();
            (parts[0], parts[1], value(parts[2]), parts[3])
        })
        .collect();
    insert_command(&store, &command_of(key(99)), "activated", None);
    for (index, (result, column, value, problem)) in cases.into_iter().enumerate() {
        let octet = u8::try_from(index + 1).unwrap();
        // The command at the state that follows the result, so the case breaks its own rule.
        let (state, reason) = match result {
            "unknown" => ("failed", Some("the outcome is not known: a test")),
            "refused" | "not_held" | "failed" => ("failed", Some("a test")),
            _ => ("activated", None),
        };
        insert_command(&store, &command_of(key(octet)), state, reason);
        let mut columns = whole(result);
        columns.push((column, value.clone()));
        let sql = row_sql(octet, result, &columns);
        store.lock_for_tests().execute(&sql, []).unwrap();
        let read = store.stored_record_change(&record_key(octet), UnixSeconds::new(100));
        let unreadable = matches!(
            &read,
            Err(StoreError::Unreadable { table: "record_changes", problem: found, .. })
                if found.starts_with(problem)
        );
        assert!(unreadable, "{result} {column} {value}: {read:?}");
        let past = store.stored_record_change(
            &record_key(octet),
            UnixSeconds::new(100 + RECORD_CHANGE_WINDOW),
        );
        assert_eq!(past.unwrap(), None, "{result} {column}");
    }
    // A pending row has no window, so a broken one is unreadable at every time.
    insert_command(&store, &command_of(key(200)), "received", None);
    let mut columns = whole("pending");
    columns.push(("status", "200".into()));
    store
        .lock_for_tests()
        .execute(&row_sql(200, "pending", &columns), [])
        .unwrap();
    let read = store.stored_record_change(&record_key(200), UnixSeconds::new(i64::MAX));
    assert!(
        matches!(read, Err(StoreError::Unreadable { .. })),
        "{read:?}"
    );
}

/// A row whose command, zone or witnesses break the rules of migration 10 that stay true is
/// unreadable inside its window, with the triggers dropped: `applied` with no place of its
/// command, at another place, or with no highest sequence at or past it, `failed` with a place
/// of its command, and a command of another origin, with a revision, with no zone or with two.
#[test]
fn a_row_that_breaks_a_rule_of_its_tables_is_unreadable() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    // The rules of migration 10 alone: the prefix rule of migration 12 comes first otherwise.
    without_the_prefix_rule(&store);
    let journal = "07".repeat(16);
    let cases: [(&str, &[&str]); 14] = [
        ("applied", &[]),
        (
            "applied",
            &[
                "PLACE",
                "HIGHEST",
                "INSERT INTO journal_places VALUES (?1, x'JJ', 5)",
            ],
        ),
        (
            "unknown",
            &["INSERT INTO journal_places VALUES (?1, x'JJ', 3)"],
        ),
        (
            "unchanged",
            &["INSERT INTO journal_places VALUES (?1, x'JJ', 3)"],
        ),
        (
            "pending",
            &["INSERT INTO journal_places VALUES (?1, x'JJ', 9)"],
        ),
        (
            "unchanged",
            &["UPDATE commands SET generation = x'00' WHERE id = ?1"],
        ),
        (
            "applied",
            &[
                "INSERT INTO journal_places VALUES (?1, x'JJ', 4)",
                "HIGHEST",
            ],
        ),
        (
            "applied",
            &["INSERT INTO journal_places VALUES (?1, x'JJ', 3)"],
        ),
        (
            "applied",
            &["PLACE", "INSERT INTO journal_highest VALUES (x'JJ', 2)"],
        ),
        (
            "failed",
            &["INSERT INTO journal_places VALUES (?1, x'JJ', 3)"],
        ),
        (
            "unchanged",
            &["UPDATE commands SET origin = 'filesystem' WHERE id = ?1"],
        ),
        (
            "unchanged",
            &["UPDATE commands SET revision = 7 WHERE id = ?1"],
        ),
        (
            "unchanged",
            &["DELETE FROM command_zones WHERE command = ?1"],
        ),
        (
            "unchanged",
            &["INSERT INTO command_zones VALUES (?1, 'other-test')"],
        ),
    ];
    store
        .lock_for_tests()
        .execute_batch(
            "DROP TRIGGER record_change_starts_unsettled;
                 DROP TRIGGER record_change_state_follows_result;
                 DROP TRIGGER record_change_zone_stays_on_insert;
                 DROP TRIGGER record_change_zone_stays_on_delete;
                 DROP TRIGGER record_change_place_on_insert;
                 DROP TRIGGER record_change_place_on_delete;
                 DELETE FROM journal_highest;",
        )
        .unwrap();
    for (index, (result, changes)) in cases.into_iter().enumerate() {
        let octet = u8::try_from(index + 1).unwrap();
        let id = command_of(key(octet));
        let state = if result == "failed" {
            "failed"
        } else {
            "activated"
        };
        insert_command(&store, &id, state, (state == "failed").then_some("x"));
        let mut columns = whole(result);
        if result == "applied" {
            columns.push(("journal", format!("x'{journal}'")));
        }
        let connection = store.lock_for_tests();
        connection
            .execute(&row_sql(octet, result, &columns), [])
            .unwrap();
        connection
            .execute("DELETE FROM journal_highest", [])
            .unwrap();
        for change in changes {
            let change = match *change {
                "PLACE" => "INSERT INTO journal_places VALUES (?1, x'JJ', 3)",
                "HIGHEST" => "INSERT INTO journal_highest VALUES (x'JJ', 9)",
                other => other,
            }
            .replace("JJ", &journal);
            if change.contains("?1") {
                connection.execute(&change, [&id]).unwrap();
            } else {
                connection.execute(&change, []).unwrap();
            }
        }
        drop(connection);
        let read = store.stored_record_change(&record_key(octet), UnixSeconds::new(100));
        let related = matches!(
            &read,
            Err(StoreError::Unreadable { problem, .. })
                if problem.starts_with("a command, a zone or a witness")
        );
        assert!(related, "{result} {changes:?}: {read:?}");
        store
            .lock_for_tests()
            .execute("DELETE FROM journal_places", [])
            .unwrap();
    }
}

/// A settled row past its window is none though a column of it holds more than the longest
/// value that the connection takes, so the read never takes the value. Inside its window the
/// bound refuses it, measured, not read.
#[test]
fn a_row_past_its_window_is_none_before_its_values_are_read() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let id = command_of(key(1));
    insert_command(&store, &id, "activated", None);
    let mut columns = whole("unchanged");
    columns.push(("caller", format!("'{}'", "c".repeat(5000))));
    {
        let connection = store.lock_for_tests();
        connection
            .execute_batch(
                "PRAGMA ignore_check_constraints = ON;
                     DROP TRIGGER record_change_starts_unsettled;",
            )
            .unwrap();
        connection
            .execute(&row_sql(1, "unchanged", &columns), [])
            .unwrap();
        connection
            .set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, 1000)
            .unwrap();
    }
    let past =
        store.stored_record_change(&record_key(1), UnixSeconds::new(100 + RECORD_CHANGE_WINDOW));
    assert_eq!(past.unwrap(), None);
    let inside = store.stored_record_change(&record_key(1), UnixSeconds::new(100));
    let bounded = matches!(
        &inside,
        Err(StoreError::Unreadable { problem, .. }) if problem == "a column past its bound"
    );
    assert!(bounded, "{inside:?}");
}

/// The read of one row by its key takes a row past its window and a row of an earlier era,
/// which answer no repeat, and keeps every other rule of the read: a key with no row is none,
/// and a row that breaks a bound is unreadable. Breaks: the window or the era of the repeat
/// lookup in this read.
#[test]
fn the_read_by_key_takes_any_window_and_any_era() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    written(&store, 1, "unchanged", &[]);
    let past = 100 + RECORD_CHANGE_WINDOW;
    assert_eq!(
        store
            .stored_record_change(&record_key(1), UnixSeconds::new(past))
            .unwrap(),
        None
    );
    let row = store.record_change_of(&record_key(1)).unwrap().unwrap();
    assert_eq!(row.key(), record_key(1));
    assert!(
        matches!(
            row.result(),
            RecordResult::Settled {
                settled: RecordSettled::Unchanged { .. },
                ..
            }
        ),
        "{row:?}"
    );
    store.advance_record_change_era().unwrap();
    assert_eq!(
        store
            .stored_record_change(&record_key(1), UnixSeconds::new(100))
            .unwrap(),
        None
    );
    assert_eq!(store.record_change_of(&record_key(1)).unwrap(), Some(row));
    assert_eq!(store.record_change_of(&record_key(2)).unwrap(), None);

    // A row past a bound, in a ledger of its own, whose era is the current one.
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let id = command_of(key(3));
    insert_command(&store, &id, "activated", None);
    let mut columns = whole("unchanged");
    columns.push(("caller", format!("'{}'", "c".repeat(5000))));
    {
        let connection = store.lock_for_tests();
        connection
            .execute_batch(
                "PRAGMA ignore_check_constraints = ON;
                     DROP TRIGGER record_change_starts_unsettled;",
            )
            .unwrap();
        connection
            .execute(&row_sql(3, "unchanged", &columns), [])
            .unwrap();
    }
    let broken = store.record_change_of(&record_key(3));
    assert!(
        matches!(
            &broken,
            Err(StoreError::Unreadable { problem, .. }) if problem == "a column past its bound"
        ),
        "{broken:?}"
    );
}

/// The probes and the read share one snapshot: a pending row that another connection settles
/// between them, with a time past the window, reads as the pending row that the first probe
/// saw, and a read after it finds none.
#[test]
fn the_probes_and_the_read_share_one_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let id = command_of(key(1));
    insert_command(&store, &id, "received", None);
    store
        .lock_for_tests()
        .execute(&row_sql(1, "pending", &whole("pending")), [])
        .unwrap();
    let other = rusqlite::Connection::open(dir.path().join(crate::state_file::STATE_FILE)).unwrap();
    // The other connection settles the row, at a time long past its window.
    let mut settle = || {
        other
            .execute(
                "UPDATE record_changes SET result = 'unknown', outcomes = NULL, serial = NULL,
                       status = 500, body = x'7b7d', settled_at = -100000 WHERE command = ?1",
                [&id],
            )
            .unwrap();
    };
    let read = store
        .stored_record_change_between(&record_key(1), 100, &mut settle)
        .unwrap();
    assert!(
        matches!(
            read.as_ref().map(|row| row.result()),
            Some(RecordResult::Pending { .. })
        ),
        "{read:?}"
    );
    assert_eq!(
        store
            .stored_record_change(&record_key(1), UnixSeconds::new(100))
            .unwrap(),
        None
    );
}

/// A row whose command did not move with its settlement still reads, so the repair of the
/// start finds it, and a pending row with its own place reads too.
#[test]
fn a_settled_row_whose_command_stayed_received_still_reads() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let id = command_of(key(1));
    insert_command(&store, &id, "received", None);
    let journal = "07".repeat(16);
    {
        let connection = store.lock_for_tests();
        connection
            .execute(&row_sql(1, "pending", &whole("pending")), [])
            .unwrap();
        connection
            .execute(
                &format!("INSERT INTO journal_places VALUES (?1, x'{journal}', 3)"),
                [&id],
            )
            .unwrap();
    }
    let read = store
        .stored_record_change(&record_key(1), UnixSeconds::new(100))
        .unwrap();
    let pending = matches!(
        read.as_ref().map(|row| row.result()),
        Some(RecordResult::Pending { .. })
    );
    assert!(pending, "{read:?}");
    store
        .lock_for_tests()
        .execute_batch(&format!(
            "INSERT INTO journal_highest VALUES (x'{journal}', 3);
                 UPDATE record_changes SET result = 'applied', status = 200, body = x'7b7d',
                   settled_at = 100;"
        ))
        .unwrap();
    let read = store
        .stored_record_change(&record_key(1), UnixSeconds::new(100))
        .unwrap();
    let applied = matches!(
        read.as_ref().map(|row| row.result()),
        Some(RecordResult::Settled {
            settled: RecordSettled::Applied { .. },
            ..
        })
    );
    assert!(applied, "{read:?}");
}

/// A row whose era is past the current one of the ledger is unreadable to the read by key, as a
/// row past the era that the ledger has had. Break: a probe of the era that takes `era >= 1`
/// alone.
#[test]
fn the_read_by_key_refuses_a_row_of_an_era_to_come() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let id = command_of(key(4));
    insert_command(&store, &id, "activated", None);
    let mut columns = whole("unchanged");
    columns.push(("era", String::from("2")));
    {
        let connection = store.lock_for_tests();
        connection
            .execute_batch(
                "DROP TRIGGER record_change_starts_in_its_era;
                     DROP TRIGGER record_change_starts_unsettled;",
            )
            .unwrap();
        connection
            .execute(&row_sql(4, "unchanged", &columns), [])
            .unwrap();
    }
    let read = store.record_change_of(&record_key(4));
    assert!(
        matches!(&read, Err(StoreError::Unreadable { problem, .. }) if problem.contains("era")),
        "{read:?}"
    );
}

/// A current era stored as TEXT, as REAL or as a BLOB is no era: SQLite would count an integer
/// era of a row between 1 and it, so the read by key refuses the ledger, and the read of a
/// repeat gives no row either. Break: the era compared with no check of its type.
#[test]
fn a_current_era_of_another_type_gives_no_row() {
    for (label, value) in [("TEXT", "'1'"), ("REAL", "1.0"), ("BLOB", "x'01'")] {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        written(&store, 1, "unchanged", &[]);
        {
            let connection = store.lock_for_tests();
            connection
                .execute_batch(&format!(
                    "DROP TRIGGER record_change_era_starts_once;
                         DROP TRIGGER record_change_era_moves_up;
                         DROP TRIGGER record_change_era_stays;
                         DROP TABLE record_change_era;
                         CREATE TABLE record_change_era (id INTEGER PRIMARY KEY, era);
                         INSERT INTO record_change_era (id, era) VALUES (1, {value});"
                ))
                .unwrap();
        }
        let read = store.record_change_of(&record_key(1));
        assert!(
            matches!(
                &read,
                Err(StoreError::Unreadable {
                    table: "record_change_era",
                    ..
                })
            ),
            "{label}: {read:?}"
        );
        let repeat = store.stored_record_change(&record_key(1), UnixSeconds::new(100));
        assert!(!matches!(repeat, Ok(Some(_))), "{label}: {repeat:?}");
    }
}

/// A row of an import reads back with its kind at each result, the counts in place of the
/// outcomes where it has an effect, and the line of the file of a refusal; a row of a change
/// reads with the kind `change`. Break: the counts read for a change, or the kind dropped from
/// the row.
#[test]
fn an_import_reads_back_with_its_kind_its_counts_and_its_file_line() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let place = |octet: u8| {
        RecordPlace::new(JournalPlace {
            journal: [octet; 16],
            sequence: 3,
        })
        .unwrap()
    };
    let counted = |added, removed| {
        let counts = RecordCounts {
            added,
            removed,
            in_effect: 2,
            skipped: 4,
        };
        RecordOutcomes::counted(counts, dns_proto::Serial::new(2026102001))
    };
    let settled = |settled| RecordResult::Settled {
        at: 100,
        body: AnswerBody::new(b"{}".to_vec()).unwrap(),
        settled,
    };
    let version = RecordsVersion::new([5; 16]);
    let moved: [(&str, &str); 4] = [
        ("added", "3"),
        ("removed", "1"),
        ("in_effect", "2"),
        ("skipped", "4"),
    ];
    let still: [(&str, &str); 2] = [("in_effect", "2"), ("skipped", "4")];
    let five = format!("x'{}'", "05".repeat(16));
    let line = RefusedLine::in_file(
        4_294_967_295,
        Excerpt::new("www.example.com. IN A 192.0.2.1").unwrap(),
    );
    type Case<'a> = (u8, &'a str, Vec<(&'a str, &'a str)>, RecordResult);
    let cases: Vec<Case<'_>> = vec![
        (
            1,
            "pending",
            moved.to_vec(),
            RecordResult::Pending {
                place: place(1),
                outcomes: counted(3, 1),
            },
        ),
        (
            2,
            "applied",
            [&moved[..], &[("version", five.as_str())]].concat(),
            settled(RecordSettled::Applied {
                place: place(2),
                outcomes: counted(3, 1),
                version: Some(version),
            }),
        ),
        (
            3,
            "unchanged",
            still.to_vec(),
            settled(RecordSettled::Unchanged {
                outcomes: counted(0, 0),
                version,
            }),
        ),
        (4, "not_held", vec![], settled(RecordSettled::NotHeld)),
        (
            5,
            "refused",
            vec![
                ("list", "'file'"),
                ("line", "4294967295"),
                ("excerpt", "'www.example.com. IN A 192.0.2.1'"),
            ],
            settled(RecordSettled::Refused {
                refusal: RecordRefusal::new("lifetime-differs", line).unwrap(),
                status: ProblemStatus::new(422).unwrap(),
            }),
        ),
        (
            6,
            "failed",
            moved.to_vec(),
            settled(RecordSettled::Failed {
                place: place(6),
                status: ProblemStatus::new(500).unwrap(),
            }),
        ),
        (
            7,
            "unknown",
            moved.to_vec(),
            settled(RecordSettled::Unknown { place: place(7) }),
        ),
    ];
    for (octet, result, extra, expected) in cases {
        written_of(&store, "import", octet, result, &extra);
        let row = store
            .stored_record_change(&record_key(octet), UnixSeconds::new(100))
            .unwrap()
            .unwrap();
        assert_eq!(row.result(), &expected, "{result}");
        assert_eq!(row.kind(), RecordKind::Import, "{result}");
        // `failed` and `unknown` clear the counts and keep the kind.
        let kept: (String, Option<i64>) = store
            .lock_for_tests()
            .query_row(
                "SELECT kind, added FROM record_changes WHERE key_id = ?1",
                [key(octet).as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let added = match result {
            "pending" | "applied" => Some(3),
            "unchanged" => Some(0),
            _ => None,
        };
        assert_eq!(kept, ("import".to_string(), added), "{result}");
    }
    written(&store, 8, "unchanged", &[]);
    let row = store
        .stored_record_change(&record_key(8), UnixSeconds::new(100))
        .unwrap()
        .unwrap();
    assert_eq!(row.kind(), RecordKind::Change);
    let RecordResult::Settled {
        settled: RecordSettled::Unchanged { outcomes, .. },
        ..
    } = row.result()
    else {
        panic!("{row:?}")
    };
    assert_eq!((outcomes.counts(), outcomes.lines().len()), (None, 2));
}

/// A row whose kind, counts or line break the pairing of migration 23, written past its
/// `CHECK`s, is unreadable inside its window: a kind that this build does not know, a count of
/// a change or of a refused import, an import with no counts or with outcomes, a count past
/// the range of a `u32`, an unchanged merge that adds or removes, and a line of the other route.
/// Break: any one rule of the pairing dropped from the read.
#[test]
fn a_row_that_breaks_the_pairing_of_its_kind_is_unreadable() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    store
        .lock_for_tests()
        .execute_batch(
            "PRAGMA ignore_check_constraints = ON;
                 PRAGMA foreign_keys = OFF;
                 DROP TRIGGER record_change_starts_unsettled;",
        )
        .unwrap();
    // The kind, the result, the columns beside its shape, and the start of the problem.
    // The table is STRICT, so a kind or a count of another type never goes in.
    type Case<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)], &'a str);
    let cases: [Case<'_>; 11] = [
        (
            "change",
            "unchanged",
            &[("kind", "'other'")],
            "a kind that this build",
        ),
        (
            "change",
            "unchanged",
            &[("kind", "'imports'")],
            "a column past its bound",
        ),
        (
            "change",
            "unchanged",
            &[("kind", "'change'"), ("added", "0")],
            "a count that",
        ),
        ("import", "refused", &[("skipped", "0")], "a count that"),
        (
            "import",
            "unchanged",
            &[("removed", "NULL")],
            "a merge without",
        ),
        (
            "import",
            "unchanged",
            &[("added", "1")],
            "an unchanged merge that adds",
        ),
        (
            "import",
            "unchanged",
            &[("removed", "2")],
            "an unchanged merge that adds",
        ),
        (
            "import",
            "unchanged",
            &[("outcomes", "x'00'")],
            "a column that its result",
        ),
        (
            "import",
            "unchanged",
            &[("skipped", "4294967296")],
            "a count past its range",
        ),
        (
            "import",
            "refused",
            &[("list", "'add'"), ("line", "1"), ("excerpt", "'a'")],
            "a line of a list in a merge",
        ),
        (
            "change",
            "refused",
            &[("list", "'file'"), ("line", "1"), ("excerpt", "'a'")],
            "a line of a file in a change",
        ),
    ];
    for (index, (kind, result, extra, problem)) in cases.into_iter().enumerate() {
        let octet = u8::try_from(index + 1).unwrap();
        let (state, reason) = match result {
            "refused" => ("failed", Some("a test")),
            _ => ("activated", None),
        };
        insert_command(&store, &command_of(key(octet)), state, reason);
        let mut columns = super::super::tests::whole_of(kind, result);
        columns.extend(extra.iter().map(|(name, value)| (*name, value.to_string())));
        let sql = row_sql(octet, result, &columns);
        store.lock_for_tests().execute(&sql, []).unwrap();
        let read = store.stored_record_change(&record_key(octet), UnixSeconds::new(100));
        let unreadable = matches!(
            &read,
            Err(StoreError::Unreadable { table: "record_changes", problem: found, .. })
                if found.starts_with(problem)
        );
        assert!(unreadable, "{kind} {result} {extra:?}: {read:?}");
    }
}
