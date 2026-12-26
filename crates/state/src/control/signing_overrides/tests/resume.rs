//! The ends of the signing that a person clears.

use super::*;

/// An override of the way `asked`, with its end where there is one.
fn put(
    ledger: &ControlStore,
    (name, audit): (&str, [u8; 16]),
    asked: OverrideWay,
    end: Option<OverrideEnd<'_>>,
    at: UnixSeconds,
) {
    let name = command(name);
    let new = NewOverride {
        audit,
        asked,
        ..new(&name, 0, APEX)
    };
    ledger.record_override(&new, at).unwrap();
    if let Some(end) = end {
        ledger.end_override(&new, end, at).unwrap();
    }
}

fn applied(ledger: &ControlStore, name: &str, audit: u8, asked: OverrideWay, at: UnixSeconds) {
    let end = Some(OverrideEnd::Applied("done"));
    put(ledger, (name, [audit; 16]), asked, end, at);
}

fn resume(command: &CommandId, audit: u8) -> NewOverride<'_> {
    NewOverride {
        asked: OverrideWay::Resume,
        ..new(command, audit, APEX)
    }
}

/// The ids of the ends that are open at [`APEX`], by their first octet, with their mark.
fn open_at(ledger: &ControlStore) -> (Vec<u8>, Option<EndsMark>) {
    let open = ledger.open_ends(APEX).unwrap();
    let ids = open.iter().flat_map(|open| &open.rows);
    (
        ids.map(|row| row.audit[0]).collect(),
        open.as_ref().map(|open| open.mark),
    )
}

fn changed(result: Result<(), StoreError>) -> bool {
    matches!(result, Err(StoreError::EndsChanged { apex }) if apex == "home.arpa.")
}

/// The rows of `table`.
fn count(ledger: &ControlStore, table: &str) -> i64 {
    let connection = ledger.lock_for_tests();
    let sql = format!("SELECT COUNT(*) FROM {table}");
    connection.query_row(&sql, [], |row| row.get(0)).unwrap()
}

/// A `leave` or a `delete` that was applied, or whose end is not known, is an open end, and only an
/// applied `resume` clears it. One `resume` clears each of them.
/// Breaks: the state of an end, or its way, is not asked. An end at `unknown` is not open. The state
/// of the `resume` is not asked. Only the first end is named.
#[test]
fn an_applied_resume_clears_each_end_that_it_names() {
    for end in [
        OverrideEnd::Failed("no"),
        OverrideEnd::Unknown,
        OverrideEnd::Applied("signed"),
    ] {
        let (_dir, ledger) = ledger();
        put(
            &ledger,
            ("a", [1; 16]),
            OverrideWay::Leave,
            Some(OverrideEnd::Failed("no")),
            AT,
        );
        applied(&ledger, "c", 3, OverrideWay::Serve, AT);
        assert_eq!(open_at(&ledger), (vec![], None));
        applied(&ledger, "d", 5, OverrideWay::Leave, AT);
        applied(&ledger, "e", 4, OverrideWay::Delete, AT);
        put(
            &ledger,
            ("b", [2; 16]),
            OverrideWay::Delete,
            Some(OverrideEnd::Unknown),
            AT,
        );
        let (ids, mark) = open_at(&ledger);
        assert_eq!(ids, [2, 4, 5]);
        assert_eq!(ledger.open_ends(OTHER).unwrap(), None);

        let name = command("r");
        let new = resume(&name, 6);
        ledger.record_resume(&new, mark.unwrap(), AT).unwrap();
        assert_eq!(open_at(&ledger), (vec![2, 4, 5], mark), "at received");
        ledger.end_override(&new, end, AT).unwrap();
        let left = match end {
            OverrideEnd::Applied(_) => (vec![], None),
            _ => (vec![2, 4, 5], mark),
        };
        assert_eq!(open_at(&ledger), left, "{end:?}");
    }
}

/// An end after a `resume` is open, whatever the clock and the order of the ids say.
/// Break: the newest row by its time decides.
#[test]
fn no_time_decides_what_is_open() {
    let times = [
        [AT, AT, AT],
        [AT, LATER, AT],
        [LATER, LATER, AT],
        [AT, AT, LATER],
    ];
    for [first, cleared, again] in times {
        for ids in [[1, 2, 3], [3, 2, 1], [2, 3, 1], [2, 1, 3]] {
            let (_dir, ledger) = ledger();
            applied(&ledger, "a", ids[0], OverrideWay::Leave, first);
            let name = command("r");
            let new = resume(&name, ids[1]);
            let mark = open_at(&ledger).1.unwrap();
            ledger.record_resume(&new, mark, cleared).unwrap();
            ledger
                .end_override(&new, OverrideEnd::Applied("signed"), cleared)
                .unwrap();
            assert_eq!(open_at(&ledger).1, None);
            applied(&ledger, "b", ids[2], OverrideWay::Leave, again);
            assert_eq!(open_at(&ledger).0, [ids[2]], "{ids:?}");
        }
    }
}

/// A `resume` goes in only with the mark of exactly the ends that are open, and a refused one writes
/// nothing.
/// Breaks: the mark is not compared. The mark is the count. The mark has no apex. A mark is taken
/// where no end is open.
#[test]
fn a_mark_names_exactly_the_open_ends() {
    let (_dir, ledger) = ledger();
    applied(&ledger, "a", 1, OverrideWay::Leave, AT);
    let one = open_at(&ledger).1.unwrap();
    applied(&ledger, "b", 2, OverrideWay::Delete, AT);
    let both = open_at(&ledger).1.unwrap();
    let names = ["r", "s", "t"].map(command);
    assert!(changed(ledger.record_resume(
        &resume(&names[0], 7),
        one,
        AT
    )));
    assert_eq!(count(&ledger, "signing_overrides"), 2);
    assert_eq!(count(&ledger, "signing_cleared"), 0);
    let new = resume(&names[0], 7);
    ledger.record_resume(&new, both, AT).unwrap();
    ledger
        .end_override(&new, OverrideEnd::Applied("signed"), AT)
        .unwrap();
    // No end is open, so no mark fits, the one of an empty set included.
    let empty = EndsMark::of(APEX, std::iter::empty());
    for mark in [both, empty] {
        assert!(changed(ledger.record_resume(
            &resume(&names[1], 8),
            mark,
            AT
        )));
    }
    // One end again, as at the first mark, and another one.
    applied(&ledger, "c", 3, OverrideWay::Leave, AT);
    assert!(changed(ledger.record_resume(
        &resume(&names[1], 8),
        one,
        AT
    )));
    let mark = open_at(&ledger).1.unwrap();
    assert_ne!(mark, one);
    let ids = [[3; 16]];
    assert_ne!(mark, EndsMark::of(OTHER, ids.iter()));
    ledger
        .record_resume(&resume(&names[1], 8), mark, AT)
        .unwrap();
    assert!(matches!(
        ledger.record_resume(&resume(&names[2], 9), mark, AT),
        Err(StoreError::OverrideOpen { .. })
    ));
}

/// The text of a mark is 32 hex digits in lower case, and it reads back. The octets come from
/// another program.
/// Breaks: the apex or its length is left out of the digest. An upper case digit reads.
#[test]
fn a_mark_has_one_text() {
    let ids = [[1; 16], [2; 16]];
    let mark = EndsMark::of(APEX, ids.iter());
    let text = "a2ab6a2efeb918df3f045180d6eae3e2";
    assert_eq!(mark.to_string(), text);
    assert_eq!(EndsMark::from_text(text), Some(mark));
    let upper = text.to_uppercase();
    let long = format!("{text}0");
    let odd = format!("{}g", &text[..31]);
    let wide = format!("{}\u{e9}", &text[..30]);
    for bad in ["", &text[..31], &long, &upper, &odd, &wide] {
        assert_eq!(EndsMark::from_text(bad), None, "{bad}");
    }
}

/// A `resume` with no names never clears and never stands: each way to write one is refused. One
/// that was not carried out gets its row.
/// Breaks: each refusal left out.
#[test]
fn a_resume_never_stands_with_no_names() {
    let (_dir, ledger) = ledger();
    applied(&ledger, "a", 1, OverrideWay::Leave, AT);
    let mark = open_at(&ledger).1.unwrap();
    let name = command("r");
    let refused = |result: Result<(), StoreError>| {
        assert!(
            matches!(result, Err(StoreError::Refused { .. })),
            "{result:?}"
        );
    };
    refused(ledger.record_override(&resume(&name, 2), AT));
    let applied = OverrideEnd::Applied("signed");
    refused(
        ledger
            .end_override(&resume(&name, 2), applied, AT)
            .map(drop),
    );
    refused(ledger.record_resume(&new(&name, 2, APEX), mark, AT));
    assert_eq!(ledger.signing_override(&name).unwrap(), None);
    let failed = OverrideEnd::Failed("not carried out");
    ledger.end_override(&resume(&name, 2), failed, AT).unwrap();
    assert_eq!(open_at(&ledger).0, [1]);
}

/// A name in a damaged ledger clears nothing where its row is no applied `resume` of the same apex,
/// and a `resume` that lost its names is never applied.
/// Breaks: the way of the row, or its apex, is not asked. A settlement asks for no name.
#[test]
fn a_damaged_name_clears_nothing() {
    let (_dir, ledger) = ledger();
    applied(&ledger, "a", 1, OverrideWay::Leave, AT);
    let open = open_at(&ledger);
    let link = |resume: u8, cleared: u8| {
        let sql = "INSERT INTO signing_cleared (resume, cleared) VALUES (?1, ?2)";
        let ids = params![[resume; 16], [cleared; 16]];
        ledger.lock_for_tests().execute(sql, ids).unwrap();
    };
    applied(&ledger, "s", 2, OverrideWay::Serve, AT);
    link(2, 1);
    assert_eq!(open_at(&ledger), open, "a serve");

    let (end, other) = (command("e"), command("o"));
    let leave = NewOverride {
        asked: OverrideWay::Leave,
        ..new(&end, 3, OTHER)
    };
    ledger.record_override(&leave, AT).unwrap();
    ledger
        .end_override(&leave, OverrideEnd::Applied("done"), AT)
        .unwrap();
    let resumed = NewOverride {
        asked: OverrideWay::Resume,
        ..new(&other, 4, OTHER)
    };
    let mark = ledger.open_ends(OTHER).unwrap().unwrap().mark;
    ledger.record_resume(&resumed, mark, AT).unwrap();
    ledger
        .end_override(&resumed, OverrideEnd::Applied("signed"), AT)
        .unwrap();
    assert_eq!(ledger.open_ends(OTHER).unwrap(), None);
    link(4, 1);
    assert_eq!(open_at(&ledger), open, "another apex");

    let name = command("r");
    let new = resume(&name, 5);
    ledger.record_resume(&new, open.1.unwrap(), AT).unwrap();
    ledger
        .lock_for_tests()
        .execute("DELETE FROM signing_cleared WHERE resume = ?1", [[5; 16]])
        .unwrap();
    let settled = ledger.end_override(&new, OverrideEnd::Applied("signed"), AT);
    assert!(
        matches!(settled, Err(StoreError::Refused { .. })),
        "{settled:?}"
    );
    let row = ledger.signing_override(&name).unwrap().unwrap();
    assert_eq!(row.state, AuditState::Received);
    let ended = ledger.end_override(&new, OverrideEnd::Failed("no"), AT);
    assert_eq!(ended.unwrap().state, AuditState::Failed);
}

/// A write of a name that fails takes the row of the `resume` with it.
/// Break: the row and its names go in with two transactions.
#[test]
fn a_resume_and_its_names_go_in_together() {
    let (_dir, ledger) = ledger();
    applied(&ledger, "a", 1, OverrideWay::Leave, AT);
    applied(&ledger, "b", 2, OverrideWay::Delete, AT);
    let mark = open_at(&ledger).1.unwrap();
    ledger
        .lock_for_tests()
        .execute_batch(
            "CREATE TEMP TRIGGER fails BEFORE INSERT ON main.signing_cleared
                 WHEN NEW.cleared = CAST(x'02020202020202020202020202020202' AS BLOB)
             BEGIN SELECT RAISE(ABORT, 'full'); END;",
        )
        .unwrap();
    let name = command("r");
    ledger
        .record_resume(&resume(&name, 3), mark, AT)
        .unwrap_err();
    assert_eq!(ledger.signing_override(&name).unwrap(), None);
    assert_eq!(count(&ledger, "signing_cleared"), 0);
}

/// A copy of the ledger for a restore keeps what each `resume` clears.
/// Break: `signing_cleared` is no table of the part.
#[test]
fn a_copy_of_the_ledger_keeps_the_names() {
    let (dir, ledger) = ledger();
    applied(&ledger, "a", 1, OverrideWay::Leave, AT);
    let name = command("r");
    let new = resume(&name, 2);
    let mark = open_at(&ledger).1.unwrap();
    ledger.record_resume(&new, mark, AT).unwrap();
    ledger
        .end_override(&new, OverrideEnd::Applied("signed"), AT)
        .unwrap();
    applied(&ledger, "b", 3, OverrideWay::Leave, AT);
    let expected = open_at(&ledger);
    assert_eq!(expected.0, [3]);
    drop(ledger);
    let (to, files) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let copy = ControlStore::node_copy(dir.path(), (to.path(), files.path())).unwrap();
    assert_eq!(copy.ledger, crate::NodeLedger::Copied);
    assert_eq!(open_at(&copy.store), expected);
}

/// A ledger at version 25 keeps each row of the overrides, in each state, and each command. A build
/// that knows 25 refuses the ledger after it.
/// Breaks: a column left out of the move. The index of the rows at `received` is not made again.
#[test]
fn a_ledger_of_version_25_keeps_its_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let rows = |connection: &Connection| -> Vec<String> {
        let mut statement = connection
            .prepare(
                "SELECT hex(audit) || command || hex(apex) || asked || actor || shown || said
                     || state || ifnull(result, '-') || received_at || ifnull(settled_at, '-')
                     || proofs
                 FROM signing_overrides ORDER BY audit",
            )
            .unwrap();
        let found = statement.query_map([], |row| row.get(0)).unwrap();
        found.collect::<Result<_, _>>().unwrap()
    };
    let connection = open(&path, Durability::Flush, &MIGRATIONS[..25]).unwrap();
    connection
        .execute_batch(
            "INSERT INTO signing_overrides VALUES
                 (randomblob(16), 'a', x'0161', 'serve', 'one', 's1', 'w1', 'received', NULL, 1, NULL, 0),
                 (randomblob(16), 'b', x'0162', 'leave', 'two', 's2', 'w2', 'applied', 'r2', 2, 5, 1),
                 (randomblob(16), 'c', x'0163', 'delete', 'three', 's3', 'w3', 'failed', 'r3', 3, 6, 2),
                 (randomblob(16), 'd', x'0164', 'serve', 'four', 's4', 'w4', 'unknown', NULL, 4, 7, 3);
             INSERT INTO commands (id, origin, actor, summary, state, received_at)
                 VALUES ('kept', 'api', 'operator', 'a change', 'received', 1);",
        )
        .unwrap();
    let before = rows(&connection);
    assert_eq!(before.len(), 4);
    drop(connection);
    let ledger = crate::state_file::testing::control(dir.path()).unwrap();
    let connection = ledger.lock_for_tests();
    assert_eq!(rows(&connection), before);
    let empty: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM commands
             WHERE id = 'kept' AND signing_act IS NULL AND signing_apex IS NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(empty, 1);
    let second = connection.execute(
        "INSERT INTO signing_overrides (audit, command, apex, asked, actor, shown, said, state,
             received_at) VALUES (randomblob(16), 'e', x'0161', 'leave', 'x', '', '', 'received', 9)",
        [],
    );
    assert!(second.is_err(), "two rows at received for one apex");
    drop(connection);
    drop(ledger);
    let refused = open(&path, Durability::Flush, &MIGRATIONS[..25]).unwrap_err();
    assert!(
        matches!(
            refused,
            StoreError::PartFromTheFuture {
                part: "control",
                found: 27,
                known: 25,
                ..
            }
        ),
        "{refused:?}"
    );
}

/// A fault after the table of the overrides was built again leaves version 25 whole, and the next
/// start does the step.
/// Break: the step runs with no transaction.
#[test]
fn a_cut_step_leaves_version_25_whole() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = open(&path, Durability::Flush, &MIGRATIONS[..25]).unwrap();
    connection
        .execute_batch(
            "INSERT INTO signing_overrides VALUES
                 (x'01010101010101010101010101010101', 'a', x'046865726500', 'leave', 'one', 's',
                  'w', 'applied', 'r', 1, 2, 1);
             CREATE TABLE signing_cleared (in_the_way INTEGER) STRICT;",
        )
        .unwrap();
    let whole = |connection: &Connection| -> Vec<String> {
        let mut statement = connection
            .prepare(
                "SELECT name || ifnull(sql, '') FROM sqlite_schema
                 UNION ALL SELECT hex(audit) || command || asked || state FROM signing_overrides
                 UNION ALL SELECT part || version FROM schema_parts ORDER BY 1",
            )
            .unwrap();
        let found = statement.query_map([], |row| row.get(0)).unwrap();
        found.collect::<Result<_, _>>().unwrap()
    };
    let before = whole(&connection);
    drop(connection);
    open(&path, Durability::Flush, MIGRATIONS).unwrap_err();
    let connection = Connection::open(&path).unwrap();
    assert_eq!(whole(&connection), before);
    connection
        .execute_batch("DROP TABLE signing_cleared")
        .unwrap();
    drop(connection);
    drop(open(&path, Durability::Flush, MIGRATIONS).unwrap());
    let ledger = crate::state_file::testing::control(dir.path()).unwrap();
    let row = ledger.signing_override(&command("a")).unwrap().unwrap();
    assert_eq!((row.audit, row.state), ([1; 16], AuditState::Applied));
}

/// The act and the apex of a command stand together or not at all, and the act is one of two words.
/// Breaks: each `CHECK` left out.
#[test]
fn a_command_has_an_act_and_an_apex_or_neither() {
    let (_dir, ledger) = ledger();
    let connection = ledger.lock_for_tests();
    let put = |act: Option<&str>, apex: Option<&str>| {
        connection.execute(
            "INSERT INTO commands (id, origin, summary, state, received_at, signing_act,
                 signing_apex) VALUES (hex(randomblob(8)), 'api', 's', 'received', 1, ?1, ?2)",
            params![act, apex],
        )
    };
    for (act, apex) in [
        (None, None),
        (Some("import"), Some("home.arpa.")),
        (Some("new-key"), Some("home.arpa.")),
    ] {
        put(act, apex).unwrap();
    }
    for (act, apex) in [
        (None, Some("home.arpa.")),
        (Some("import"), None),
        (Some("import"), Some("")),
        (Some("other"), Some("home.arpa.")),
    ] {
        assert!(put(act, apex).is_err(), "{act:?} {apex:?}");
    }
}

/// A page of the acts on the signing reads an index in its order, and so does the look at the open
/// ends of an apex.
/// Break: each index left out.
#[test]
fn each_read_has_its_index() {
    let (_dir, ledger) = ledger();
    let connection = ledger.lock_for_tests();
    let ends = format!("SELECT ended.audit {}", OPEN_ENDS.replace("?1", "x'0161'"));
    let acts = "SELECT id FROM commands WHERE signing_act IS NOT NULL";
    let plans = [
        (
            format!("{acts} ORDER BY received_at DESC, id DESC LIMIT 9"),
            "commands_signing_acts",
        ),
        (
            format!("{acts} AND signing_apex = 'a.' ORDER BY received_at DESC, id DESC LIMIT 9"),
            "commands_signing_acts_by_apex",
        ),
        (
            String::from(
                "SELECT command FROM signing_overrides
                 ORDER BY received_at DESC, audit DESC LIMIT 9",
            ),
            "signing_overrides_by_time",
        ),
        (
            String::from(
                "SELECT command FROM signing_overrides WHERE apex = x'0161'
                 ORDER BY received_at DESC, audit DESC LIMIT 9",
            ),
            "signing_overrides_by_apex",
        ),
        (ends, "signing_overrides_by_apex"),
    ];
    for (sql, index) in plans {
        let mut statement = connection
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap();
        let steps = statement.query_map([], |row| row.get(3)).unwrap();
        let steps: Vec<String> = steps.collect::<Result<_, _>>().unwrap();
        let words: Vec<&str> = steps.iter().flat_map(|step| step.split(' ')).collect();
        assert!(words.contains(&index), "{sql}: {steps:?}");
        assert!(
            sql.contains("ended") || !steps.iter().any(|step| step.contains("TEMP B-TREE")),
            "{sql}: {steps:?}"
        );
        assert!(
            !steps.iter().any(|step| step.starts_with("SCAN ended")),
            "{steps:?}"
        );
    }
}
