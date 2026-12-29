use rusqlite::Connection;
use tadoru_core::{Acting, CommandId, UnixSeconds, WayIn};

use super::super::{Durability, MIGRATIONS, open};
use super::*;
use crate::state_file::STATE_FILE as FILE;

mod resume;
mod words;

const AT: UnixSeconds = UnixSeconds::new(1_800_000_000);
const LATER: UnixSeconds = UnixSeconds::new(1_800_000_100);
const APEX: &[u8] = b"\x04home\x04arpa\x00";
const OTHER: &[u8] = b"\x04test\x00";

fn ledger() -> (tempfile::TempDir, ControlStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    (dir, store)
}

fn command(text: &str) -> CommandId {
    CommandId::new(text).unwrap()
}

fn root() -> &'static Acting {
    static ROOT: std::sync::LazyLock<Acting> = std::sync::LazyLock::new(|| Acting::socket("uid:0"));
    &ROOT
}

/// The words of `row` as they went in.
fn words(row: &OverrideRow) -> (OverrideWay, &str, &str, &str) {
    (row.asked, &row.actor, &row.shown, &row.said)
}

fn new<'a>(command: &'a CommandId, audit: u8, apex: &'a [u8]) -> NewOverride<'a> {
    NewOverride {
        audit: [audit; 16],
        command,
        apex,
        asked: OverrideWay::Serve,
        actor: "uid:0",
        by: root(),
        shown: "held since the restore",
        said: "the parent shows no DS",
    }
}

/// The octets of the log of the file in `dir`.
fn log(dir: &tempfile::TempDir) -> Vec<u8> {
    std::fs::read(dir.path().join(format!("{FILE}-wal"))).unwrap_or_default()
}

fn taken<T: std::fmt::Debug>(result: Result<T, StoreError>) -> bool {
    matches!(result, Err(StoreError::OverrideTaken { .. }))
}

/// A row goes in at `received` with what the person saw, and its end has columns of its own. The
/// words of a later call change nothing.
/// Break: the end writes the words of its caller.
#[test]
fn an_override_keeps_what_the_person_saw() {
    for asked in [OverrideWay::Serve, OverrideWay::Leave, OverrideWay::Delete] {
        let (_dir, ledger) = ledger();
        let name = command("c");
        let first = NewOverride {
            asked,
            ..new(&name, 1, APEX)
        };
        ledger.record_override(&first, AT).unwrap();
        let row = ledger.signing_override(&name).unwrap().unwrap();
        assert_eq!(words(&row), (asked, first.actor, first.shown, first.said));
        assert_eq!((row.state, &row.result), (AuditState::Received, &None));
        assert_eq!((row.received_at, row.settled_at), (AT, None));
        assert_eq!(ledger.received_overrides().unwrap(), [row]);
        let changed = NewOverride {
            actor: "uid:7",
            shown: "not held",
            said: "the parent shows a DS",
            ..first
        };
        let ended = ledger
            .end_override(&changed, OverrideEnd::Applied("serial 8"), LATER)
            .unwrap();
        assert_eq!(words(&ended), (asked, first.actor, first.shown, first.said));
        assert_eq!(ended.state, AuditState::Applied);
        assert_eq!(ended.result.as_deref(), Some("serial 8"));
        assert_eq!((ended.received_at, ended.settled_at), (AT, Some(LATER)));
        assert_eq!(ledger.signing_override(&name).unwrap(), Some(ended));
        assert_eq!(ledger.received_overrides().unwrap(), []);
    }
}

/// The first end of a row stays, and each call writes to the log, because the sync of its commit is
/// what proves the row. Where the first write left no row, the end makes it.
/// Breaks: a later end changes the row. An end that is there already writes nothing.
#[test]
fn an_end_stays_and_each_call_is_a_real_write() {
    let ends = [
        OverrideEnd::Applied("a"),
        OverrideEnd::Failed("f"),
        OverrideEnd::Unknown,
    ];
    for first in ends {
        for is_recorded in [true, false] {
            let (dir, ledger) = ledger();
            let name = command("c");
            let new = new(&name, 1, APEX);
            if is_recorded {
                ledger.record_override(&new, AT).unwrap();
            }
            let row = ledger.end_override(&new, first, AT).unwrap();
            assert_eq!((row.state, row.result.as_deref()), first.parts());
            for end in ends.into_iter().chain(ends) {
                let before = log(&dir);
                assert_eq!(ledger.end_override(&new, end, LATER).unwrap(), row);
                assert_ne!(log(&dir), before, "{first:?} {end:?}");
            }
        }
    }
}

/// The end of a signing that was applied takes later words of the same end, because its key file gets its
/// retired name after it. Its state and its time stay, and so does each other end.
/// Breaks: the words stay. A failure replaces the end. Each way takes later words.
#[test]
fn an_applied_end_of_a_signing_takes_later_words() {
    use OverrideEnd::{Applied, Failed, Unknown};
    for (asked, first, later, expected) in [
        (OverrideWay::Leave, Applied("a"), Applied("b"), "b"),
        (OverrideWay::Leave, Applied("a"), Failed("b"), "a"),
        (OverrideWay::Leave, Failed("a"), Applied("b"), "a"),
        (OverrideWay::Serve, Applied("a"), Applied("b"), "a"),
        (OverrideWay::Delete, Applied("a"), Applied("b"), "a"),
    ] {
        let case = format!("{asked:?} {first:?} {later:?}");
        let (_dir, ledger) = ledger();
        let name = command("c");
        let new = NewOverride {
            asked,
            ..new(&name, 1, APEX)
        };
        ledger.record_override(&new, AT).unwrap();
        let row = ledger.end_override(&new, first, AT).unwrap();
        let now = ledger.end_override(&new, later, LATER).unwrap();
        assert_eq!(now.result.as_deref(), Some(expected), "{case}");
        assert_eq!((now.state, now.settled_at), (row.state, row.settled_at));
        let unknown = ledger.end_override(&new, Unknown, LATER).unwrap();
        assert_eq!(unknown, now, "{case}");
    }
}

/// An apex has one override at `received` at a time. Another apex, and the same one after the end,
/// take a new one.
/// Break: the look at the open row left out, and the index gives an error that names no apex.
#[test]
fn an_apex_has_one_open_override() {
    let (_dir, ledger) = ledger();
    let names = ["a", "b", "c", "d"].map(command);
    ledger
        .record_override(&new(&names[0], 1, APEX), AT)
        .unwrap();
    let refused = ledger.record_override(&new(&names[1], 2, APEX), AT);
    assert!(
        matches!(&refused, Err(StoreError::OverrideOpen { apex }) if apex == "home.arpa."),
        "{refused:?}"
    );
    ledger
        .record_override(&new(&names[2], 3, OTHER), LATER)
        .unwrap();
    let open = ledger.received_overrides().unwrap();
    let found: Vec<_> = open.iter().map(|row| row.command.as_str()).collect();
    assert_eq!(found, ["a", "c"]);
    let failed = OverrideEnd::Failed("p");
    ledger.settle_override(&open[0], failed, LATER).unwrap();
    ledger
        .record_override(&new(&names[3], 4, APEX), AT)
        .unwrap();
}

/// A command and an audit id name one override. An end for another apex, way or audit id of the same
/// command is refused, and the row stays.
/// Breaks: each of the three left out of the comparison. An end with a stray audit id makes a row.
#[test]
fn a_command_names_one_override() {
    let (_dir, ledger) = ledger();
    let (name, other) = (command("c"), command("d"));
    let first = new(&name, 1, APEX);
    ledger.record_override(&first, AT).unwrap();
    let row = ledger.signing_override(&name).unwrap();
    for new in [
        new(&name, 2, OTHER),
        new(&name, 1, OTHER),
        new(&other, 1, OTHER),
    ] {
        assert!(taken(ledger.record_override(&new, AT)), "{new:?}");
    }
    for new in [
        new(&name, 2, APEX),
        new(&name, 1, OTHER),
        new(&other, 1, APEX),
        NewOverride {
            asked: OverrideWay::Leave,
            ..first
        },
    ] {
        let end = ledger.end_override(&new, OverrideEnd::Applied("x"), AT);
        assert!(taken(end), "{new:?}");
    }
    assert_eq!(ledger.signing_override(&name).unwrap(), row);
    assert_eq!(ledger.signing_override(&other).unwrap(), None);
}

/// A text at its limit goes in, and one octet more is refused, counted in octets. A result is cut,
/// because the end of an override must never fail for its words.
/// Breaks: the limits count characters. A long problem is refused.
#[test]
fn the_texts_have_a_limit() {
    let (_dir, ledger) = ledger();
    let (name, at_limit) = (command("c"), "\u{e9}".repeat(MAX_TEXT / 2));
    let long = format!("{at_limit}x");
    let good = NewOverride {
        actor: &at_limit,
        shown: &at_limit,
        said: &at_limit,
        ..new(&name, 1, APEX)
    };
    let bad = [
        NewOverride {
            actor: &long,
            ..good
        },
        NewOverride {
            shown: &long,
            ..good
        },
        NewOverride {
            said: &long,
            ..good
        },
        NewOverride { actor: "", ..good },
        NewOverride {
            apex: b"\x04HOME\x00",
            ..good
        },
        NewOverride { apex: b"", ..good },
    ];
    for new in bad {
        let recorded = ledger.record_override(&new, AT);
        assert!(
            matches!(recorded, Err(StoreError::Refused { .. })),
            "{recorded:?}"
        );
        let ended = ledger.end_override(&new, OverrideEnd::Unknown, AT);
        assert!(
            matches!(ended, Err(StoreError::Refused { .. })),
            "{ended:?}"
        );
    }
    assert_eq!(ledger.signing_override(&name).unwrap(), None);
    ledger.record_override(&good, AT).unwrap();
    let row = ledger
        .end_override(&good, OverrideEnd::Failed(&format!("x{at_limit}")), AT)
        .unwrap();
    assert_eq!(row.result.unwrap().len(), MAX_TEXT - 1);
    assert_eq!(row.said, at_limit);
}

/// A value that no build of this version writes does not read, for one row and for the open ones.
/// Break: the read passes over the value.
#[test]
fn a_damaged_row_does_not_read() {
    for change in [
        "state = 'other'",
        "asked = 'other'",
        "apex = x'0441'",
        "audit = x'01'",
        "command = ''",
        "settled_at = 5",
        "result = 'r'",
        "said = CAST(x'ff' AS TEXT)",
    ] {
        let (_dir, ledger) = ledger();
        let name = command("c");
        ledger.record_override(&new(&name, 1, APEX), AT).unwrap();
        ledger
            .lock_for_tests()
            .execute_batch(&format!(
                "PRAGMA ignore_check_constraints = ON;
                 UPDATE signing_overrides SET {change};"
            ))
            .unwrap();
        let read = match change {
            "command = ''" | "state = 'other'" => {
                ledger
                    .lock_for_tests()
                    .execute_batch("DROP INDEX signing_overrides_received")
                    .unwrap();
                let connection = ledger.lock_for_tests();
                connection
                    .query_row(
                        &format!("SELECT {COLUMNS} FROM signing_overrides"),
                        [],
                        |row| Ok(super::read(row)),
                    )
                    .unwrap()
                    .map(drop)
            }
            _ => ledger.received_overrides().map(drop),
        };
        assert!(
            matches!(read, Err(StoreError::Unreadable { .. })),
            "{change}: {read:?}"
        );
    }
}

/// A ledger at version 24 gets the table, empty, and keeps its rows. A build that knows 24 refuses
/// the ledger after it.
/// Break: the table goes into step 24.
#[test]
fn a_ledger_of_version_24_gets_the_table() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = open(&path, Durability::Flush, &MIGRATIONS[..24]).unwrap();
    connection
        .execute(
            "INSERT INTO journal_highest (journal, sequence) VALUES (zeroblob(16), 9)",
            [],
        )
        .unwrap();
    drop(connection);
    let ledger = crate::state_file::testing::control(dir.path()).unwrap();
    assert_eq!(ledger.received_overrides().unwrap(), []);
    let name = command("c");
    ledger.record_override(&new(&name, 1, APEX), AT).unwrap();
    drop(ledger);
    let read = |sql: &str| -> i64 {
        Connection::open(&path)
            .unwrap()
            .query_row(sql, [], |row| row.get(0))
            .unwrap()
    };
    assert_eq!(read("SELECT sequence FROM journal_highest"), 9);
    assert_eq!(read("SELECT COUNT(*) FROM signing_overrides"), 1);
    let refused = open(&path, Durability::Flush, &MIGRATIONS[..24]).unwrap_err();
    assert!(
        matches!(
            refused,
            StoreError::PartFromTheFuture {
                part: "control",
                found: 34,
                known: 24,
                ..
            }
        ),
        "{refused:?}"
    );
}

/// The row of an override has who asked for it, from the first write and from an end that makes the
/// row. The end of a row changes none of the facts.
/// Breaks: the insert leaves one out. The end of a row clears or writes them.
#[test]
fn an_override_holds_who_asked() {
    let client = "2001:db8::7".parse().unwrap();
    let alice = Acting::session("a-1", "alice", "s-1", Some(client));
    let (_dir, ledger) = ledger();
    let (first, late, none) = (command("c1"), command("c2"), command("c3"));
    let asks = |name| NewOverride {
        by: &alice,
        ..new(name, 1, APEX)
    };
    ledger.record_override(&asks(&first), AT).unwrap();
    let row = ledger.signing_override(&first).unwrap().unwrap();
    let applied = OverrideEnd::Applied("done");
    ledger.settle_override(&row, applied, LATER).unwrap();
    let made = NewOverride {
        audit: [2; 16],
        ..asks(&late)
    };
    ledger.end_override(&made, applied, LATER).unwrap();
    let given = Given {
        id: Some(String::from("a-1")),
        name: Some(String::from("alice")),
        how: Some(WayIn::Session),
        credential: Some(String::from("s-1")),
        client: Some(client),
    };
    for name in [&first, &late] {
        assert_eq!(ledger.override_given(name).unwrap(), Some(given.clone()));
    }
    assert_eq!(ledger.override_given(&none).unwrap(), None);

    let long = Acting::socket("u".repeat(MAX_TEXT + 1));
    let refused = NewOverride {
        by: &long,
        audit: [3; 16],
        ..new(&none, 3, APEX)
    };
    assert!(ledger.record_override(&refused, AT).is_err());
    assert_eq!(ledger.signing_override(&none).unwrap(), None);
}

/// No value in the columns of who asked stops the read of a row, the list that a start settles, or the
/// end of the row.
/// Break: the row reads the facts too.
#[test]
fn no_fact_of_who_asked_stops_a_row() {
    let (dir, ledger) = ledger();
    let name = command("c");
    ledger.record_override(&new(&name, 1, APEX), AT).unwrap();
    let file = Connection::open(dir.path().join(FILE)).unwrap();
    file.execute_batch(
        "UPDATE signing_overrides SET how = 'oidc', client = 'nowhere',
             actor_id = CAST(x'c328ff' AS TEXT)",
    )
    .unwrap();
    assert!(ledger.override_given(&name).is_err());
    let row = ledger.signing_override(&name).unwrap().unwrap();
    assert_eq!(
        ledger.received_overrides().unwrap(),
        std::slice::from_ref(&row)
    );
    let ended = ledger.settle_override(&row, OverrideEnd::Applied("done"), LATER);
    assert_eq!(ended.unwrap().state, AuditState::Applied);

    file.execute_batch("UPDATE signing_overrides SET actor_id = 'uid:0'")
        .unwrap();
    let given = ledger.override_given(&name).unwrap().unwrap();
    assert_eq!((given.how, given.client), (None, None));
    assert_eq!(given.id.as_deref(), Some("uid:0"));
}

/// The statements that give the table of the overrides the form of the versions 26 to 30, with its rows. A
/// start compares the text of each table with its version before it does a step.
pub(in crate::control) fn table_of_30() -> &'static str {
    let end = MIGRATION_26
        .find("    -- Which ends of the signing")
        .unwrap();
    &MIGRATION_26[..end]
}

/// A row from before the columns of who asked reads with none of the facts, and it gets its end. The
/// end of a row that the ledger gave makes no row.
/// Breaks: a column has a default. The end of a lost row makes one.
#[test]
fn an_older_row_has_no_facts() {
    let (dir, ledger) = ledger();
    let name = command("c");
    ledger.record_override(&new(&name, 1, APEX), AT).unwrap();
    ledger.close().unwrap();
    let file = Connection::open(dir.path().join(FILE)).unwrap();
    file.execute_batch(&format!(
        "{} UPDATE schema_parts SET version = 30 WHERE part = 'control';",
        table_of_30()
    ))
    .unwrap();
    drop(file);

    let ledger = crate::state_file::testing::control(dir.path()).unwrap();
    assert_eq!(
        ledger.override_given(&name).unwrap(),
        Some(Given::default())
    );
    let row = ledger.signing_override(&name).unwrap().unwrap();
    assert_eq!(
        words(&row),
        (
            OverrideWay::Serve,
            "uid:0",
            "held since the restore",
            "the parent shows no DS"
        )
    );
    let applied = OverrideEnd::Applied("done");
    ledger.settle_override(&row, applied, LATER).unwrap();
    assert_eq!(
        ledger.override_given(&name).unwrap(),
        Some(Given::default())
    );

    let lost = OverrideRow {
        command: command("lost"),
        audit: [2; 16],
        ..row
    };
    let ended = ledger.settle_override(&lost, applied, LATER);
    assert!(
        matches!(ended, Err(StoreError::Unreadable { .. })),
        "{ended:?}"
    );
    assert_eq!(ledger.signing_override(&lost.command).unwrap(), None);
}

/// The bound is of one name, one person, one time and the four words about a rollover, and it seeks its rows. A
/// row past it is not there, and the answer says when the next one has a place.
/// Breaks: each of the four is left out once. A row from later than now counts. The rows that ended do not. The
/// time is the one of the newest row. The row goes in all the same.
#[test]
fn the_words_of_one_person_have_a_bound() {
    let (_dir, ledger) = ledger();
    let past = |seconds: i64| UnixSeconds::new(AT.value() + seconds);
    let put = |name: &str, audit: u8, apex, actor: &str, asked, at, most: u32| {
        let name = command(name);
        let row = NewOverride {
            actor,
            asked,
            ..new(&name, audit, apex)
        };
        let most = std::num::NonZeroU32::new(most).unwrap();
        let full = ledger.record_bounded(&row, at, (most, 100)).unwrap();
        assert_eq!(
            ledger.signing_override(&name).unwrap().is_none(),
            full.is_some()
        );
        if full.is_none() {
            ledger
                .end_override(&row, OverrideEnd::Failed("no"), at)
                .unwrap();
        }
        full
    };
    let (own, server) = ("uid:0", OverrideWay::StateServer);
    // Each of these is left out of the bound of the others.
    assert_eq!(put("a", 1, APEX, own, server, past(0), 2), None);
    assert_eq!(put("b", 2, APEX, "other", server, past(10), 1), None);
    assert_eq!(put("c", 3, OTHER, own, server, past(10), 1), None);
    assert_eq!(
        put("d", 4, APEX, own, OverrideWay::Serve, past(10), 2),
        None
    );
    assert_eq!(
        put("e", 5, APEX, own, OverrideWay::Finish, past(20), 2),
        None
    );
    let ways = [
        OverrideWay::Finish,
        OverrideWay::CancelRollover,
        OverrideWay::StateServer,
        OverrideWay::StateParent,
        OverrideWay::StateList,
    ];
    for way in ways {
        assert_eq!(put("f", 6, APEX, own, way, past(30), 2), Some(past(100)));
        assert_eq!(put("f", 6, APEX, own, way, past(99), 2), Some(past(100)));
    }
    // The clock went back: the row of 20 is from later than now.
    assert_eq!(
        put("g", 7, APEX, own, OverrideWay::StateParent, past(10), 2),
        None
    );
    assert_eq!(put("h", 8, APEX, own, server, past(100), 3), None);

    // Each one counts for its own kind, and none for the other one.
    let ends = [
        OverrideWay::Serve,
        OverrideWay::Leave,
        OverrideWay::Delete,
        OverrideWay::Resume,
    ];
    let kinds = [(&ways[..], &ends[..]), (&ends, &ways)];
    let each = kinds
        .into_iter()
        .flat_map(|(own, other)| own.iter().map(move |way| (*way, own, other)));
    for (audit, (way, own, other)) in (20..).zip(each) {
        let actor = format!("each-{audit}");
        let one = command(&format!("one-{audit}"));
        let row = NewOverride {
            actor: &actor,
            asked: way,
            ..new(&one, audit, APEX)
        };
        let failed = OverrideEnd::Failed("no");
        ledger.end_override(&row, failed, past(200)).unwrap();
        let next = |way| {
            let bound = (std::num::NonZeroU32::MIN, 100);
            let asks = (APEX, &*actor, way);
            ledger.next_override(asks, past(210), bound).unwrap()
        };
        let has = |kind: &[OverrideWay], at| kind.iter().all(|way| next(*way) == at);
        assert!(has(own, Some(past(300))), "{way:?}");
        assert!(has(other, None), "{way:?}");
        let two = format!("two-{audit}");
        let refused = put(&two, 60, APEX, &actor, own[0], past(210), 1);
        assert_eq!(refused, Some(past(300)), "{way:?}");
    }

    let most = std::num::NonZeroU32::MIN;
    let resume = command("i");
    let resume = NewOverride {
        asked: OverrideWay::Resume,
        ..new(&resume, 9, APEX)
    };
    let refused = ledger.record_bounded(&resume, past(500), (most, 100));
    assert!(
        matches!(refused, Err(StoreError::Refused { .. })),
        "{refused:?}"
    );

    let connection = ledger.lock();
    let mut plan = connection
        .prepare(&format!("EXPLAIN QUERY PLAN {OLDEST_OF_THE_MOST}"))
        .unwrap();
    let ask = rusqlite::params![APEX, 0, 1, own, 0, false];
    let steps = plan.query_map(ask, |row| row.get::<_, String>(3)).unwrap();
    let steps: Vec<String> = steps.map(Result::unwrap).collect();
    let search = "SEARCH signing_overrides USING INDEX signing_overrides_by_apex \
                  (apex=? AND received_at>? AND received_at<?)";
    assert_eq!(steps, [search]);
}
