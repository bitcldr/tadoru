//! Tests of the bounds of the audit in the start: the pinned commands of a zone and of the
//! server, and the room of the audit, after the quotas (ADR-095 Decisions 5 and 10, task 2c3b of
//! `07-zone-types.md`).

#![allow(clippy::unwrap_used)]

use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use super::super::{ControlStore, JournalPlace};
use super::audit::{
    AUDIT_COUNT, JournalBases, JournalSpan, PINNED_DAMAGED, PINNED_PENDING, PINNED_PLACES,
};
use super::insert::{RecordLimits, RecordQuota, RecordRequest, RecordStart, RecordStarted};
use super::kinds::{
    AnswerBody, RECORD_CHANGE_WINDOW, RecordKey, RecordList, RecordOutcome, RecordOutcomes,
    RecordPlace, RecordsVersion,
};
use super::prune::MAX_PRUNE_ROWS;
use super::settle::RecordSettlement;
use crate::error::StoreError;

const DAY: i64 = 24 * 60 * 60;
const NOW: i64 = 1_000 * DAY;

fn bound(count: u64) -> NonZeroU64 {
    NonZeroU64::new(count).unwrap()
}

/// Limits that no test reaches, where a test sets one.
const WIDE: RecordLimits = RecordLimits {
    caller_journal: NonZeroU64::MAX,
    caller_quiet: NonZeroU64::MAX,
    zone_journal: NonZeroU64::MAX,
    server_journal: NonZeroU64::MAX,
    audit_rows: NonZeroU64::MAX,
    audit_seconds: NonZeroU64::MAX,
    zone_pinned: NonZeroU64::MAX,
    server_pinned: NonZeroU64::MAX,
};

fn request(octet: u8, zone: &'static str) -> RecordRequest<'static> {
    RecordRequest {
        key: RecordKey::new([octet; 16]),
        caller: "alice",
        fingerprint: [0x11; 32],
        precondition: None,
        revision: 4,
        zone,
        user: "operator",
        summary: "zone records",
        counts_shared_quotas: true,
    }
}

fn outcomes(acted: bool) -> RecordOutcomes {
    let line = RecordOutcome {
        list: RecordList::Add,
        acted,
    };
    RecordOutcomes::new(vec![line], 1).unwrap()
}

fn pending(journal: u8, sequence: u64) -> RecordStart {
    RecordStart::Pending {
        place: RecordPlace::new(JournalPlace {
            journal: [journal; 16],
            sequence,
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

fn fresh() -> (tempfile::TempDir, ControlStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = ControlStore::open(dir.path()).unwrap();
    (dir, store)
}

fn id_of(id: u8) -> String {
    format!(
        "records:{}:{}",
        format!("{id:02x}").repeat(16),
        "ab".repeat(16)
    )
}

/// An audit command with no row in `record_changes`, of the zone `zone`, with its place at
/// `sequence` of the journal of `octet`, that came at `received`.
fn placed(store: &ControlStore, id: u8, zone: &str, octet: u8, sequence: i64, received: i64) {
    let id = id_of(id);
    let connection = store.lock_for_tests();
    connection
        .execute(
            "INSERT INTO commands (id, origin, actor, summary, state, problem, received_at)
             VALUES (?1, 'api', 'operator', 'zone records', 'failed', 'a test', ?2)",
            rusqlite::params![id, received],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO command_zones VALUES (?1, ?2)",
            rusqlite::params![id, zone],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO journal_places VALUES (?1, ?2, ?3)",
            rusqlite::params![id, [octet; 16].as_slice(), sequence],
        )
        .unwrap();
}

/// A command of a dynamic update of the zone `zone`, with its place at `sequence` of the journal
/// of `octet`.
fn updated(store: &ControlStore, id: &str, zone: &str, octet: u8, sequence: i64) {
    let connection = store.lock_for_tests();
    connection
        .execute(
            "INSERT INTO commands (id, origin, summary, state, received_at)
             VALUES (?1, 'dynamic-update', 'an update', 'activated', 1)",
            [id],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO command_zones VALUES (?1, ?2)",
            rusqlite::params![id, zone],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO journal_places VALUES (?1, ?2, ?3)",
            rusqlite::params![id, [octet; 16].as_slice(), sequence],
        )
        .unwrap();
}

/// Every row of the tables that a start writes or prunes, each column quoted, in a fixed order.
fn rows(store: &ControlStore) -> Vec<String> {
    let connection = store.lock_for_tests();
    let mut found = Vec::new();
    for query in [
        "SELECT quote(id) || quote(state) FROM commands ORDER BY id",
        "SELECT quote(command) || quote(zone) FROM command_zones ORDER BY command",
        "SELECT quote(key_id) || quote(result) FROM record_changes ORDER BY key_id",
        "SELECT quote(command) || quote(journal) || quote(sequence) FROM journal_places
         ORDER BY journal, sequence",
        "SELECT quote(commands) FROM record_audit",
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

/// What revision 4, the revision of every request here, reads of the journal of each
/// `(octet, base)`, to its end: journal 3 of zone b-test, every other of zone a-test.
fn bases(entries: &[(u8, u64)]) -> JournalBases {
    JournalBases {
        revision: 4,
        bases: entries
            .iter()
            .map(|(journal, base)| {
                let zone = if *journal == 3 { "b-test" } else { "a-test" };
                (
                    [*journal; 16],
                    JournalSpan {
                        zone: zone.into(),
                        base: *base,
                        through: None,
                    },
                )
            })
            .collect(),
    }
}

/// The pinned commands of a zone hold a journal start of the zone at its bound, with nothing
/// written: its places at and past the base of a named journal, and a pending row. A place before
/// the base, and a place of a journal that the bases do not name, count not. A quiet start, and a
/// journal start of another zone, are not held.
#[test]
fn the_pinned_commands_of_a_zone_hold_its_journal_starts() {
    let (_dir, store) = fresh();
    placed(&store, 1, "a-test", 1, 4, 1);
    placed(&store, 2, "a-test", 1, 5, 1);
    placed(&store, 3, "a-test", 2, 0, 1);
    placed(&store, 4, "a-test", 9, 0, 1);
    // Journal 1 from 5 on, and journal 2 from 0 on, of zone a-test; journal 9 is read by no one.
    let named = bases(&[(1, 5), (2, 0), (3, 0)]);
    let limits = |count| RecordLimits {
        zone_pinned: bound(count),
        ..WIDE
    };
    let went = store.start_record_change(&request(10, "a-test"), &limits(3), &named, 100, |_| {
        pending(1, 6)
    });
    assert!(matches!(went, Ok(RecordStarted::New(_))), "{went:?}");
    // Now three, with the pending row.
    let before = rows(&store);
    let held = store.start_record_change(&request(11, "a-test"), &limits(3), &named, 100, |_| {
        pending(1, 7)
    });
    assert_eq!(held.unwrap(), RecordStarted::PinnedZone);
    assert_eq!(rows(&store), before);
    let quiet = store.start_record_change(&request(12, "a-test"), &limits(3), &named, 100, |_| {
        unchanged()
    });
    assert!(matches!(quiet, Ok(RecordStarted::New(_))), "{quiet:?}");
    let elsewhere =
        store.start_record_change(&request(13, "b-test"), &limits(3), &named, 100, |_| {
            pending(3, 1)
        });
    assert!(
        matches!(elsewhere, Ok(RecordStarted::New(_))),
        "{elsewhere:?}"
    );
    // Zone b-test has its pending row alone, though the places of a-test share its journals.
    let again = store.start_record_change(&request(15, "b-test"), &limits(2), &named, 100, |_| {
        pending(3, 2)
    });
    assert!(matches!(again, Ok(RecordStarted::New(_))), "{again:?}");
    // The bases move past every place of the zone: the pending row alone counts, one.
    let later = bases(&[(1, 9), (2, 1), (3, 0)]);
    let held = store.start_record_change(&request(14, "a-test"), &limits(1), &later, 100, |_| {
        pending(1, 8)
    });
    assert_eq!(held.unwrap(), RecordStarted::PinnedZone);
    let went = store.start_record_change(&request(14, "a-test"), &limits(2), &later, 100, |_| {
        pending(1, 8)
    });
    assert!(matches!(went, Ok(RecordStarted::New(_))), "{went:?}");
}

/// The zone of a place is the zone of its command, and the places of other commands in a counted
/// journal, of dynamic updates, count not.
#[test]
fn the_places_of_other_commands_count_not() {
    let (_dir, store) = fresh();
    for id in ["update-1", "update-2", "update-3"] {
        updated(&store, id, "a-test", 1, i64::from(id.as_bytes()[7]));
    }
    let named = bases(&[(1, 0)]);
    let limits = RecordLimits {
        zone_pinned: bound(2),
        ..WIDE
    };
    let went = store.start_record_change(&request(10, "a-test"), &limits, &named, 100, |_| {
        pending(1, 100)
    });
    assert!(matches!(went, Ok(RecordStarted::New(_))), "{went:?}");
    // The control: three commands of record changes in the same journal.
    let (_dir, store) = fresh();
    for (id, sequence) in [(1, 1), (2, 2), (3, 3)] {
        placed(&store, id, "a-test", 1, sequence, 1);
    }
    let held = store.start_record_change(&request(10, "a-test"), &limits, &named, 100, |_| {
        pending(1, 100)
    });
    assert_eq!(held.unwrap(), RecordStarted::PinnedZone);
}

/// A place that does not read pins its command for the bounds too, at a limit of one: a journal
/// id of 15 octets, and a sequence below 0.
#[test]
fn a_place_that_does_not_read_counts_as_pinned() {
    for damage in [
        "UPDATE journal_places SET journal = x'0101'",
        "UPDATE journal_places SET sequence = -1",
    ] {
        let (_dir, store) = fresh();
        placed(&store, 1, "a-test", 1, 1, 1);
        store
            .lock_for_tests()
            .execute_batch(&format!(
                "PRAGMA ignore_check_constraints = ON; {damage}; PRAGMA ignore_check_constraints = OFF;"
            ))
            .unwrap();
        for (limits, refused) in [
            (
                RecordLimits {
                    zone_pinned: bound(1),
                    ..WIDE
                },
                RecordStarted::PinnedZone,
            ),
            (
                RecordLimits {
                    server_pinned: bound(1),
                    ..WIDE
                },
                RecordStarted::PinnedServer,
            ),
        ] {
            let held = store.start_record_change(
                &request(10, "a-test"),
                &limits,
                &bases(&[]),
                100,
                |_| pending(1, 9),
            );
            assert_eq!(held.unwrap(), refused, "{damage}");
        }
    }
}

/// The pinned commands of the server hold a journal start of any zone at its bound.
#[test]
fn the_pinned_commands_of_the_server_hold_every_journal_start() {
    let (_dir, store) = fresh();
    placed(&store, 1, "a-test", 1, 1, 1);
    placed(&store, 2, "b-test", 2, 1, 1);
    let named = bases(&[(1, 0), (2, 0)]);
    let limits = RecordLimits {
        server_pinned: bound(2),
        ..WIDE
    };
    let held = store.start_record_change(&request(10, "c-test"), &limits, &named, 100, |_| {
        pending(4, 1)
    });
    assert_eq!(held.unwrap(), RecordStarted::PinnedServer);
    let wider = RecordLimits {
        server_pinned: bound(3),
        ..WIDE
    };
    let went = store.start_record_change(&request(10, "c-test"), &wider, &named, 100, |_| {
        pending(4, 1)
    });
    assert!(matches!(went, Ok(RecordStarted::New(_))), "{went:?}");
}

fn audit_count(store: &ControlStore) -> i64 {
    store
        .lock_for_tests()
        .query_row(AUDIT_COUNT, [], |row| row.get(0))
        .unwrap()
}

/// A start that finds the audit at its bound prunes the oldest command that can go, and goes.
/// Where none can go, it is `AuditFull`, with nothing written.
#[test]
fn a_start_makes_room_in_the_audit_or_finds_it_full() {
    let (_dir, store) = fresh();
    placed(&store, 1, "a-test", 1, 1, 1);
    placed(&store, 2, "a-test", 1, 2, 2);
    let limits = RecordLimits {
        audit_rows: bound(2),
        ..WIDE
    };
    // Base 2: the place of command 1 is folded, so it can go; command 2 is pinned.
    let named = bases(&[(1, 2)]);
    let went = store.start_record_change(&request(10, "a-test"), &limits, &named, NOW, |_| {
        unchanged()
    });
    assert!(matches!(went, Ok(RecordStarted::New(_))), "{went:?}");
    assert_eq!(audit_count(&store), 2);
    let before = rows(&store);
    let full = store.start_record_change(&request(11, "a-test"), &limits, &named, NOW, |_| {
        unchanged()
    });
    assert!(
        matches!(full, Ok(RecordStarted::AuditFull { .. })),
        "{full:?}"
    );
    assert_eq!(rows(&store), before);
}

/// The time of `AuditFull` is the time when enough commands in the way can go: the release of the
/// row of each command that its row holds and that no base pins. Where pinned commands are in the
/// way, or more commands would have to go than a start prunes, no time is known.
#[test]
fn the_time_of_a_full_audit_is_when_enough_can_go() {
    // Only an applied command whose place is pinned is in the way: its row leaves the window, and
    // it is pinned still, so no time is known.
    let (_dir, store) = fresh();
    let started = store.start_record_change(&request(1, "a-test"), &WIDE, &bases(&[]), NOW, |_| {
        pending(1, 1)
    });
    let Ok(RecordStarted::New(command)) = started else {
        panic!("{started:?}")
    };
    store
        .settle_record_change(&request(1, "a-test").key, &command, NOW, |_| {
            RecordSettlement::Applied {
                version: None,
                body: AnswerBody::new(b"{}".to_vec()).unwrap(),
            }
        })
        .unwrap();
    let one = RecordLimits {
        audit_rows: bound(1),
        ..WIDE
    };
    let full =
        store.start_record_change(&request(2, "a-test"), &one, &bases(&[(1, 0)]), NOW, |_| {
            unchanged()
        });
    assert_eq!(
        full.unwrap(),
        RecordStarted::AuditFull { retry_after: None }
    );
    // The same command not pinned, its journal folded past its place: its row leaves the window
    // in a day, and then it can go.
    let full =
        store.start_record_change(&request(2, "a-test"), &one, &bases(&[(1, 5)]), NOW, |_| {
            unchanged()
        });
    assert_eq!(
        full.unwrap(),
        RecordStarted::AuditFull {
            retry_after: Some(u64::try_from(RECORD_CHANGE_WINDOW).unwrap())
        }
    );
    // An older pinned command ahead of it names the time of the later one, which can go.
    placed(&store, 9, "a-test", 1, 9, 1);
    let two = RecordLimits {
        audit_rows: bound(2),
        ..WIDE
    };
    let full =
        store.start_record_change(&request(2, "a-test"), &two, &bases(&[(1, 5)]), NOW, |_| {
            unchanged()
        });
    assert_eq!(
        full.unwrap(),
        RecordStarted::AuditFull {
            retry_after: Some(u64::try_from(RECORD_CHANGE_WINDOW).unwrap())
        }
    );
    // More commands would have to go than a start prunes: no time.
    let (_dir, store) = fresh();
    {
        let connection = store.lock_for_tests();
        connection.execute_batch("BEGIN").unwrap();
        for index in 0..=MAX_PRUNE_ROWS {
            connection
                .execute(
                    "INSERT INTO commands (id, origin, summary, state, problem, received_at)
                     VALUES (?1, 'api', 'zone records', 'failed', 'a test', 1)",
                    [format!("records:{}:{index:032x}", "0e".repeat(16))],
                )
                .unwrap();
        }
        connection.execute_batch("COMMIT").unwrap();
    }
    let full = store.start_record_change(&request(2, "a-test"), &one, &bases(&[]), NOW, |_| {
        unchanged()
    });
    assert_eq!(
        full.unwrap(),
        RecordStarted::AuditFull { retry_after: None }
    );
}

/// The order of Decision 5: the quotas first, then the pinned rows, then the room of the audit.
/// With all three past, the start is `OverQuota`; with the quotas in reach, `PinnedZone`; with the
/// pinned rows in reach too, `AuditFull`. None of them writes.
#[test]
fn the_quotas_come_before_the_bounds_of_the_audit() {
    let (_dir, store) = fresh();
    placed(&store, 1, "a-test", 1, 1, 1);
    placed(&store, 2, "a-test", 1, 2, 2);
    // A settled journal row of alice in the window, which counts against her journal quota.
    let started = store.start_record_change(&request(9, "b-test"), &WIDE, &bases(&[]), NOW, |_| {
        pending(7, 1)
    });
    let Ok(RecordStarted::New(command)) = started else {
        panic!("{started:?}")
    };
    store
        .settle_record_change(&request(9, "b-test").key, &command, NOW, |_| {
            RecordSettlement::Unknown {
                problem: "a test".into(),
                body: AnswerBody::new(b"{}".to_vec()).unwrap(),
            }
        })
        .unwrap();
    let all = RecordLimits {
        caller_journal: bound(1),
        zone_pinned: bound(1),
        audit_rows: bound(3),
        ..WIDE
    };
    let named = bases(&[(1, 0)]);
    let before = rows(&store);
    let tries = [
        all,
        RecordLimits {
            caller_journal: NonZeroU64::MAX,
            ..all
        },
        RecordLimits {
            caller_journal: NonZeroU64::MAX,
            zone_pinned: NonZeroU64::MAX,
            ..all
        },
    ];
    let answers: Vec<RecordStarted> = tries
        .iter()
        .map(|limits| {
            store
                .start_record_change(&request(10, "a-test"), limits, &named, NOW, |_| {
                    pending(1, 3)
                })
                .unwrap()
        })
        .collect();
    assert!(
        matches!(&answers[0], RecordStarted::OverQuota(over) if over.quota == RecordQuota::CallerJournal),
        "{answers:?}"
    );
    assert_eq!(answers[1], RecordStarted::PinnedZone);
    assert!(
        matches!(answers[2], RecordStarted::AuditFull { .. }),
        "{answers:?}"
    );
    assert_eq!(rows(&store), before);
}

/// Bases of another revision than the request read are refused before the lock, with nothing
/// written.
#[test]
fn bases_of_another_revision_are_refused() {
    let (_dir, store) = fresh();
    let before = rows(&store);
    let other = JournalBases::new(3);
    let refused =
        store.start_record_change(&request(1, "a-test"), &WIDE, &other, 100, |_| unchanged());
    assert!(
        matches!(refused, Err(StoreError::Refused { .. })),
        "{refused:?}"
    );
    assert_eq!(rows(&store), before);
}

/// The counts of the pinned commands seek their rows: the places of a journal from its base on in
/// the primary key of `journal_places`, the places that do not read in their own index, and the
/// pending rows in `record_changes_pending`, with no scan of a table and no sort. Each reads its
/// limit at most, through the subquery that the count reads.
#[test]
fn the_pinned_counts_seek_their_rows() {
    let (_dir, store) = fresh();
    let connection = store.lock_for_tests();
    let plan = |sql: &str, parameters: &[&dyn rusqlite::ToSql]| -> Vec<String> {
        let mut statement = connection
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap();
        statement
            .query_map(parameters, |row| row.get::<_, String>(3))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let journal = [1u8; 16];
    for (details, search) in [
        (
            plan(PINNED_PLACES, &[&journal.as_slice(), &0, &9, &10]),
            "SEARCH p USING INDEX sqlite_autoindex_journal_places_1 (journal=? AND sequence>? AND sequence<?)",
        ),
        (
            plan(PINNED_DAMAGED, &[&"a-test", &10]),
            "SEARCH p USING INDEX journal_places_damaged (command>? AND command<?)",
        ),
        (
            plan(PINNED_PENDING, &[&"a-test", &10]),
            "SCAN r USING COVERING INDEX record_changes_pending",
        ),
    ] {
        assert!(details.iter().any(|detail| detail == search), "{details:?}");
        assert!(
            !details.iter().any(|detail| detail.contains("TEMP B-TREE")
                || (detail.starts_with("SCAN")
                    && !detail.contains("INDEX")
                    && !detail.starts_with("SCAN (subquery"))),
            "{details:?}"
        );
    }
}

/// A busy handler that says that its store waits, through a signal of its own for each test.
macro_rules! busy_handler {
    ($signal:ident, $handler:ident) => {
        static $signal: AtomicBool = AtomicBool::new(false);
        fn $handler(tries: i32) -> bool {
            $signal.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(1));
            tries < 10_000
        }
    };
}
busy_handler!(WAITED_AT_THE_ZONE, busy_at_the_zone);
busy_handler!(WAITED_AT_THE_SERVER, busy_at_the_server);

/// Two stores at a pinned bound: the second start waits for the first, counts its pending row,
/// and is refused.
fn two_stores_at(
    limits: RecordLimits,
    zones: (&'static str, &'static str),
    handler: fn(i32) -> bool,
    waited: &'static AtomicBool,
) -> Result<RecordStarted, StoreError> {
    let dir = tempfile::tempdir().unwrap();
    let first = ControlStore::open(dir.path()).unwrap();
    let second = ControlStore::open(dir.path()).unwrap();
    second.lock_for_tests().busy_handler(Some(handler)).unwrap();
    let named = bases(&[(1, 0), (2, 0)]);
    let (inside, waiting) = mpsc::channel();
    let (go, released) = mpsc::channel::<()>();
    let (first, second, named) = (&first, &second, &named);
    let (started, after) = std::thread::scope(|scope| {
        let writer = scope.spawn(move || {
            first.start_record_change(&request(1, zones.0), &limits, named, 100, |_| {
                inside.send(()).unwrap();
                released.recv().unwrap();
                pending(1, 1)
            })
        });
        waiting.recv().unwrap();
        let reader = scope.spawn(move || {
            second.start_record_change(&request(2, zones.1), &limits, named, 100, |_| pending(2, 1))
        });
        while !waited.load(Ordering::SeqCst) && !reader.is_finished() {
            std::thread::yield_now();
        }
        go.send(()).unwrap();
        (writer.join().unwrap(), reader.join().unwrap())
    });
    assert!(matches!(started, Ok(RecordStarted::New(_))), "{started:?}");
    after
}

/// Two stores at the bound of the pinned commands of a zone, and at that of the server, across
/// two zones.
#[test]
fn two_stores_hold_the_pinned_bounds_together() {
    let zone = two_stores_at(
        RecordLimits {
            zone_pinned: bound(1),
            ..WIDE
        },
        ("a-test", "a-test"),
        busy_at_the_zone,
        &WAITED_AT_THE_ZONE,
    );
    assert_eq!(zone.unwrap(), RecordStarted::PinnedZone);
    let server = two_stores_at(
        RecordLimits {
            server_pinned: bound(1),
            ..WIDE
        },
        ("a-test", "b-test"),
        busy_at_the_server,
        &WAITED_AT_THE_SERVER,
    );
    assert_eq!(server.unwrap(), RecordStarted::PinnedServer);
}

/// Damage the row of the key of `octet` with `sql`, past the triggers that hold a settled row and
/// its command.
fn damage(store: &ControlStore, octet: u8, sql: &str) {
    let connection = store.lock_for_tests();
    connection
        .execute_batch(
            "PRAGMA ignore_check_constraints = ON;
             DROP TRIGGER IF EXISTS record_change_keeps_its_era;
             DROP TRIGGER IF EXISTS record_change_settles_once;
             DROP TRIGGER IF EXISTS record_change_state_follows_result;",
        )
        .unwrap();
    connection
        .execute_batch(&sql.replace("KEY", &format!("{octet:02x}").repeat(16)))
        .unwrap();
}

/// A full audit gives no time where the row in the way is one that the prune of the window does
/// not take as it leaves the window: of an earlier era, which the next prune takes at once; one
/// whose command waits for the recovery at `received`; and one of an era that the ledger has not
/// had.
#[test]
fn a_full_audit_gives_no_time_for_a_row_that_no_window_releases() {
    let one = RecordLimits {
        audit_rows: bound(1),
        ..WIDE
    };
    let cases = [
        "UPDATE record_change_era SET era = era + 1",
        "UPDATE commands SET state = 'received', problem = NULL, finished_at = NULL
          WHERE id IN (SELECT command FROM record_changes WHERE key_id = x'KEY')",
        "UPDATE record_changes SET era = 0 WHERE key_id = x'KEY'",
    ];
    for case in cases {
        let (_dir, store) = fresh();
        let started =
            store.start_record_change(&request(1, "a-test"), &WIDE, &bases(&[]), NOW, |_| {
                pending(1, 1)
            });
        let Ok(RecordStarted::New(command)) = started else {
            panic!("{started:?}")
        };
        store
            .settle_record_change(&request(1, "a-test").key, &command, NOW, |_| {
                RecordSettlement::Failed {
                    status: super::kinds::ProblemStatus::new(422).unwrap(),
                    problem: "a test".into(),
                    body: AnswerBody::new(b"{}".to_vec()).unwrap(),
                }
            })
            .unwrap();
        // The control: a day, once the row leaves the window.
        let full = store.start_record_change(&request(2, "a-test"), &one, &bases(&[]), NOW, |_| {
            unchanged()
        });
        assert_eq!(
            full.unwrap(),
            RecordStarted::AuditFull {
                retry_after: Some(u64::try_from(RECORD_CHANGE_WINDOW).unwrap())
            }
        );
        damage(&store, 1, case);
        let full = store.start_record_change(&request(2, "a-test"), &one, &bases(&[]), NOW, |_| {
            unchanged()
        });
        assert_eq!(
            full.unwrap(),
            RecordStarted::AuditFull { retry_after: None },
            "{case}"
        );
    }
}

/// The pinned count of a zone reads what the running revision reads of each journal: with the
/// base at 40 and a cut at 50, a place at 45 of the old journal counts, one at 55 counts not, and
/// one at 60 of the new journal counts.
#[test]
fn the_pinned_count_reads_a_cut_through_its_point() {
    let (_dir, store) = fresh();
    placed(&store, 1, "a-test", 1, 45, 1);
    placed(&store, 2, "a-test", 1, 55, 1);
    placed(&store, 3, "a-test", 2, 60, 1);
    let span = |base, through| JournalSpan {
        zone: "a-test".into(),
        base,
        through,
    };
    let chain = JournalBases {
        revision: 4,
        bases: [([1; 16], span(40, Some(50))), ([2; 16], span(40, None))]
            .into_iter()
            .collect(),
    };
    let limits = |count| RecordLimits {
        zone_pinned: bound(count),
        ..WIDE
    };
    let held = store.start_record_change(&request(10, "a-test"), &limits(2), &chain, 100, |_| {
        pending(2, 70)
    });
    assert_eq!(held.unwrap(), RecordStarted::PinnedZone);
    let went = store.start_record_change(&request(10, "a-test"), &limits(3), &chain, 100, |_| {
        pending(2, 70)
    });
    assert!(matches!(went, Ok(RecordStarted::New(_))), "{went:?}");
}

/// The steps of the virtual machine that `run` takes on the connection of `store`.
fn steps_of(store: &ControlStore, run: impl FnOnce(&rusqlite::Connection)) -> u64 {
    use std::sync::atomic::AtomicU64;
    static STEPS: AtomicU64 = AtomicU64::new(0);
    STEPS.store(0, Ordering::SeqCst);
    let connection = store.lock_for_tests();
    connection.progress_handler(
        100,
        Some(|| {
            STEPS.fetch_add(100, Ordering::SeqCst);
            false
        }),
    );
    run(&connection);
    connection.progress_handler(0, None::<fn() -> bool>);
    STEPS.load(Ordering::SeqCst)
}

/// The pinned count does no work that grows past what it needs: the count of a zone reads the
/// spans of that zone alone, though the running revision reads 5,000 journals of other zones, and
/// a count stops at its limit, though a journal holds 3,000 pinned places.
#[test]
fn the_pinned_count_works_within_its_scope_and_its_limit() {
    let spans = |others: u32| {
        let mut bases = bases(&[(1, 0)]);
        for index in 0..others {
            let mut journal = [0x70; 16];
            journal[12..].copy_from_slice(&index.to_be_bytes());
            bases.bases.insert(
                journal,
                JournalSpan {
                    zone: format!("zone-{index}"),
                    base: 0,
                    through: None,
                },
            );
        }
        bases
    };
    let (_dir, store) = fresh();
    let count = |bases: &JournalBases| {
        steps_of(&store, |connection| {
            super::audit::pinned_count(connection, Some("a-test"), bases, 10).unwrap();
        })
    };
    let (few, many) = (count(&spans(10)), count(&spans(5_000)));
    assert!(many <= few + 2_000, "{few} {many}");

    let (_dir, store) = fresh();
    {
        let connection = store.lock_for_tests();
        connection.execute_batch("BEGIN").unwrap();
        for index in 0..3_000_i64 {
            let id = format!("records:{}:{index:032x}", "0e".repeat(16));
            connection
                .execute(
                    "INSERT INTO commands (id, origin, summary, state, problem, received_at)
                     VALUES (?1, 'api', 'zone records', 'failed', 'a test', 1)",
                    [&id],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO journal_places VALUES (?1, ?2, ?3)",
                    rusqlite::params![id, [1u8; 16].as_slice(), index],
                )
                .unwrap();
        }
        connection.execute_batch("COMMIT").unwrap();
    }
    let named = bases(&[(1, 0)]);
    let stopped = |limit: u64| {
        steps_of(&store, |connection| {
            let found = super::audit::pinned_count(connection, None, &named, limit).unwrap();
            assert_eq!(found, limit.min(3_000));
        })
    };
    let (small, large) = (stopped(10), stopped(3_000));
    assert!(small * 20 < large, "{small} {large}");
}
