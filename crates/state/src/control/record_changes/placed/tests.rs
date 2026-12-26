use dns_proto::Serial;
use tadoru_core::CommandId;
use tadoru_core::{Revision, UnixSeconds};

use super::super::super::{ControlStore, JournalPlace};
use super::super::insert::{RecordLimits, RecordRequest, RecordStart, RecordStarted};
use super::super::kinds::{
    AnswerBody, ProblemStatus, RecordKey, RecordList, RecordOutcome, RecordOutcomes, RecordPlace,
    RecordRefusal, RecordsVersion,
};
use super::super::settle::RecordSettlement;
use super::{PlacedRecordChange, PlacedResult};
use crate::error::StoreError;

/// Limits that no test of this module reaches.
const WIDE: RecordLimits = RecordLimits {
    caller_journal: std::num::NonZeroU64::MAX,
    caller_quiet: std::num::NonZeroU64::MAX,
    zone_journal: std::num::NonZeroU64::MAX,
    server_journal: std::num::NonZeroU64::MAX,
    audit_rows: std::num::NonZeroU64::MAX,
    audit_seconds: std::num::NonZeroU64::MAX,
    zone_pinned: std::num::NonZeroU64::MAX,
    server_pinned: std::num::NonZeroU64::MAX,
};

fn outcomes(acted: bool) -> RecordOutcomes {
    let line = RecordOutcome {
        list: RecordList::Add,
        acted,
    };
    RecordOutcomes::new(vec![line], Serial::new(2026102301)).unwrap()
}

fn body(text: &str) -> AnswerBody {
    AnswerBody::new(text.as_bytes().to_vec()).unwrap()
}

fn place(journal: u8, sequence: u64) -> JournalPlace {
    JournalPlace {
        journal: [journal; 16],
        sequence,
    }
}

/// Start the record change of the key of `octet` in `zone` as `start` gives it.
fn start(
    store: &ControlStore,
    octet: u8,
    zone: &str,
    start: RecordStart,
) -> (RecordKey, CommandId) {
    let request = RecordRequest {
        key: RecordKey::new([octet; 16]),
        caller: "account-1",
        fingerprint: [0x11; 32],
        precondition: None,
        revision: Revision::new(4),
        zone,
        user: "operator",
        by: crate::control::tests::tester(),
        summary: "zone records: 1 add",
        counts_shared_quotas: true,
        kind: crate::RecordKind::Change,
    };
    let started = store.start_record_change(
        &request,
        &WIDE,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(100),
        |_| start,
    );
    let Ok(RecordStarted::New(command)) = started else {
        panic!("{started:?}")
    };
    (request.key, command)
}

/// A pending row of the key of `octet` in `zone`, at `at`.
fn pending(
    store: &ControlStore,
    octet: u8,
    zone: &str,
    at: JournalPlace,
) -> (RecordKey, CommandId) {
    start(
        store,
        octet,
        zone,
        RecordStart::Pending {
            place: RecordPlace::new(at).unwrap(),
            outcomes: outcomes(true),
        },
    )
}

/// A row of the key of `octet` in `zone`, at `at`, settled as `settlement`.
fn settled(
    store: &ControlStore,
    octet: u8,
    zone: &str,
    at: JournalPlace,
    settlement: RecordSettlement,
) -> (RecordKey, CommandId) {
    let (key, command) = pending(store, octet, zone, at);
    store
        .settle_record_change(&key, &command, UnixSeconds::new(200), |_| settlement)
        .unwrap();
    (key, command)
}

fn applied() -> RecordSettlement {
    RecordSettlement::Applied {
        version: Some(RecordsVersion::new([5; 16])),
        body: body("{\"result\":\"applied\"}"),
    }
}

fn failed() -> RecordSettlement {
    RecordSettlement::Failed {
        status: ProblemStatus::new(500).unwrap(),
        problem: "the start found no frame of the change at its place in the journal".into(),
        body: body("{}"),
    }
}

fn unknown() -> RecordSettlement {
    RecordSettlement::Unknown {
        problem: "a remake replaced the journal".into(),
        body: body("{}"),
    }
}

/// Run `damage` past the triggers named in it, as a writer that broke the rules would leave the
/// ledger. The triggers stay dropped, which no read below depends on.
fn damage(store: &ControlStore, damage: &str) {
    store.lock_for_tests().execute_batch(damage).unwrap();
}

/// What the list gives, each row as (key octet, result, place, received, zone, holder), and each
/// row that does not read as its id and problem.
type Seen =
    Result<(u8, PlacedResult, JournalPlace, bool, String, Option<String>), (String, String)>;

fn seen(store: &ControlStore) -> Vec<Seen> {
    store
        .placed_record_changes()
        .unwrap()
        .into_iter()
        .map(|row| match row {
            Ok(row) => {
                assert_eq!(row.revision(), 4);
                Ok(of(&row))
            }
            Err(StoreError::Unreadable { id, problem, .. }) => Err((id, problem)),
            Err(error) => panic!("{error:?}"),
        })
        .collect()
}

fn of(row: &PlacedRecordChange) -> (u8, PlacedResult, JournalPlace, bool, String, Option<String>) {
    assert!(row.command().as_str().starts_with("records:"));
    (
        row.key().octets()[0],
        row.result(),
        row.place(),
        row.received(),
        row.zone().to_owned(),
        row.holder().map(|holder| holder.as_str().to_owned()),
    )
}

/// Each row whose result names a place comes, in the order of its zone, its journal and its
/// sequence, with its result, its place, whether its command is at `received`, its zone and the
/// holder of its place. A row that names no place is left out.
#[test]
fn the_rows_with_a_place_come_by_zone_journal_and_sequence() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    pending(&store, 1, "b-test", place(2, 5));
    let (_, done) = settled(&store, 2, "a-test", place(1, 4), applied());
    settled(&store, 3, "a-test", place(1, 2), failed());
    settled(&store, 4, "a-test", place(3, 1), unknown());
    let (_, stayed) = settled(&store, 5, "a-test", place(1, 3), applied());
    start(
        &store,
        6,
        "a-test",
        RecordStart::Unchanged {
            outcomes: outcomes(false),
            version: RecordsVersion::new([6; 16]),
            body: body("{}"),
        },
    );
    start(
        &store,
        7,
        "a-test",
        RecordStart::Refused {
            refusal: RecordRefusal::new("kind", None).unwrap(),
            status: ProblemStatus::new(422).unwrap(),
            problem: "a stub".into(),
            body: body("{}"),
        },
    );
    // The command of row 5 stayed at `received`, as a settlement that broke the order leaves it,
    // and another command holds the place of the pending row 1.
    damage(
        &store,
        &format!(
            "DROP TRIGGER record_change_state_follows_result;
             UPDATE commands SET state = 'received', problem = NULL, finished_at = NULL
               WHERE id = '{stayed}';
             INSERT INTO commands (id, origin, summary, state, received_at)
               VALUES ('other', 'dynamic-update', 'an update', 'activated', 1);"
        ),
    );
    store
        .lock_for_tests()
        .execute(
            "INSERT INTO journal_places VALUES ('other', ?1, 5)",
            [[2u8; 16].as_slice()],
        )
        .unwrap();
    let held = |command: &CommandId| Some(command.as_str().to_owned());
    assert_eq!(
        seen(&store),
        [
            Ok((
                3,
                PlacedResult::Failed,
                place(1, 2),
                false,
                "a-test".into(),
                None
            )),
            Ok((
                5,
                PlacedResult::Applied,
                place(1, 3),
                true,
                "a-test".into(),
                held(&stayed)
            )),
            Ok((
                2,
                PlacedResult::Applied,
                place(1, 4),
                false,
                "a-test".into(),
                held(&done)
            )),
            Ok((
                4,
                PlacedResult::Unknown,
                place(3, 1),
                false,
                "a-test".into(),
                None
            )),
            Ok((
                1,
                PlacedResult::Pending,
                place(2, 5),
                true,
                "b-test".into(),
                Some("other".into())
            )),
        ]
    );
}

/// A row that does not read is its own error, in its place in the list, and the other rows read:
/// a key id that is not 16 octets, a command with no zone, a command with two, and an `applied`
/// row whose place another command holds.
#[test]
fn a_row_that_does_not_read_is_its_own_error_in_its_place() {
    let hex = |octet: u8| format!("{:032x}", u128::from_be_bytes([octet; 16]));
    for (case, wrong, problem) in [
        (
            "no zone",
            "DROP TRIGGER record_change_zone_stays_on_delete;
             DELETE FROM command_zones WHERE command = (SELECT command FROM record_changes
                                                         WHERE key_id = zeroblob(16));",
            "a command, a zone or a witness that its row does not have",
        ),
        (
            "two zones",
            "DROP TRIGGER record_change_zone_stays_on_insert;
             INSERT INTO command_zones SELECT command, 'z-test' FROM record_changes
               WHERE key_id = zeroblob(16);",
            "a command, a zone or a witness that its row does not have",
        ),
        (
            "another holder",
            "DROP TRIGGER record_change_place_on_delete;
             DELETE FROM journal_places WHERE command = (SELECT command FROM record_changes
                                                          WHERE key_id = zeroblob(16));
             INSERT INTO commands (id, origin, summary, state, received_at)
               VALUES ('other', 'dynamic-update', 'an update', 'activated', 1);
             INSERT INTO journal_places SELECT 'other', journal, sequence FROM record_changes
               WHERE key_id = zeroblob(16);",
            "a command, a zone or a witness that its row does not have",
        ),
        (
            "a long key",
            "DROP TRIGGER record_change_settles_once;
             PRAGMA ignore_check_constraints = ON;
             UPDATE record_changes SET key_id = zeroblob(17) WHERE key_id = zeroblob(16);",
            "a key id that is not 16 octets",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        settled(&store, 0, "a-test", place(1, 2), applied());
        pending(&store, 1, "a-test", place(1, 3));
        settled(&store, 2, "b-test", place(2, 1), failed());
        damage(&store, wrong);
        let rows = seen(&store);
        let [first, second, third] = rows.as_slice() else {
            panic!("{case}: {rows:?}")
        };
        assert!(
            matches!(second, Ok((1, PlacedResult::Pending, ..))),
            "{case}: {rows:?}"
        );
        assert!(
            matches!(third, Ok((2, PlacedResult::Failed, ..))),
            "{case}: {rows:?}"
        );
        let id = match case {
            "a long key" => {
                let rowid: i64 = store
                    .lock_for_tests()
                    .query_row(
                        "SELECT rowid FROM record_changes WHERE key_id = zeroblob(17)",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                format!("row {rowid}")
            }
            _ => hex(0),
        };
        assert_eq!(first, &Err((id, problem.to_owned())), "{case}");
    }
}

/// Each column of a row is read by the rules of the read of one row, so a damaged column is an
/// error of its row, named by its key, in its place in the list: the caller, the fingerprint, the
/// precondition, a column that its result needs or does not hold, the status, the body, the
/// version, the outcomes and the serial. A row of a quiet result that holds a place is listed too,
/// as an error.
#[test]
fn each_column_that_does_not_read_is_an_error_of_its_row() {
    let hex = |octet: u8| format!("{:032x}", u128::from_be_bytes([octet; 16]));
    for (case, set, problem) in [
        ("caller", "caller = ''", "a caller that a row does not keep"),
        (
            "fingerprint",
            "fingerprint = zeroblob(31)",
            "a fingerprint that is not 32 octets",
        ),
        (
            "precondition",
            "precondition = 'a' || char(1)",
            "a precondition that a row does not keep",
        ),
        (
            "outcomes missing",
            "outcomes = NULL",
            "a result without a column that it needs",
        ),
        (
            "rule held",
            "rule = 'kind'",
            "a column that its result does not hold",
        ),
        (
            "status",
            "status = 404",
            "a status that its result does not have",
        ),
        ("body", "body = zeroblob(16385)", "a column past its bound"),
        (
            "version",
            "version = zeroblob(15)",
            "a version that is not 16 octets",
        ),
        (
            "outcomes",
            "outcomes = x'ff'",
            "an outcome that no line has",
        ),
        ("serial", "serial = -1", "a serial past its range"),
        (
            "quiet with a place",
            "result = 'unchanged'",
            "a command, a zone or a witness that its row does not have",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        settled(&store, 0, "a-test", place(1, 2), applied());
        pending(&store, 1, "a-test", place(1, 3));
        damage(
            &store,
            &format!(
                "DROP TRIGGER record_change_settles_once;
                 PRAGMA ignore_check_constraints = ON;
                 UPDATE record_changes SET {set} WHERE key_id = zeroblob(16);"
            ),
        );
        let rows = seen(&store);
        let [first, second] = rows.as_slice() else {
            panic!("{case}: {rows:?}")
        };
        assert_eq!(first, &Err((hex(0), problem.to_owned())), "{case}");
        assert!(
            matches!(second, Ok((1, PlacedResult::Pending, ..))),
            "{case}: {rows:?}"
        );
    }
}

/// A current era that does not read is the error of the whole list.
#[test]
fn an_era_that_does_not_read_fails_the_whole_list() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    pending(&store, 1, "a-test", place(1, 3));
    assert_eq!(seen(&store).len(), 1);
    damage(
        &store,
        "DROP TRIGGER record_change_era_moves_up;
         PRAGMA ignore_check_constraints = ON;
         UPDATE record_change_era SET era = 0;",
    );
    let listed = store.placed_record_changes();
    assert!(
        matches!(
            &listed,
            Err(StoreError::Unreadable {
                table: "record_change_era",
                ..
            })
        ),
        "{listed:?}"
    );
}

/// The list reads `record_changes` whole and nothing else: every other table is a search by its
/// key, once per row.
#[test]
fn the_list_scans_record_changes_alone() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let connection = store.lock_for_tests();
    let mut statement = connection
        .prepare(&format!("EXPLAIN QUERY PLAN {}", super::statement()))
        .unwrap();
    let details: Vec<String> = statement
        .query_map([1], |row| row.get::<_, String>(3))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let scans: Vec<&String> = details
        .iter()
        .filter(|detail| detail.starts_with("SCAN"))
        .collect();
    assert_eq!(scans, ["SCAN r"], "{details:?}");
    // The commands, the zones, the places and the highest sequences, each by its whole key or
    // by an index of one column, never a range.
    for alias in ["c", "z", "p", "h"] {
        assert!(
            details
                .iter()
                .any(|detail| detail.starts_with(&format!("SEARCH {alias} USING"))),
            "{alias}: {details:?}"
        );
    }
    assert!(
        details
            .iter()
            .filter(|detail| detail.starts_with("SEARCH"))
            .all(|detail| detail.ends_with("=?)")),
        "{details:?}"
    );
    // The holder of the place, and the witness of `applied`, by the primary key of the places.
    let by_place =
        "SEARCH p USING INDEX sqlite_autoindex_journal_places_1 (journal=? AND sequence=?)";
    assert_eq!(
        details.iter().filter(|detail| *detail == by_place).count(),
        2,
        "{details:?}"
    );
}

/// The holder of a place is the command that `journal_places` gives for it, or none.
#[test]
fn the_holder_of_a_place_is_its_command() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let (_, command) = settled(&store, 1, "a-test", place(1, 2), applied());
    assert_eq!(store.holder_of(place(1, 2)).unwrap(), Some(command));
    assert_eq!(store.holder_of(place(1, 3)).unwrap(), None);
    assert_eq!(store.holder_of(place(2, 2)).unwrap(), None);
}
