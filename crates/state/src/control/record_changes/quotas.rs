//! Tests of the quotas of record changes.

#![allow(clippy::unwrap_used)]

use std::num::NonZeroU64;
use tadoru_core::{Revision, UnixSeconds};

use dns_proto::Serial;

use super::super::{ControlStore, Durability, JournalPlace, MIGRATIONS, open};
use super::era::loosen;
use super::insert::{
    CALLER_JOURNAL, CALLER_QUIET, RecordAdmission, RecordBound, RecordClass, RecordLimits,
    RecordOverQuota, RecordQuota, RecordRequest, RecordStart, RecordStarted, SERVER_JOURNAL,
    ZONE_JOURNAL,
};
use super::kinds::{
    AnswerBody, RECORD_CHANGE_WINDOW, RecordKey, RecordList, RecordOutcome, RecordOutcomes,
    RecordPlace, RecordsVersion, answers_at,
};
use super::settle::RecordSettlement;
use crate::error::StoreError;
use crate::state_file::STATE_FILE as FILE;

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

fn limit(count: u64) -> NonZeroU64 {
    NonZeroU64::new(count).unwrap()
}

/// A request of the key of `octet`, by `caller`, in `zone`.
fn request<'a>(octet: u8, caller: &'a str, zone: &'a str, shared: bool) -> RecordRequest<'a> {
    RecordRequest {
        key: RecordKey::new([octet; 16]),
        caller,
        fingerprint: [0x11; 32],
        precondition: None,
        revision: Revision::new(4),
        zone,
        user: "operator",
        summary: "zone records: 1 line",
        counts_shared_quotas: shared,
        kind: crate::RecordKind::Change,
    }
}

fn outcomes(acted: bool) -> RecordOutcomes {
    let line = RecordOutcome {
        list: RecordList::Add,
        acted,
    };
    RecordOutcomes::new(vec![line], Serial::new(1)).unwrap()
}

fn pending(octet: u8) -> RecordStart {
    RecordStart::Pending {
        place: RecordPlace::new(JournalPlace {
            journal: [octet; 16],
            sequence: 3,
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

/// A journal row of `request`, settled at `at`: a pending start, settled `unknown`.
fn journal_row(store: &ControlStore, request: &RecordRequest<'_>, at: i64) {
    let octet = request.key.octets()[0];
    let started = store.start_record_change(
        request,
        &WIDE,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(at),
        |_| pending(octet),
    );
    let Ok(RecordStarted::New(command)) = started else {
        panic!("{started:?}")
    };
    store
        .settle_record_change(&request.key, &command, UnixSeconds::new(at), |_| {
            RecordSettlement::Unknown {
                problem: "a test".into(),
                body: AnswerBody::new(b"{}".to_vec()).unwrap(),
            }
        })
        .unwrap();
}

/// A quiet row of `request`, settled at `at`.
fn quiet_row(store: &ControlStore, request: &RecordRequest<'_>, at: i64) {
    let started = store.start_record_change(
        request,
        &WIDE,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(at),
        |_| unchanged(),
    );
    assert!(matches!(started, Ok(RecordStarted::New(_))), "{started:?}");
}

fn over(started: &Result<RecordStarted, StoreError>) -> Option<(RecordQuota, Option<u64>)> {
    match started {
        Ok(RecordStarted::OverQuota(RecordOverQuota { quota, retry_after })) => {
            Some((*quota, *retry_after))
        }
        _ => None,
    }
}

fn fresh() -> (tempfile::TempDir, ControlStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    (dir, store)
}

/// A state root that [`fresh`] made, with its store closed, for [`copy_of`].
fn made() -> tempfile::TempDir {
    let (dir, store) = fresh();
    drop(store);
    dir
}

/// A store as [`fresh`] gives, opened on a copy of each file of `made`. The bytes are those of a
/// fresh state file, and the copy takes a few milliseconds where the make takes most of a second.
fn copy_of(made: &tempfile::TempDir) -> (tempfile::TempDir, ControlStore) {
    let dir = tempfile::tempdir().unwrap();
    for entry in std::fs::read_dir(made.path()).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), dir.path().join(entry.file_name())).unwrap();
    }
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    (dir, store)
}

/// Each quota holds at its limit: the start that would pass it writes nothing and names it,
/// with the time until its oldest counted row leaves the window. One row under the limit, the
/// start goes.
#[test]
fn each_quota_holds_at_its_limit() {
    let now = 10_000;
    let retry = |oldest: i64| Some(u64::try_from(oldest + RECORD_CHANGE_WINDOW - now).unwrap());
    // The journal quota of a caller.
    let (_dir, store) = fresh();
    let limits = RecordLimits {
        caller_journal: limit(2),
        ..WIDE
    };
    journal_row(&store, &request(1, "alice", "a-test", true), 100);
    let next = store.start_record_change(
        &request(3, "alice", "a-test", true),
        &limits,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(now),
        |_| pending(3),
    );
    let Ok(RecordStarted::New(command)) = next else {
        panic!("{next:?}")
    };
    store
        .settle_record_change(
            &RecordKey::new([3; 16]),
            &command,
            UnixSeconds::new(200),
            |_| RecordSettlement::Unknown {
                problem: "a test".into(),
                body: AnswerBody::new(b"{}".to_vec()).unwrap(),
            },
        )
        .unwrap();
    let past = store.start_record_change(
        &request(4, "alice", "a-test", true),
        &limits,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(now),
        |_| pending(4),
    );
    assert_eq!(over(&past), Some((RecordQuota::CallerJournal, retry(100))));
    // Another caller is not counted.
    let other = store.start_record_change(
        &request(5, "bob", "a-test", true),
        &limits,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(now),
        |_| pending(5),
    );
    assert!(matches!(other, Ok(RecordStarted::New(_))), "{other:?}");

    // The quiet quota of a caller.
    let (_dir, store) = fresh();
    let limits = RecordLimits {
        caller_quiet: limit(1),
        ..WIDE
    };
    quiet_row(&store, &request(1, "alice", "a-test", true), 300);
    let past = store.start_record_change(
        &request(2, "alice", "a-test", true),
        &limits,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(now),
        |_| unchanged(),
    );
    assert_eq!(over(&past), Some((RecordQuota::CallerQuiet, retry(300))));

    // The journal quota of a zone, of every caller together.
    let (_dir, store) = fresh();
    let limits = RecordLimits {
        zone_journal: limit(2),
        ..WIDE
    };
    journal_row(&store, &request(1, "alice", "a-test", true), 100);
    journal_row(&store, &request(2, "bob", "a-test", true), 150);
    journal_row(&store, &request(3, "carol", "b-test", true), 50);
    let past = store.start_record_change(
        &request(4, "dave", "a-test", true),
        &limits,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(now),
        |_| pending(4),
    );
    assert_eq!(over(&past), Some((RecordQuota::ZoneJournal, retry(100))));
    let elsewhere = store.start_record_change(
        &request(5, "dave", "b-test", true),
        &limits,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(now),
        |_| pending(5),
    );
    assert!(
        matches!(elsewhere, Ok(RecordStarted::New(_))),
        "{elsewhere:?}"
    );

    // The journal quota of the server.
    let (_dir, store) = fresh();
    let limits = RecordLimits {
        server_journal: limit(2),
        ..WIDE
    };
    journal_row(&store, &request(1, "alice", "a-test", true), 100);
    journal_row(&store, &request(2, "bob", "b-test", true), 150);
    let past = store.start_record_change(
        &request(3, "carol", "c-test", true),
        &limits,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(now),
        |_| pending(3),
    );
    assert_eq!(over(&past), Some((RecordQuota::ServerJournal, retry(100))));
}

/// What counts against what: a quiet row against the quiet quota of its caller alone, never
/// against a journal quota; a pending row against nothing; a row that does not count against the
/// shared quotas never against a zone or the server, and a start of such a caller is never held
/// to them.
#[test]
fn each_row_counts_against_its_own_quotas() {
    let now = 10_000;
    let (_dir, store) = fresh();
    let limits = RecordLimits {
        caller_journal: limit(1),
        zone_journal: limit(1),
        server_journal: limit(1),
        caller_quiet: limit(1),
        ..WIDE
    };
    quiet_row(&store, &request(1, "alice", "a-test", true), 100);
    let journal = store.start_record_change(
        &request(2, "alice", "a-test", true),
        &limits,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(now),
        |_| pending(2),
    );
    assert!(
        matches!(journal, Ok(RecordStarted::New(_))),
        "a quiet row: {journal:?}"
    );
    // The pending row of key 2 counts against nothing.
    let again = store.start_record_change(
        &request(3, "alice", "a-test", true),
        &limits,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(now),
        |_| pending(3),
    );
    assert!(
        matches!(again, Ok(RecordStarted::New(_))),
        "a pending row: {again:?}"
    );

    let (_dir, store) = fresh();
    journal_row(&store, &request(1, "uid:0", "a-test", false), 100);
    let shared = store.start_record_change(
        &request(2, "bob", "a-test", true),
        &limits,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(now),
        |_| pending(2),
    );
    assert!(
        matches!(shared, Ok(RecordStarted::New(_))),
        "a row of its own: {shared:?}"
    );
    journal_row(&store, &request(3, "carol", "a-test", true), 100);
    let alone = store.start_record_change(
        &request(4, "uid:0", "a-test", false),
        &limits,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(now),
        |_| pending(4),
    );
    assert_eq!(
        over(&alone),
        Some((RecordQuota::CallerJournal, Some(76_500)))
    );
    let free = store.start_record_change(
        &request(5, "uid:1", "a-test", false),
        &limits,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(now),
        |_| pending(5),
    );
    assert!(
        matches!(free, Ok(RecordStarted::New(_))),
        "not held to the shared: {free:?}"
    );
}

/// The release of a quota: none where the window of its oldest row has no end that the ledger
/// holds, and of several quotas past, the latest. A held key is never counted.
#[test]
fn the_release_is_the_latest_and_a_held_key_is_not_counted() {
    let (_dir, store) = fresh();
    let limits = RecordLimits {
        caller_journal: limit(1),
        server_journal: limit(1),
        ..WIDE
    };
    journal_row(&store, &request(1, "alice", "a-test", true), 1_000);
    journal_row(&store, &request(2, "bob", "b-test", true), 500);
    let now = 2_000;
    // The caller is past at 1,000, the server at 500: the latest release is the caller's.
    let past = store.start_record_change(
        &request(3, "alice", "c-test", true),
        &limits,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(now),
        |_| pending(3),
    );
    assert_eq!(
        over(&past),
        Some((RecordQuota::CallerJournal, Some(1_000 + 86_400 - 2_000)))
    );
    // The key of a row that answers is held, though the quota is past.
    let held = store.start_record_change(
        &request(1, "alice", "a-test", true),
        &limits,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(now),
        |_| pending(1),
    );
    assert!(matches!(held, Ok(RecordStarted::Held(_))), "{held:?}");

    // The quota checked first is not the latest: the row of the caller from before counts
    // against its own quota alone, so the server is past at 1,000 and the caller at 500.
    let (_dir, store) = fresh();
    journal_row(&store, &request(1, "alice", "a-test", false), 500);
    journal_row(&store, &request(2, "bob", "b-test", true), 1_000);
    let past = store.start_record_change(
        &request(3, "alice", "c-test", true),
        &limits,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(now),
        |_| pending(3),
    );
    assert_eq!(
        over(&past),
        Some((RecordQuota::ServerJournal, Some(1_000 + 86_400 - 2_000)))
    );

    let (_dir, store) = fresh();
    let late = i64::MAX - 10;
    journal_row(&store, &request(1, "alice", "a-test", true), late);
    let limits = RecordLimits {
        caller_journal: limit(1),
        ..WIDE
    };
    let past = store.start_record_change(
        &request(2, "alice", "a-test", true),
        &limits,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(late),
        |_| pending(2),
    );
    assert_eq!(over(&past), Some((RecordQuota::CallerJournal, None)));

    // A window with no end is the latest release: the caller is past with none, the server with
    // ten seconds.
    let (_dir, store) = fresh();
    journal_row(&store, &request(1, "alice", "a-test", false), late);
    journal_row(
        &store,
        &request(2, "bob", "b-test", true),
        i64::MAX - 86_400,
    );
    let limits = RecordLimits {
        caller_journal: limit(1),
        server_journal: limit(1),
        ..WIDE
    };
    let past = store.start_record_change(
        &request(3, "alice", "c-test", true),
        &limits,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(late),
        |_| pending(3),
    );
    assert_eq!(over(&past), Some((RecordQuota::CallerJournal, None)));
}

/// Move the era of record changes up, as a restore does.
fn next_era(store: &ControlStore) {
    store
        .lock_for_tests()
        .execute("UPDATE record_change_era SET era = era + 1", [])
        .unwrap();
}

/// Every row of the tables of a change, each column quoted, in a fixed order.
fn rows(store: &ControlStore) -> Vec<String> {
    let connection = store.lock_for_tests();
    let mut found = Vec::new();
    for query in [
        "SELECT quote(id) || quote(state) || quote(problem) FROM commands ORDER BY id",
        "SELECT quote(command) || quote(zone) FROM command_zones ORDER BY command",
        "SELECT quote(key_id) || quote(result) || quote(settled_at) || quote(era) ||
                quote(counts_shared_quotas) FROM record_changes ORDER BY key_id",
        "SELECT quote(command) || quote(journal) || quote(sequence) FROM journal_places
         ORDER BY journal, sequence",
        "SELECT quote(journal) || quote(sequence) FROM journal_highest ORDER BY journal",
        "SELECT quote(era) FROM record_change_era",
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

/// One quota, with a row that counts against it and the start that it holds.
struct Case {
    quota: RecordQuota,
    class: RecordClass,
    /// The caller and the zone of a row that counts against the quota.
    counted: (&'static str, &'static str),
    /// The caller and the zone of the start that the quota holds.
    held: (&'static str, &'static str),
}

const CASES: [Case; 4] = [
    Case {
        quota: RecordQuota::CallerJournal,
        class: RecordClass::Journal,
        counted: ("alice", "a-test"),
        held: ("alice", "b-test"),
    },
    Case {
        quota: RecordQuota::CallerQuiet,
        class: RecordClass::Quiet,
        counted: ("alice", "a-test"),
        held: ("alice", "b-test"),
    },
    Case {
        quota: RecordQuota::ZoneJournal,
        class: RecordClass::Journal,
        counted: ("bob", "a-test"),
        held: ("carol", "a-test"),
    },
    Case {
        quota: RecordQuota::ServerJournal,
        class: RecordClass::Journal,
        counted: ("bob", "b-test"),
        held: ("carol", "c-test"),
    },
];

impl Case {
    /// The limits with this quota at `count`, and every other out of reach.
    fn limits(&self, count: u64) -> RecordLimits {
        let mut limits = WIDE;
        let slot = match self.quota {
            RecordQuota::CallerJournal => &mut limits.caller_journal,
            RecordQuota::CallerQuiet => &mut limits.caller_quiet,
            RecordQuota::ZoneJournal => &mut limits.zone_journal,
            RecordQuota::ServerJournal => &mut limits.server_journal,
        };
        *slot = limit(count);
        limits
    }

    /// A row of the key of `octet`, settled at `at`, of the class of the quota.
    fn count(&self, store: &ControlStore, octet: u8, at: i64) {
        let (caller, zone) = self.counted;
        let request = request(octet, caller, zone, true);
        match self.class {
            RecordClass::Journal => journal_row(store, &request, at),
            RecordClass::Quiet => quiet_row(store, &request, at),
        }
    }

    fn request(&self, octet: u8) -> RecordRequest<'static> {
        let (caller, zone) = self.held;
        request(octet, caller, zone, true)
    }

    /// The start that the quota holds, of the key of `octet`, at `now`.
    fn start(
        &self,
        store: &ControlStore,
        octet: u8,
        limits: &RecordLimits,
        now: i64,
    ) -> Result<RecordStarted, StoreError> {
        let request = self.request(octet);
        store.start_record_change(
            &request,
            limits,
            &crate::JournalBases::new(Revision::new(4)),
            UnixSeconds::new(now),
            |_| match self.class {
                RecordClass::Journal => pending(octet),
                RecordClass::Quiet => unchanged(),
            },
        )
    }
}

/// For each quota, a row of an earlier era and a row just past the window count against nothing,
/// and a row of the current era in the window counts. The check before the start gives what the
/// start gives, and writes nothing.
#[test]
fn each_quota_counts_its_era_and_its_window_alone() {
    let now = 1_000_000;
    for case in &CASES {
        let (_dir, store) = fresh();
        let limits = case.limits(1);
        case.count(&store, 1, now - 10);
        next_era(&store);
        case.count(&store, 2, now - RECORD_CHANGE_WINDOW);
        let before = rows(&store);
        let checked = store
            .admit_record_change(
                &case.request(3),
                case.class,
                &limits,
                &crate::JournalBases::new(Revision::new(4)),
                UnixSeconds::new(now),
            )
            .unwrap();
        assert_eq!(checked, RecordAdmission::Admitted, "{:?}", case.quota);
        assert_eq!(rows(&store), before, "the check writes nothing");
        let went = case.start(&store, 3, &limits, now);
        assert!(
            matches!(went, Ok(RecordStarted::New(_))),
            "{:?}: {went:?}",
            case.quota
        );
        case.count(&store, 4, now - 100);
        let before = rows(&store);
        let checked = store
            .admit_record_change(
                &case.request(5),
                case.class,
                &limits,
                &crate::JournalBases::new(Revision::new(4)),
                UnixSeconds::new(now),
            )
            .unwrap();
        let past = case.start(&store, 5, &limits, now);
        let Ok(RecordStarted::OverQuota(over)) = past else {
            panic!("{:?}: {past:?}", case.quota)
        };
        assert_eq!(over.quota, case.quota);
        assert_eq!(
            checked,
            RecordAdmission::Bound(RecordBound::OverQuota(over)),
            "the check gives what the start gives"
        );
        assert_eq!(rows(&store), before);
    }
}

/// For each quota, the count takes a row where `answers_at` does, at the edges of the window and
/// of the range of the time. Each of the 80 cases starts from a copy of one fresh store.
#[test]
fn the_window_of_each_count_is_answers_at() {
    let made = made();
    let nows = [
        10_000,
        i64::MIN + 5,
        i64::MIN + RECORD_CHANGE_WINDOW - 1,
        i64::MAX,
    ];
    for case in &CASES {
        for now in nows {
            let settled_values = [
                now.saturating_sub(RECORD_CHANGE_WINDOW),
                now.saturating_sub(RECORD_CHANGE_WINDOW - 1),
                now,
                i64::MIN,
                i64::MAX,
            ];
            for settled in settled_values {
                let (_dir, store) = copy_of(&made);
                case.count(&store, 1, settled);
                let started = case.start(&store, 2, &case.limits(1), now);
                assert_eq!(
                    over(&started).is_some(),
                    answers_at(Some(settled), now),
                    "{:?} now {now} settled {settled}",
                    case.quota
                );
            }
        }
    }
}

/// A limit of 1 with no row lets the first start of each class go.
#[test]
fn a_limit_of_one_lets_the_first_start_go() {
    for case in &CASES {
        let (_dir, store) = fresh();
        let went = case.start(&store, 1, &case.limits(1), 100);
        assert!(
            matches!(went, Ok(RecordStarted::New(_))),
            "{:?}: {went:?}",
            case.quota
        );
    }
}

/// A flag of the shared quotas that is not the integer 0 counts against the zone and the server,
/// so a damaged flag counts against more quotas, not fewer: 2, -1, a real 0.0, a text and a NULL,
/// written through a schema with the class of the column taken off. The integer 0 counts against
/// neither.
#[test]
fn a_damaged_flag_counts_against_the_shared_quotas() {
    for (flag, counted) in [
        ("2", true),
        ("-1", true),
        ("0.0", true),
        ("'0'", true),
        ("NULL", true),
        ("0", false),
    ] {
        let (_dir, store) = fresh();
        loosen(&store);
        journal_row(&store, &request(1, "bob", "a-test", true), 100);
        {
            let connection = store.lock_for_tests();
            connection
                .execute_batch(&format!(
                    "PRAGMA ignore_check_constraints = ON;
                     DROP TRIGGER record_change_keeps_its_era;
                     DROP TRIGGER record_change_settles_once;
                     UPDATE record_changes SET counts_shared_quotas = {flag};"
                ))
                .unwrap();
        }
        for case in &CASES[2..] {
            let started = case.start(&store, 2, &case.limits(1), 200);
            assert_eq!(
                over(&started).map(|(quota, _)| quota),
                counted.then_some(case.quota),
                "{flag}: {started:?}"
            );
        }
    }
}

/// A settled row of the result `result` at `at`, of the key of `octet`, by `caller` in `zone`:
/// a journal result settles a pending start, and a quiet one is its start.
fn row_of(store: &ControlStore, result: &str, octet: u8, caller: &str, zone: &str, at: i64) {
    let request = request(octet, caller, zone, true);
    let body = || AnswerBody::new(b"{}".to_vec()).unwrap();
    let quiet = match result {
        "unchanged" => Some(unchanged()),
        "not_held" => Some(RecordStart::NotHeld {
            problem: "the zone is not held".into(),
            body: body(),
        }),
        "refused" => Some(RecordStart::Refused {
            refusal: super::kinds::RecordRefusal::new("cname-beside-data", None).unwrap(),
            status: super::kinds::ProblemStatus::new(422).unwrap(),
            problem: "a CNAME beside data".into(),
            body: body(),
        }),
        _ => None,
    };
    if let Some(start) = quiet {
        let started = store.start_record_change(
            &request,
            &WIDE,
            &crate::JournalBases::new(Revision::new(4)),
            UnixSeconds::new(at),
            |_| start,
        );
        assert!(matches!(started, Ok(RecordStarted::New(_))), "{started:?}");
        return;
    }
    let started = store.start_record_change(
        &request,
        &WIDE,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(at),
        |_| pending(octet),
    );
    let Ok(RecordStarted::New(command)) = started else {
        panic!("{started:?}")
    };
    if result == "pending" {
        return;
    }
    let settlement = match result {
        "applied" => RecordSettlement::Applied {
            version: None,
            body: body(),
        },
        "failed" => RecordSettlement::Failed {
            status: super::kinds::ProblemStatus::new(422).unwrap(),
            problem: "a test".into(),
            body: body(),
        },
        _ => RecordSettlement::Unknown {
            problem: "a test".into(),
            body: body(),
        },
    };
    store
        .settle_record_change(&request.key, &command, UnixSeconds::new(at), |_| settlement)
        .unwrap();
}

/// Every result counts against the quotas of its class, and against no other: `applied`,
/// `failed` and `unknown` against the journal quota of the caller, of the zone and of the server,
/// and `unchanged`, `not_held` and `refused` against the quiet quota of the caller. A pending row
/// counts against none.
#[test]
fn every_result_counts_against_the_quotas_of_its_class() {
    let results = [
        ("applied", Some(RecordClass::Journal)),
        ("failed", Some(RecordClass::Journal)),
        ("unknown", Some(RecordClass::Journal)),
        ("unchanged", Some(RecordClass::Quiet)),
        ("not_held", Some(RecordClass::Quiet)),
        ("refused", Some(RecordClass::Quiet)),
        ("pending", None),
    ];
    for case in &CASES {
        for (result, class) in results {
            let (_dir, store) = fresh();
            let (caller, zone) = case.counted;
            row_of(&store, result, 1, caller, zone, 100);
            let started = case.start(&store, 2, &case.limits(1), 200);
            assert_eq!(
                over(&started).map(|(quota, _)| quota),
                (class == Some(case.class)).then_some(case.quota),
                "{result} against {:?}: {started:?}",
                case.quota
            );
        }
    }
}

/// A start over a quota writes nothing, and the delete of an expired row of its key goes back
/// with it: every table is as it was.
#[test]
fn a_start_over_a_quota_writes_nothing() {
    let (_dir, store) = fresh();
    let key = request(1, "alice", "a-test", true);
    quiet_row(&store, &key, 100);
    quiet_row(&store, &request(2, "alice", "a-test", true), 90_000);
    let limits = RecordLimits {
        caller_quiet: limit(1),
        ..WIDE
    };
    let before = rows(&store);
    let past = store.start_record_change(
        &key,
        &limits,
        &crate::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(100 + RECORD_CHANGE_WINDOW),
        |_| unchanged(),
    );
    assert_eq!(
        over(&past).map(|(quota, _)| quota),
        Some(RecordQuota::CallerQuiet)
    );
    assert_eq!(rows(&store), before);
}

/// The plan of SQLite for each count: the counts of a caller walk the index of the caller, the
/// count of a zone walks the index of the shared quotas, and the count of the server reads that
/// index alone. None scans a table.
#[test]
fn each_count_reads_its_index() {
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
    let cases: [(&str, Vec<String>, &str); 4] = [
        (
            "caller journal",
            plan(CALLER_JOURNAL, &[&"alice", &1, &0]),
            "USING INDEX record_changes_caller (caller=? AND era=? AND settled_at>?)",
        ),
        (
            "caller quiet",
            plan(CALLER_QUIET, &[&"alice", &1, &0]),
            "USING INDEX record_changes_caller (caller=? AND era=? AND settled_at>?)",
        ),
        (
            "zone",
            plan(ZONE_JOURNAL, &[&"a-test", &1, &0]),
            "USING INDEX record_changes_shared (era=? AND settled_at>?)",
        ),
        (
            "server",
            plan(SERVER_JOURNAL, &[&1, &0]),
            "USING COVERING INDEX record_changes_shared (era=? AND settled_at>?)",
        ),
    ];
    for (name, details, index) in cases {
        assert!(
            details.iter().any(|detail| detail.contains(index)),
            "{name}: {details:?}"
        );
        assert!(
            !details
                .iter()
                .any(|detail| detail.starts_with("SCAN") && !detail.contains("INDEX")),
            "{name}: {details:?}"
        );
    }
}

/// The indexes that migration 11 adds are there after the last migration, and the indexes of the
/// counts each hold the columns in the order that the counts search and the predicate that they
/// name.
#[test]
fn the_indexes_of_migration_11_stand() {
    let indexes = |connection: &rusqlite::Connection| -> Vec<String> {
        let mut statement = connection
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'index'
                   AND name NOT LIKE 'sqlite_autoindex_%' ORDER BY name",
            )
            .unwrap();
        statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let before = {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        indexes(&open(&path, Durability::Flush, &MIGRATIONS[..10]).unwrap())
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = open(&path, Durability::Flush, &MIGRATIONS[..11]).unwrap();
    let added: Vec<String> = indexes(&connection)
        .into_iter()
        .filter(|name| !before.contains(name))
        .collect();
    assert_eq!(
        added,
        [
            "commands_records_audit",
            "record_changes_caller",
            "record_changes_pending",
            "record_changes_shared",
            "record_changes_window"
        ]
    );
    let columns = |index: &str| -> Vec<String> {
        let mut statement = connection
            .prepare("SELECT name FROM pragma_index_info(?1) ORDER BY seqno")
            .unwrap();
        statement
            .query_map([index], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let predicate = |index: &str| -> String {
        let sql: String = connection
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?1",
                [index],
                |row| row.get(0),
            )
            .unwrap();
        let at = sql.find("WHERE").unwrap();
        sql[at..].split_whitespace().collect::<Vec<_>>().join(" ")
    };
    assert_eq!(
        columns("record_changes_caller"),
        ["caller", "era", "settled_at"]
    );
    assert_eq!(
        predicate("record_changes_caller"),
        "WHERE settled_at IS NOT NULL"
    );
    assert_eq!(
        columns("record_changes_shared"),
        ["era", "settled_at", "counts_shared_quotas", "result"]
    );
    assert_eq!(
        predicate("record_changes_shared"),
        "WHERE NOT (typeof(counts_shared_quotas) = 'integer' AND counts_shared_quotas = 0) \
         AND result IN ('applied', 'failed', 'unknown')"
    );
}

/// Two stores on one file at a quota limit: the second start waits for the first in the write
/// queue of the process, then counts its row and is over the quota.
#[test]
fn two_stores_hold_a_quota_together() {
    let dir = tempfile::tempdir().unwrap();
    let first = crate::state_file::testing::control(dir.path()).unwrap();
    let second = crate::state_file::testing::control(dir.path()).unwrap();
    let limits = RecordLimits {
        caller_quiet: limit(1),
        ..WIDE
    };
    let (one, two) = (
        request(1, "alice", "a-test", true),
        request(2, "alice", "a-test", true),
    );
    let (first, second) = (&first, &second);
    let (started, after) = crate::control::queue_tests::one_behind_the_other(
        crate::control::queue_tests::Release::OnceTheSecondWaits,
        move |hold| {
            first.start_record_change(
                &one,
                &limits,
                &crate::JournalBases::new(Revision::new(4)),
                UnixSeconds::new(100),
                |_| {
                    hold();
                    unchanged()
                },
            )
        },
        move || {
            second.start_record_change(
                &two,
                &limits,
                &crate::JournalBases::new(Revision::new(4)),
                UnixSeconds::new(100),
                |_| unchanged(),
            )
        },
    )
    .in_order();
    assert!(matches!(started, Ok(RecordStarted::New(_))), "{started:?}");
    assert_eq!(
        over(&after).map(|(quota, _)| quota),
        Some(RecordQuota::CallerQuiet),
        "{after:?}"
    );
}
