use super::super::fixture::{Pending, pending_row};
use super::super::{
    FAULT, FAULT_WITNESS, Fault, Served, Settled, Settlement, Settling, append_refused,
};
use super::*;
use crate::command::journal::updates::ZoneState;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

/// The kinds that a test owes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Kind {
    Witnessed,
    Unwitnessed,
    Refused,
}

/// A zone that owes a settlement of `kind` that the ledger did not take twice, and its change
/// served where it is `applied`. A refusal has the problem `problem`.
fn owing_with(kind: Kind, problem: &str) -> (Pending, Option<Served>) {
    let row = pending_row(false);
    let (settlement, served) = match kind {
        Kind::Refused => (append_refused(&row.command, problem).unwrap(), None),
        _ => {
            let served = row.land();
            let settlement = Settlement::Applied {
                served,
                version: state::RecordsVersion::new([5; 16]),
                body: state::AnswerBody::new(b"{}".to_vec()).unwrap(),
            };
            (settlement, Some(served))
        }
    };
    let settled = {
        let held = row.manager.hold_applying().unwrap();
        FAULT.with(|fault| fault.set(Some(Fault::BothFail)));
        FAULT_WITNESS.with(|fault| fault.set(kind == Kind::Unwitnessed));
        let of = Settling::new(row.sent.key(), &row.command, &row.id, row.before);
        held.locked().settle(&of, settlement, 120)
    };
    assert!(matches!(settled, Settled::Owed), "{settled:?}");
    (row, served)
}

/// Run `payload` as a generation while the zone still owes its result: the try of the
/// generation finds a ledger that fails, so the generation goes on with the zone
/// held.
pub(super) fn held_generation(
    manager: &ConfigManager,
    name: &str,
    payload: crate::Payload,
    now: i64,
) {
    LEDGER_FAILS.with(|fails| fails.set(2));
    manager
        .submit(
            crate::command::tests::command(name, payload),
            UnixSeconds::new(now),
        )
        .unwrap();
    LEDGER_FAILS.with(|fails| fails.set(0));
    // The warning of that try is one for the entry, and a test of a later warning counts from
    // none.
    if let Some(Owed::Result(result)) = manager.owed.lock().unwrap().values_mut().next() {
        result.warned = false;
    }
}

pub(super) fn owing(kind: Kind) -> (Pending, Option<Served>) {
    owing_with(kind, "the journal refused it")
}

pub(super) fn try_at(row: &Pending, now: i64) -> Tried {
    let held = row.manager.hold_applying().unwrap();
    held.locked().try_owed(&row.id, &|| now)
}

/// A try whose clock gives a new time at each call, and the times that it gave.
pub(super) fn try_counted(row: &Pending) -> (Tried, Vec<i64>) {
    let given = std::cell::RefCell::new(Vec::new());
    let clock = || {
        let mut given = given.borrow_mut();
        let now = 1000 + 7 * i64::try_from(given.len()).unwrap();
        given.push(now);
        now
    };
    let tried = {
        let held = row.manager.hold_applying().unwrap();
        held.locked().try_owed(&row.id, &clock)
    };
    (tried, given.into_inner())
}

/// A try whose clock fails the test where it is called.
pub(super) fn try_unclocked(row: &Pending) -> Tried {
    let held = row.manager.hold_applying().unwrap();
    held.locked().try_owed(&row.id, &|| {
        panic!("a try that settles nothing reads no clock")
    })
}

/// The time at which the row of `row` is settled, where it is.
pub(super) fn settled_at(row: &Pending) -> Option<i64> {
    match row
        .manager
        .control
        .stored_record_change(&row.sent.key(), UnixSeconds::new(2000))
        .unwrap()
        .unwrap()
        .result()
    {
        state::RecordResult::Settled { at, .. } => Some(*at),
        state::RecordResult::Pending { .. } => None,
    }
}

fn owed_result(row: &Pending) -> OwedResult {
    match row.owed() {
        Some(Owed::Result(result)) => *result,
        other => panic!("{other:?}"),
    }
}

/// The row of `row` settled `failed` by another writer, so the try disagrees.
pub(super) fn settled_otherwise(row: &Pending) {
    let Settlement::Refused {
        status,
        problem,
        body,
    } = append_refused(&row.command, "first").unwrap()
    else {
        panic!("a refusal");
    };
    row.manager
        .control
        .settle_record_change(&row.sent.key(), &row.command, UnixSeconds::new(125), |_| {
            state::RecordSettlement::Failed {
                status,
                problem,
                body,
            }
        })
        .unwrap();
}

/// An owed settlement that the ledger takes at a try is settled: the row holds it at the one
/// time that the clock gave, the head of an `applied` goes back to the change, the head of a
/// refused append stays before it, and the entry goes.
#[test]
fn an_owed_settlement_settles_at_a_try() {
    for kind in [Kind::Witnessed, Kind::Unwitnessed, Kind::Refused] {
        let (row, served) = owing(kind);
        let (tried, given) = try_counted(&row);
        assert_eq!(tried, Tried::Settled, "{kind:?}");
        assert_eq!(given, [1000], "{kind:?}");
        assert_eq!(settled_at(&row), Some(1000), "{kind:?}");
        let head = served.map_or(row.before.head(), Served::head);
        assert_eq!(row.manager.head(&row.id), Some(head), "{kind:?}");
        assert!(row.owed().is_none(), "{kind:?}");
        assert_eq!(try_unclocked(&row), Tried::Clear, "{kind:?}");
    }
}

/// The head goes back only where it is still the head that the failure left: a head that
/// moved stays. The ledger is settled all the same.
#[test]
fn a_try_puts_back_only_the_head_that_the_failure_left() {
    let (row, served) = owing(Kind::Unwitnessed);
    row.manager.set_head(&row.id, row.before.head());
    assert_eq!(try_at(&row, 130), Tried::Settled);
    assert!(settled_at(&row).is_some());
    assert_eq!(row.manager.head(&row.id), Some(row.before.head()));
    assert_ne!(Some(row.before.head()), served.map(Served::head));
}

/// A try after a generation that replays the zone writes the ledger alone: the revision that
/// runs is not the revision of the row, so the head stays `Unsettled`, and a start reads the
/// zone again. For each kind of a decided result.
#[test]
fn a_try_after_a_generation_writes_the_ledger_alone() {
    for kind in [Kind::Unwitnessed, Kind::Witnessed, Kind::Refused] {
        let (row, served) = owing(kind);
        let place = served.map_or(row.before.place(), Served::place);
        held_generation(
            &row.manager,
            "note",
            crate::command::journal::updates::tests::note(),
            125,
        );
        let held = Some(Head::Unsettled { known: place });
        assert_eq!(row.manager.head(&row.id), held, "{kind:?}");
        assert_eq!(try_at(&row, 130), Tried::Settled, "{kind:?}");
        assert!(settled_at(&row).is_some(), "{kind:?}");
        assert!(row.owed().is_none(), "{kind:?}");
        assert_eq!(row.manager.head(&row.id), held, "{kind:?}");
    }
}

/// A ledger that fails twice at a try leaves the result owed with its reason, and the head of
/// an `applied` stays `Unsettled` at the change. A later try settles it.
#[test]
fn a_ledger_that_fails_leaves_the_result_owed() {
    for kind in [Kind::Witnessed, Kind::Unwitnessed] {
        let (row, served) = owing(kind);
        let head = row.manager.head(&row.id);
        if kind == Kind::Unwitnessed {
            assert_eq!(
                head,
                Some(Head::Unsettled {
                    known: served.unwrap().place()
                })
            );
        }
        for _ in 0..2 {
            LEDGER_FAILS.with(|fails| fails.set(2));
            let tried = try_at(&row, 130);
            assert!(
                matches!(&tried, Tried::Owed { command, reason } if *command == row.command
                    && reason.contains("whose settlement the ledger did not take")),
                "{kind:?}: {tried:?}"
            );
            assert!(!tried.goes_on());
            assert!(row.owed().is_some(), "{kind:?}");
            assert_eq!(row.manager.head(&row.id), head, "{kind:?}");
        }
        assert_eq!(try_at(&row, 140), Tried::Settled, "{kind:?}");
    }
}

/// A result that stays owed warns once for its entry, however often a try fails. The count is
/// the one that [`warn_owed`] keeps beside its log line. The log line itself is not captured,
/// because a capture of the log is flaky on the machines that run the tests.
#[test]
fn a_result_that_stays_owed_warns_once() {
    let (row, _) = owing(Kind::Witnessed);
    WARNINGS.with(|warnings| warnings.set(0));
    assert!(!owed_result(&row).warned);
    for _ in 0..3 {
        LEDGER_FAILS.with(|fails| fails.set(2));
        assert!(matches!(try_at(&row, 130), Tried::Owed { .. }));
        assert!(owed_result(&row).warned);
    }
    assert_eq!(WARNINGS.with(std::cell::Cell::get), 1);
    assert_eq!(LAST_WARNING.with(std::cell::Cell::get), Some(Owing::Ledger));
    assert_eq!(try_at(&row, 140), Tried::Settled);
    assert_eq!(WARNINGS.with(std::cell::Cell::get), 1);
}

/// A row that the ledger settled otherwise, and a place that another command holds, stop the
/// zone at a try, with the reason word for word, and the entry goes.
#[cfg(debug_assertions)]
#[test]
fn a_try_that_disagrees_stops_the_zone() {
    for case in ["otherwise", "held"] {
        let (row, served) = owing(Kind::Witnessed);
        match case {
            "otherwise" => settled_otherwise(&row),
            _ => {
                let place = served.unwrap().place();
                let holder =
                    super::super::super::tests::submission("example-test", "kept", None, "op")
                        .key()
                        .command([8; 16])
                        .unwrap();
                super::super::super::tests::kept_at(
                    &row.manager,
                    &holder,
                    "example-test",
                    (place.journal, place.sequence),
                );
            }
        }
        let tried = try_at(&row, 130);
        let Tried::Stopped { reason } = &tried else {
            panic!("{case}: {tried:?}");
        };
        if case == "otherwise" {
            assert_eq!(
                *reason,
                stop_reason(&row.command, "the ledger holds it settled as failed (500)")
            );
        }
        assert_eq!(
            row.state(&row.id).map(|(state, _)| state),
            Some(ZoneState::Stopped)
        );
        assert!(row.owed().is_none(), "{case}");
        assert!(!tried.goes_on());
    }
}

/// The row of an owed settlement that the audit took. With its command gone too, or
/// with its command ended as the result owes, the try settles. With its command at
/// `received`, ended another way, at another place, at no place or at one place more, or
/// failed with a problem that is only a start of the owed one, the zone stops. A problem
/// longer than the ledger keeps ends as owed where the ledger holds it cut. A read of the
/// places that fails once is read again, and one that fails twice leaves the result owed.
#[cfg(debug_assertions)]
#[test]
fn a_try_after_the_audit_took_the_row() {
    let long = "€".repeat(1400);
    assert!(!long.is_char_boundary(state::MAX_TEXT));
    for (kind, case, settles) in [
        (Kind::Witnessed, "both gone", Some(true)),
        (Kind::Witnessed, "command ended", Some(true)),
        (Kind::Refused, "command ended", Some(true)),
        (Kind::Refused, "long problem", Some(true)),
        (Kind::Refused, "another problem", Some(false)),
        (Kind::Refused, "a start of the problem", Some(false)),
        (Kind::Witnessed, "command waits", Some(false)),
        (Kind::Witnessed, "waits at its place", Some(false)),
        (Kind::Witnessed, "another place", Some(false)),
        (Kind::Witnessed, "no place", Some(false)),
        (Kind::Witnessed, "a place more", Some(false)),
        (Kind::Witnessed, "places fail once", Some(true)),
        (Kind::Witnessed, "places fail twice", None),
    ] {
        let problem = match case {
            "long problem" => long.as_str(),
            _ => "the journal refused it",
        };
        let (row, _) = owing_with(kind, problem);
        let owed = owed_result(&row);
        let settled_by_hand = |settlement: state::RecordSettlement| {
            row.manager
                .control
                .settle_record_change(&row.sent.key(), &row.command, UnixSeconds::new(125), |_| {
                    settlement
                })
                .unwrap();
        };
        let failed = |problem: String| match &owed.kind {
            OwedKind::Refused { status, body, .. } => state::RecordSettlement::Failed {
                status: *status,
                problem,
                body: body.clone(),
            },
            _ => panic!("a refusal"),
        };
        match (case, &owed.kind) {
            ("command waits", _) => {}
            (_, OwedKind::Applied { version, body, .. }) => {
                settled_by_hand(state::RecordSettlement::Applied {
                    version: Some(*version),
                    body: body.clone(),
                });
            }
            ("another problem", _) => settled_by_hand(failed(String::from("another"))),
            ("a start of the problem", _) => {
                settled_by_hand(failed(String::from("the journal")));
            }
            (_, OwedKind::Refused { problem, .. }) => settled_by_hand(failed(problem.clone())),
            _ => {}
        }
        let command = row.command.as_str();
        let changed = match case {
            "both gone" => format!(
                "DELETE FROM command_zones WHERE command = '{command}';
                 DELETE FROM commands WHERE id = '{command}';"
            ),
            "waits at its place" => format!(
                "UPDATE commands SET state = 'received', finished_at = NULL
                 WHERE id = '{command}';"
            ),
            "another place" => format!(
                "UPDATE journal_places SET sequence = sequence + 10 WHERE command = '{command}';"
            ),
            "no place" => format!("DELETE FROM journal_places WHERE command = '{command}';"),
            "a place more" => format!(
                "INSERT INTO journal_places (command, journal, sequence)
                 SELECT command, journal, sequence + 10 FROM journal_places
                 WHERE command = '{command}';"
            ),
            _ => String::new(),
        };
        row.manager
            .control
            .lock_for_tests()
            .execute_batch(&format!(
                "DROP TRIGGER IF EXISTS record_change_zone_stays_on_delete;
                 DROP TRIGGER IF EXISTS record_change_pending_stays;
                 DELETE FROM record_changes WHERE command = '{command}';
                 {changed}"
            ))
            .unwrap();
        PLACES_FAILS.with(|fails| {
            fails.set(match case {
                "places fail once" => 1,
                "places fail twice" => 2,
                _ => 0,
            });
        });
        let tried = try_at(&row, 130);
        match settles {
            Some(true) => assert_eq!(tried, Tried::Settled, "{case}"),
            Some(false) => {
                assert!(matches!(tried, Tried::Stopped { .. }), "{case}: {tried:?}");
            }
            None => assert!(matches!(tried, Tried::Owed { .. }), "{case}: {tried:?}"),
        }
        assert_eq!(row.owed().is_none(), settles.is_some(), "{case}");
    }
}

/// The cut of a problem that the try compares is the cut that `state` keeps: a problem stored
/// as a command settles, of each width of character and around the bound, reads back as
/// [`kept_problem`] gives it. A change of either cut fails here.
#[test]
fn the_cut_of_a_problem_is_the_cut_that_the_ledger_keeps() {
    for problem in [
        String::from("short"),
        "a".repeat(state::MAX_TEXT),
        "a".repeat(state::MAX_TEXT + 1),
        "\u{e9}".repeat(2100),
        "\u{20ac}".repeat(1400),
        format!("a{}", "\u{1d11e}".repeat(1100)),
    ] {
        let (row, _) = owing(Kind::Refused);
        let OwedKind::Refused { status, body, .. } = owed_result(&row).kind else {
            panic!("a refusal");
        };
        row.manager
            .control
            .settle_record_change(&row.sent.key(), &row.command, UnixSeconds::new(125), |_| {
                state::RecordSettlement::Failed {
                    status,
                    problem: problem.clone(),
                    body,
                }
            })
            .unwrap();
        let kept = row
            .manager
            .control
            .get(&row.command)
            .unwrap()
            .unwrap()
            .problem;
        assert_eq!(
            kept.as_deref(),
            Some(kept_problem(&problem)),
            "{}",
            problem.len()
        );
    }
}

/// An owed settlement whose row the prune of the window took, in the rounds of the prunes that
/// the tick runs, settles at a try with no disagreement. The audit keeps its command.
#[test]
fn a_try_after_the_prunes_took_the_row() {
    let (row, _) = owing(Kind::Witnessed);
    let OwedKind::Applied { version, body, .. } = owed_result(&row).kind else {
        panic!("applied");
    };
    row.manager
        .control
        .settle_record_change(&row.sent.key(), &row.command, UnixSeconds::new(125), |_| {
            state::RecordSettlement::Applied {
                version: Some(version),
                body,
            }
        })
        .unwrap();
    let far = 125 + 10 * 365 * 24 * 3600;
    let rounds = row.manager.prune_rounds(
        &|| UnixSeconds::new(far),
        &|| false,
        &std::time::Instant::now,
        0,
    );
    assert!(
        row.manager
            .control
            .record_change_of(&row.sent.key())
            .unwrap()
            .is_none(),
        "{rounds:?}"
    );
    // The place of the change stays pinned while the zone owes it, because no checkpoint
    // folds its journal, so the audit keeps the command, `activated` at that place.
    assert_eq!(
        row.manager
            .control
            .get(&row.command)
            .unwrap()
            .map(|command| command.state),
        Some(CommandState::Activated),
        "{rounds:?}"
    );
    assert_eq!(try_at(&row, far), Tried::Settled);
    assert!(row.owed().is_none());
}

/// A zone whose change the try serves with no version known, as `served`, or at the change
/// that `at` gives in place of it, and the outcomes of its pending row.
pub(super) fn landing(
    at: impl FnOnce(Served) -> Served,
) -> (Pending, Served, state::RecordOutcomes) {
    let row = pending_row(false);
    let served = at(row.land());
    {
        // Under the lock, as the landing owes it, so the view published as the lock goes
        // holds the zone with no version.
        let _held = row.manager.hold_applying().unwrap();
        row.manager.owe(
            &row.id,
            OwedResult::landed(row.sent.key(), row.command.clone(), served),
        );
    }
    assert_eq!(
        row.manager.head(&row.id),
        Some(Head::Unsettled {
            known: served.place()
        })
    );
    let stored = row
        .manager
        .control
        .record_change_of(&row.sent.key())
        .unwrap()
        .unwrap();
    let outcomes = outcomes_of(&stored).unwrap().clone();
    (row, served, outcomes)
}

/// The body of the answer `applied` of the change of `row`, with `version` and `outcomes`, as
/// the landing builds it.
pub(super) fn applied_body(
    row: &Pending,
    version: Option<&str>,
    outcomes: &state::RecordOutcomes,
) -> Vec<u8> {
    crate::command::journal::record_answer::change_body(
        &row.command,
        crate::command::journal::record_answer::ChangeResult::Applied { version },
        outcomes,
    )
}

/// The version and the body of the settlement `applied` of the row of `row`, where it holds
/// one.
pub(super) fn settled_applied(row: &Pending) -> Option<(Option<String>, Vec<u8>)> {
    let stored = row
        .manager
        .control
        .stored_record_change(&row.sent.key(), UnixSeconds::new(2000))
        .unwrap()
        .unwrap();
    match stored.result() {
        state::RecordResult::Settled {
            settled: state::RecordSettled::Applied { version, .. },
            body,
            ..
        } => Some((
            version.map(|version| {
                version
                    .octets()
                    .iter()
                    .map(|octet| format!("{octet:02x}"))
                    .collect()
            }),
            body.as_bytes().to_vec(),
        )),
        _ => None,
    }
}

pub(super) fn version_now(row: &Pending) -> Option<String> {
    row.manager.locked_for_tests(|locked| {
        locked
            .built_view()
            .and_then(|view| view.records_version(&row.id))
    })
}

/// The version that the try reads for the change `served` of `row`.
#[cfg(debug_assertions)]
fn version_of(row: &Pending, served: Served) -> String {
    row.manager.locked_for_tests(|locked| {
        locked
            .built_view()
            .and_then(|view| view.records_version_at(&row.id, served.head()))
            .unwrap()
    })
}

/// A ledger that fails twice leaves a change with no version known owed, and no reader sees a
/// version: the head stays `Unsettled`. A later try settles it.
#[test]
fn a_change_with_no_version_known_stays_owed_where_the_ledger_fails() {
    let (row, served, _) = landing(|served| served);
    LEDGER_FAILS.with(|fails| fails.set(2));
    let tried = try_at(&row, 130);
    assert!(
        matches!(&tried, Tried::Owed { reason, .. } if reason.contains("with no version known")),
        "{tried:?}"
    );
    assert_eq!(
        row.manager.head(&row.id),
        Some(Head::Unsettled {
            known: served.place()
        })
    );
    assert_eq!(version_now(&row), None);
    assert!(settled_applied(&row).is_none());
    assert_eq!(try_at(&row, 140), Tried::Settled);
    assert!(version_now(&row).is_some());
}

/// The words of each warning that a result stays owed, whole.
#[test]
fn each_warning_of_a_result_owed_has_its_words() {
    assert_eq!(
        owing_words(Owing::Ledger),
        "the ledger did not take the owed result of a change of records, and the zone takes no \
         change of its journal until it does"
    );
    assert_eq!(
        owing_words(Owing::Unversioned),
        "the version of the records after an owed change of records is not known in the \
         revision that runs, so the zone takes no change of its journal until a start settles \
         it"
    );
}

/// The body of the settlement is built from the row that the ledger passes to it: a row
/// whose outcomes changed after the first read gives the body of the outcomes it holds then.
#[cfg(debug_assertions)]
#[test]
fn the_body_of_a_change_with_no_version_known_comes_from_the_row_of_the_ledger() {
    let (row, _, _) = landing(|served| served);
    let command = row.command.as_str().to_owned();
    AFTER_ROW_READ.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |manager: &ConfigManager| {
            manager
                .control
                .lock_for_tests()
                .execute_batch(&format!(
                    "DROP TRIGGER record_change_settles_once;
                     UPDATE record_changes SET serial = serial + 40 WHERE command = '{command}';"
                ))
                .unwrap();
        }));
    });
    assert_eq!(try_at(&row, 130), Tried::Settled);
    let stored = row
        .manager
        .control
        .record_change_of(&row.sent.key())
        .unwrap()
        .unwrap();
    let outcomes = outcomes_of(&stored).unwrap().clone();
    let (version, body) = settled_applied(&row).expect("applied");
    assert_eq!(body, applied_body(&row, version.as_deref(), &outcomes));
    assert!(String::from_utf8(body).unwrap().contains("\"serial\":42"));
}

/// A settlement whose first call fails after the clock is read settles at the second call, at
/// the one time that the clock gave.
#[test]
fn a_change_with_no_version_known_reads_the_clock_once_across_the_retry() {
    let (row, _, _) = landing(|served| served);
    LEDGER_FAILS.with(|fails| fails.set(1));
    let (tried, given) = try_counted(&row);
    assert_eq!(tried, Tried::Settled);
    assert_eq!(given, [1000]);
    assert_eq!(settled_at(&row), Some(1000));
}

/// The row of a change with no version known binds the try. A row settled `applied` before with
/// the same version and body is done, and the head goes back. A pending row of another place or
/// of another revision, a row settled `applied` at another place, or with another version or
/// another body, a row settled another way, and a row gone while its command waits, stop the
/// zone. The clock is read only where the ledger compares a settlement.
#[cfg(debug_assertions)]
#[test]
fn the_row_of_a_change_with_no_version_known_binds_the_try() {
    for case in [
        "exact",
        "another place",
        "another revision",
        "applied elsewhere",
        "another version",
        "another body",
        "otherwise",
        "row gone",
    ] {
        let (row, served, outcomes) = landing(|served| match case {
            "another place" | "applied elsewhere" => {
                let Head::At {
                    place,
                    history,
                    revision,
                    header_base,
                } = served.head()
                else {
                    panic!("a head At");
                };
                Served::forged(Head::At {
                    place: state::JournalPlace {
                        sequence: place.sequence + 1,
                        ..place
                    },
                    history,
                    revision,
                    header_base,
                })
            }
            _ => served,
        });
        let version = version_of(&row, served);
        let applied = |version: [u8; 16], body: Vec<u8>| {
            row.manager
                .control
                .settle_record_change(&row.sent.key(), &row.command, UnixSeconds::new(125), |_| {
                    state::RecordSettlement::Applied {
                        version: Some(state::RecordsVersion::new(version)),
                        body: state::AnswerBody::new(body).unwrap(),
                    }
                })
                .unwrap();
        };
        let octets = crate::command::journal::record_submit::version_octets(&version).unwrap();
        let command = row.command.as_str().to_owned();
        match case {
            "exact" | "applied elsewhere" => {
                applied(octets, applied_body(&row, Some(&version), &outcomes));
            }
            "another version" => {
                applied(
                    [9; 16],
                    applied_body(&row, Some(&"09".repeat(16)), &outcomes),
                );
            }
            "another body" => applied(octets, b"{}".to_vec()),
            "another revision" => row
                .manager
                .control
                .lock_for_tests()
                .execute_batch(&format!(
                    "DROP TRIGGER record_change_settles_once;
                     UPDATE record_changes SET revision = revision + 1 \
                     WHERE command = '{command}';"
                ))
                .unwrap(),
            "otherwise" => settled_otherwise(&row),
            "row gone" => row
                .manager
                .control
                .lock_for_tests()
                .execute_batch(&format!(
                    "DROP TRIGGER IF EXISTS record_change_pending_stays;
                     DELETE FROM record_changes WHERE command = '{command}';"
                ))
                .unwrap(),
            _ => {}
        }
        // A row settled `applied` at the place and under the revision of the change is
        // compared by the ledger, so its settlement is tried, and the clock read.
        let tried = match case {
            "exact" | "another version" | "another body" => try_at(&row, 130),
            _ => try_unclocked(&row),
        };
        match case {
            "exact" => {
                assert_eq!(tried, Tried::Settled, "{case}");
                assert_eq!(row.manager.head(&row.id), Some(served.head()), "{case}");
                assert_eq!(version_now(&row), Some(version.clone()), "{case}");
            }
            _ => {
                assert!(matches!(tried, Tried::Stopped { .. }), "{case}: {tried:?}");
                assert_eq!(
                    row.state(&row.id).map(|(state, _)| state),
                    Some(ZoneState::Stopped),
                    "{case}"
                );
                assert_eq!(version_now(&row), None, "{case}");
            }
        }
        assert!(row.owed().is_none(), "{case}");
    }
}

/// A change with no version known of a zone that a generation deleted, or serves at its files
/// after a rollback, settles `applied` with no version, and its answer names none, byte for
/// byte: no head of its journal gives one.
#[test]
fn a_change_with_no_version_known_of_a_zone_gone_settles_with_none() {
    use crate::Payload;
    for case in ["deleted", "rollback"] {
        let (row, _, outcomes) = landing(|served| served);
        let at = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
        let generation = |name: &str, payload: Payload, now: i64| {
            held_generation(&row.manager, name, payload, now);
        };
        match case {
            "deleted" => generation(
                "delete",
                Payload::Batch(vec![
                    Payload::DeleteFile {
                        path: at("zone.toml"),
                    },
                    Payload::DeleteFile {
                        path: at("records.zone"),
                    },
                ]),
                125,
            ),
            _ => {
                generation("note", crate::command::journal::updates::tests::note(), 124);
                generation(
                    "back",
                    Payload::Rollback {
                        to: Revision::new(1),
                    },
                    125,
                );
            }
        }
        assert_eq!(row.manager.head(&row.id), None, "{case}");
        assert_eq!(try_at(&row, 130), Tried::Settled, "{case}");
        let (version, body) = settled_applied(&row).expect("applied");
        assert_eq!(version, None, "{case}");
        assert_eq!(body, applied_body(&row, None, &outcomes), "{case}");
        assert!(row.owed().is_none(), "{case}");
        assert_eq!(row.manager.head(&row.id), None, "{case}");
    }
}

/// A try a day later still finds the row: the settlement reads it with no window.
#[test]
fn a_try_past_the_window_settles() {
    let (row, _) = owing(Kind::Witnessed);
    assert_eq!(
        try_at(&row, 130 + state::RECORD_CHANGE_WINDOW + 3600),
        Tried::Settled
    );
    assert!(row.owed().is_none());
}

/// A row that a start left, a command that the start could not tell, the hold of every zone
/// and an append that did not settle are held, with no call of the ledger and no read of the
/// clock, and the row stays pending. So is a result of the zone's own while an entry holds
/// every zone, whose head stays `Unsettled`, and the hold of every zone for a row that does not
/// read, which names no command. A zone that owes nothing is clear, with no read of the
/// clock.
#[test]
fn a_try_holds_what_it_does_not_decide() {
    for case in [
        "started",
        "undecided",
        "every",
        "own and every",
        "unread",
        "append",
    ] {
        let (row, served) = match case {
            "own and every" => owing(Kind::Unwitnessed),
            _ => (pending_row(false), None),
        };
        if case != "own and every" {
            assert_eq!(try_unclocked(&row), Tried::Clear, "{case}");
        }
        let command = row.command.clone();
        let (key, entry) = match case {
            "started" => (
                Some(row.id.clone()),
                Owed::started(command, crate::command::Until::LaterBuild),
            ),
            "undecided" => (Some(row.id.clone()), Owed::Undecided { command }),
            "every" | "own and every" => (
                None,
                Owed::started(command, crate::command::Until::LaterBuild),
            ),
            "unread" => (
                None,
                Owed::Unread {
                    row: String::from("6b31"),
                },
            ),
            _ => (
                Some(row.id.clone()),
                Owed::Result(Box::new(OwedResult::append(
                    row.sent.key(),
                    command,
                    row.before,
                    crate::command::journal::updates::AppendStage::Sync,
                ))),
            ),
        };
        row.manager.owed.lock().unwrap().insert(key, entry);
        row.manager.hold_owed_heads();
        let head = row.manager.head(&row.id);
        LEDGER_CALLS.with(|calls| calls.set(0));
        let tried = try_unclocked(&row);
        assert!(
            matches!(&tried, Tried::Held { command, .. }
                if *command == (case != "unread").then(|| row.command.clone())),
            "{case}: {tried:?}"
        );
        assert!(!tried.goes_on());
        assert_eq!(LEDGER_CALLS.with(std::cell::Cell::get), 0, "{case}");
        assert!(settled_at(&row).is_none(), "{case}");
        assert_eq!(row.manager.head(&row.id), head, "{case}");
        if let Some(served) = served {
            let Tried::Held { reason, .. } = &tried else {
                panic!("held");
            };
            assert!(
                reason.contains("waits for the recovery of a later build"),
                "{reason}"
            );
            assert_eq!(
                row.manager
                    .owed_barrier(&row.id)
                    .map(|(_, reason)| reason)
                    .as_ref(),
                Some(reason)
            );
            assert_eq!(
                head,
                Some(Head::Unsettled {
                    known: served.place()
                })
            );
            assert!(matches!(owed_result(&row).kind, OwedKind::Applied { .. }));
        }
    }
}

/// A crash right after the head went back, with the entry still there: the head is the
/// change, and the next try finds the settlement there already and finishes. A crash right
/// after the ledger took the settlement: the head is still `Unsettled` at the change, and the
/// next start owes nothing for it and serves the change. A crash right after the stop of a
/// zone that disagrees: the zone is stopped while the entry is still there.
#[test]
fn a_try_that_crashes_finishes_after() {
    let (row, served) = owing(Kind::Unwitnessed);
    let served = served.unwrap();
    CRASH_AFTER.with(|crash| crash.set(Some(TryStep::Head)));
    assert_eq!(try_at(&row, 130), Tried::Settled);
    assert!(row.owed().is_some(), "the entry stays");
    assert_eq!(row.manager.head(&row.id), Some(served.head()));
    assert_eq!(try_at(&row, 135), Tried::Settled);
    assert!(row.owed().is_none());
    assert_eq!(row.manager.head(&row.id), Some(served.head()));

    let (row, served) = owing(Kind::Unwitnessed);
    let served = served.unwrap();
    CRASH_AFTER.with(|crash| crash.set(Some(TryStep::Ledger)));
    assert_eq!(try_at(&row, 130), Tried::Settled);
    assert!(settled_at(&row).is_some());
    assert!(row.owed().is_some(), "the entry stays");
    assert_eq!(
        row.manager.head(&row.id),
        Some(Head::Unsettled {
            known: served.place()
        })
    );
    let Pending {
        _dir: dir, manager, ..
    } = row;
    drop(manager);
    let (manager, live, _) = crate::command::journal::updates::tests::restarted(&dir);
    assert!(
        manager
            .recover(UnixSeconds::new(195))
            .unwrap()
            .owed_records
            .is_empty()
    );
    let id = zone::ZoneId::new("example-test").unwrap();
    assert!(manager.owed_barrier(&id).is_none());
    assert!(
        matches!(manager.head(&id), Some(Head::At { place, .. }) if place == served.place()),
        "{:?}",
        manager.head(&id)
    );
    let changed = dns_proto::Name::from_text("h0.example.test.").unwrap();
    assert!(
        live.load()
            .zones
            .iter()
            .any(|zone| zone.holds().any(|record| record.name == changed))
    );

    let (row, _) = owing(Kind::Witnessed);
    settled_otherwise(&row);
    CRASH_AFTER.with(|crash| crash.set(Some(TryStep::Stop)));
    assert!(matches!(try_at(&row, 130), Tried::Stopped { .. }));
    assert_eq!(
        row.state(&row.id).map(|(state, _)| state),
        Some(ZoneState::Stopped)
    );
    assert!(row.owed().is_some(), "the entry stays");
}

mod holds;
