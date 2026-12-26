//! The settlement of the changes of records that the recovery of a start leaves for its replay: a
//! candidate of a zone that the start does not serve at its journal waits, and a held zone shows no
//! head while the start settles.

use super::pending::{crashed, row};
use crate::command::journal::hooks::recovery::AFTER_HEADS;
#[cfg(debug_assertions)]
use crate::command::journal::record_submit::tests::DamageLedger as _;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use super::{answer, id, stop_of, two_zones};
use crate::command::ConfigManager;
use crate::command::journal::record_submit::tests::submission;
use crate::command::journal::record_submit::{FAULT, Fault, LandStep, RecordChangeAnswer};
use crate::command::journal::updates::Head;
#[cfg(debug_assertions)]
use crate::command::journal::updates::tests::note;
use crate::command::journal::updates::tests::{
    add, command as update, generation, restarted_recovered, restarted_with, serving,
};

/// The zone of a candidate stops at the start, because a settled row of the zone and its journal
/// disagree: a change that landed `applied`, which the ledger then says failed, by hand. The replay
/// keeps the stop, so the candidate after it waits for the next start, though its frame is whole
/// and replays, and its head is there.
#[cfg(debug_assertions)]
#[test]
fn a_candidate_of_a_zone_that_the_start_stops_waits() {
    let (dir, manager, _live) = two_zones();
    let first = submission("example-test", "k1", None, "op");
    assert!(crate::command::journal::record_submit::tests::landed(
        &answer(&manager, &first, 150)
    ));
    let failed = row(&manager, &first.key()).command().clone();
    // A second change, which adds h1 beside h0, crashes after its frame at 3.
    let second = crate::command::journal::record_submit::tests::submission_of(
        "example-test",
        "k2",
        None,
        "op",
        crate::command::journal::record_submit::tests::adds(2),
    );
    crate::command::journal::record_submit::CRASH_AFTER
        .with(|crash| crash.set(Some(LandStep::Append)));
    answer(&manager, &second, 200);
    let key = second.key();
    let command = row(&manager, &key).command().clone();
    drop(manager);
    let control = state::ControlStore::open(&dir.path().join("state")).unwrap();
    control
        .lock_for_tests()
        .damage_ledger(&format!(
            "DROP TRIGGER record_change_settles_once;
             DROP TRIGGER record_change_state_follows_result;
             DROP TRIGGER record_change_place_on_delete;
             UPDATE record_changes SET result = 'failed', outcomes = NULL, serial = NULL,
                    version = NULL, status = 500, body = CAST('{{}}' AS BLOB)
               WHERE command = '{failed}';
             UPDATE commands SET state = 'failed', problem = 'by hand' WHERE id = '{failed}';
             DELETE FROM journal_places WHERE command = '{failed}';"
        ))
        .unwrap();
    drop(control);
    let (manager, live, replayed, recovered) = restarted_recovered(&dir);
    let stop = stop_of(&live, &id());
    assert!(
        stop.as_deref()
            .is_some_and(|reason| reason.contains(failed.as_str())),
        "{stop:?}"
    );
    assert!(replayed.head_of(&id()).is_some(), "the frame replays");
    assert!(recovered.owed_records.contains(&command));
    assert!(matches!(
        row(&manager, &key).result(),
        state::RecordResult::Pending { .. }
    ));
    let (_, reason) = manager.owed_barrier(&id()).expect("held");
    assert!(reason.contains("which the next start decides"), "{reason}");
}

/// A generation between the recovery and the replay that lists the zone, as a rollback makes it,
/// leaves the zone at its files in the revision that the replay publishes: the candidate waits,
/// though the revision of its row read its journal.
#[test]
fn a_candidate_of_a_zone_that_a_generation_lists_waits() {
    let (dir, manager, _live) = two_zones();
    let (key, _command) = crashed(&manager, "k1", LandStep::Append);
    drop(manager);
    let (manager, _live, replayed) = restarted_with(&dir, |manager| {
        generation(
            manager,
            "back",
            crate::Payload::Rollback {
                to: Revision::new(1),
            },
            250,
        );
    });
    assert!(
        replayed.at_files.iter().any(|(zone, _)| *zone == id()),
        "{:?}",
        replayed.at_files
    );
    assert!(matches!(
        row(&manager, &key).result(),
        state::RecordResult::Pending { .. }
    ));
    let (_, reason) = manager.owed_barrier(&id()).expect("held");
    assert!(reason.contains("which the next start decides"), "{reason}");
}

/// Once the replay sets the heads, a zone that owes a result shows no head `At` and no version
/// while the start settles the rows that wait for the replay, as a reader of the health report or
/// of the view would see it then. After the settlement, the head is back.
#[test]
fn a_held_zone_has_no_head_while_the_start_settles() {
    let (dir, manager, _live) = two_zones();
    crashed(&manager, "k1", LandStep::Append);
    drop(manager);
    let seen = std::rc::Rc::new(std::cell::RefCell::new(None));
    let kept = std::rc::Rc::clone(&seen);
    AFTER_HEADS.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |manager: crate::command::Locked<'_>| {
            let version = manager
                .built_view()
                .and_then(|view| view.records_version(&id()));
            *kept.borrow_mut() = Some((manager.head(&id()), version));
        }));
    });
    let (manager, _live, _replayed, _recovered) = restarted_recovered(&dir);
    let (head, version) = seen.borrow_mut().take().expect("the hook ran");
    assert!(matches!(head, Some(Head::Unsettled { .. })), "{head:?}");
    assert_eq!(version, None);
    assert!(matches!(manager.head(&id()), Some(Head::At { .. })));
}

/// A candidate that settles while an entry holds every zone leaves the head of its zone
/// `Unsettled`: the zone owes a result whose journal is not known, so it shows no version and takes
/// no writer, as `hold_owed_heads` says. The entry of every zone is a pending row whose journal is
/// not of its zone. Where the ledger cannot say which commands rows name, the candidate is not
/// decided at all, and its zone stays held the same way.
#[test]
fn a_candidate_that_settles_while_every_zone_is_held_keeps_its_head_held() {
    for case in [
        "a pending row of another journal",
        "the commands of rows do not read",
    ] {
        let (dir, manager, live) = two_zones();
        let (key, _command) = crashed(&manager, "k1", LandStep::Append);
        if case == "a pending row of another journal" {
            let place = state::JournalPlace {
                journal: super::file_journal(&dir),
                sequence: 9,
            };
            super::pending::pending_in(&manager, &live, "other-test", "k9", place);
        }
        drop((manager, live));
        if case == "the commands of rows do not read" {
            crate::command::FAIL_RECORD_COMMANDS.with(|fail| fail.set(true));
        }
        let (manager, _live, _replayed, _recovered) = restarted_recovered(&dir);
        let settled = matches!(
            row(&manager, &key).result(),
            state::RecordResult::Settled {
                settled: state::RecordSettled::Applied { .. },
                ..
            }
        );
        assert_eq!(
            settled,
            case == "a pending row of another journal",
            "{case}"
        );
        assert!(
            matches!(manager.head(&id()), Some(Head::Unsettled { .. })),
            "{case}: {:?}",
            manager.head(&id())
        );
        let view = manager.zones().zone_view().unwrap();
        assert_eq!(view.records_version(&id()), None, "{case}");
        assert!(manager.owed_barrier(&id()).is_some(), "{case}");
        assert!(manager.owes_for_every_zone(), "{case}");
    }
}

/// A zone that the settlement after the replay stops, because the ledger gives the place of the
/// candidate to another command once the replay ran, is one of the zones that the replay of the
/// start stops: the base that a prune raised is not recorded for it, and the caller sees the stop.
#[cfg(debug_assertions)]
#[test]
fn a_zone_that_the_settlement_stops_joins_the_stops_of_the_replay() {
    let (dir, manager, _live) = two_zones();
    let (key, command) = crashed(&manager, "k1", LandStep::Append);
    let journal = super::file_journal(&dir);
    drop(manager);
    AFTER_HEADS.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |manager: crate::command::Locked<'_>| {
            let connection = manager.control.lock_for_tests();
            connection
                .execute(
                    "INSERT INTO commands (id, origin, summary, state, received_at)
                     VALUES ('other', 'dynamic-update', 'an update', 'activated', 1)",
                    [],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO journal_places VALUES ('other', ?1, 2)",
                    [journal.as_slice()],
                )
                .unwrap();
        }));
    });
    let (manager, live, replayed, _recovered) = restarted_recovered(&dir);
    let (zone, reason) = replayed
        .stopped
        .iter()
        .find(|(zone, _)| *zone == id())
        .unwrap_or_else(|| panic!("{:?}", replayed.stopped));
    assert_eq!(*zone, id());
    assert!(
        reason.contains("gives that place to other") && reason.contains(command.as_str()),
        "{reason}"
    );
    assert_eq!(stop_of(&live, &id()).as_deref(), Some(reason.as_str()));
    assert!(matches!(
        row(&manager, &key).result(),
        state::RecordResult::Pending { .. }
    ));
}

/// A zone that the settlement after the replay stops keeps the base of the ledger, though a prune
/// raised the base of its file above it and its ledger write did not land: the start records a
/// raised base only for a zone that it runs, and the stop of the settlement counts.
#[cfg(debug_assertions)]
#[test]
fn a_zone_that_the_settlement_stops_keeps_the_base_of_the_ledger() {
    let (dir, manager, _live, journal) = crate::command::journal::updates::tests::due_for_a_prune();
    crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(true));
    let ran = manager
        .zones()
        .run_one_due_prune(std::time::Instant::now(), false);
    crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(false));
    assert!(
        matches!(
            ran,
            Some((_, Ok(crate::command::Pruned::Done { base: 5, .. })))
        ),
        "{ran:?}"
    );
    let (key, command) = crashed(&manager, "k1", LandStep::Append);
    let state::RecordResult::Pending { place, .. } = row(&manager, &key).result().clone() else {
        panic!("pending");
    };
    let sequence = place.place().sequence;
    // The prune wrote the file and the ledger did not take its base, as a crash between them
    // leaves it.
    manager
        .control
        .lock_for_tests()
        .execute(
            "UPDATE journals SET base = 0, base_checksum = zeroblob(32) WHERE journal = ?1",
            [journal.as_slice()],
        )
        .unwrap();
    drop(manager);
    AFTER_HEADS.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |manager: crate::command::Locked<'_>| {
            let connection = manager.control.lock_for_tests();
            connection
                .execute(
                    "INSERT INTO commands (id, origin, summary, state, received_at)
                     VALUES ('other', 'dynamic-update', 'an update', 'activated', 1)",
                    [],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO journal_places VALUES ('other', ?1, ?2)",
                    (journal.as_slice(), i64::try_from(sequence).unwrap()),
                )
                .unwrap();
        }));
    });
    let (manager, live, replayed, _recovered) = restarted_recovered(&dir);
    let reason = stop_of(&live, &id()).expect("stopped");
    assert!(reason.contains(command.as_str()), "{reason}");
    assert!(replayed.stopped.iter().any(|(zone, _)| *zone == id()));
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 0);
}

/// A torn row of a zone that the start stops after its recovery, as the reconcile of the start can
/// stop it, settles `failed` once the replay cuts its frame: the cut is synced. Its entry goes, and
/// the head of the zone stays `Unsettled`, because the zone stops.
#[test]
fn a_torn_row_of_a_zone_that_the_start_stops_settles_and_keeps_its_head_held() {
    let (dir, manager, _live) = two_zones();
    let (key, _command) = crashed(&manager, "k1", LandStep::Append);
    drop(manager);
    let path = crate::command::journal::updates::tests::journal(&dir);
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, &bytes[..bytes.len() - 3]).unwrap();
    let (manager, live, replayed) = restarted_with(&dir, |manager| {
        manager.locked_for_tests(|locked| locked.stop_at_start(&id(), "a test stops it"));
    });
    assert_eq!(stop_of(&live, &id()).as_deref(), Some("a test stops it"));
    assert!(
        replayed
            .torn
            .iter()
            .any(|(zone, _, last)| *zone == id() && *last == 1)
    );
    assert!(
        matches!(
            row(&manager, &key).result(),
            state::RecordResult::Settled {
                settled: state::RecordSettled::Failed { .. },
                ..
            }
        ),
        "{:?}",
        row(&manager, &key).result()
    );
    assert!(!manager.owes_for_every_zone());
    assert!(
        matches!(manager.head(&id()), Some(Head::Unsettled { .. })),
        "{:?}",
        manager.head(&id())
    );
    assert!(
        !manager.owed.lock().unwrap().contains_key(&Some(id())),
        "the entry of the zone goes"
    );
}

/// A settled row whose repair fails keeps its zone held after a candidate of the same zone settles
/// after the replay: the start holds the zone for both, and the entry of the candidate gives way to
/// the command that still waits.
#[cfg(debug_assertions)]
#[test]
fn a_repair_that_fails_keeps_its_zone_held_after_a_candidate() {
    let (dir, manager, _live) = two_zones();
    let first = submission("example-test", "k1", None, "op");
    assert!(crate::command::journal::record_submit::tests::landed(
        &answer(&manager, &first, 150)
    ));
    let repaired = row(&manager, &first.key()).command().clone();
    let second = crate::command::journal::record_submit::tests::submission_of(
        "example-test",
        "k2",
        None,
        "op",
        crate::command::journal::record_submit::tests::adds(2),
    );
    crate::command::journal::record_submit::CRASH_AFTER
        .with(|crash| crash.set(Some(LandStep::Append)));
    answer(&manager, &second, 200);
    super::left_received(&manager, &repaired);
    // A `TEMP` trigger of each open fails the repair, and leaves the schema of the file as it is.
    let _fails = state::ControlStore::on_each_open_for_tests(
        &dir.path().join("state"),
        &format!(
            "CREATE TEMP TRIGGER a_repair_fails BEFORE UPDATE OF state ON main.commands
             WHEN OLD.id = '{repaired}'
             BEGIN SELECT RAISE(ABORT, 'a test fails the repair'); END;"
        ),
    );
    drop(manager);
    let (manager, _live, _replayed, recovered) = restarted_recovered(&dir);
    assert!(recovered.repaired.is_empty());
    assert!(matches!(
        row(&manager, &second.key()).result(),
        state::RecordResult::Settled {
            settled: state::RecordSettled::Applied { .. },
            ..
        }
    ));
    let (held, reason) = manager.owed_barrier(&id()).expect("still held");
    assert_eq!(held, Some(repaired.clone()), "{reason}");
    assert!(reason.contains("which the next start decides"), "{reason}");
    assert_eq!(
        super::state_of(&manager, &repaired),
        tadoru_core::CommandState::Received
    );
}

/// A settlement after the replay that the ledger does not take twice leaves the row pending, and
/// its zone waits for the next start, which the barrier says. The next start, whose ledger takes
/// it, settles the row `applied`.
#[test]
fn a_settlement_after_the_replay_that_fails_twice_waits_for_the_next_start() {
    let (dir, manager, _live) = two_zones();
    let (key, _command) = crashed(&manager, "k1", LandStep::Append);
    drop(manager);
    crate::command::journal::hooks::recovery::SETTLE_FAILS.with(|fails| fails.set(2));
    let (manager, _live, _replayed, _recovered) = restarted_recovered(&dir);
    assert!(matches!(
        row(&manager, &key).result(),
        state::RecordResult::Pending { .. }
    ));
    let (_, reason) = manager.owed_barrier(&id()).expect("held");
    assert!(reason.contains("which the next start decides"), "{reason}");
    assert!(!reason.contains("later build"), "{reason}");
    drop(manager);
    let (manager, _live, _replayed, _recovered) = restarted_recovered(&dir);
    assert!(
        matches!(
            row(&manager, &key).result(),
            state::RecordResult::Settled {
                settled: state::RecordSettled::Applied {
                    version: Some(_),
                    ..
                },
                ..
            }
        ),
        "{:?}",
        row(&manager, &key).result()
    );
    assert!(manager.owed_barrier(&id()).is_none());
}

/// A read of the record of the revision of the row that fails leaves the row pending, so the answer
/// names no lost version: the zone stays held. The next start, whose read does not fail, stores the
/// version and the ETag of the live answer.
#[test]
fn a_record_that_fails_to_read_leaves_the_row_pending() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(update("u1", add("a", 1)), UnixSeconds::new(100))
        .unwrap();
    let (version, body) = landed_live(&manager, "k1");
    drop(manager);
    crate::command::journal::hooks::recovery::RECORD_FAILS.with(|fails| fails.set(true));
    let (manager, _live, _replayed, _recovered) = restarted_recovered(&dir);
    let sent = submission("example-test", "k1", None, "op");
    assert!(matches!(
        row(&manager, &sent.key()).result(),
        state::RecordResult::Pending { .. }
    ));
    let (_, reason) = manager.owed_barrier(&id()).expect("held");
    assert!(reason.contains("which the next start decides"), "{reason}");
    drop(manager);
    let (manager, _live, _replayed, _recovered) = restarted_recovered(&dir);
    assert!(
        matches!(
            row(&manager, &sent.key()).result(),
            state::RecordResult::Settled {
                settled: state::RecordSettled::Applied { version: Some(kept), .. },
                ..
            } if *kept == version
        ),
        "{:?}",
        row(&manager, &sent.key()).result()
    );
    let RecordChangeAnswer::Stored(stored) = answer(&manager, &sent, 300) else {
        panic!("a stored answer");
    };
    assert_eq!(stored.status, 200);
    assert_eq!(stored.etag, Some(tag(version.octets())));
    assert_eq!(stored.body, body);
}

/// Land a change of example-test under `key` whose settlement the ledger does not take twice, and
/// give the version and the body that the live change built, which the owed result keeps. The disk
/// then holds its whole frame, its pending row and the highest witness of its place, as a crash
/// right after the witness leaves it.
fn landed_live(manager: &ConfigManager, key: &str) -> (state::RecordsVersion, Vec<u8>) {
    let sent = submission("example-test", key, None, "op");
    FAULT.with(|fault| fault.set(Some(Fault::BothFail)));
    let answered = answer(manager, &sent, 200);
    assert!(
        matches!(&answered, RecordChangeAnswer::Again { status: 503, .. }),
        "{answered:?}"
    );
    let owed = manager.owed.lock().unwrap().clone();
    let Some(crate::command::Owed::Result(result)) = owed.get(&Some(id())) else {
        panic!("{owed:?}");
    };
    let (version, body) = result
        .applied_for_tests()
        .expect("an applied result is owed");
    (version, body.as_bytes().to_vec())
}

fn tag(version: [u8; 16]) -> String {
    let hex: String = version.iter().map(|octet| format!("{octet:02x}")).collect();
    format!("\"{hex}\"")
}

/// Where the record of the revision of the row does not read, the start settles the change
/// `applied` with no version: its stored answer names none, and has no ETag.
/// A generation before the replay makes the revision of the row an older one, whose record the
/// test takes away.
#[cfg(debug_assertions)]
#[test]
fn a_record_that_does_not_read_gives_an_answer_with_no_version() {
    let (dir, manager, live) = serving();
    manager
        .zones()
        .submit_update(update("u1", add("a", 1)), UnixSeconds::new(100))
        .unwrap();
    let revision = live.snapshot().revision;
    landed_live(&manager, "k1");
    drop(manager);
    let (manager, _live, _replayed) = restarted_with(&dir, |manager| {
        generation(manager, "note", note(), 250);
        manager
            .control
            .lock_for_tests()
            .execute(
                "UPDATE commands SET generation = NULL WHERE revision = ?1",
                [i64::try_from(revision.value()).unwrap()],
            )
            .unwrap();
    });
    let sent = submission("example-test", "k1", None, "op");
    assert!(
        matches!(
            row(&manager, &sent.key()).result(),
            state::RecordResult::Settled {
                settled: state::RecordSettled::Applied { version: None, .. },
                ..
            }
        ),
        "{:?}",
        row(&manager, &sent.key()).result()
    );
    let RecordChangeAnswer::Stored(stored) = answer(&manager, &sent, 300) else {
        panic!("a stored answer");
    };
    assert_eq!((stored.status, stored.etag), (200, None));
    assert!(!String::from_utf8_lossy(&stored.body).contains("\"version\""));
}

/// The version that a start gives a change that it settles after its replay is the version that its
/// landing named: from the files of the revision of its row, and from the history of its own
/// journal up to its place. It holds where a cut at the place gave the zone a new journal, whose
/// header the version rebuilds from the ledger.
/// Break: a damaged link counts as a read that failed.
#[test]
fn the_version_of_a_settled_change_is_the_version_of_its_landing() {
    for cut in [false, true] {
        let (dir, manager, _live) = crate::command::journal::updates::tests::serving();
        manager
            .zones()
            .submit_update(
                crate::command::journal::updates::tests::command(
                    "u1",
                    crate::command::journal::updates::tests::add("a", 1),
                ),
                UnixSeconds::new(100),
            )
            .unwrap();
        let sent = submission("example-test", "k1", None, "op");
        assert!(crate::command::journal::record_submit::tests::landed(
            &answer(&manager, &sent, 200)
        ));
        let landed = row(&manager, &sent.key());
        let state::RecordResult::Settled {
            settled:
                state::RecordSettled::Applied {
                    place,
                    version: Some(version),
                    ..
                },
            ..
        } = landed.result()
        else {
            panic!("{:?}", landed.result());
        };
        let (place, version, revision) = (place.place(), *version, landed.revision());
        drop(manager);
        if cut {
            super::pending::cut_at(&dir, place.sequence);
        }
        let manager = super::reopened(&dir);
        let running = manager.running_record().unwrap();
        let super::super::reading::Reading::Read { file, .. } =
            manager.read_zone(&id(), &running, None)
        else {
            panic!("{cut}: the journal reads");
        };
        assert_eq!(file.journal() != place.journal, cut);
        let given = manager
            .historical_version(&id(), revision.value(), place, &file)
            .unwrap();
        assert_eq!(
            given,
            Some(crate::command::stopped::remake::hex(&version.octets())),
            "{cut}"
        );
        #[cfg(debug_assertions)]
        {
            if cut {
                a_damaged_link_is_an_answer(&manager, (revision, place), &file);
            }
        }
    }
}

/// A damaged link of the journal of `place`, which a cut replaced, is an answer that no later try
/// changes.
#[cfg(debug_assertions)]
fn a_damaged_link_is_an_answer(
    manager: &ConfigManager,
    (revision, place): (Revision, state::JournalPlace),
    file: &super::super::reading::FileOf,
) {
    let ledger = manager.control.lock_for_tests();
    ledger
        .execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON")
        .unwrap();
    let link = "INSERT INTO journal_links (journal, remake, replaces, point)
                VALUES (?1, 0, zeroblob(8), 0)";
    ledger.execute(link, [place.journal.as_slice()]).unwrap();
    drop(ledger);
    let refused = manager.historical_version(&id(), revision.value(), place, file);
    assert!(
        matches!(refused, Err(super::super::after::Stays::Answered(_))),
        "{refused:?}"
    );
}
