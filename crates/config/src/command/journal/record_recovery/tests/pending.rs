//! The decision of each pending change of records at a start, on the disk of a crash of its
//! landing, with what an operator did with the server stopped.

#[cfg(debug_assertions)]
use crate::command::journal::record_submit::tests::DamageLedger as _;
use dns_proto::Serial;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;
use tadoru_core::{CommandId, CommandState};

use super::super::decide::{DROPPED, NO_FRAME, OTHER_FRAME};
use super::{answer, file_journal, id, state_of, stop_of, two_zones};
use crate::command::ConfigManager;
#[cfg(debug_assertions)]
use crate::command::journal::hooks::recovery::{BEFORE_SETTLE, SETTLE_FAILS};
use crate::command::journal::record_submit::tests::submission;
use crate::command::journal::record_submit::{CRASH_AFTER, LandStep, RecordChangeAnswer};
use crate::command::journal::updates::tests::{
    add, command as update, journal, restarted_recovered, serving,
};

/// A change of records of example-test under `key` whose landing crashed right after `step`, with
/// the key and the command of its pending row.
pub(super) fn crashed(
    manager: &ConfigManager,
    key: &str,
    step: LandStep,
) -> (state::RecordKey, CommandId) {
    let sent = submission("example-test", key, None, "op");
    CRASH_AFTER.with(|crash| crash.set(Some(step)));
    answer(manager, &sent, 200);
    let row = manager
        .control
        .record_change_of(&sent.key())
        .unwrap()
        .unwrap();
    assert!(matches!(row.result(), state::RecordResult::Pending { .. }));
    (sent.key(), row.command().clone())
}

/// The journal command of a run of the command line, as an operator runs it.
fn by_operator<'a>(
    command: &'a CommandId,
    origin: &'a tadoru_core::ChangeOrigin,
    summary: &'a str,
) -> state::JournalCommand<'a> {
    state::JournalCommand {
        id: command,
        origin,
        by: Box::leak(Box::new(tadoru_core::Acting::server())),
        summary,
        now: UnixSeconds::new(180),
    }
}

/// Append a damaged frame after the last frame of the journal of example-test, so the start would
/// stop the zone, and a cut or a remake takes it.
fn damage_the_end(dir: &tempfile::TempDir) {
    let path = journal(dir);
    let mut bytes = std::fs::read(&path).unwrap();
    let last = zone::journal::read(&bytes)
        .unwrap()
        .transactions
        .last()
        .map_or(0, |(transaction, _)| transaction.sequence);
    let mut frame = Vec::new();
    zone::journal::Transaction::freeze(last + 1, Serial::new(2), 190, [7; 16])
        .write(&mut frame)
        .unwrap();
    let end = frame.len() - 1;
    frame[end] ^= 0xff;
    bytes.extend_from_slice(&frame);
    std::fs::write(&path, bytes).unwrap();
}

/// `tadoru zone journal cut example-test --at <at>`, with the server stopped, after damage at the
/// end of the journal, which the cut is for.
pub(in crate::command) fn cut_at(dir: &tempfile::TempDir, at: u64) {
    damage_the_end(dir);
    journal_cut(dir, at).unwrap();
}

/// `tadoru zone journal cut example-test --at <at>`, with the server stopped, on the disk as it
/// is, or why the cut refuses it.
pub(super) fn journal_cut(
    dir: &tempfile::TempDir,
    at: u64,
) -> Result<(), crate::command::JournalCommandError> {
    let manager = ConfigManager::open(&crate::command::tests::roots_of(dir)).unwrap();
    let crate::command::stopped::cut::CutDecision::Cut(cut) =
        manager.stopped().decide_cut(&id(), Some(at))?
    else {
        panic!("a cut at {at}");
    };
    let origin = tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    let command = CommandId::new(format!("cut-at-{at}")).unwrap();
    manager
        .stopped()
        .make_cut(
            cut,
            &by_operator(&command, &origin, "zone journal cut example-test"),
        )
        .map(|_| ())
}

/// `tadoru zone journal remake example-test`, with the server stopped, after damage at the end of
/// the journal.
pub(super) fn remade(dir: &tempfile::TempDir) {
    damage_the_end(dir);
    journal_remake(dir).unwrap();
}

/// `tadoru zone journal remake example-test`, with the server stopped, on the disk as it is, or why
/// the remake refuses it.
pub(super) fn journal_remake(
    dir: &tempfile::TempDir,
) -> Result<(), crate::command::JournalCommandError> {
    let manager = ConfigManager::open(&crate::command::tests::roots_of(dir)).unwrap();
    let crate::command::stopped::remake::RemakeDecision::Remake(remake) =
        manager.stopped().decide_remake(&id())?
    else {
        panic!("a remake");
    };
    let origin = tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    let command = CommandId::new("remake-1").unwrap();
    manager
        .stopped()
        .make_remake(
            remake,
            &by_operator(&command, &origin, "zone journal remake example-test"),
        )
        .map(|_| ())
}

/// Append a whole frame of the command whose digest is `digest` at `sequence` of the journal of
/// example-test, with no record, at the serial of its last frame.
pub(super) fn append_frame(dir: &tempfile::TempDir, sequence: u64, digest: [u8; 16]) {
    let path = journal(dir);
    let mut bytes = std::fs::read(&path).unwrap();
    let serial = zone::journal::read(&bytes)
        .unwrap()
        .transactions
        .last()
        .map_or(Serial::new(0), |(transaction, _)| transaction.serial_after);
    zone::journal::Transaction {
        kind: zone::journal::Kind::Change,
        sequence,
        serial_before: serial,
        serial_after: serial,
        time: 190,
        command: digest,
        removed: Vec::new(),
        added: Vec::new(),
        noted: Vec::new(),
    }
    .write(&mut bytes)
    .unwrap();
    std::fs::write(&path, bytes).unwrap();
}

/// The row of `key` as the ledger holds it after the start.
pub(super) fn row(manager: &ConfigManager, key: &state::RecordKey) -> state::RecordChange {
    manager.control.record_change_of(key).unwrap().unwrap()
}

/// Each pending row that the start can decide, from the journal of its zone after a crash of its
/// landing, and what an operator did with the server stopped: `failed` with `not-in-journal` where
/// no frame of it is at its place, or another command's, `unknown` after a cut below its place or a
/// remake, and pending where its frame is there, through a cut that kept it too, or where the
/// running revision does not read its journal. A settled row frees its zone, and a repeat of its
/// key gets the stored answer.
#[test]
fn each_pending_row_is_decided_from_its_journal() {
    enum Then {
        Failed(&'static str),
        Unknown,
        Applied,
        Pending,
    }
    for (case, step, then) in [
        ("no frame", LandStep::Row, Then::Failed(NO_FRAME)),
        ("another frame", LandStep::Row, Then::Failed(OTHER_FRAME)),
        ("a cut below", LandStep::Append, Then::Unknown),
        ("a remake", LandStep::Append, Then::Unknown),
        ("its frame", LandStep::Append, Then::Applied),
        ("its frame, cut at it", LandStep::Append, Then::Applied),
        ("a listed zone", LandStep::Row, Then::Pending),
    ] {
        let (dir, manager, _live) = two_zones();
        let (key, command) = crashed(&manager, "k1", step);
        match case {
            // The rollback makes a revision that lists the zone, as a restore does.
            "a listed zone" => {
                crate::command::journal::updates::tests::generation(
                    &manager,
                    "back",
                    crate::Payload::Rollback {
                        to: Revision::new(1),
                    },
                    250,
                );
                drop(manager);
            }
            _ => drop(manager),
        }
        match case {
            "another frame" => append_frame(&dir, 2, [9; 16]),
            "a cut below" => cut_at(&dir, 1),
            "a remake" => remade(&dir),
            "its frame, cut at it" => cut_at(&dir, 2),
            _ => {}
        }
        let (manager, _live, _replayed, recovered) = restarted_recovered(&dir);
        assert!(
            recovered.stopped.is_empty(),
            "{case}: {:?}",
            recovered.stopped
        );
        let settled = row(&manager, &key);
        let kept = manager.control.get(&command).unwrap().unwrap();
        let repeat = answer(&manager, &submission("example-test", "k1", None, "op"), 300);
        let stored = |rule: &str| {
            matches!(&repeat, RecordChangeAnswer::Stored(stored) if stored.status == 500
                && String::from_utf8_lossy(&stored.body).contains(&format!("\"rule\":\"{rule}\"")))
        };
        match then {
            Then::Failed(problem) => {
                assert!(
                    matches!(settled.result(), state::RecordResult::Settled {
                        settled: state::RecordSettled::Failed { place, .. }, ..
                    } if place.place().sequence == 2),
                    "{case}: {:?}",
                    settled.result()
                );
                assert_eq!(kept.state, CommandState::Failed, "{case}");
                assert_eq!(kept.problem.as_deref(), Some(problem), "{case}");
                assert!(stored("not-in-journal"), "{case}: {repeat:?}");
                assert_eq!(recovered.settled, std::slice::from_ref(&command), "{case}");
                assert!(manager.owed_barrier(&id()).is_none(), "{case}");
            }
            Then::Unknown => {
                assert!(
                    matches!(
                        settled.result(),
                        state::RecordResult::Settled {
                            settled: state::RecordSettled::Unknown { .. },
                            ..
                        }
                    ),
                    "{case}: {:?}",
                    settled.result()
                );
                assert_eq!(
                    kept.problem,
                    Some(format!("the outcome is not known: {DROPPED}")),
                    "{case}"
                );
                assert!(stored("unknown"), "{case}: {repeat:?}");
                assert!(manager.owed_barrier(&id()).is_none(), "{case}");
            }
            Then::Applied => {
                assert!(
                    matches!(
                        settled.result(),
                        state::RecordResult::Settled {
                            settled: state::RecordSettled::Applied {
                                version: Some(_),
                                ..
                            },
                            ..
                        }
                    ),
                    "{case}: {:?}",
                    settled.result()
                );
                assert_eq!(kept.state, CommandState::Activated, "{case}");
                assert!(
                    matches!(&repeat, RecordChangeAnswer::Stored(stored) if stored.status == 200
                        && stored.etag.is_some()),
                    "{case}: {repeat:?}"
                );
                assert!(manager.owed_barrier(&id()).is_none(), "{case}");
            }
            Then::Pending => {
                assert!(
                    matches!(settled.result(), state::RecordResult::Pending { .. }),
                    "{case}"
                );
                assert_eq!(kept.state, CommandState::Received, "{case}");
                assert_eq!(
                    recovered.owed_records,
                    std::slice::from_ref(&command),
                    "{case}"
                );
                assert!(recovered.settled.is_empty(), "{case}");
                assert!(
                    matches!(&repeat, RecordChangeAnswer::Again { status: 503, .. }),
                    "{case}: {repeat:?}"
                );
            }
        }
    }
}

/// The cases where the journal and the ledger disagree on a pending row, or a writer moved its base
/// past it: the zone stops with the reason, which names the command, and the row stays pending with
/// its command at `received`. A cut whose file lost its point is lost, by the rule of the replay,
/// so the row is not decided from it: the replay stops the zone.
#[cfg(debug_assertions)]
#[test]
fn a_pending_row_that_its_journal_contradicts_stops_its_zone() {
    for (case, step, part) in [
        (
            "another holder",
            LandStep::Append,
            "gives that place to other",
        ),
        (
            "a cut that lost it",
            LandStep::Append,
            "the journal is lost",
        ),
        ("a base past it", LandStep::Row, "the base 2 of journal"),
    ] {
        let (dir, manager, _live) = two_zones();
        let (key, command) = crashed(&manager, "k1", step);
        let journal_id = file_journal(&dir);
        drop(manager);
        match case {
            "another holder" => {
                let control = state::ControlStore::open(&dir.path().join("state")).unwrap();
                let connection = control.lock_for_tests();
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
                        [journal_id.as_slice()],
                    )
                    .unwrap();
            }
            "a cut that lost it" => {
                cut_at(&dir, 2);
                let path = journal(&dir);
                let bytes = std::fs::read(&path).unwrap();
                let reading = zone::journal::read(&bytes).unwrap();
                let mut kept = Vec::new();
                reading.header.write(&mut kept);
                reading.transactions[0].0.write(&mut kept).unwrap();
                std::fs::write(&path, kept).unwrap();
            }
            _ => {
                // The header base raised to the place, file and ledger alike, as a prune would
                // raise it.
                let path = journal(&dir);
                let bytes = std::fs::read(&path).unwrap();
                let mut header = zone::journal::read(&bytes).unwrap().header;
                header.base = 2;
                header.base_checksum = [9; 32];
                let mut raised = Vec::new();
                header.write(&mut raised);
                std::fs::write(&path, raised).unwrap();
                let control = state::ControlStore::open(&dir.path().join("state")).unwrap();
                control.record_pruned_base(journal_id, 2, [9; 32]).unwrap();
            }
        }
        let (manager, live, _replayed, recovered) = restarted_recovered(&dir);
        let reason = match case {
            "a cut that lost it" => {
                assert!(recovered.stopped.is_empty(), "{case}");
                stop_of(&live, &id()).unwrap_or_else(|| panic!("{case}: not stopped"))
            }
            _ => recovered
                .stopped
                .iter()
                .find(|(zone, _)| *zone == id())
                .map(|(_, reason)| reason.clone())
                .unwrap_or_else(|| panic!("{case}: {:?}", recovered.stopped)),
        };
        let named = case == "a cut that lost it" || reason.contains(command.as_str());
        assert!(reason.contains(part) && named, "{case}: {reason}");
        assert_eq!(stop_of(&live, &id()), Some(reason), "{case}");
        assert!(
            matches!(
                row(&manager, &key).result(),
                state::RecordResult::Pending { .. }
            ),
            "{case}"
        );
        assert_eq!(
            state_of(&manager, &command),
            CommandState::Received,
            "{case}"
        );
        assert!(recovered.settled.is_empty(), "{case}");
    }
}

/// A frame that the last run appended and witnessed, which the file then lost, as an older copy of
/// the file put back loses it: the ledger knows its place, so the journal is lost by the rule of
/// the replay. The start does not settle the row `failed` from that file. The row stays pending,
/// its command at `received`, and the replay stops the zone as lost.
#[test]
fn a_witnessed_frame_that_the_file_lost_keeps_its_row_pending() {
    let (dir, manager, _live) = two_zones();
    let sent = submission("example-test", "k1", None, "op");
    crate::command::journal::record_submit::FAULT.with(|fault| {
        fault.set(Some(
            crate::command::journal::record_submit::Fault::BothFail,
        ))
    });
    CRASH_AFTER.with(|crash| crash.set(Some(LandStep::Witness)));
    answer(&manager, &sent, 200);
    let command = row(&manager, &sent.key()).command().clone();
    drop(manager);
    let path = journal(&dir);
    let reading = zone::journal::read(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(reading.transactions.len(), 2, "the frame at 2 is there");
    let mut older = Vec::new();
    reading.header.write(&mut older);
    reading.transactions[0].0.write(&mut older).unwrap();
    std::fs::write(&path, older).unwrap();
    let (manager, live, _replayed, recovered) = restarted_recovered(&dir);
    assert!(recovered.settled.is_empty(), "{:?}", recovered.settled);
    assert!(matches!(
        row(&manager, &sent.key()).result(),
        state::RecordResult::Pending { .. }
    ));
    assert_eq!(state_of(&manager, &command), CommandState::Received);
    let reason = stop_of(&live, &id()).expect("stopped");
    assert!(reason.contains("the journal is lost"), "{reason}");
}

/// A base past the place of a pending row, where the marks of the running revision are earlier than
/// that base: the file does not hold the marks, so it does not read, and the base rule still stops
/// the zone before that, with a reason that names the base, the place and the command. The zone
/// answers SERVFAIL with that reason first. The replay stops it too, for the marks, and the reason
/// that the zone carries names that after.
#[test]
fn a_base_past_a_pending_place_stops_its_zone_before_the_marks() {
    let (dir, manager, _live) = serving();
    for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
        manager
            .zones()
            .submit_update(update(name, add(label, last)), UnixSeconds::new(100))
            .unwrap();
    }
    let checkpointed = manager.zones().checkpoint(
        &id(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(150),
    );
    assert!(
        matches!(checkpointed, Ok(crate::command::Checkpointed::Made(_))),
        "{checkpointed:?}"
    );
    let (_key, command) = crashed(&manager, "k1", LandStep::Row);
    let journal_id = file_journal(&dir);
    drop(manager);
    let path = journal(&dir);
    let mut header = zone::journal::read(&std::fs::read(&path).unwrap())
        .unwrap()
        .header;
    header.base = 3;
    header.base_checksum = [9; 32];
    let mut raised = Vec::new();
    header.write(&mut raised);
    std::fs::write(&path, raised).unwrap();
    let control = state::ControlStore::open(&dir.path().join("state")).unwrap();
    control.record_pruned_base(journal_id, 3, [9; 32]).unwrap();
    drop(control);
    let probe = super::reopened(&dir);
    let running = probe.running_record().unwrap();
    assert!(
        matches!(
            probe.read_zone(&id(), &running, None),
            super::super::reading::Reading::Unread { base: Some(3), .. }
        ),
        "the file does not hold the marks"
    );
    drop(probe);
    let (manager, live, _replayed, recovered) = restarted_recovered(&dir);
    let [(zone, reason)] = &recovered.stopped[..] else {
        panic!("{:?}", recovered.stopped);
    };
    assert_eq!(*zone, id());
    assert!(
        reason.contains("the base 3 of journal")
            && reason.contains("its place 3")
            && reason.contains(command.as_str()),
        "{reason}"
    );
    let served = stop_of(&live, &id()).expect("SERVFAIL");
    assert!(
        served.starts_with(reason.as_str())
            && served.contains("The replay of the start stops it too: ")
            && served.contains("marks"),
        "{served}"
    );
    assert!(recovered.settled.is_empty());
    assert_eq!(state_of(&manager, &command), CommandState::Received);
}

/// Every settled row of a zone is checked before any pending row of it is decided. Where a check
/// stops the zone, a pending row of it is not decided from the journal that the start rejected: a
/// `failed` row with its frame at 2 stops the zone, and a pending row at 3, with no frame there,
/// stays pending.
#[test]
fn a_zone_that_a_check_stops_decides_no_pending_row() {
    let (dir, manager, live) = two_zones();
    let (key, command) = super::crashed_after_its_frame(&manager, "k1");
    let failed = super::super::decide::not_in_journal(&command, "a test").unwrap();
    super::settled_by_another(&manager, &key, &command, failed);
    let (second, waiting) = pending_at(&manager, &dir, &live, "k2", 3);
    drop((manager, live));
    let (manager, live, _replayed, recovered) = restarted_recovered(&dir);
    let reason = stop_of(&live, &id()).expect("stopped");
    assert!(reason.contains(command.as_str()), "{reason}");
    assert!(recovered.settled.is_empty(), "{:?}", recovered.settled);
    assert!(matches!(
        row(&manager, &second).result(),
        state::RecordResult::Pending { .. }
    ));
    assert_eq!(state_of(&manager, &waiting), CommandState::Received);
}

/// A base of the file below the base that the ledger records for its journal breaks the rule of the
/// header base, so the file does not read (`unheld_by_file`), and the start decides no pending row
/// from it: the row stays pending, and the replay stops the zone by the same rule.
#[test]
fn a_file_below_its_recorded_base_decides_no_pending_row() {
    let (dir, manager, _live) = two_zones();
    let (key, command) = crashed(&manager, "k1", LandStep::Row);
    manager
        .control
        .record_pruned_base(file_journal(&dir), 1, [9; 32])
        .unwrap();
    drop(manager);
    let (manager, live, _replayed, recovered) = restarted_recovered(&dir);
    assert!(recovered.settled.is_empty(), "{:?}", recovered.settled);
    assert!(matches!(
        row(&manager, &key).result(),
        state::RecordResult::Pending { .. }
    ));
    assert_eq!(state_of(&manager, &command), CommandState::Received);
    assert!(stop_of(&live, &id()).is_some());
}

/// Where the ledger cannot say which commands rows name, the start decides nothing of any row: a
/// pending row with no frame at its place stays pending, its command waits, and nothing is settled
/// or moved on.
#[cfg(debug_assertions)]
#[test]
fn a_ledger_that_cannot_name_the_commands_of_rows_decides_nothing() {
    let (dir, manager, _live) = two_zones();
    let (key, command) = crashed(&manager, "k1", LandStep::Row);
    let sent = submission("example-test", "k2", None, "op");
    assert!(crate::command::journal::record_submit::tests::landed(
        &answer(&manager, &sent, 210)
    ));
    let landed = row(&manager, &sent.key()).command().clone();
    super::left_received(&manager, &landed);
    drop(manager);
    crate::command::FAIL_RECORD_COMMANDS.with(|fail| fail.set(true));
    let (manager, _live, _replayed, recovered) = restarted_recovered(&dir);
    assert!(recovered.settled.is_empty(), "{:?}", recovered.settled);
    assert!(recovered.repaired.is_empty(), "{:?}", recovered.repaired);
    assert!(matches!(
        row(&manager, &key).result(),
        state::RecordResult::Pending { .. }
    ));
    assert!(recovered.waiting.contains(&command), "{recovered:?}");
    assert_eq!(state_of(&manager, &command), CommandState::Received);
    assert_eq!(state_of(&manager, &landed), CommandState::Received);
    assert!(manager.owed_barrier(&id()).is_some());
}

/// A row that goes before its settlement, as another writer of the ledger can delete it, leaves the
/// start a settlement of nothing: the zone stops, and the command stays at `received`, which the
/// next start takes by the rule of a command of a change of records with no row. A settlement that
/// the ledger does not take twice leaves the row pending, and the zone held.
#[cfg(debug_assertions)]
#[test]
fn a_settlement_that_does_not_land_holds_or_stops_the_zone() {
    for case in ["gone", "fails twice"] {
        let (dir, manager, _live) = two_zones();
        let (key, command) = crashed(&manager, "k1", LandStep::Row);
        drop(manager);
        match case {
            "gone" => {
                let deleted = key;
                BEFORE_SETTLE.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move |manager: &ConfigManager| {
                        let connection = manager.control.lock_for_tests();
                        connection
                            .execute_batch("DROP TRIGGER record_change_pending_stays")
                            .unwrap();
                        connection
                            .execute(
                                "DELETE FROM record_changes WHERE key_id = ?1",
                                [deleted.octets().as_slice()],
                            )
                            .unwrap();
                    }));
                });
            }
            _ => SETTLE_FAILS.with(|fails| fails.set(2)),
        }
        let (manager, live, _replayed, recovered) = restarted_recovered(&dir);
        assert!(recovered.settled.is_empty(), "{case}");
        assert_eq!(
            state_of(&manager, &command),
            CommandState::Received,
            "{case}"
        );
        assert!(manager.owed_barrier(&id()).is_some(), "{case}");
        match case {
            "gone" => {
                let reason = stop_of(&live, &id()).unwrap_or_else(|| panic!("{case}"));
                assert!(reason.contains("holds no row of it"), "{case}: {reason}");
                assert!(manager.control.record_change_of(&key).unwrap().is_none());
            }
            _ => {
                assert_eq!(stop_of(&live, &id()), None, "{case}");
                assert!(matches!(
                    row(&manager, &key).result(),
                    state::RecordResult::Pending { .. }
                ));
            }
        }
    }
}

/// A command of the prefix `records:` with no row, whose frame the journal holds, has no stored
/// answer: the generic recovery does not activate it, its zone stops, and it stays at `received`.
/// The zone that holds the frame stops, where the ledger gives the command another zone too, and
/// the other zone serves. With no frame, it is discarded, as before.
#[cfg(debug_assertions)]
#[test]
fn a_change_of_records_with_no_row_and_a_frame_stops_its_zone() {
    for (case, step) in [
        ("a frame", LandStep::Append),
        ("a frame, the ledger naming another zone", LandStep::Append),
        ("no frame", LandStep::Row),
    ] {
        let (dir, manager, _live) = two_zones();
        let (key, command) = crashed(&manager, "k1", step);
        manager
            .control
            .lock_for_tests()
            .damage_ledger(&format!(
                "DROP TRIGGER record_change_pending_stays;
                 DELETE FROM record_changes WHERE key_id = x'{}';",
                key.octets()
                    .iter()
                    .map(|octet| format!("{octet:02x}"))
                    .collect::<String>()
            ))
            .unwrap();
        if case == "a frame, the ledger naming another zone" {
            manager
                .control
                .lock_for_tests()
                .execute(
                    "UPDATE command_zones SET zone = 'other-test' WHERE command = ?1",
                    [command.as_str()],
                )
                .unwrap();
        }
        drop(manager);
        let (manager, live, _replayed, recovered) = restarted_recovered(&dir);
        match case {
            "a frame" | "a frame, the ledger naming another zone" => {
                assert_eq!(stop_of(&live, &super::other_id()), None, "{case}");
                let reason = stop_of(&live, &id()).unwrap_or_else(|| panic!("{case}"));
                assert!(
                    reason.contains("it has no row") && reason.contains(command.as_str()),
                    "{reason}"
                );
                assert_eq!(state_of(&manager, &command), CommandState::Received);
                assert!(recovered.waiting.contains(&command));
            }
            _ => {
                assert_eq!(stop_of(&live, &id()), None);
                assert_eq!(state_of(&manager, &command), CommandState::Failed);
                assert!(recovered.discarded.contains(&command));
            }
        }
    }
}

/// A pending row of example-test under `key` at `sequence` of the journal of its file, as a
/// landing makes it before its append, under the revision that `live` serves. Gives its key and
/// its command.
pub(super) fn pending_at(
    manager: &ConfigManager,
    dir: &tempfile::TempDir,
    live: &settings::live::Live,
    key: &str,
    sequence: u64,
) -> (state::RecordKey, CommandId) {
    let place = state::JournalPlace {
        journal: file_journal(dir),
        sequence,
    };
    pending_in(manager, live, "example-test", key, place)
}

/// A pending row of zone `zone` under `key` at `place`, under the revision that `live` serves.
pub(super) fn pending_in(
    manager: &ConfigManager,
    live: &settings::live::Live,
    zone: &str,
    key: &str,
    place: state::JournalPlace,
) -> (state::RecordKey, CommandId) {
    let revision = live.snapshot().revision;
    let sent = submission(zone, key, None, "op");
    let state::RecordStart::Pending { outcomes, .. } =
        crate::command::journal::record_submit::tests::pending()
    else {
        unreachable!("pending() is pending");
    };
    let place = state::RecordPlace::new(place).unwrap();
    let request = state::RecordRequest {
        key: sent.key(),
        caller: "acct-1",
        fingerprint: sent.change().fingerprint(),
        precondition: None,
        revision,
        zone,
        user: "op",
        by: Box::leak(Box::new(tadoru_core::Acting::server())),
        counts_shared_quotas: true,
        kind: state::RecordKind::Change,
        summary: "a change that waits",
    };
    let started = manager
        .control
        .start_record_change(
            &request,
            &crate::command::journal::record_submit::RECORD_LIMITS,
            &manager.journal_bases(revision.value()).unwrap(),
            UnixSeconds::new(210),
            |_| state::RecordStart::Pending { place, outcomes },
        )
        .unwrap();
    let state::RecordStarted::New(command) = started else {
        panic!("{started:?}");
    };
    (sent.key(), command)
}

/// Two pending rows of one zone stop it, whatever the journal holds of either: a zone owes one
/// result at most, so this build makes no such state. The zone answers SERVFAIL with a reason that
/// names both commands, both rows stay pending, and both commands stay at `received`. It holds
/// where neither row has its frame, and where one has its whole frame, a candidate of its own.
#[test]
fn two_pending_rows_of_one_zone_stop_it() {
    for case in ["no frame", "a frame of the first"] {
        let (dir, manager, live) = two_zones();
        let step = match case {
            "no frame" => LandStep::Row,
            _ => LandStep::Append,
        };
        let (first, one) = crashed(&manager, "k1", step);
        let (second, two) = pending_at(&manager, &dir, &live, "k2", 2);
        drop((manager, live));
        let (manager, live, _replayed, recovered) = restarted_recovered(&dir);
        assert!(recovered.settled.is_empty(), "{case}");
        let reason = stop_of(&live, &id()).unwrap_or_else(|| panic!("{case}: served"));
        assert!(
            reason.contains("2 pending changes of records")
                && reason.contains(one.as_str())
                && reason.contains(two.as_str()),
            "{case}: {reason}"
        );
        assert_eq!(stop_of(&live, &super::other_id()), None, "{case}");
        assert!(recovered.stopped.contains(&(id(), reason)), "{case}");
        for (key, command) in [(first, one), (second, two)] {
            assert!(
                matches!(
                    row(&manager, &key).result(),
                    state::RecordResult::Pending { .. }
                ),
                "{case}"
            );
            assert_eq!(
                state_of(&manager, &command),
                CommandState::Received,
                "{case}"
            );
        }
    }
}

/// The thaws that the running generation commits go into the journal before the rows are read: a
/// pending row after a thaw that the last run did not append is decided against the journal with
/// the thaw, which holds the marks of the revision. Read before the thaw, the journal lacks the
/// head mark, and the row would stay pending.
#[test]
fn a_pending_row_is_decided_after_the_thaw_of_its_zone() {
    let (dir, frozen) = crate::command::journal::updates::tests::thaw_not_appended();
    let control = state::ControlStore::open(&dir.path().join("state")).unwrap();
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    let revision = manager.generations.current().unwrap().unwrap();
    let sent = submission("example-test", "k1", None, "op");
    let state::RecordStart::Pending { outcomes, .. } =
        crate::command::journal::record_submit::tests::pending()
    else {
        unreachable!("pending() is pending");
    };
    let place = state::RecordPlace::new(state::JournalPlace {
        journal: file_journal(&dir),
        sequence: frozen.sequence + 2,
    })
    .unwrap();
    let request = state::RecordRequest {
        key: sent.key(),
        caller: "acct-1",
        fingerprint: sent.change().fingerprint(),
        precondition: None,
        revision,
        zone: "example-test",
        user: "op",
        by: Box::leak(Box::new(tadoru_core::Acting::server())),
        counts_shared_quotas: true,
        kind: state::RecordKind::Change,
        summary: "a change after the thaw",
    };
    control
        .start_record_change(
            &request,
            &crate::command::journal::record_submit::RECORD_LIMITS,
            &state::JournalBases::new(revision),
            UnixSeconds::new(450),
            |_| state::RecordStart::Pending { place, outcomes },
        )
        .unwrap();
    drop((control, manager));
    let (manager, _live, _replayed, recovered) = restarted_recovered(&dir);
    assert_eq!(recovered.thawed, [id()]);
    assert_eq!(recovered.settled.len(), 1, "{recovered:?}");
    assert!(matches!(
        row(&manager, &sent.key()).result(),
        state::RecordResult::Settled {
            settled: state::RecordSettled::Failed { .. },
            ..
        }
    ));
}

/// A change of records at `received` holds back the prune of its journal by itself, with no entry
/// of the barrier, so no writer moves the base past its place.
#[test]
fn a_change_that_waits_holds_back_the_prune_of_its_journal() {
    let (dir, manager, live, journal_id) =
        crate::command::journal::updates::tests::due_for_a_prune();
    assert!(!manager.prune_leaves_for_tests(&id()), "the prune is due");
    let revision = live.snapshot().revision;
    let sent = submission("example-test", "k1", None, "op");
    let state::RecordStart::Pending { outcomes, .. } =
        crate::command::journal::record_submit::tests::pending()
    else {
        unreachable!("pending() is pending");
    };
    let last = zone::journal::read(&std::fs::read(journal(&dir)).unwrap())
        .unwrap()
        .transactions
        .last()
        .map_or(0, |(transaction, _)| transaction.sequence);
    let place = state::RecordPlace::new(state::JournalPlace {
        journal: journal_id,
        sequence: last + 1,
    })
    .unwrap();
    let request = state::RecordRequest {
        key: sent.key(),
        caller: "acct-1",
        fingerprint: sent.change().fingerprint(),
        precondition: None,
        revision,
        zone: "example-test",
        user: "op",
        by: Box::leak(Box::new(tadoru_core::Acting::server())),
        counts_shared_quotas: true,
        kind: state::RecordKind::Change,
        summary: "a change that waits",
    };
    manager
        .control
        .start_record_change(
            &request,
            &crate::command::journal::record_submit::RECORD_LIMITS,
            &manager.journal_bases(revision.value()).unwrap(),
            UnixSeconds::new(450),
            |_| state::RecordStart::Pending { place, outcomes },
        )
        .unwrap();
    assert!(manager.owed_barrier(&id()).is_none());
    assert!(manager.prune_leaves_for_tests(&id()));
}

/// The manual says what a restore does with a change of the archive that was still pending: it
/// stays pending and holds its zone, as the start keeps a row whose journal the running revision
/// does not read.
#[test]
fn the_manual_keeps_a_pending_change_of_an_archive_pending() {
    let page = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/server/backup.md"),
    )
    .unwrap()
    .split_whitespace()
    .collect::<Vec<_>>()
    .join(" ");
    assert!(
        page.contains(
            "a change of the archive that was still pending stays pending after the restore"
        ),
        "docs/server/backup.md"
    );
    assert!(!page.contains("settles in the recovery of the next start"));
}
