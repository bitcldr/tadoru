//! Each crash point of a change of records that lands, after a restart (task 6b5 of
//! `07-zone-types.md`, the matrix of plan 2 of task 6b). A crash is a landing that a test ends right
//! after one step ([`settle::CRASH_AFTER`]), or a whole state that the test then damages, and a
//! manager dropped and opened again, whose one start recovers and replays. Every assertion after
//! the restart reads that one start, and the disk. A pending row holds its zone in every later
//! process: task 7a does not decide a row that a start left, 8a scans it, and only 8b settles it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use tadoru_core::{CommandId, CommandState};

use super::settle::{CRASH_AFTER, FAULT, Fault, LandStep};
use super::tests::submission;
use super::{ConfigManager, RecordChangeAnswer, RecordChangeOutcome};
use crate::command::record_change::RecordSubmission;
use crate::command::updates::tests::{
    add, add_room_zone, command as update, journal, other_command, restarted_recovered, serving,
};
use crate::command::updates::{Head, ZoneState};
use crate::live::Live;

fn id() -> zone::ZoneId {
    zone::ZoneId::new("example-test").unwrap()
}

fn answer(manager: &ConfigManager, sent: &RecordSubmission, now: i64) -> RecordChangeAnswer {
    match manager.submit_record_change(sent, &|| now, &|| true, &|| now) {
        RecordChangeOutcome::Answered(answer) => answer,
        RecordChangeOutcome::Abandoned => panic!("abandoned"),
    }
}

fn serves(live: &Live, owner: &str) -> bool {
    let name = dns_proto::Name::from_text(owner).unwrap();
    live.load()
        .zones
        .iter()
        .any(|zone| zone.holds().any(|record| record.name == name))
}

/// The row of `sent`, as the ledger holds it.
fn row_of(manager: &ConfigManager, sent: &RecordSubmission) -> Option<state::RecordChange> {
    manager
        .control
        .stored_record_change(&sent.key(), 300)
        .unwrap()
}

/// The state of zone example-test in the health report, and its reason.
fn health(manager: &ConfigManager, live: &Live) -> Option<(ZoneState, String)> {
    manager
        .zone_states(&live.snapshot())
        .into_iter()
        .find(|(zone, _, _)| zone == &id())
        .map(|(_, state, reason)| (state, reason.to_string()))
}

/// The id of the journal of example-test on the disk, and its frames by sequence.
fn on_disk(dir: &tempfile::TempDir) -> ([u8; 16], Vec<u64>) {
    let bytes = std::fs::read(journal(dir)).unwrap();
    let reading = zone::journal::read(&bytes).unwrap();
    let frames = reading
        .transactions
        .iter()
        .map(|(transaction, _)| transaction.sequence)
        .collect();
    (reading.header.id.octets(), frames)
}

/// A zone that serves its journal after one update, and another zone, so a test sees that a held
/// zone holds itself alone.
fn served() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = serving();
    add_room_zone(&manager);
    manager
        .submit_update(update("u1", add("a", 1)), 100)
        .unwrap();
    (dir, manager, live)
}

/// After one restart, a pending row of `sent` holds its zone, on that same start: the start lists
/// it, the head is `Unsettled` at `sequence` of the journal on the disk, the zone serves the change
/// where `serves_change`, the health report names the command and the later build, a repeat of
/// the key answers `503` `unsettled` with the command, and each writer of the zone's journal is
/// refused with no row, while the other zone takes an update.
fn held_after_restart(
    dir: &tempfile::TempDir,
    sent: &RecordSubmission,
    sequence: u64,
    serves_change: bool,
) {
    let (manager, live, replayed, recovered) = restarted_recovered(dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    let row = row_of(&manager, sent).expect("the row stays");
    assert!(matches!(row.result(), state::RecordResult::Pending { .. }));
    let command = row.command().clone();
    assert_eq!(recovered.owed_records, std::slice::from_ref(&command));
    let (journal, frames) = on_disk(dir);
    assert_eq!(
        frames.last().copied(),
        Some(sequence),
        "the journal on the disk"
    );
    assert_eq!(
        manager.head(&id()),
        Some(Head::Unsettled {
            known: state::JournalPlace { journal, sequence }
        })
    );
    assert_eq!(serves(&live, "h0.example.test."), serves_change);
    let (state, reason) = health(&manager, &live).expect("named");
    assert_eq!(state, ZoneState::Unsettled);
    assert!(
        reason.contains(command.as_str()) && reason.contains("recovery of a later build"),
        "{reason}"
    );
    let repeat = answer(&manager, sent, 300);
    assert!(
        matches!(&repeat, RecordChangeAnswer::Again {
            status: 503,
            rule: Some("unsettled"),
            command: Some(held),
            ..
        } if *held == command),
        "{repeat:?}"
    );
    let refused = manager
        .submit_update(update("u9", add("z", 9)), 310)
        .expect_err("the zone owes a result");
    assert!(refused.to_string().contains("owes the result"), "{refused}");
    let u9 = CommandId::new("u9").unwrap();
    assert!(manager.control.get(&u9).unwrap().is_none(), "no row");
    let freeze = manager
        .freeze(
            &id(),
            CommandId::new("freeze-1").unwrap(),
            crate::command::tests::by_hand(),
            320,
        )
        .expect_err("the zone owes a result");
    assert!(freeze.to_string().contains("owes the result"), "{freeze}");
    let checkpoint = manager
        .checkpoint(&id(), crate::command::tests::by_hand(), 330)
        .expect_err("the zone owes a result");
    assert!(
        checkpoint.to_string().contains("owes the result"),
        "{checkpoint}"
    );
    manager.submit_update(other_command("o1", 7), 340).unwrap();
}

/// A crash after the journal is made and before the row: the next start serves the zone from an
/// empty journal, owes nothing, and the same key starts again and lands.
#[test]
fn a_crash_after_the_journal_leaves_an_empty_journal() {
    let (dir, manager, _live) = serving();
    let version = manager.zone_view().unwrap().records_version(&id());
    assert!(version.is_some());
    let sent = submission("example-test", "k1", None, "op");
    CRASH_AFTER.with(|crash| crash.set(Some(LandStep::Journal)));
    assert!(matches!(
        answer(&manager, &sent, 200),
        RecordChangeAnswer::Internal { .. }
    ));
    drop(manager);
    let (manager, live, _, recovered) = restarted_recovered(&dir);
    assert!(recovered.owed_records.is_empty());
    assert!(on_disk(&dir).1.is_empty(), "an empty journal");
    assert!(row_of(&manager, &sent).is_none(), "no row");
    assert!(manager.owed_barrier(&id()).is_none());
    // The empty journal holds no frame and no mark of the revision, so the start sets no head;
    // the next change opens the journal and appends at its first place.
    assert_eq!(manager.head(&id()), None);
    assert!(!serves(&live, "h0.example.test."));
    assert_eq!(manager.zone_view().unwrap().records_version(&id()), version);
    let again = answer(&manager, &sent, 300);
    assert!(super::tests::landed(&again), "{again:?}");
    assert_eq!(on_disk(&dir).1, [1]);
}

/// A crash after the pending row and before the append: no frame, and the next start holds the
/// zone as owing the row, at sequence 1.
#[test]
fn a_crash_after_the_row_holds_the_zone() {
    let (dir, manager, _live) = served();
    let sent = submission("example-test", "k1", None, "op");
    CRASH_AFTER.with(|crash| crash.set(Some(LandStep::Row)));
    answer(&manager, &sent, 200);
    drop(manager);
    assert_eq!(on_disk(&dir).1, [1], "no frame of the change");
    held_after_restart(&dir, &sent, 1, false);
}

/// A crash in the middle of the write of the frame leaves it torn: the start cuts the torn frame,
/// serves the zone without the change, and holds the zone as owing the row, at sequence 1.
#[test]
fn a_torn_frame_is_cut_and_the_zone_held() {
    let (dir, manager, _live) = served();
    let sent = submission("example-test", "k1", None, "op");
    CRASH_AFTER.with(|crash| crash.set(Some(LandStep::Append)));
    answer(&manager, &sent, 200);
    drop(manager);
    let bytes = std::fs::read(journal(&dir)).unwrap();
    std::fs::write(journal(&dir), &bytes[..bytes.len() - 3]).unwrap();
    held_after_restart(&dir, &sent, 1, false);
}

/// A crash after a whole frame and before the publish: the start replays the frame, so the zone
/// serves the change, and holds the zone as owing the row, at sequence 2.
#[test]
fn a_whole_frame_is_served_and_the_zone_held() {
    let (dir, manager, live) = served();
    let sent = submission("example-test", "k1", None, "op");
    CRASH_AFTER.with(|crash| crash.set(Some(LandStep::Append)));
    answer(&manager, &sent, 200);
    assert!(!serves(&live, "h0.example.test."), "not published");
    drop(manager);
    held_after_restart(&dir, &sent, 2, true);
}

/// A crash right after the highest witness of a whole frame, whose settlement the ledger did not
/// take: from the disk alone, the frame, the witness and the pending row are there, and the
/// start serves the change and holds the zone, at sequence 2.
#[test]
fn a_witnessed_frame_is_served_and_the_zone_held() {
    let (dir, manager, _live) = served();
    let sent = submission("example-test", "k1", None, "op");
    FAULT.with(|fault| fault.set(Some(Fault::BothFail)));
    CRASH_AFTER.with(|crash| crash.set(Some(LandStep::Witness)));
    answer(&manager, &sent, 200);
    assert_eq!(
        CRASH_AFTER.with(std::cell::Cell::get),
        None,
        "the crash came at the witness"
    );
    drop(manager);
    let (journal, frames) = on_disk(&dir);
    assert_eq!(frames, [1, 2]);
    let control = state::ControlStore::open(&dir.path().join("state")).unwrap();
    assert_eq!(control.highest_sequence(journal).unwrap(), Some(2));
    drop(control);
    held_after_restart(&dir, &sent, 2, true);
}

/// An `applied` row whose frame is gone: the lost reading of the start stops the zone, whose
/// reason in the health report names the lost journal. Nothing is owed: the row stays `applied`
/// at its place, and its command `activated`.
#[test]
fn an_applied_row_with_no_frame_stops_the_zone() {
    let (dir, manager, _live) = served();
    let before = std::fs::read(journal(&dir)).unwrap();
    let sent = submission("example-test", "k1", None, "op");
    assert!(super::tests::landed(&answer(&manager, &sent, 200)));
    let place = manager
        .control
        .places_of(&row_of(&manager, &sent).unwrap().command().clone());
    let place = place.unwrap()[0];
    drop(manager);
    std::fs::write(journal(&dir), &before).unwrap();
    let (manager, live, _, recovered) = restarted_recovered(&dir);
    assert!(recovered.owed_records.is_empty());
    let (state, reason) = health(&manager, &live).expect("named");
    assert_eq!(state, ZoneState::Stopped, "{reason}");
    assert!(reason.contains("journal"), "{reason}");
    assert!(manager.owed_barrier(&id()).is_none());
    let row = row_of(&manager, &sent).expect("the row stays");
    assert!(
        matches!(row.result(), state::RecordResult::Settled {
            settled: state::RecordSettled::Applied { place: kept, .. },
            ..
        } if kept.place() == place),
        "{:?}",
        row.result()
    );
    let command = manager.control.get(row.command()).unwrap().unwrap();
    assert_eq!(command.state, CommandState::Activated);
    manager.submit_update(other_command("o1", 7), 340).unwrap();
}

/// The zone that a pending row of another writer holds is the one of its journal, as the start
/// decides it (FB-005): where the ledger gives exactly that zone for its command, that zone
/// alone, so a request of another zone under the key holds the row's zone and not its own. A
/// journal of another zone, and a zone that is no zone id, hold every zone. A row whose command has
/// no zone, or two, does not read in `state` at all: the request answers `500` `ledger-unread`.
#[test]
fn the_zone_that_a_pending_row_holds_is_the_one_of_its_journal() {
    use crate::command::updates::tests::{add, add_room_zone, command as update, other_command};
    for case in [
        "its zone",
        "another journal",
        "no zone",
        "no zone id",
        "two zones",
    ] {
        let (dir, manager, _live) = serving();
        add_room_zone(&manager);
        manager
            .submit_update(update("u0", add("z", 9)), 100)
            .unwrap();
        manager.submit_update(other_command("o0", 6), 101).unwrap();
        let journal_of = |name: &str| {
            let path = dir
                .path()
                .join("state")
                .join(crate::zones::DIR)
                .join(name)
                .join(crate::journal::FILE);
            super::tests::made_journal(&path)
        };
        let journal = match case {
            "another journal" => journal_of("other-test"),
            _ => journal_of("example-test"),
        };
        let state::RecordStarted::New(command) = super::tests::start(
            &manager,
            &submission("example-test", "k1", None, "op"),
            150,
            |_| super::tests::pending_at(journal),
        ) else {
            panic!("a new row");
        };
        let damage = match case {
            "no zone" => format!(
                "DROP TRIGGER record_change_zone_stays_on_delete;
                 DELETE FROM command_zones WHERE command = '{command}';"
            ),
            "two zones" => format!(
                "DROP TRIGGER record_change_zone_stays_on_insert;
                 INSERT INTO command_zones (command, zone) VALUES ('{command}', 'other-test');"
            ),
            "no zone id" => format!(
                "DROP TRIGGER record_change_zone_stays_on_update;
                 UPDATE command_zones SET zone = 'Not A Zone!' WHERE command = '{command}';"
            ),
            _ => String::new(),
        };
        manager
            .control
            .lock_for_tests()
            .execute_batch(&damage)
            .unwrap();
        let other =
            super::tests::submission_of("other-test", "k1", None, "op", super::tests::adds(1));
        let answered = answer(&manager, &other, 200);
        if case == "no zone" || case == "two zones" {
            assert!(
                matches!(
                    &answered,
                    RecordChangeAnswer::Internal {
                        rule: "ledger-unread",
                        ..
                    }
                ),
                "{case}: {answered:?}"
            );
            continue;
        }
        assert!(
            matches!(&answered, RecordChangeAnswer::KeyReused { command: held, .. } if *held == command),
            "{case}: {answered:?}"
        );
        let held: Vec<Option<zone::ZoneId>> =
            manager.owed.lock().unwrap().keys().cloned().collect();
        let other_id = zone::ZoneId::new("other-test").unwrap();
        match case {
            "its zone" => {
                assert_eq!(held, [Some(id())], "{case}");
                assert!(manager.owed_barrier(&other_id).is_none());
                manager.submit_update(other_command("o1", 7), 300).unwrap();
            }
            _ => {
                assert_eq!(held, [None], "{case}");
                assert!(manager.owed_barrier(&other_id).is_some(), "{case}");
                assert!(
                    manager.submit_update(other_command("o1", 7), 300).is_err(),
                    "{case}"
                );
            }
        }
        let refused = manager
            .submit_update(update("u9", add("y", 8)), 310)
            .expect_err("the row's zone is held");
        assert!(
            refused.to_string().contains("owes the result"),
            "{case}: {refused}"
        );
    }
}
