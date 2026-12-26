//! The recovery of the changes of records at a start, through `recover` and the replay of the
//! start, on the disk of a crash.

use std::sync::Arc;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use dns_proto::Serial;
use zone::journal::Header;

use tadoru_core::{CommandId, CommandState};

use crate::command::ConfigManager;
use crate::command::journal::record_change::RecordSubmission;
#[cfg(debug_assertions)]
use crate::command::journal::record_submit::tests::DamageLedger as _;
#[cfg(debug_assertions)]
use crate::command::journal::record_submit::tests::{adds, submission_of};
use crate::command::journal::record_submit::tests::{landed, submission};
use crate::command::journal::record_submit::{
    CRASH_AFTER, LandStep, RecordChangeAnswer, RecordChangeOutcome,
};
use crate::command::journal::updates::tests::{
    add, add_room_zone, command as update, generation, journal, note, other_command,
    restarted_recovered, restarted_with, serving,
};
use settings::live::Live;
use zone_store::journal::{Journal, new_id};

#[cfg(debug_assertions)]
mod absent;
mod held_place;
pub(in crate::command) mod pending;
mod proven;
mod replay;
mod signed;
// Its tests draw the ids of a change through a hook that a release build does not hold.
#[cfg(debug_assertions)]
mod twin;
// It makes the disk fail through a hook that a release build does not hold.
#[cfg(debug_assertions)]
mod undurable;
mod way_out;

pub(super) fn id() -> zone::ZoneId {
    zone::ZoneId::new("example-test").unwrap()
}

pub(super) fn other_id() -> zone::ZoneId {
    zone::ZoneId::new("other-test").unwrap()
}

/// The reason that the published snapshot of `live` stops zone `zone` for, where it does.
pub(super) fn stop_of(live: &Live, zone: &zone::ZoneId) -> Option<String> {
    live.load()
        .zones
        .iter()
        .find(|served| served.id() == zone)
        .and_then(|served| served.stopped().map(str::to_owned))
}

pub(super) fn answer(
    manager: &ConfigManager,
    sent: &RecordSubmission,
    now: i64,
) -> RecordChangeAnswer {
    match manager
        .zones()
        .submit_record_change(sent, &|| UnixSeconds::new(now), &|| true, &|| {
            UnixSeconds::new(now)
        }) {
        RecordChangeOutcome::Answered(answer) => answer,
        RecordChangeOutcome::Abandoned => panic!("abandoned"),
    }
}

/// The manager of `dir` opened again, with nothing recovered or replayed yet.
pub(super) fn reopened(dir: &tempfile::TempDir) -> ConfigManager {
    ConfigManager::open(&crate::command::tests::roots_of(dir))
        .unwrap()
        .with_live(Arc::new(Live::starting()))
}

/// The id of the journal that the file of example-test holds.
pub(super) fn file_journal(dir: &tempfile::TempDir) -> [u8; 16] {
    let bytes = std::fs::read(journal(dir)).unwrap();
    zone::journal::read(&bytes).unwrap().header.id.octets()
}

/// A new journal that a crash left in `updates.jnl.new`, recorded in the ledger, in a zone with a
/// settled row of a change of records and no command that waits, is finished by `recover`, before
/// the rows are read for their decisions. A zone with no such row keeps it for its next writer, as
/// before.
#[test]
fn the_start_finishes_a_new_journal_of_a_zone_with_a_row() {
    for (case, row) in [("a settled row", true), ("no row", false)] {
        let (dir, manager, _live) = serving();
        match row {
            true => assert!(landed(&answer(
                &manager,
                &submission("example-test", "k1", None, "op"),
                200
            ))),
            false => {
                manager
                    .zones()
                    .submit_update(update("u1", add("a", 1)), UnixSeconds::new(200))
                    .unwrap();
            }
        }
        let zones = dir.path().join("state").join(crate::ZONES_DIR);
        let revision = manager.generations.current().unwrap().unwrap();
        let header = Header {
            zone: id(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        Journal::write_new(&zones, &header).unwrap();
        manager
            .control
            .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
            .unwrap();
        drop(manager);
        let before = file_journal(&dir);
        reopened(&dir).recover(UnixSeconds::new(190)).unwrap();
        // The new journal is not the current one of the chain, so the finish moves it aside, as
        // the next writer would.
        let named = |suffix: &str| journal(&dir).with_file_name(format!("updates.jnl.{suffix}"));
        assert_eq!(named("new").exists(), !row, "{case}");
        assert_eq!(named("replaced").exists(), row, "{case}");
        assert_eq!(file_journal(&dir), before, "{case}");
    }
}

/// A zone that the recovery of a start stops is published stopped by a generation before the replay
/// of the start, as the reconcile of the start runs one, and by the replay, which keeps the reason.
/// A stop of every zone stops each zone of an operator, and a zone that a generation adds after the
/// start.
#[test]
fn the_stops_of_a_start_hold_through_the_replay_and_every_generation() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(update("u1", add("a", 1)), UnixSeconds::new(100))
        .unwrap();
    drop(manager);
    let seen = std::cell::RefCell::new(None);
    let (manager, live, replayed) = restarted_with(&dir, |manager| {
        manager.locked_for_tests(|locked| locked.stop_at_start(&id(), "a test stops it"));
        generation(manager, "note", note(), 150);
        *seen.borrow_mut() = Some(stop_of(manager.live.as_ref().unwrap(), &id()));
    });
    let stopped = Some("a test stops it".to_owned());
    assert_eq!(seen.into_inner(), Some(stopped.clone()));
    assert_eq!(stop_of(&live, &id()), stopped);
    assert!(
        replayed
            .stopped
            .contains(&(id(), "a test stops it".to_owned()))
    );
    drop(manager);

    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(update("u1", add("a", 1)), UnixSeconds::new(100))
        .unwrap();
    drop(manager);
    let (manager, live, _replayed) = restarted_with(&dir, |manager| {
        manager.locked_for_tests(|locked| locked.stop_every_zone_at_start("every zone, for a test"))
    });
    let every = Some("every zone, for a test".to_owned());
    assert_eq!(stop_of(&live, &id()), every);
    add_room_zone(&manager);
    assert_eq!(stop_of(&live, &other_id()), every);
}

/// Delete zone other-test with a generation under `name`, or add it again under `name`.
pub(super) fn other_zone(manager: &ConfigManager, name: &str, add: bool) {
    let path = |file: &str| std::path::PathBuf::from(format!("zones/other-test/{file}"));
    let payloads = match add {
        true => vec![
            crate::Payload::CreateFile {
                path: path("zone.toml"),
                content: crate::command::tests::ZONE_META.replace("example.test", "other.test"),
            },
            crate::Payload::CreateFile {
                path: path("records.zone"),
                content: crate::command::tests::ZONE_RECORDS.replace("example.test", "other.test"),
            },
        ],
        false => ["zone.toml", "records.zone"]
            .map(|file| crate::Payload::DeleteFile { path: path(file) })
            .into(),
    };
    generation(manager, name, crate::Payload::Batch(payloads), 160);
}

/// A zone that the recovery of the start stopped stays stopped with its reason when a generation
/// deletes it and another makes it again under its name, until the process ends.
#[test]
fn a_stop_of_the_start_holds_for_a_zone_made_again() {
    let (dir, manager, _live) = two_zones();
    drop(manager);
    let (manager, live, _replayed) = restarted_with(&dir, |manager| {
        manager.locked_for_tests(|locked| locked.stop_at_start(&other_id(), "a test stops it"));
    });
    assert_eq!(
        stop_of(&live, &other_id()).as_deref(),
        Some("a test stops it")
    );
    other_zone(&manager, "gone", false);
    assert!(
        !live
            .load()
            .zones
            .iter()
            .any(|zone| zone.id() == &other_id())
    );
    other_zone(&manager, "back", true);
    assert_eq!(
        stop_of(&live, &other_id()).as_deref(),
        Some("a test stops it")
    );
    assert_eq!(stop_of(&live, &id()), None);
}

/// The start reads the journal of a zone once, by its rules: a zone that serves its journal reads
/// whole, a zone that a rollback lists has no chain and keeps its file, a missing file does not
/// read, and a file that lost a frame that the ledger knows is lost.
#[test]
fn the_start_reads_the_journal_of_a_zone_by_its_rules() {
    for case in ["whole", "listed", "missing", "lost"] {
        let (dir, manager, _live) = two_zones();
        manager
            .zones()
            .submit_update(update("u2", add("b", 2)), UnixSeconds::new(110))
            .unwrap();
        if case == "listed" {
            generation(
                &manager,
                "back",
                crate::Payload::Rollback {
                    to: Revision::new(1),
                },
                150,
            );
        }
        drop(manager);
        let path = journal(&dir);
        match case {
            "missing" => std::fs::remove_file(&path).unwrap(),
            "lost" => {
                let reading = zone::journal::read(&std::fs::read(&path).unwrap()).unwrap();
                let mut older = Vec::new();
                reading.header.write(&mut older);
                reading.transactions[0].0.write(&mut older).unwrap();
                std::fs::write(&path, older).unwrap();
            }
            _ => {}
        }
        let manager = reopened(&dir);
        let running = manager.running_record().unwrap();
        let reading = manager.read_zone(&id(), &running, None);
        let read = match (case, &reading) {
            ("whole", super::reading::Reading::Read { file, .. }) => file.last() == 2,
            (
                "listed",
                super::reading::Reading::NoChain {
                    file: Ok(Some(file)),
                },
            ) => file.last() == 2,
            ("missing", super::reading::Reading::Unread { why, .. }) => {
                why.contains("the journal is missing")
            }
            ("lost", super::reading::Reading::Unread { why, .. }) => {
                why.contains("the journal is lost")
            }
            _ => false,
        };
        assert!(read, "{case}: {reading:?}");
    }
}

/// A zone that the recovery of the start stops, and that the replay of the start stops for its
/// journal too, publishes both reasons: the reason of the start first, and then the replay's. Every
/// generation after keeps that reason.
#[test]
fn a_zone_that_the_start_and_the_replay_stop_names_both_reasons() {
    let (dir, manager, _live) = two_zones();
    drop(manager);
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    bytes[10] ^= 0xff;
    std::fs::write(journal(&dir), bytes).unwrap();
    let (manager, live, replayed) = restarted_with(&dir, |manager| {
        manager.locked_for_tests(|locked| locked.stop_at_start(&id(), "a test stops it"));
    });
    let reason = stop_of(&live, &id()).expect("stopped");
    assert!(
        reason.starts_with("a test stops it. The replay of the start stops it too: "),
        "{reason}"
    );
    assert!(reason.len() > "a test stops it. The replay of the start stops it too: ".len());
    assert!(replayed.stopped.contains(&(id(), reason.clone())));
    generation(&manager, "note", note(), 300);
    assert_eq!(stop_of(&live, &id()), Some(reason));
}

/// Two zones that serve their journals, example-test and other-test, after an update of each.
pub(super) fn two_zones() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = serving();
    add_room_zone(&manager);
    manager
        .zones()
        .submit_update(update("u1", add("a", 1)), UnixSeconds::new(100))
        .unwrap();
    manager
        .zones()
        .submit_update(other_command("o1", 6), UnixSeconds::new(101))
        .unwrap();
    (dir, manager, live)
}

/// A change of records of example-test under `key` whose landing crashed right after its whole
/// frame, at sequence 2: the row is pending, and its command at `received`.
pub(in crate::command) fn crashed_after_its_frame(
    manager: &ConfigManager,
    key: &str,
) -> (state::RecordKey, CommandId) {
    let sent = submission("example-test", key, None, "op");
    CRASH_AFTER.with(|crash| crash.set(Some(LandStep::Append)));
    answer(manager, &sent, 200);
    let row = manager
        .control
        .record_change_of(&sent.key())
        .unwrap()
        .unwrap();
    assert!(
        matches!(row.result(), state::RecordResult::Pending { .. }),
        "{:?}",
        row.result()
    );
    (sent.key(), row.command().clone())
}

/// The command of a change of records of example-test under `key` that is applied. Its records are
/// not the ones of [`submission`], so a change of those after it is still a change.
#[cfg(debug_assertions)]
pub(in crate::command) fn applied_change(manager: &ConfigManager, key: &str) -> CommandId {
    let mut lists = adds(2);
    lists.add.remove(0);
    let sent = submission_of("example-test", key, None, "op", lists);
    answer(manager, &sent, 200);
    let row = manager.control.record_change_of(&sent.key()).unwrap();
    let command = row.unwrap().command().clone();
    assert_eq!(state_of(manager, &command), CommandState::Activated);
    command
}

/// Settle the row of `key` and `command` as `settlement`, as another build or a hand would.
pub(super) fn settled_by_another(
    manager: &ConfigManager,
    key: &state::RecordKey,
    command: &CommandId,
    settlement: state::RecordSettlement,
) {
    let settled = manager
        .control
        .settle_record_change(key, command, UnixSeconds::new(150), |_| settlement)
        .unwrap();
    assert!(
        matches!(settled, state::SettledRecordChange::Now(_)),
        "{settled:?}"
    );
}

/// Put `command` back at `received`, past the trigger that holds the state of a command to its
/// result, as a settlement that broke the order leaves it, and put the trigger back.
#[cfg(debug_assertions)]
pub(in crate::command) fn left_received(manager: &ConfigManager, command: &CommandId) {
    let connection = manager.control.lock_for_tests();
    let trigger: String = connection
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name = 'record_change_state_follows_result'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    connection
        .execute_batch("DROP TRIGGER record_change_state_follows_result")
        .unwrap();
    connection
        .execute(
            "UPDATE commands SET state = 'received', problem = NULL, finished_at = NULL
             WHERE id = ?1",
            [command.as_str()],
        )
        .unwrap();
    connection.execute_batch(&trigger).unwrap();
}

pub(super) fn state_of(manager: &ConfigManager, command: &CommandId) -> CommandState {
    manager.control.get(command).unwrap().unwrap().state
}

/// A settled row whose frame the journal holds, `failed` or `unknown` as another build settled it,
/// stops its zone at the start: it answers SERVFAIL with the reason, which names the command, and
/// the other zone serves. Where its command stayed at `received`, it is not moved on, and the zone
/// owes it.
#[cfg(debug_assertions)]
#[test]
fn a_settled_row_whose_frame_is_served_stops_its_zone() {
    for (case, received) in [
        ("failed", false),
        ("unknown", false),
        ("failed, at received", true),
    ] {
        let (dir, manager, _live) = two_zones();
        let (key, command) = crashed_after_its_frame(&manager, "k1");
        let settlement = match case {
            "unknown" => super::decide::unknown(&command, "a test settles it").unwrap(),
            _ => super::decide::not_in_journal(&command, "a test settles it").unwrap(),
        };
        settled_by_another(&manager, &key, &command, settlement);
        if received {
            left_received(&manager, &command);
        }
        drop(manager);
        let (manager, live, replayed, recovered) = restarted_recovered(&dir);
        let label = case.split(',').next().unwrap();
        let reason = stop_of(&live, &id()).unwrap_or_else(|| panic!("{case}: not stopped"));
        assert!(
            reason.contains(command.as_str())
                && reason.contains(&format!("the ledger holds it {label} at sequence 2"))
                && reason.contains("a frame of it at [2]"),
            "{case}: {reason}"
        );
        assert_eq!(recovered.stopped, [(id(), reason.clone())], "{case}");
        assert!(replayed.stopped.contains(&(id(), reason)), "{case}");
        assert_eq!(stop_of(&live, &other_id()), None, "{case}");
        assert!(recovered.repaired.is_empty(), "{case}");
        match received {
            true => {
                assert_eq!(
                    state_of(&manager, &command),
                    CommandState::Received,
                    "{case}"
                );
                assert_eq!(
                    recovered.owed_records,
                    std::slice::from_ref(&command),
                    "{case}"
                );
            }
            false => {
                assert_eq!(state_of(&manager, &command), CommandState::Failed, "{case}");
                assert!(recovered.owed_records.is_empty(), "{case}");
            }
        }
        manager
            .zones()
            .submit_update(other_command("o2", 7), UnixSeconds::new(300))
            .unwrap();
    }
}

/// A settled row whose command stayed at `received` is moved on where its journal agrees: an
/// `applied` row at its frame. Its zone owes nothing and takes changes. Where the journal does not
/// read, the check does not run: the command stays at `received` and the zone owes it.
#[cfg(debug_assertions)]
#[test]
fn a_settled_row_that_agrees_is_repaired() {
    for case in ["agrees", "a journal that does not read"] {
        let (dir, manager, _live) = two_zones();
        let sent = submission("example-test", "k1", None, "op");
        assert!(landed(&answer(&manager, &sent, 200)), "{case}");
        let command = manager
            .control
            .record_change_of(&sent.key())
            .unwrap()
            .unwrap()
            .command()
            .clone();
        left_received(&manager, &command);
        drop(manager);
        if case != "agrees" {
            let mut bytes = std::fs::read(journal(&dir)).unwrap();
            bytes[10] ^= 0xff;
            std::fs::write(journal(&dir), bytes).unwrap();
        }
        let (manager, _live, _replayed, recovered) = restarted_recovered(&dir);
        match case {
            "agrees" => {
                assert_eq!(recovered.repaired, std::slice::from_ref(&command));
                assert_eq!(state_of(&manager, &command), CommandState::Activated);
                assert!(recovered.owed_records.is_empty());
                assert!(manager.owed_barrier(&id()).is_none());
                manager
                    .zones()
                    .submit_update(update("u2", add("b", 2)), UnixSeconds::new(300))
                    .unwrap();
            }
            _ => {
                assert!(recovered.repaired.is_empty());
                assert_eq!(state_of(&manager, &command), CommandState::Received);
                assert_eq!(recovered.owed_records, std::slice::from_ref(&command));
                assert!(manager.owed_barrier(&id()).is_some());
            }
        }
    }
}

/// A settled row that agrees with its journal and stayed at `received` is not moved on where the
/// start stops its zone for another row, or stops every zone: every row is checked before any
/// repair, and a stop holds the zone. The command stays at `received`, and its zone owes
/// it.
#[cfg(debug_assertions)]
#[test]
fn a_zone_that_the_start_stops_repairs_no_row() {
    // A second change of example-test, which adds a name more than the first, so it appends.
    let second = || {
        crate::command::journal::record_submit::tests::submission_of(
            "example-test",
            "k2",
            None,
            "op",
            crate::command::journal::record_submit::tests::adds(2),
        )
    };
    for case in ["another row stops the zone", "the start stops every zone"] {
        let (dir, manager, _live) = two_zones();
        let sent = submission("example-test", "k1", None, "op");
        assert!(landed(&answer(&manager, &sent, 200)), "{case}");
        let command = manager
            .control
            .record_change_of(&sent.key())
            .unwrap()
            .unwrap()
            .command()
            .clone();
        match case {
            "another row stops the zone" => {
                let other = second();
                CRASH_AFTER.with(|crash| crash.set(Some(LandStep::Append)));
                answer(&manager, &other, 210);
                let row = manager
                    .control
                    .record_change_of(&other.key())
                    .unwrap()
                    .unwrap();
                let command = row.command().clone();
                let failed = super::decide::not_in_journal(&command, "a test").unwrap();
                settled_by_another(&manager, &other.key(), &command, failed);
            }
            _ => {
                let other = second();
                assert!(landed(&answer(&manager, &other, 210)), "{case}");
                manager
                    .control
                    .lock_for_tests()
                    .damage_ledger(&format!(
                        "DROP TRIGGER record_change_settles_once;
                         PRAGMA ignore_check_constraints = ON;
                         UPDATE record_changes SET outcomes = x'ff' WHERE key_id = x'{}';",
                        crate::command::stopped::remake::hex(&other.key().octets())
                    ))
                    .unwrap();
            }
        }
        left_received(&manager, &command);
        drop(manager);
        let (manager, live, _replayed, recovered) = restarted_recovered(&dir);
        assert!(stop_of(&live, &id()).is_some(), "{case}");
        assert!(
            recovered.repaired.is_empty(),
            "{case}: {:?}",
            recovered.repaired
        );
        assert_eq!(
            state_of(&manager, &command),
            CommandState::Received,
            "{case}"
        );
        assert!(manager.owed_barrier(&id()).is_some(), "{case}");
    }
}

/// A settled row that names a zone that is no zone id, or whose journal is a journal of another
/// zone, gives no journal that the start can check, so every zone stops, with a reason that names
/// the zone or the command.
#[cfg(debug_assertions)]
#[test]
fn a_row_with_no_journal_of_its_zone_stops_every_zone() {
    for case in ["no zone id", "a journal of another zone"] {
        let (dir, manager, _live) = two_zones();
        let (key, command) = crashed_after_its_frame(&manager, "k1");
        let failed = super::decide::not_in_journal(&command, "a test").unwrap();
        settled_by_another(&manager, &key, &command, failed);
        let other = manager
            .control
            .journals_of("other-test", &[])
            .unwrap()
            .last()
            .unwrap()
            .journal;
        let damage = match case {
            "no zone id" => format!(
                "DROP TRIGGER record_change_zone_stays_on_update;
                 UPDATE command_zones SET zone = 'Not A Zone' WHERE command = '{command}';"
            ),
            _ => format!(
                "DROP TRIGGER record_change_settles_once;
                 DROP TRIGGER record_change_place_on_update;
                 UPDATE record_changes SET journal = x'{}' WHERE command = '{command}';",
                crate::command::stopped::remake::hex(&other)
            ),
        };
        manager
            .control
            .lock_for_tests()
            .damage_ledger(&damage)
            .unwrap();
        drop(manager);
        let (_manager, live, _replayed, recovered) = restarted_recovered(&dir);
        let every = recovered
            .stopped_every
            .clone()
            .unwrap_or_else(|| panic!("{case}: {recovered:?}"));
        let part = match case {
            "no zone id" => "Not A Zone, which is no zone id",
            _ => "is not of its zone, so",
        };
        assert!(every.contains(part), "{case}: {every}");
        // Every zone shows the reason, and who reads it can be one who cannot view this zone.
        assert!(!every.contains("example-test"), "{case}: {every}");
        for zone in [id(), other_id()] {
            assert_eq!(
                stop_of(&live, &zone).as_deref(),
                Some(every.as_str()),
                "{case}"
            );
        }
    }
}

/// A `failed` row whose zone the running revision gives no chain, as a rollback that lists the zone
/// gives it, is no agreement where the file of the zone holds its frame: a later revision can bind
/// that journal again and serve the change. The zone stops, and stays stopped through a generation.
#[test]
fn a_failed_row_whose_frame_waits_in_an_unread_journal_stops_its_zone() {
    let (dir, manager, _live) = two_zones();
    let (key, command) = crashed_after_its_frame(&manager, "k1");
    let failed = super::decide::not_in_journal(&command, "a test").unwrap();
    settled_by_another(&manager, &key, &command, failed);
    generation(
        &manager,
        "back",
        crate::Payload::Rollback {
            to: Revision::new(1),
        },
        250,
    );
    drop(manager);
    let (manager, live, _replayed, recovered) = restarted_recovered(&dir);
    let reason = stop_of(&live, &id()).expect("stopped");
    assert!(
        reason.contains("which a later revision can read again")
            && reason.contains(command.as_str()),
        "{reason}"
    );
    assert!(recovered.stopped.contains(&(id(), reason.clone())));
    generation(&manager, "note", note(), 300);
    assert_eq!(stop_of(&live, &id()), Some(reason));
}

/// Where the ledger cannot say which commands rows name, the start moves no command on: a settled
/// row that agrees with its journal and stayed at `received` stays there, and its zone owes it.
#[cfg(debug_assertions)]
#[test]
fn a_ledger_that_cannot_name_the_commands_of_rows_repairs_nothing() {
    let (dir, manager, _live) = two_zones();
    let sent = submission("example-test", "k1", None, "op");
    assert!(landed(&answer(&manager, &sent, 200)));
    let command = manager
        .control
        .record_change_of(&sent.key())
        .unwrap()
        .unwrap()
        .command()
        .clone();
    left_received(&manager, &command);
    drop(manager);
    crate::command::FAIL_RECORD_COMMANDS.with(|fail| fail.set(true));
    let (manager, _live, _replayed, recovered) = restarted_recovered(&dir);
    assert!(recovered.repaired.is_empty(), "{:?}", recovered.repaired);
    assert_eq!(state_of(&manager, &command), CommandState::Received);
    assert!(recovered.waiting.contains(&command), "{recovered:?}");
    assert!(manager.owed_barrier(&id()).is_some());
}

/// Where the ledger cannot say whether the journal of a row is a journal of its zone, the start
/// stops that zone until the next start, whatever the state of its commands: a `failed` row whose
/// frame the journal holds cannot be checked, so the zone answers SERVFAIL, and the other zone
/// serves. The next start, whose read does not fail, checks the row and stops the zone for it.
#[test]
fn a_ledger_that_cannot_say_whose_journal_stops_its_zone() {
    let (dir, manager, _live) = two_zones();
    let (key, command) = crashed_after_its_frame(&manager, "k1");
    let failed = super::decide::not_in_journal(&command, "a test").unwrap();
    settled_by_another(&manager, &key, &command, failed);
    drop(manager);
    crate::command::journal::hooks::recovery::FAIL_JOURNALS_OF.with(|fail| fail.set(true));
    let (manager, live, _replayed, recovered) = restarted_recovered(&dir);
    let reason = stop_of(&live, &id()).expect("stopped");
    assert!(reason.contains("cannot say whether a journal"), "{reason}");
    assert!(recovered.stopped.iter().any(|(zone, _)| *zone == id()));
    assert_eq!(stop_of(&live, &other_id()), None);
    drop((manager, live));
    let (_manager, live, _replayed, _recovered) = restarted_recovered(&dir);
    let reason = stop_of(&live, &id()).expect("stopped");
    assert!(
        reason.contains(command.as_str()) && reason.contains("a frame of it at [2]"),
        "{reason}"
    );
}

/// A generation between the recovery and the replay of the start, as the reconcile of the start
/// runs one, publishes the zone that the recovery stopped as stopped, and the replay keeps the
/// stop.
#[test]
fn a_generation_before_the_replay_keeps_the_stop_of_the_start() {
    let (dir, manager, _live) = serving();
    let (key, command) = crashed_after_its_frame(&manager, "k1");
    settled_by_another(
        &manager,
        &key,
        &command,
        super::decide::not_in_journal(&command, "a test settles it").unwrap(),
    );
    drop(manager);
    let seen = std::cell::RefCell::new(None);
    let (_manager, live, replayed) = restarted_with(&dir, |manager| {
        add_room_zone(manager);
        let live = manager.live.as_ref().unwrap();
        *seen.borrow_mut() = Some(stop_of(live, &id()));
    });
    let between = seen.into_inner().unwrap();
    assert!(
        between
            .as_deref()
            .is_some_and(|reason| reason.contains(command.as_str())),
        "{between:?}"
    );
    assert_eq!(stop_of(&live, &id()), between);
    assert!(replayed.stopped.iter().any(|(zone, _)| *zone == id()));
}

/// A new journal of a zone with a settled row that does not finish stops the zone: the check of the
/// row cannot run on the journal that the zone serves.
#[test]
fn a_finish_that_fails_stops_a_zone_with_a_settled_row() {
    let (dir, manager, _live) = two_zones();
    let sent = submission("example-test", "k1", None, "op");
    assert!(landed(&answer(&manager, &sent, 200)));
    drop(manager);
    crate::command::journal::hooks::recovery::FAIL_FINISH.with(|fail| fail.set(true));
    let (_manager, live, _replayed, recovered) = restarted_recovered(&dir);
    let reason = stop_of(&live, &id()).expect("stopped");
    assert!(
        reason.contains("cannot check it: the new journal of the zone does not finish"),
        "{reason}"
    );
    assert_eq!(recovered.stopped, [(id(), reason)]);
    assert_eq!(stop_of(&live, &other_id()), None);
}

/// Where the ledger cannot list the rows, or one row does not read, nothing says which journal a
/// change can change: every zone stops, and a name of each answers SERVFAIL, not only its writers.
/// A row does not read where a rule of migration 10 fails, where a column does not decode as the
/// read of one row decodes it, and where a result that names no place holds a place. The reason
/// names the key of the row. A zone that a generation adds after the start stops too.
#[cfg(debug_assertions)]
#[test]
fn a_ledger_that_does_not_read_stops_every_zone() {
    for case in [
        "a row that does not read",
        "a column that does not decode",
        "a quiet row with a place",
        "the list does not read",
    ] {
        let (dir, manager, _live) = serving();
        let sent = submission("example-test", "k1", None, "op");
        assert!(landed(&answer(&manager, &sent, 200)), "{case}");
        let damage = match case {
            "a row that does not read" => {
                "DROP TRIGGER record_change_zone_stays_on_delete;
                 DELETE FROM command_zones WHERE command GLOB 'records:*';"
            }
            "a column that does not decode" => {
                "DROP TRIGGER record_change_settles_once;
                 PRAGMA ignore_check_constraints = ON;
                 UPDATE record_changes SET outcomes = x'ff';"
            }
            "a quiet row with a place" => {
                "DROP TRIGGER record_change_settles_once;
                 DROP TRIGGER record_change_state_follows_result;
                 DROP TRIGGER record_change_place_on_update;
                 PRAGMA ignore_check_constraints = ON;
                 UPDATE record_changes SET result = 'unchanged';"
            }
            _ => "",
        };
        // The list does not read where the ledger lost its era, which a statement of the list
        // names. The loss stands through the restart.
        let _lost = (case == "the list does not read").then(|| {
            state::ControlStore::lose_table_at_for_tests(
                &dir.path().join("state"),
                "record_change_era",
            )
        });
        manager
            .control
            .lock_for_tests()
            .damage_ledger(damage)
            .unwrap();
        drop(manager);
        let (manager, live, replayed, _recovered) = restarted_recovered(&dir);
        let reason = stop_of(&live, &id()).unwrap_or_else(|| panic!("{case}: not stopped"));
        assert!(
            reason.contains("cannot tell which journal"),
            "{case}: {reason}"
        );
        let named = crate::command::stopped::remake::hex(&sent.key().octets());
        assert_eq!(
            reason.contains(&named),
            case != "the list does not read",
            "{case}: {reason}"
        );
        assert!(
            replayed.stopped.iter().any(|(zone, _)| *zone == id()),
            "{case}"
        );
        // A row that does not read holds every zone too, as a lookup of one holds it. Where the
        // list does not read, no command waits here, and the stop holds the zone.
        assert_eq!(
            manager.owed_barrier(&id()).is_some(),
            case != "the list does not read",
            "{case}"
        );
        add_room_zone(&manager);
        let added = stop_of(&live, &other_id()).unwrap_or_else(|| panic!("{case}: served"));
        assert!(
            added.contains("cannot tell which journal"),
            "{case}: {added}"
        );
    }
}

/// A zone `<label>-test` of the name `<label>.test`, made by a generation, whose journal one update
/// starts at sequence 1. Gives its id.
fn bench_zone(manager: &ConfigManager, label: &str) -> zone::ZoneId {
    let path = |file: &str| std::path::PathBuf::from(format!("zones/{label}-test/{file}"));
    let name = format!("{label}.test");
    generation(
        manager,
        &format!("add-{label}"),
        crate::Payload::Batch(vec![
            crate::Payload::CreateFile {
                path: path("zone.toml"),
                content: crate::command::tests::ZONE_META.replace("example.test", &name),
            },
            crate::Payload::CreateFile {
                path: path("records.zone"),
                content: crate::command::tests::ZONE_RECORDS.replace("example.test", &name),
            },
        ]),
        150,
    );
    let id = zone::ZoneId::new(&format!("{label}-test")).unwrap();
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    let mut owner = vec![u8::try_from(label.len()).unwrap()];
    owner.extend_from_slice(label.as_bytes());
    owner.extend_from_slice(b"\x04test\x00");
    bytes.extend_from_slice(&owner);
    bytes.extend_from_slice(&[0, 6, 0, 1]);
    bytes.extend_from_slice(b"\x01a");
    bytes.extend_from_slice(&owner);
    bytes.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 1]);
    let update_of = dns_proto::Update::parse(&bytes).unwrap().into_owned();
    let mut change = update(&format!("u-{label}"), update_of);
    if let crate::Payload::ZoneUpdate { zone, .. } = &mut change.payload {
        *zone = id.clone();
    }
    change.origin = tadoru_core::ChangeOrigin::DynamicUpdate {
        zone: id.as_str().into(),
    };
    manager
        .zones()
        .submit_update(change, UnixSeconds::new(160))
        .unwrap();
    id
}

/// The cost of the recovery of every settled row at a start: `TADORU_RECOVERY_ROWS` settled rows,
/// 20,000 by default, over `TADORU_RECOVERY_ZONES` zones, 1 by default, each row `applied` at its
/// own frame of the journal of its zone, read by `recover` once. Each zone with rows costs two
/// syncs of its file and the finish of its new journal at every start. The rows are copies of one
/// landed row, written in one transaction past the triggers of the ledger, which the read does not
/// run. Run it in release mode: `cargo test --release -p config --lib -- --ignored
/// the_start_checks_a_full_window --nocapture`.
#[test]
#[ignore]
fn the_start_checks_a_full_window() {
    let count = |name: &str, default: u64| -> u64 {
        std::env::var(name)
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(default)
    };
    let rows = count("TADORU_RECOVERY_ROWS", 20_000);
    let zones = count("TADORU_RECOVERY_ZONES", 1).max(1);
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(update("u1", add("a", 1)), UnixSeconds::new(100))
        .unwrap();
    let mut ids = vec![id()];
    for zone in 1..zones {
        ids.push(bench_zone(&manager, &format!("bench{zone}")));
    }
    let sent = submission("example-test", "k0", None, "op");
    assert!(landed(&answer(&manager, &sent, 200)));
    let template = manager
        .control
        .record_change_of(&sent.key())
        .unwrap()
        .unwrap()
        .command()
        .clone();
    let setup = std::time::Instant::now();
    let journals: Vec<[u8; 16]> = ids
        .iter()
        .map(|zone| {
            let path = dir
                .path()
                .join("state")
                .join(crate::ZONES_DIR)
                .join(zone.as_str())
                .join(zone_store::journal::FILE);
            zone::journal::read(&std::fs::read(path).unwrap())
                .unwrap()
                .header
                .id
                .octets()
        })
        .collect();
    let mut frames: Vec<Vec<u8>> = vec![Vec::new(); ids.len()];
    let mut last: Vec<u64> = ids
        .iter()
        .map(|zone| if *zone == id() { 2 } else { 1 })
        .collect();
    {
        // A connection of its own, because the hook of the store is not in a release build, where
        // this runs.
        let mut connection =
            rusqlite::Connection::open(dir.path().join("state").join(state::STATE_FILE)).unwrap();
        let names: Vec<String> = connection
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name IN \
                 ('commands', 'record_changes', 'command_zones', 'journal_places', \
                 'journal_highest')",
            )
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for name in names {
            connection
                .execute_batch(&format!("DROP TRIGGER {name}"))
                .unwrap();
        }
        let columns = |table: &str| -> Vec<String> {
            connection
                .prepare(&format!("SELECT name FROM pragma_table_info('{table}')"))
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let commands = columns("commands");
        let changes = columns("record_changes");
        let transaction = connection.transaction().unwrap();
        let copy = |table: &str, columns: &[String], set: &[(&str, &str)], key: &str| {
            let chosen: Vec<String> = columns
                .iter()
                .map(|column| {
                    set.iter()
                        .find(|(name, _)| name == column)
                        .map_or_else(|| column.clone(), |(_, value)| (*value).to_owned())
                })
                .collect();
            format!(
                "INSERT INTO {table} ({}) SELECT {} FROM {table} WHERE {key} = ?1",
                columns.join(", "),
                chosen.join(", ")
            )
        };
        let into_commands = copy("commands", &commands, &[("id", "?2")], "id");
        let into_changes = copy(
            "record_changes",
            &changes,
            &[
                ("key_id", "?3"),
                ("command", "?2"),
                ("journal", "?4"),
                ("sequence", "?5"),
            ],
            "command",
        );
        for at in 0..rows {
            let zone = usize::try_from(at % zones).unwrap();
            last[zone] += 1;
            let sequence = last[zone];
            let key = (u128::from(at) + 1).to_be_bytes();
            let command = CommandId::new(format!(
                "records:{}:{}",
                crate::command::stopped::remake::hex(&key),
                "ab".repeat(16)
            ))
            .unwrap();
            let sequence_sql = i64::try_from(sequence).unwrap();
            transaction
                .execute(&into_commands, (template.as_str(), command.as_str()))
                .unwrap();
            transaction
                .execute(
                    &into_changes,
                    (
                        template.as_str(),
                        command.as_str(),
                        key.as_slice(),
                        journals[zone].as_slice(),
                        sequence_sql,
                    ),
                )
                .unwrap();
            transaction
                .execute(
                    "INSERT INTO command_zones VALUES (?1, ?2)",
                    (command.as_str(), ids[zone].as_str()),
                )
                .unwrap();
            transaction
                .execute(
                    "INSERT INTO journal_places (command, journal, sequence) VALUES (?1, ?2, ?3)",
                    (command.as_str(), journals[zone].as_slice(), sequence_sql),
                )
                .unwrap();
            zone::journal::Transaction {
                kind: zone::journal::Kind::Change,
                sequence,
                serial_before: Serial::new(2),
                serial_after: Serial::new(2),
                time: 150,
                command: crate::command::journal::updates::command_digest(&command),
                removed: Vec::new(),
                added: Vec::new(),
                noted: Vec::new(),
            }
            .write(&mut frames[zone])
            .unwrap();
        }
        for (journal, sequence) in journals.iter().zip(&last) {
            transaction
                .execute(
                    "INSERT INTO journal_highest (journal, sequence) VALUES (?1, ?2)
                     ON CONFLICT (journal) DO UPDATE SET sequence = excluded.sequence",
                    (journal.as_slice(), i64::try_from(*sequence).unwrap()),
                )
                .unwrap();
        }
        transaction.commit().unwrap();
    }
    let mut octets = 0;
    for (zone, frames) in ids.iter().zip(&frames) {
        let path = dir
            .path()
            .join("state")
            .join(crate::ZONES_DIR)
            .join(zone.as_str())
            .join(zone_store::journal::FILE);
        let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        std::io::Write::write_all(&mut file, frames).unwrap();
        octets += frames.len();
    }
    drop(manager);
    let built = setup.elapsed();
    let manager = reopened(&dir);
    let listed = std::time::Instant::now();
    let placed = manager.control.placed_record_changes().unwrap();
    let listed = listed.elapsed();
    assert_eq!(placed.len(), usize::try_from(rows + 1).unwrap());
    assert!(placed.iter().all(Result::is_ok));
    let recovering = std::time::Instant::now();
    let recovered = manager.recover(UnixSeconds::new(190)).unwrap();
    let recovering = recovering.elapsed();
    assert!(recovered.stopped.is_empty(), "{:?}", recovered.stopped);
    assert!(recovered.stopped_every.is_none());
    eprintln!(
        "rows {rows}, zones {zones}, journals {octets} octets, setup {built:?}, list {listed:?}, \
         recover {recovering:?}"
    );
}
