//! The recovery of the changes of records at a start, through `recover` and the replay of the
//! start, on the disk of a crash (plan 3 of tasks 8a and 8b).

use std::sync::Arc;

use zone::journal::Header;

use crate::command::ConfigManager;
use crate::command::record_submit::tests::{landed, submission};
use crate::command::record_submit::{RecordChangeAnswer, RecordChangeOutcome};
use crate::command::updates::tests::{
    add, add_room_zone, command as update, generation, journal, note, other_command,
    restarted_with, serving,
};
use crate::journal::{Journal, new_id};
use crate::live::Live;

fn id() -> zone::ZoneId {
    zone::ZoneId::new("example-test").unwrap()
}

fn other_id() -> zone::ZoneId {
    zone::ZoneId::new("other-test").unwrap()
}

/// The reason that the published snapshot of `live` stops zone `zone` for, where it does.
fn stop_of(live: &Live, zone: &zone::ZoneId) -> Option<String> {
    live.load()
        .zones
        .iter()
        .find(|served| served.id() == zone)
        .and_then(|served| served.stopped().map(str::to_owned))
}

fn answer(
    manager: &ConfigManager,
    sent: &crate::command::record_change::RecordSubmission,
    now: i64,
) -> RecordChangeAnswer {
    match manager.submit_record_change(sent, &|| now, &|| true, &|| now) {
        RecordChangeOutcome::Answered(answer) => answer,
        RecordChangeOutcome::Abandoned => panic!("abandoned"),
    }
}

/// The manager of `dir` opened again, with nothing recovered or replayed yet.
fn reopened(dir: &tempfile::TempDir) -> ConfigManager {
    ConfigManager::open(&crate::command::tests::roots_of(dir))
        .unwrap()
        .with_live(Arc::new(Live::starting()))
}

/// The id of the journal that the file of example-test holds.
fn file_journal(dir: &tempfile::TempDir) -> [u8; 16] {
    let bytes = std::fs::read(journal(dir)).unwrap();
    zone::journal::read(&bytes).unwrap().header.id.octets()
}

/// A new journal that a crash left in `updates.jnl.new`, recorded in the ledger, in a zone with a
/// settled row of a change of records and no command that waits, is finished by `recover`, before
/// the rows are read for their decisions (R8P-004, R8Q-006, break B2). A zone with no such row
/// keeps it for its next writer, as before.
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
                    .submit_update(update("u1", add("a", 1)), 200)
                    .unwrap();
            }
        }
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let revision = manager.generations.current().unwrap().unwrap();
        let header = Header {
            zone: id(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        Journal::write_new(&zones, &header, &[]).unwrap();
        manager
            .control
            .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
            .unwrap();
        drop(manager);
        let before = file_journal(&dir);
        reopened(&dir).recover(190).unwrap();
        // The new journal is not the current one of the chain, so the finish moves it aside, as
        // the next writer would.
        let named = |suffix: &str| journal(&dir).with_file_name(format!("updates.jnl.{suffix}"));
        assert_eq!(named("new").exists(), !row, "{case}");
        assert_eq!(named("replaced").exists(), row, "{case}");
        assert_eq!(file_journal(&dir), before, "{case}");
    }
}

/// A zone that the recovery of a start stops is published stopped by a generation before the
/// replay of the start, as the reconcile of the start runs one, and by the replay, which keeps the
/// reason. A stop of every zone stops each zone of an operator, and a zone that a generation adds
/// after the start (task 8a4b).
#[test]
fn the_stops_of_a_start_hold_through_the_replay_and_every_generation() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(update("u1", add("a", 1)), 100)
        .unwrap();
    drop(manager);
    let seen = std::cell::RefCell::new(None);
    let (manager, live, replayed) = restarted_with(&dir, |manager| {
        manager.stop_at_start(&id(), "a test stops it");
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
        .submit_update(update("u1", add("a", 1)), 100)
        .unwrap();
    drop(manager);
    let (manager, live, _replayed) = restarted_with(&dir, |manager| {
        manager.stop_every_zone_at_start("every zone, for a test")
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
/// deletes it and another makes it again under its name, until the process ends (R8A-006).
#[test]
fn a_stop_of_the_start_holds_for_a_zone_made_again() {
    let (dir, manager, _live) = two_zones();
    drop(manager);
    let (manager, live, _replayed) = restarted_with(&dir, |manager| {
        manager.stop_at_start(&other_id(), "a test stops it");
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

/// The start reads the journal of a zone once, by its rules (task 8a4c): a zone that serves its
/// journal reads whole, a zone that a rollback lists has no chain and keeps its file, a missing
/// file does not read, and a file that lost a frame that the ledger knows is lost (R8AA-001).
#[test]
fn the_start_reads_the_journal_of_a_zone_by_its_rules() {
    for case in ["whole", "listed", "missing", "lost"] {
        let (dir, manager, _live) = two_zones();
        manager
            .submit_update(update("u2", add("b", 2)), 110)
            .unwrap();
        if case == "listed" {
            generation(&manager, "back", crate::Payload::Rollback { to: 1 }, 150);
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
/// journal too, publishes both reasons: the reason of the start first, and then the replay's
/// (ADR-170 point 8, R8C-002). Every generation after keeps that reason.
#[test]
fn a_zone_that_the_start_and_the_replay_stop_names_both_reasons() {
    let (dir, manager, _live) = two_zones();
    drop(manager);
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    bytes[10] ^= 0xff;
    std::fs::write(journal(&dir), bytes).unwrap();
    let (manager, live, replayed) = restarted_with(&dir, |manager| {
        manager.stop_at_start(&id(), "a test stops it");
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
        .submit_update(update("u1", add("a", 1)), 100)
        .unwrap();
    manager.submit_update(other_command("o1", 6), 101).unwrap();
    (dir, manager, live)
}
