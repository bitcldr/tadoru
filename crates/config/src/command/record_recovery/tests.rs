//! The recovery of the changes of records at a start, through `recover` and the replay of the
//! start, on the disk of a crash (plan 3 of tasks 8a and 8b).

use std::sync::Arc;

use zone::journal::Header;

use crate::command::ConfigManager;
use crate::command::record_submit::tests::{landed, submission};
use crate::command::record_submit::{RecordChangeAnswer, RecordChangeOutcome};
use crate::command::updates::tests::{add, command as update, journal, serving};
use crate::journal::{Journal, new_id};
use crate::live::Live;

fn id() -> zone::ZoneId {
    zone::ZoneId::new("example-test").unwrap()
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
