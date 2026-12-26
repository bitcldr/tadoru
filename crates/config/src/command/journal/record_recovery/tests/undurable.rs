//! The start over a journal that the disk does not take, and the commands that wait for its proof.
//! The other zone of each fixture, or the same start with no protected name, is the control.

use super::proven::last_of;
use super::*;
use crate::command::Recovered;
use crate::command::journal::updates::tests::{hand_made_journal, missing_in_place};
use crate::command::journal::updates::{Replayed, Source};
use crate::command::signing::guard::tests::{adopted, serve_signed, signed_meta};
use zone_store::journal::RETRACT_FAILS_AT;

/// The words of a zone whose journal the disk did not take.
const NOT_DURABLE: &str = "the server could not confirm at the start what the disk keeps";

/// Let `calls` calls of a take-back work, and fail the one after them. A take-back makes three.
fn fail_after(calls: usize) {
    RETRACT_FAILS_AT.with(|at| at.set(Some(calls)));
}

/// How many calls still work before the one that fails, or none where it failed.
fn left_to_fail() -> Option<usize> {
    RETRACT_FAILS_AT.with(|at| at.take())
}

/// A command of the zones `zones` that waits, with no revision and no frame. Where `zones` is empty,
/// its zones went from the ledger.
pub(super) fn waits(manager: &ConfigManager, name: &str, zones: &[&str]) -> CommandId {
    let command = CommandId::new(name).unwrap();
    let origin = &update(name, add("c", 3)).origin;
    let named = match zones {
        [] => &["other-test"][..],
        zones => zones,
    };
    manager
        .control
        .record_without_revision(
            &command,
            origin,
            &tadoru_core::Acting::server(),
            "an update",
            named,
            UnixSeconds::new(150),
        )
        .unwrap();
    if zones.is_empty() {
        manager
            .control
            .lock_for_tests()
            .execute("DELETE FROM command_zones WHERE command = ?1", [name])
            .unwrap();
    }
    command
}

/// A zone with a policy waits for its signature, and that wait is no reason to prove nothing.
/// Break: a zone that waits counts as stopped.
#[test]
fn a_zone_that_waits_for_its_signature_is_proven() {
    let _open = settings::open_signing_for_tests();
    let dir = adopted(&signed_meta(), &[]);
    let (_manager, live, replayed) = restarted_with(&dir, |_| {});
    let waits = stop_of(&live, &id()).unwrap();
    assert_eq!(waits, zone::Zone::WAITS_FOR_SIGNATURE);
    let source = replayed.source_of(&id());
    assert!(matches!(source, Source::NoJournal { .. }), "{source:?}");
}

/// Where the disk does not take the journal, the zone stops alone, with what the operator does, and
/// nothing is proven. The next start proves it. An unprotected server asks the disk nothing.
/// Breaks: a failure is dropped. The start asks for each zone. No take-back in the replay.
#[test]
fn a_journal_that_the_disk_does_not_take_stops_its_zone() {
    for signed in [true, false] {
        for calls in 0..3 {
            let (dir, manager, _live) = two_zones();
            drop(manager);
            if signed {
                serve_signed(&dir, "example.test");
            }
            let (_manager, live, replayed) = restarted_with(&dir, |_| fail_after(calls));
            if !signed {
                assert_eq!(left_to_fail(), Some(calls), "no call was made");
                assert_eq!(stop_of(&live, &id()), None);
                continue;
            }
            assert_eq!(left_to_fail(), None);
            assert_eq!(*replayed.source_of(&id()), Source::Unknown, "call {calls}");
            let reason = stop_of(&live, &id()).unwrap();
            assert!(reason.contains(NOT_DURABLE), "{reason}");
            assert!(reason.contains("then restart the server"), "{reason}");
            assert_eq!(stop_of(&live, &other_id()), None);
            let (_manager, _live, replayed) = restarted_with(&dir, |_| {});
            assert_eq!(last_of(replayed.source_of(&id())).unwrap().0, 1);
        }
    }
}

/// The command of a change of records that wrote no frame, whose row went, and which the ledger
/// gives other-test alone.
pub(super) fn without_row(manager: &ConfigManager) -> CommandId {
    let (_, command) = super::pending::crashed(manager, "k1", LandStep::Row);
    manager
        .control
        .lock_for_tests()
        .damage_ledger(
            "DROP TRIGGER record_change_pending_stays; DELETE FROM record_changes;
             UPDATE command_zones SET zone = 'other-test' WHERE command GLOB 'records:*';",
        )
        .unwrap();
    command
}

type Started = (ConfigManager, Arc<Live>, Replayed, Recovered);

/// Start `dir` with the call after `calls` failing, and give what is left of `calls`.
fn started_failing(dir: &tempfile::TempDir, calls: usize) -> (Started, Option<usize>) {
    fail_after(calls);
    let started = restarted_recovered(dir);
    (started, left_to_fail())
}

/// A command with no frame ends at a start only after the journal of its protected zone took the
/// old length on the disk. Where a call fails, the command waits, and the next start ends it. The
/// first take-back is the one of the recovery, and the one of the replay comes after it.
/// Breaks: `recover` asks for no proof. The error counts as a proof. The command ends first.
#[test]
fn a_command_ends_only_after_the_disk_has_no_frame_of_it() {
    for calls in 0..3 {
        let (dir, manager, _live) = two_zones();
        let command = waits(&manager, "u9", &["example-test"]);
        drop(manager);
        serve_signed(&dir, "example.test");
        let ((manager, _live, replayed, recovered), left) = started_failing(&dir, calls);
        assert_eq!(left, None);
        assert_eq!(state_of(&manager, &command), CommandState::Received);
        assert_eq!(recovered.waiting, std::slice::from_ref(&command));
        // The replay came after the failure, and its own take-back worked.
        assert!(last_of(replayed.source_of(&id())).is_some());
        drop(manager);
        // Three calls work, and the fourth is the first one of the replay.
        let ((manager, live, _replayed, recovered), left) = started_failing(&dir, 3);
        assert_eq!(left, None);
        assert_eq!(state_of(&manager, &command), CommandState::Failed);
        assert_eq!(recovered.discarded, std::slice::from_ref(&command));
        assert!(stop_of(&live, &id()).unwrap().contains(NOT_DURABLE));
    }
}

/// The proof is asked once for each journal, whatever the count of its commands, and only of the
/// zones that a command names. A command that names no zone, or a change of records with no row,
/// waits for each protected zone.
/// Breaks: a take-back for each command. A look at one zone for a command of every zone. A look at
/// every zone for a command of one.
#[test]
fn a_command_waits_for_the_journal_of_each_zone_that_it_can_change() {
    for (name, zones, waited) in [
        ("u9", &["other-test"][..], false),
        ("u9", &["example-test"][..], true),
        ("u9", &[][..], true),
        ("a change of records with no row", &["other-test"][..], true),
    ] {
        let (dir, manager, _live) = two_zones();
        let command = match name {
            "u9" => waits(&manager, name, zones),
            _ => without_row(&manager),
        };
        drop(manager);
        serve_signed(&dir, "example.test");
        let ((manager, ..), _left) = started_failing(&dir, 0);
        let state = match waited {
            true => CommandState::Received,
            false => CommandState::Failed,
        };
        assert_eq!(state_of(&manager, &command), state, "{name} {zones:?}");
    }

    let (dir, manager, _live) = two_zones();
    let commands = ["u7", "u8", "u9"].map(|name| waits(&manager, name, &["example-test"]));
    drop(manager);
    serve_signed(&dir, "example.test");
    // Three calls for the recovery and three for the replay.
    let ((manager, ..), left) = started_failing(&dir, 6);
    assert_eq!(left, Some(0));
    for command in &commands {
        assert_eq!(state_of(&manager, command), CommandState::Failed);
    }
}

/// A zone that the replay leaves at its files does not serve its journal, so nothing is proven of
/// what the journal holds beside them. A journal that is gone, with no transaction that the files
/// lack, leaves the files as the source.
/// Breaks: such a zone counts as read. The gone journal proves nothing.
#[test]
fn a_zone_at_its_files_proves_only_that_its_journal_is_gone() {
    for gone in [false, true] {
        let (dir, manager, _live) = serving();
        if gone {
            missing_in_place(&dir, &manager);
        }
        drop(manager);
        let (_manager, live, replayed) = restarted_with(&dir, |manager| {
            if !gone {
                generation(manager, "note", note(), 250);
                hand_made_journal(&dir);
                manager
                    .zones()
                    .submit_update(update("u1", add("a", 1)), UnixSeconds::new(260))
                    .unwrap();
            }
            serve_signed(&dir, "example.test");
        });
        assert_eq!(replayed.at_files.len(), 1, "{:?}", replayed.stopped);
        assert_eq!(stop_of(&live, &id()), None, "{gone}");
        let source = replayed.source_of(&id());
        match gone {
            true => assert!(matches!(source, Source::NoJournal { .. }), "{source:?}"),
            false => assert_eq!(*source, Source::Unknown),
        }
    }
}
