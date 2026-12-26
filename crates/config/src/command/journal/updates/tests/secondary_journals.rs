//! Each journal command onto a secondary zone is refused in the applier, whatever route sends it:
//! an update, a change of records, the record of an ACME challenge, a freeze, a thaw and a
//! checkpoint, with the server running or stopped. Each answer lasts as long as the kind. None of
//! them leaves a journal file under the id of the secondary. The sweep is with the tests of the
//! sweep, and a move of the serial with the tests of the moves.

use super::secondaries::secondary;
use super::*;
use crate::command::ThawSerial;
use crate::command::journal::acme::AcmeRecord;
use crate::command::journal::record_submit::Barrier;
use crate::command::journal::record_submit::tests::submission;
use crate::command::record_submit::{RecordChangeAnswer, RecordChangeOutcome};
use crate::command::tests::by_hand;
use tadoru_core::acme::AcmeOutcome;

/// The id of an add of the record of a challenge that never ran, and of its removal.
const ADD: &str = "acme:0123456789abcdef0123456789abcdef";
const REMOVE: &str = "acme:fedcba9876543210fedcba9876543210";

/// That no journal file sits under the id of the secondary.
fn no_journal(dir: &tempfile::TempDir) {
    let path = journal(dir);
    assert!(!path.exists(), "{} appeared", path.display());
}

/// That `reason` is the lasting reason of a secondary, and not that of a stop in this process.
fn lasting(reason: &str) {
    assert!(reason.contains("secondary zone"), "{reason}");
    assert!(!reason.contains("in this process"), "{reason}");
}

/// The refusal of a freeze, a thaw and a checkpoint of a secondary: the configuration refused,
/// naming `kind`.
fn kind_refusal(error: CommandError) {
    match error {
        CommandError::Invalid(error) => {
            assert_eq!(error.setting.as_deref(), Some("kind"), "{error}");
            lasting(&error.to_string());
        }
        other => panic!("not a refusal of the kind: {other:?}"),
    }
}

/// The barrier of a writer of the journal of a secondary is the answer of its kind, and comes
/// before the try of what the zone owes: a result owed under its id stays owed, untried. Break:
/// the check of the kind after the try, which answers that the zone owes the result.
#[test]
fn the_barrier_of_a_secondary_answers_its_kind_before_any_try() {
    let (_dir, manager, live) = secondary();
    let zone = example_test();
    assert!(live.snapshot().secondaries.contains(&zone));
    manager.owed.lock().unwrap().insert(
        Some(zone.clone()),
        crate::command::Owed::started(id("rc-1"), crate::command::Until::LaterBuild),
    );
    let tried =
        || crate::command::journal::record_submit::TRIED_UNDER_LOCK.with(std::cell::Cell::get);
    crate::command::journal::record_submit::TRIED_UNDER_LOCK.with(|under| under.set(None));
    let held = manager.hold_applying().unwrap();
    let barrier = held.locked().tried_barrier(&zone, &|| 200);
    match &barrier {
        Barrier::Kind { reason } => lasting(reason),
        other => panic!("not the barrier of the kind: {other:?}"),
    }
    assert_eq!(tried(), None, "the try of what the zone owes ran");
    // The control: a primary with the same entry is tried.
    let primary = zone::ZoneId::new("other").unwrap();
    let _ = held.locked().tried_barrier(&primary, &|| 200);
    assert_eq!(tried(), Some(true));
    drop(held);
    assert!(manager.owed.lock().unwrap().contains_key(&Some(zone)));
}

/// Where nothing is published yet, the kind comes from the `zone.toml` of the running revision,
/// and a pointer of the running revision that does not read closes the barrier rather than open
/// it. Break: a read that fails taken for a zone of another kind.
#[test]
fn the_kind_is_read_from_the_running_revision_where_nothing_is_published() {
    let (dir, manager, _live) = secondary();
    drop(manager);
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    let zone = example_test();
    assert!(manager.holds_secondary(&zone).unwrap());
    assert!(
        !manager
            .holds_secondary(&zone::ZoneId::new("other").unwrap())
            .unwrap()
    );
    kind_refusal(
        manager
            .zones()
            .freeze(
                &zone,
                id("freeze"),
                (
                    by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(200),
            )
            .expect_err("a freeze of a secondary"),
    );
    let pointer = dir.path().join("state").join("generations").join("current");
    std::fs::write(&pointer, b"not a revision").unwrap();
    assert!(manager.holds_secondary(&zone).is_err());
    let held = manager.hold_applying().unwrap();
    let barrier = held.locked().tried_barrier(&zone, &|| 200);
    assert!(matches!(barrier, Barrier::Stopped { .. }), "{barrier:?}");
    drop(held);
    no_journal(&dir);
}

/// An update onto a secondary is REFUSED, for as long as it is one, and writes no journal. Break:
/// the check of a secondary taken out of the barrier of a writer of a journal.
#[test]
fn an_update_onto_a_secondary_is_refused() {
    let (dir, manager, _live) = secondary();
    for name in ["update", "again"] {
        match manager
            .zones()
            .submit_update(command(name, add_host()), UnixSeconds::new(200))
            .expect_err("an update of a secondary")
        {
            UpdateFailed::Refused { rcode, reason } => {
                assert_eq!(rcode, dns_proto::Rcode::REFUSED);
                lasting(&reason);
            }
            other => panic!("not REFUSED: {other:?}"),
        }
    }
    no_journal(&dir);
}

/// A change of records onto a secondary is a stored `422` `kind`, as for a stub, and not a `503`
/// to send again: a repeat of the key gets the same bytes. It writes no journal. Break: the
/// refusal of a secondary taken out of step 5.
#[test]
fn a_change_of_records_onto_a_secondary_is_refused() {
    let (dir, manager, _live) = secondary();
    let sent = submission("example-test", "k1", None, "op");
    let answer = |now: i64| match manager.zones().submit_record_change(
        &sent,
        &|| UnixSeconds::new(now),
        &|| true,
        &|| UnixSeconds::new(now),
    ) {
        RecordChangeOutcome::Answered(RecordChangeAnswer::Stored(stored)) => stored,
        other => panic!("not a stored answer: {other:?}"),
    };
    let first = answer(200);
    assert_eq!(first.status, 422);
    let value: serde_json::Value = serde_json::from_slice(&first.body).unwrap();
    assert_eq!(value["rule"], "kind", "{value}");
    lasting(value["detail"].as_str().unwrap());
    assert_eq!(answer(210), first, "a repeat");
    no_journal(&dir);
}

/// The record of an ACME challenge onto a secondary is refused for good, not left to wait for a
/// later try, and writes no journal. Break: as for an update.
#[test]
fn an_acme_record_onto_a_secondary_is_refused() {
    let (dir, manager, _live) = secondary();
    let record = AcmeRecord::remove(
        zone::ZoneId::new("example-test").unwrap(),
        dns_proto::Name::from_text("_acme-challenge.example.test").unwrap(),
        &"A".repeat(43),
        id(ADD),
    )
    .unwrap();
    match manager
        .zones()
        .submit_acme_record(record, id(REMOVE), UnixSeconds::new(200))
    {
        AcmeOutcome::RefusedFinal(reason) => lasting(&reason),
        other => panic!("not refused for good: {other:?}"),
    }
    no_journal(&dir);
}

/// A freeze, a thaw and a checkpoint of a secondary are refused, naming `kind`, and write no
/// journal. Break: the check taken out of each of the three.
#[test]
fn a_freeze_a_thaw_and_a_checkpoint_of_a_secondary_are_refused() {
    let (dir, manager, _live) = secondary();
    let zone = example_test();
    kind_refusal(
        manager
            .zones()
            .freeze(
                &zone,
                id("freeze"),
                (
                    by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(200),
            )
            .expect_err("a freeze of a secondary"),
    );
    no_journal(&dir);
    kind_refusal(
        manager
            .zones()
            .thaw(
                &zone,
                id("thaw"),
                (
                    by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(210),
                ThawSerial::AsWritten,
            )
            .expect_err("a thaw of a secondary"),
    );
    no_journal(&dir);
    kind_refusal(
        manager
            .zones()
            .checkpoint(
                &zone,
                (
                    by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(220),
            )
            .expect_err("a checkpoint of a secondary"),
    );
    no_journal(&dir);
}

/// The checkpoint with the server stopped refuses a secondary as the one with it running does,
/// naming `kind`, and writes no journal. It reads the kind from the revision that it serves into
/// its live pointer, which a start builds with the ids of its secondaries. Break: the check taken
/// out of the part that the two checkpoints share, back into the one with the server running.
#[test]
fn a_checkpoint_with_the_server_stopped_refuses_a_secondary() {
    let (dir, manager, _live) = secondary();
    drop(manager);
    let (manager, live) = stopped_manager(&dir);
    kind_refusal(
        manager
            .stopped()
            .checkpoint_with_server_stopped(
                &example_test(),
                (
                    by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(300),
            )
            .expect_err("a checkpoint of a secondary"),
    );
    assert!(live.snapshot().secondaries.contains(&example_test()));
    no_journal(&dir);
}
