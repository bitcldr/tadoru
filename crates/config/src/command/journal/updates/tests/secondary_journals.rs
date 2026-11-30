//! Each journal command onto a secondary zone is refused in the applier, whatever route sends it:
//! an update, a change of records, the record of an ACME challenge, a freeze, a thaw and a
//! checkpoint. None of them leaves a journal file under the id of the secondary. The sweep is with
//! the tests of the sweep.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::secondaries::secondary;
use super::*;
use crate::command::ThawSerial;
use crate::command::journal::acme::AcmeRecord;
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

/// An update onto a secondary is refused, and writes no journal. Break: the check of a secondary
/// taken out of the barrier of a writer of a journal.
#[test]
fn an_update_onto_a_secondary_is_refused() {
    let (dir, manager, _live) = secondary();
    let failed = manager
        .zones()
        .submit_update(command("update", add_host()), 200)
        .expect_err("an update of a secondary");
    assert!(failed.to_string().contains("secondary zone"), "{failed}");
    no_journal(&dir);
}

/// A change of records onto a secondary is refused, and writes no journal. Break: as above.
#[test]
fn a_change_of_records_onto_a_secondary_is_refused() {
    let (dir, manager, _live) = secondary();
    let answer = match manager.zones().submit_record_change(
        &submission("example-test", "k1", None, "op"),
        &|| 200,
        &|| true,
        &|| 200,
    ) {
        RecordChangeOutcome::Answered(answer) => answer,
        RecordChangeOutcome::Abandoned => panic!("abandoned"),
    };
    assert!(
        format!("{answer:?}").contains("secondary zone"),
        "{answer:?}"
    );
    assert!(
        matches!(answer, RecordChangeAnswer::Again { .. }),
        "{answer:?}"
    );
    no_journal(&dir);
}

/// The record of an ACME challenge onto a secondary is refused, and writes no journal. Break: as
/// above.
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
    let outcome = manager.zones().submit_acme_record(record, id(REMOVE), 200);
    assert!(!matches!(outcome, AcmeOutcome::Applied), "{outcome:?}");
    assert!(
        format!("{outcome:?}").contains("secondary zone"),
        "{outcome:?}"
    );
    no_journal(&dir);
}

/// A freeze, a thaw and a checkpoint of a secondary are refused, naming `kind`, and write no
/// journal. Break: the check taken out of each of the three.
#[test]
fn a_freeze_a_thaw_and_a_checkpoint_of_a_secondary_are_refused() {
    let (dir, manager, _live) = secondary();
    let zone = zone::ZoneId::new("example-test").unwrap();
    let refusal = |error: CommandError| match error {
        CommandError::Invalid(error) => {
            assert_eq!(error.setting.as_deref(), Some("kind"), "{error}");
            assert!(error.to_string().contains("secondary zone"), "{error}");
        }
        other => panic!("not a refusal of the kind: {other:?}"),
    };
    refusal(
        manager
            .zones()
            .freeze(&zone, id("freeze"), by_hand(), 200)
            .expect_err("a freeze of a secondary"),
    );
    no_journal(&dir);
    refusal(
        manager
            .zones()
            .thaw(&zone, id("thaw"), by_hand(), 210, ThawSerial::AsWritten)
            .expect_err("a thaw of a secondary"),
    );
    no_journal(&dir);
    refusal(
        manager
            .zones()
            .checkpoint(&zone, by_hand(), 220)
            .expect_err("a checkpoint of a secondary"),
    );
    no_journal(&dir);
}
