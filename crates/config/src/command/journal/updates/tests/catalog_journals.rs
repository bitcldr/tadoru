//! Each journal command onto a catalog zone is refused in the applier, as onto a secondary: a
//! change of records, an update, the record of an ACME challenge, a freeze, a thaw, a checkpoint
//! and the barrier that a move of the serial and the sweep read first. None of them leaves a
//! journal file under the id of the catalog. A catalog that the book stops holds no update of
//! another zone.

use super::stub_patch::{create, submitted};
use super::*;
use crate::command::ThawSerial;
use crate::command::journal::acme::{AcmeRecord, AcmeRecordError};
use crate::command::journal::record_submit::Barrier;
use crate::command::journal::record_submit::tests::submission;
use crate::command::record_submit::{RecordChangeAnswer, RecordChangeOutcome};
use crate::command::tests::by_hand;
use tadoru_core::acme::AcmeOutcome;

/// A catalog zone at `example.test` that every address can ask, so the rule of `query_from` of a
/// challenge does not refuse it first.
const CATALOG: &str = "name = \"example.test\"\nkind = \"catalog\"\nquery_from = [\"0.0.0.0/0\", \
                       \"::/0\"]\n";

/// The id of an add of the record of a challenge that never ran, and of its removal.
const ADD: &str = "acme:0123456789abcdef0123456789abcdef";
const REMOVE: &str = "acme:fedcba9876543210fedcba9876543210";

/// A manager that takes catalog zones and serves the catalog `example-test`.
fn catalog() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    submitted(&manager, "made", create("zone.toml", CATALOG), 100).expect("a catalog");
    (dir, manager, live)
}

/// That no journal file sits under the id of the catalog.
fn no_journal(dir: &tempfile::TempDir) {
    let path = journal(dir);
    assert!(!path.exists(), "{} appeared", path.display());
}

/// That `reason` is the lasting reason of a catalog zone.
fn lasting(reason: &str) {
    assert!(reason.contains("is a catalog zone"), "{reason}");
    assert!(!reason.contains("in this process"), "{reason}");
}

/// The refusal of a freeze, a thaw and a checkpoint of a catalog: the configuration refused,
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

/// A change of records onto a catalog is a stored `422` `kind`, and a repeat of the key gets the
/// same bytes. It writes no journal. Break: the catalog taken out of step 5, where the change then
/// writes the journal of the catalog.
#[test]
fn a_change_of_records_onto_a_catalog_is_refused() {
    let (dir, manager, live) = catalog();
    assert!(live.snapshot().catalogs.contains(&example_test()));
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

/// The barrier of a writer of the journal of a catalog is the answer of its kind: an update is
/// REFUSED, the record of a challenge is refused for good, and a move of the serial and the sweep,
/// which read the same barrier first, write nothing. No journal appears. Break: the catalog taken
/// out of `journalless`, where the update lands in a journal of the catalog.
#[test]
fn the_barrier_of_a_catalog_answers_its_kind() {
    let (dir, manager, _live) = catalog();
    let held = manager.hold_applying().unwrap();
    match held.locked().tried_barrier(&example_test(), &|| 200) {
        Barrier::Kind { reason } => lasting(&reason),
        other => panic!("not the barrier of the kind: {other:?}"),
    }
    drop(held);
    match manager
        .zones()
        .submit_update(command("update", add_host()), UnixSeconds::new(200))
        .expect_err("an update of a catalog")
    {
        UpdateFailed::Refused { rcode, reason } => {
            assert_eq!(rcode, dns_proto::Rcode::REFUSED);
            lasting(&reason);
        }
        other => panic!("not REFUSED: {other:?}"),
    }
    no_journal(&dir);
    let record = AcmeRecord::remove(
        example_test(),
        dns_proto::Name::from_text("_acme-challenge.example.test").unwrap(),
        &"A".repeat(43),
        id(ADD),
    )
    .unwrap();
    match manager
        .zones()
        .submit_acme_record(record, id(REMOVE), UnixSeconds::new(210))
    {
        AcmeOutcome::RefusedFinal(reason) => lasting(&reason),
        other => panic!("not refused for good: {other:?}"),
    }
    no_journal(&dir);
}

/// The record of a challenge has no place in a catalog zone: the add of the applier and the
/// preflight of the node each refuse it at its placement, though the catalog answers every
/// address. Break: the check of the kind taken out of the placement, which then places the record
/// at `_acme-challenge.example.test`.
#[test]
fn a_challenge_has_no_place_in_a_catalog() {
    let (dir, manager, live) = catalog();
    let node = Payload::ReplaceFile {
        path: std::path::PathBuf::from(settings::node::FILE),
        content: "tls_listen = [\"192.0.2.1:8853\"]\nacme_terms_agreed = true\n\
                  acme_challenge = \"dns-01\"\nacme_names = [\"example.test\"]\n"
            .into(),
    };
    submitted(&manager, "acme-node", node, 150).expect("the node of ACME");
    match AcmeRecord::add(&live.load(), "example.test", &"A".repeat(43)) {
        Err(AcmeRecordError::Unplaced { cause, .. }) => {
            let said = cause.to_string();
            assert!(said.contains("is a catalog zone"), "{said}");
        }
        other => panic!("not refused at its place: {other:?}"),
    }
    no_journal(&dir);
    // The preflight of the node refuses the name too, naming `acme_names`. The control: with no
    // zone kept apart, no refusal names the kind (the name server `invalid.` of the catalog has
    // its own refusal there).
    let snapshot = live.load();
    let preflight = |zones| {
        settings::cross_file::acme_dns01_with(
            std::path::Path::new("config"),
            &snapshot.server,
            &snapshot.node,
            zones,
        )
    };
    let refused = preflight(settings::cross_file::Dns01Zones::of(&snapshot))
        .expect_err("a name placed in a catalog");
    assert_eq!(refused.setting.as_deref(), Some("acme_names"));
    assert!(
        refused.to_string().contains("is a catalog zone"),
        "{refused}"
    );
    let control = preflight(settings::cross_file::Dns01Zones::alone(&snapshot.zones));
    assert!(
        control
            .as_ref()
            .err()
            .is_none_or(|error| !error.to_string().contains("is a catalog zone")),
        "{control:?}"
    );
}

/// A freeze, a thaw and a checkpoint of a catalog are refused, naming `kind`, and write no
/// journal. Break: the catalog taken out of `refuse_onto_journalless`.
#[test]
fn a_freeze_a_thaw_and_a_checkpoint_of_a_catalog_are_refused() {
    let (dir, manager, _live) = catalog();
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
            .expect_err("a freeze of a catalog"),
    );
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
            .expect_err("a thaw of a catalog"),
    );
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
            .expect_err("a checkpoint of a catalog"),
    );
    no_journal(&dir);
}

/// A catalog zone that the book stops holds no update of another zone, and the update reads it
/// as the next start builds it, with its records: one held zone that replays, none that stops, so
/// the budget of the set counts the records of the catalog. Break: skip the held catalog, which
/// the set of the update then holds with no record; or build it from its files with the read of
/// one zone, which refuses it, and every update fails.
#[test]
fn a_stopped_catalog_holds_no_update_of_another_zone() {
    let (_dir, manager, live) = super::serving_with(|manager| manager);
    let made = Payload::CreateFile {
        path: std::path::PathBuf::from("zones/catalog-test/zone.toml"),
        content: String::from("name = \"catalog.test\"\nkind = \"catalog\"\n"),
    };
    submitted(&manager, "catalog", made, 110).expect("a catalog beside the primary");
    let catalog = zone::ZoneId::new("catalog-test").unwrap();
    assert!(live.snapshot().catalogs.contains(&catalog));
    let held = manager.hold_applying().unwrap();
    held.locked()
        .zone_book()
        .stop(&catalog, Arc::from("witness-fenced: the test stops it"));
    let read = manager
        .held_replays(
            &held,
            crate::command::journal::updates::Writing::RecordChange,
            &example_test(),
        )
        .expect("the held zones read");
    assert_eq!(read.counts_for_tests(), (1, 0), "the catalog, built");
    drop(held);
    manager
        .zones()
        .submit_update(command("update", add_host()), UnixSeconds::new(200))
        .expect("the update of the primary lands");
}

/// A remake of the journal of a catalog zone, and of a secondary, with the server stopped is
/// refused with the words of its kind, and leaves no journal file and no trace of a journal under
/// its id. The control: a primary with no journal is remade. Break: the check of the kind taken
/// out of `prepare_journal_command`, where the remake writes `updates.jnl` under the catalog.
#[test]
fn a_remake_of_a_zone_with_no_journal_is_refused() {
    let remake = |manager: &ConfigManager| {
        let remade = manager.stopped().decide_remake(&example_test());
        let Ok(crate::RemakeDecision::Remake(remake)) = remade else {
            return Err(format!("{remade:?}"));
        };
        let origin = by_hand();
        let command_id = id("remake");
        let command = state::JournalCommand {
            id: &command_id,
            origin: &origin,
            by: &tadoru_core::Acting::server(),
            summary: "remake",
            now: tadoru_core::UnixSeconds::new(500),
        };
        manager
            .stopped()
            .make_remake(remake, &command)
            .map(|_| ())
            .map_err(|error| error.to_string())
    };
    for (made, words) in [
        (catalog as fn() -> _, "is a catalog zone"),
        (super::secondaries::secondary, "is a secondary zone"),
    ] {
        let (dir, manager, _live) = made();
        drop(manager);
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
        let refused = remake(&manager).expect_err("a remake of a zone with no journal");
        assert!(refused.contains(words), "{refused}");
        no_journal(&dir);
        assert!(manager.journal_trace(&example_test()).is_none());
    }
    let (dir, manager, _live) = super::serving();
    drop(manager);
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    remake(&manager).expect("a primary is remade");
    assert!(journal(&dir).exists());
}

/// A convert of a catalog zone is refused, to a primary and to each kind of stub, naming `kind`:
/// no pair takes a catalog yet, and the reader of the kind of a stub takes the word for a
/// primary. Break: the catalog taken out of the refusal of the convert, which then converts it as
/// a primary.
#[test]
fn a_convert_of_a_catalog_is_refused() {
    use crate::command::convert::{ConvertZone, Target};
    let (_dir, manager, live) = catalog();
    let before = super::stub_patch::running(&manager);
    let files = vec![std::path::PathBuf::from("zones/example-test/zone.toml")];
    for (name, target) in [
        ("to-primary", Target::Primary { serial: None }),
        ("to-static", Target::StaticStub),
        (
            "to-learned",
            Target::LearnedStub {
                primaries: vec![String::from("192.0.2.53")],
            },
        ),
    ] {
        let records = match &target {
            Target::Primary { .. } => Some(String::from(ZONE_RECORDS)),
            Target::StaticStub => Some(String::from(super::stub_patch::SERVERS)),
            Target::LearnedStub { .. } | Target::Secondary { .. } => None,
        };
        let payload = Payload::ConvertZone(ConvertZone {
            zone: example_test(),
            to: None,
            target,
            records,
            files: files.clone(),
        });
        match submitted(&manager, name, payload, 200) {
            Err(CommandError::Invalid(error)) => {
                assert_eq!(error.setting.as_deref(), Some("kind"), "{name}");
                assert!(error.to_string().contains("is a catalog zone"), "{error}");
            }
            other => panic!("{name}: not a refusal of the kind: {other:?}"),
        }
        assert_eq!(super::stub_patch::running(&manager), before);
    }
    assert!(live.snapshot().catalogs.contains(&example_test()));
}

/// A held catalog zone over a trace of a journal under its id stops in the update, as the start
/// stops it, rather than build: one held zone that stops, none that replays, and the update of the
/// primary lands. Break: build the held catalog whatever trace stands, as with no trace.
#[test]
fn a_held_catalog_over_a_journal_stops_in_the_update() {
    let (dir, manager, live) = super::serving_with(|manager| manager);
    let made = Payload::CreateFile {
        path: std::path::PathBuf::from("zones/catalog-test/zone.toml"),
        content: String::from("name = \"catalog.test\"\nkind = \"catalog\"\n"),
    };
    submitted(&manager, "catalog", made, 110).expect("a catalog beside the primary");
    let catalog = zone::ZoneId::new("catalog-test").unwrap();
    assert!(live.snapshot().catalogs.contains(&catalog));
    let place = dir
        .path()
        .join("state")
        .join(crate::ZONES_DIR)
        .join("catalog-test");
    std::fs::create_dir_all(&place).unwrap();
    std::fs::write(place.join(FILE), b"a journal of a primary").unwrap();
    let held = manager.hold_applying().unwrap();
    held.locked()
        .zone_book()
        .stop(&catalog, Arc::from("the start stopped it over a journal"));
    let read = manager
        .held_replays(
            &held,
            crate::command::journal::updates::Writing::RecordChange,
            &example_test(),
        )
        .expect("the held zones read");
    assert_eq!(read.counts_for_tests(), (0, 1), "the catalog, stopped");
    drop(held);
    manager
        .zones()
        .submit_update(command("update", add_host()), UnixSeconds::new(200))
        .expect("the update of the primary lands");
}
