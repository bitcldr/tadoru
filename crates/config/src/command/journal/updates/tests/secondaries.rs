//! A secondary zone through the applier: the switch of the manager that keeps the kind refused,
//! the zone with no copy that a revision serves where the switch is on, and the convert of a
//! secondary, which no pair takes yet.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::stub_patch::{create, running, submitted};
use super::*;
use crate::command::convert::{ConvertZone, Target};

/// A secondary of `example.test` that copies its records from one primary.
pub(super) const SECONDARY: &str =
    "name = \"example.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n";

/// A manager that takes secondaries and serves to a live pointer, with no zone yet.
pub(super) fn taking() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live)).with_secondaries();
    (dir, manager, live)
}

/// A manager that takes secondaries and serves the secondary `example-test`, with no copy.
pub(super) fn secondary() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = taking();
    submitted(&manager, "made", create("zone.toml", SECONDARY), 100).expect("a secondary");
    (dir, manager, live)
}

/// The words and the setting of a refusal of the configuration.
fn refusal(answer: Result<u64, CommandError>) -> (Option<String>, String) {
    match answer {
        Err(CommandError::Invalid(error)) => (error.setting.clone(), error.to_string()),
        other => panic!("not a refusal of the configuration: {other:?}"),
    }
}

/// A manager keeps the kind refused unless the switch turns it on: a command that writes a
/// secondary is refused, naming `kind` of its `zone.toml`, and the running revision stays. Break:
/// the check of the switch taken out of `judge`.
#[test]
fn a_manager_refuses_a_secondary_unless_it_takes_the_kind() {
    let (_dir, manager, live) = super::stub_patch::empty();
    let before = manager.generations.current().unwrap();
    let (setting, said) = refusal(submitted(
        &manager,
        "made",
        create("zone.toml", SECONDARY),
        100,
    ));
    assert_eq!(setting.as_deref(), Some("kind"));
    assert!(said.contains("does not serve yet"), "{said}");
    assert!(said.contains("zones/example-test/zone.toml"), "{said}");
    assert_eq!(manager.generations.current().unwrap(), before);
    assert!(
        !live
            .load()
            .zones
            .iter()
            .any(|zone| zone.id().as_str() == "example-test")
    );
}

/// With the switch on, the revision serves the secondary as a zone with no copy: stopped
/// `unloaded`, with no SOA for a reader of a serial, and no record. Break: the kind compiled to a
/// zone that holds the stand-in SOA as its own.
#[test]
fn a_manager_that_takes_the_kind_serves_a_secondary_with_no_copy() {
    let (_dir, _manager, live) = secondary();
    let snapshot = live.load();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .expect("the secondary is served");
    assert_eq!(zone.held_soa(), None);
    assert_eq!(zone.stopped(), Some(zone::Zone::UNLOADED));
    assert_eq!(zone.holds().count(), 0);
}

/// A convert of a secondary is refused, whatever its target: no pair takes a secondary yet, and
/// the reader of the kind of a stub takes the word for a primary. Break: the refusal taken out of
/// the convert, which then converts the secondary as if it were a primary.
#[test]
fn a_convert_of_a_secondary_is_refused() {
    let (_dir, manager, live) = secondary();
    let before = running(&manager);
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
            Target::LearnedStub { .. } => None,
        };
        let payload = Payload::ConvertZone(ConvertZone {
            zone: zone::ZoneId::new("example-test").unwrap(),
            to: None,
            target,
            records,
            files: files.clone(),
        });
        let (setting, said) = refusal(submitted(&manager, name, payload, 200));
        assert_eq!(setting.as_deref(), Some("kind"));
        assert!(said.contains("is a secondary zone"), "{said}");
        assert_eq!(running(&manager), before);
    }
    let snapshot = live.load();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .expect("the secondary still serves");
    assert_eq!(zone.held_soa(), None);
}

/// A primary `example.test` with no update policy, whose serial an edit must move.
const PLAIN: &str = "name = \"example.test\"\nkind = \"primary\"\n";

/// The records of `example.test` at `serial`, with one more host where `host`.
fn records_at(serial: u32, host: bool) -> String {
    let extra = if host { "www IN A 192.0.2.80\n" } else { "" };
    ZONE_RECORDS.replace("( 1 3600", &format!("( {serial} 3600")) + extra
}

/// A primary made a secondary by its files logs no warning to raise its serial, and neither does
/// the way back at a serial past 2^31 from the stand-in: a zone with no copy holds no serial. The
/// control: an edit of the records of a primary that keeps its serial warns. Break: the skip of a
/// zone with no copy taken out of `unmoved_serials`, for the zone after and for the zone before.
#[test]
fn a_change_to_or_from_a_secondary_gives_no_warning_to_raise_a_serial() {
    let (_dir, manager, _live) = taking();
    let primary = Payload::Batch(vec![
        create("zone.toml", PLAIN),
        create("records.zone", &records_at(7, false)),
    ]);
    submitted(&manager, "primary", primary, 100).expect("a primary");
    let warned = |name: &str, payload: Payload, now: i64| {
        crate::zones::tests::logged(|| {
            submitted(&manager, name, payload, now).expect("a revision");
        })
        .contains("did not move forward")
    };
    let kept = super::stub_patch::replace("records.zone", &records_at(7, true));
    assert!(warned("kept", kept, 110), "the control warns");
    let to_secondary = Payload::Batch(vec![
        super::stub_patch::replace("zone.toml", SECONDARY),
        Payload::DeleteFile {
            path: std::path::PathBuf::from("zones/example-test/records.zone"),
        },
    ]);
    assert!(!warned("to-secondary", to_secondary, 120));
    let back = Payload::Batch(vec![
        super::stub_patch::replace("zone.toml", PLAIN),
        create("records.zone", &records_at(3_000_000_000, false)),
    ]);
    assert!(!warned("back", back, 130));
}

/// The judgment of a restore passes a secondary with no copy over, though a row past the bound
/// stands at its apex, where a primary at the apex is stopped by it: a zone with no copy holds no
/// serial to judge. Break: the clause of the SOA taken out of the zones that the witness covers,
/// which the judgment of a restore reads with no skip of a stopped zone.
#[test]
fn the_judgment_of_a_restore_passes_a_zone_with_no_copy_over() {
    let preflight = || crate::WitnessPreflight {
        here: crate::WitnessHereKind::Absent,
        settled: Vec::new(),
        merge: None,
        witnessed: true,
        lost: false,
        lost_cause: None,
        rows: std::collections::BTreeMap::new(),
        past_bound: [(
            b"\x07example\x04test\x00".to_vec(),
            (dns_proto::Serial::new(1), dns_proto::Serial::new(2)),
        )]
        .into_iter()
        .collect(),
        dry_run: false,
    };
    let (_dir, manager, _live) = secondary();
    let revision = manager.generations.current().unwrap().unwrap();
    let judged =
        crate::restore_judgments(&manager.snapshot_of(revision).unwrap(), &preflight(), 200);
    assert!(judged.is_empty(), "{judged:?}");
    let (_dir, manager, _live) = super::serving();
    let revision = manager.generations.current().unwrap().unwrap();
    let judged =
        crate::restore_judgments(&manager.snapshot_of(revision).unwrap(), &preflight(), 200);
    assert_eq!(judged.len(), 1, "{judged:?}");
}
