//! A secondary catalog zone through the manager: the switch that keeps the kind out of a revision,
//! a hand edit, a restore, a change of records onto it, and the commands of the witness with the
//! server stopped, which see its copy as the copy of a secondary.

#[cfg(debug_assertions)]
use std::sync::Arc;

use tadoru_core::ChangeOrigin;

#[cfg(debug_assertions)]
use crate::command::journal::record_submit::tests::submission;
#[cfg(debug_assertions)]
use crate::command::record_submit::{RecordChangeAnswer, RecordChangeOutcome};
#[cfg(debug_assertions)]
use crate::command::tests::roots_of;
use crate::command::tests::{id, manager};
use crate::command::{Command, CommandError, ConfigManager, Payload};
#[cfg(debug_assertions)]
use crate::live::Live;

const NOW: i64 = 1_791_374_400;

/// A secondary catalog zone of `example.test`, the name of the zone of the tests of the journal.
const CATALOG: &str = "name = \"example.test\"\nkind = \"secondary_catalog\"\n\
                       primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n";

/// The words of the refusal of the kind, with the way out of a secondary.
const UNSERVED: &str = "\"secondary_catalog\", a kind of zone that this build reads and does not \
                        serve yet. Delete the zone, or make it again as a secondary";

/// A change through the API.
fn api() -> ChangeOrigin {
    ChangeOrigin::Api {
        user: String::from("operator"),
    }
}

/// Submit the command `name` from `origin` that writes `content` as the `zone.toml` of zone
/// `example-test`.
fn write(
    manager: &ConfigManager,
    name: &str,
    origin: ChangeOrigin,
    content: &str,
) -> Result<u64, CommandError> {
    let command = Command {
        id: id(name),
        origin,
        revision: None,
        payload: Payload::CreateFile {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            content: content.into(),
        },
    };
    manager.submit(command, NOW).map(|done| done.revision)
}

/// The refusal of the configuration in `answer`.
fn refusal(answer: Result<u64, CommandError>) -> crate::error::ConfigError {
    match answer {
        Err(CommandError::Invalid(error)) => error,
        other => panic!("not a refusal of the configuration: {other:?}"),
    }
}

/// Test 14 and test 15. A manager that keeps the kind refused refuses a revision with a secondary
/// catalog zone, by a command of the API and by a hand edit, naming `kind` of its `zone.toml`, and
/// writes nothing. With its switch on, the same revision lands, and the set of the revision holds
/// the zone unloaded, as a secondary. Break: the refusal of the kind dropped from the judge of a
/// revision.
#[test]
fn the_switch_keeps_a_secondary_catalog_out_of_a_revision() {
    for origin in [api(), ChangeOrigin::Filesystem] {
        let (_dir, manager) = manager();
        let before = manager.generations.current().unwrap();
        let refused = refusal(write(&manager, "add", origin.clone(), CATALOG));
        assert_eq!(refused.setting.as_deref(), Some("kind"), "{refused}");
        assert!(
            refused.to_string().contains("zones/example-test/zone.toml")
                && refused.to_string().contains(UNSERVED),
            "{origin:?}: {refused}"
        );
        assert_eq!(manager.generations.current().unwrap(), before);

        let manager = manager.with_secondary_catalogs();
        let revision = write(&manager, "add-on", origin.clone(), CATALOG).expect("the kind is on");
        assert_ne!(Some(revision), before);
        let snapshot = manager.snapshot_of(revision).unwrap();
        let zones = snapshot.zones.clone().check().unwrap();
        let zone = zones
            .iter()
            .find(|zone| zone.id().as_str() == "example-test")
            .expect("the zone is in the set");
        assert_eq!(zone.stopped(), Some(zone::Zone::UNLOADED), "{origin:?}");
    }
}

/// Test 16. The check of the set that a restore makes active refuses a secondary catalog zone,
/// naming `kind` of its `zone.toml`, before anything is replaced. A generation of the history
/// keeps it, which the judge of a rollback refuses. Break: the refusal of the kind taken out of
/// the check of a set.
#[test]
fn a_restore_refuses_a_secondary_catalog() {
    let meta = "zones/example-test/zone.toml";
    let files = [("node.toml", ""), ("server.toml", ""), (meta, CATALOG)];
    let root = std::path::Path::new("/staged");
    let refused = crate::check_set_of_running(root, &files).expect_err("a secondary catalog");
    assert_eq!(refused.setting.as_deref(), Some("kind"), "{refused}");
    assert_eq!(refused.file, root.join(meta));
    assert!(refused.to_string().contains(UNSERVED), "{refused}");
    crate::check_set_of_history(root, &files).expect("a secondary catalog in the history");
}

/// A manager with the kind on that serves to a live pointer, with the secondary catalog zone
/// `example-test`.
#[cfg(debug_assertions)]
fn served() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager
        .with_live(Arc::clone(&live))
        .with_secondary_catalogs();
    write(&manager, "made", api(), CATALOG).expect("a secondary catalog zone");
    (dir, manager, live)
}

/// Test 17. With the switch on, a change of records onto a secondary catalog zone is the stored
/// `422` `kind` of a secondary, also at a repeat of its key, and no journal file appears under
/// its id. Break: the word of the kind taken out of `says_secondary`, so the barrier of a writer of
/// a journal takes the zone for a primary.
#[cfg(debug_assertions)]
#[test]
fn a_record_change_onto_a_secondary_catalog_is_refused() {
    let (dir, manager, live) = served();
    assert!(
        live.snapshot()
            .secondaries
            .contains(&zone::ZoneId::new("example-test").unwrap())
    );
    let sent = submission("example-test", "k1", None, "op");
    let answer =
        |now: i64| match manager
            .zones()
            .submit_record_change(&sent, &|| now, &|| true, &|| now)
        {
            RecordChangeOutcome::Answered(RecordChangeAnswer::Stored(stored)) => stored,
            other => panic!("not a stored answer: {other:?}"),
        };
    let first = answer(NOW + 10);
    assert_eq!(first.status, 422);
    let value: serde_json::Value = serde_json::from_slice(&first.body).unwrap();
    assert_eq!(value["rule"], "kind", "{value}");
    let detail = value["detail"].as_str().unwrap();
    assert!(detail.contains("secondary zone"), "{detail}");
    assert_eq!(answer(NOW + 20), first, "a repeat");
    let journal = crate::command::journal::updates::tests::journal(&dir);
    assert!(!journal.exists(), "{} appeared", journal.display());
}

/// Test 17a. The commands of the witness with the server stopped list the copy of a secondary
/// catalog zone as the copy of a secondary: `list` names the zone of a row at its apex, with no
/// copy on the disk. The control: the row of a primary names no copy. Break: the reader of the
/// kind in the witness commands back to the word `secondary` alone, and the list holds no copy.
#[cfg(debug_assertions)]
#[test]
fn the_witness_commands_list_the_copy_of_a_secondary_catalog() {
    let (dir, manager) = manager();
    let manager = manager.with_secondary_catalogs();
    let primary = Payload::Batch(vec![
        Payload::CreateFile {
            path: std::path::PathBuf::from("zones/home-arpa/zone.toml"),
            content: String::from("name = \"home.arpa\"\n"),
        },
        Payload::CreateFile {
            path: std::path::PathBuf::from("zones/home-arpa/records.zone"),
            content: String::from(crate::command::tests::ZONE_RECORDS)
                .replace("example.test", "home.arpa"),
        },
    ]);
    manager
        .submit(crate::command::tests::command("primary", primary), NOW)
        .unwrap();
    write(&manager, "catalog", api(), CATALOG).expect("a secondary catalog zone");
    drop(manager);
    // A start, which makes the witness and marks it in the ledger.
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&roots_of(&dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    manager.witness().open_witness(NOW + 10).unwrap();
    manager.recover(NOW + 10).unwrap();
    let running = manager.generations.current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), CommandError>(())
        })
        .unwrap();
    drop(manager);
    let store = state::testing::witness(&dir.path().join("state")).unwrap();
    for (apex, zone) in [("example.test", "example-test"), ("home.arpa", "home-arpa")] {
        let name = dns_proto::Name::from_text(apex).unwrap();
        store
            .write_row_as_is(&state::WitnessRow {
                apex: name.wire().to_ascii_lowercase(),
                first: dns_proto::Serial::new(5),
                serial: dns_proto::Serial::new(5),
                digest: None,
                digest_version: zone::ContentDigest::VERSION,
                state: state::WitnessState::Served,
                zone_id: Some(String::from(zone)),
                served_at: tadoru_core::UnixSeconds::new(NOW),
                max_expire: None,
                spent_at: None,
            })
            .unwrap();
    }
    drop(store);
    drop(state::Owner::take(&dir.path().join("state")).unwrap());
    let listed = crate::command::witness_list(&roots_of(&dir)).unwrap();
    let crate::command::WitnessListing::Read { copies, .. } = listed else {
        panic!("{listed:?}");
    };
    let copies = copies.expect("the running revision reads");
    let zones: Vec<&str> = copies.iter().map(|copy| copy.zone.as_str()).collect();
    assert_eq!(zones, vec!["example-test"], "{copies:?}");
    assert_eq!(
        copies[0].copy,
        Err(String::from("holds no copy on the disk")),
        "{copies:?}"
    );
}
