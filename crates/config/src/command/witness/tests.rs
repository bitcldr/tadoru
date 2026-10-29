use std::sync::Arc;

use state::{ControlStore, SerialWitness, WitnessRow, WitnessState};

use super::*;
use crate::command::tests::{ZONE_RECORDS, roots_of};
use crate::command::updates::tests::{add, command, generation, journal, serving};
use crate::command::{Payload, Replayed};
use crate::live::Live;

const NOW: i64 = 1_791_374_400;

/// The state root of `dir`.
fn state_root(dir: &tempfile::TempDir) -> std::path::PathBuf {
    dir.path().join("state")
}

/// What a start gives a test: the manager, where it publishes, what the witness found, and the
/// replay.
type Started = (
    ConfigManager,
    Arc<Live>,
    WitnessStarted,
    Result<Replayed, CommandError>,
);

/// A start over `dir` at `now` in the order of the binary: the witness, the recovery, `before`
/// as the reconcile of the start, then the replay and its publish into `live`.
fn started(dir: &tempfile::TempDir, now: i64, before: impl FnOnce(&ConfigManager)) -> Started {
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&roots_of(dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    let witness = manager.open_witness(now).unwrap();
    manager.recover(now).unwrap();
    before(&manager);
    let replayed = replay(&manager, &live, true);
    (manager, live, witness, replayed)
}

/// The replay of the start on the running revision, with a publish into `live` that lands where
/// `lands`, and fails as a crash before the publish where it does not.
fn replay(
    manager: &ConfigManager,
    live: &Arc<Live>,
    lands: bool,
) -> Result<Replayed, CommandError> {
    let running = manager.generations.current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager.replay_and_publish(snapshot, |snapshot| match lands {
        true => {
            live.publish(snapshot);
            Ok(())
        }
        false => Err(CommandError::Storage(state::StoreError::Refused {
            problem: String::from("the test stops the start before its publish"),
        })),
    })
}

/// Add the zone `label.test` at serial `serial` through a generation, as an edit of the
/// configuration root does.
fn add_zone(manager: &ConfigManager, label: &str, serial: u32, now: i64) {
    let files = |name: &str, content: String| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/{label}-test/{name}")),
        content,
    };
    generation(
        manager,
        &format!("add-{label}-{now}"),
        Payload::Batch(vec![
            files(
                "zone.toml",
                format!("name = \"{label}.test\"\nkind = \"primary\"\n"),
            ),
            files(
                "records.zone",
                format!(
                    "$TTL 300\n@ IN SOA ns.{label}.test. admin.{label}.test. \
                     ({serial} 3600 600 604800 300)\n@ IN NS ns.{label}.test.\n\
                     ns IN A 192.0.2.7\n"
                ),
            ),
        ]),
        now,
    );
}

/// The lowercased wire form of `text`.
fn wire(text: &str) -> Vec<u8> {
    dns_proto::Name::from_text(text)
        .unwrap()
        .wire()
        .to_ascii_lowercase()
}

/// The rows of the witness of `dir`, with the server stopped.
fn rows_of(dir: &tempfile::TempDir) -> state::WitnessRows {
    let (store, _) = SerialWitness::open(&state_root(dir)).unwrap();
    store.read_all().unwrap()
}

/// The row of `apex` in `rows`.
fn row<'a>(rows: &'a state::WitnessRows, apex: &str) -> Option<&'a WitnessRow> {
    rows.rows.iter().find(|row| row.apex == wire(apex))
}

/// The stop of the zone `id` as `live` serves it: `None` where it is not in the set, and
/// `Some(None)` where it serves.
fn stop_in(live: &Live, id: &str) -> Option<Option<String>> {
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == id)
        .map(|zone| zone.stopped().map(str::to_owned))
}

/// The serial and the digest of the zone `id` as `live` serves it.
fn served(live: &Live, id: &str) -> (u32, [u8; 32]) {
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == id)
        .map(|zone| (zone.soa().serial, zone.digest().octets()))
        .expect("the zone is in the set")
}

/// The mark `witness_since` of `dir`.
fn mark_of(dir: &tempfile::TempDir) -> Option<i64> {
    ControlStore::open(&state_root(dir))
        .unwrap()
        .witness_since()
        .unwrap()
}

/// The first start of this build seeds a row for each zone that serves, from its serial and its
/// digest, and writes the mark. A zone turned off serves nothing, and gets no row. The next start
/// finds the store marked and writes nothing: each row keeps its time.
#[test]
fn the_first_start_seeds_each_zone_that_serves_and_writes_the_mark() {
    let (dir, manager, _live) = serving();
    add_zone(&manager, "other", 7, 110);
    let off = |name: &str, content: String| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/off-test/{name}")),
        content,
    };
    generation(
        &manager,
        "off",
        Payload::Batch(vec![
            off(
                "zone.toml",
                String::from("name = \"off.test\"\nkind = \"primary\"\nenabled = false\n"),
            ),
            off(
                "records.zone",
                ZONE_RECORDS.replace("example.test", "off.test"),
            ),
        ]),
        111,
    );
    drop(manager);
    let (manager, live, witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    assert_eq!(witness.found, WitnessFound::First);
    assert_eq!(stop_in(&live, "example-test"), Some(None));
    let (_, digest) = served(&live, "other-test");
    drop(manager);
    let rows = rows_of(&dir);
    assert_eq!(rows.rows.len(), 2, "{rows:?}");
    let other = row(&rows, "other.test").expect("a row of other.test");
    assert_eq!(
        (other.first, other.serial, other.digest, other.state),
        (7, 7, Some(digest), WitnessState::Served)
    );
    assert_eq!(other.zone_id.as_deref(), Some("other-test"));
    assert_eq!(other.served_at, NOW);
    assert_eq!(row(&rows, "example.test").map(|row| row.serial), Some(1));
    assert!(row(&rows, "off.test").is_none());
    assert_eq!(mark_of(&dir), Some(NOW));

    let (manager, _live, witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    assert_eq!(witness.found, WitnessFound::Marked);
    drop(manager);
    assert_eq!(rows_of(&dir), rows);
    assert_eq!(mark_of(&dir), Some(NOW));
}

/// The seed takes the serial that the zone serves after the replay of its journal, and not the
/// serial of its files. A zone that the replay stops gets no row.
#[test]
fn the_seed_takes_the_serial_of_the_replayed_journal() {
    let (dir, manager, live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let (head, _) = served(&live, "example-test");
    assert_ne!(head, 1, "the update moved the serial");
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    assert_eq!(
        row(&rows_of(&dir), "example.test").map(|row| row.serial),
        Some(head)
    );

    // A damaged journal stops its zone, which gets no row.
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager
        .submit_update(command("u2", add("b", 2)), 201)
        .unwrap();
    drop(manager);
    let path = journal(&dir);
    let mut damaged = std::fs::read(&path).unwrap();
    let at = damaged.len() - 40;
    damaged[at] ^= 0x01;
    std::fs::write(&path, &damaged).unwrap();
    let (manager, live, _witness, replayed) = started(&dir, NOW, |_| {});
    assert_eq!(replayed.unwrap().stopped.len(), 1);
    assert!(matches!(stop_in(&live, "example-test"), Some(Some(_))));
    drop(manager);
    assert!(row(&rows_of(&dir), "example.test").is_none());
    assert_eq!(mark_of(&dir), Some(NOW));
}

/// A frozen zone serves, frozen, so the first start seeds its row at the serial that it serves.
#[test]
fn a_frozen_zone_gets_its_row_at_the_serial_that_it_serves() {
    let (dir, manager, _live) = serving();
    manager
        .freeze(
            &zone::ZoneId::new("example-test").unwrap(),
            crate::command::tests::id("freeze-1"),
            crate::command::tests::by_hand(),
            150,
        )
        .unwrap();
    drop(manager);
    let (manager, live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    let frozen = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .map(|zone| zone.frozen().is_some());
    assert_eq!(frozen, Some(true), "the zone serves frozen");
    let (serial, digest) = served(&live, "example-test");
    drop(manager);
    let rows = rows_of(&dir);
    let seeded = row(&rows, "example.test").expect("a row of the frozen zone");
    assert_eq!(
        (seeded.first, seeded.serial, seeded.digest),
        (serial, serial, Some(digest))
    );
}
