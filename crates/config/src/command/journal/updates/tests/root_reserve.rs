//! The records that every set leaves free for the copy of the local root: a revision, an update,
//! the replay of a reader of the generation and a publish each count the cell of the process.

use super::*;

/// A manager that serves `example.test`, with the cell of its process full: no set with a record of
/// an operator fits beside a copy of the root that holds `MAX_SET_RECORDS` records.
fn full() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = serving();
    live.record_reserve().set(zone::MAX_SET_RECORDS);
    (dir, manager, live)
}

const WORDS: &str = "records of the local root copy, and this build holds 1000000 in all";

fn second_zone() -> Payload {
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/second-test/{name}")),
        content: content.into(),
    };
    Payload::Batch(vec![
        files("zone.toml", "name = \"second.test\"\nkind = \"primary\"\n"),
        files(
            "records.zone",
            "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.9\n",
        ),
    ])
}

/// A revision whose set passes the bound with the copy of the root is refused, and its words name
/// the records of the copy. The revision before keeps serving. The control: with the cell at 0,
/// the same revision lands. Break: the check of a generation takes its fresh set with a cell of
/// its own.
#[test]
fn a_revision_past_the_combined_budget_is_refused() {
    let (_dir, manager, live) = full();
    let before = live.revision();
    let refused = manager
        .submit(
            crate::command::tests::command("second", second_zone()),
            UnixSeconds::new(200),
        )
        .unwrap_err();
    assert!(refused.to_string().contains(WORDS), "{refused}");
    assert_eq!(live.revision(), before);
    live.record_reserve().set(0);
    generation(&manager, "second-again", second_zone(), 210);
    assert!(live.revision() > before);
}

/// An update whose set passes the bound with the copy of the root is refused and appends nothing,
/// as a set that derives from the published one shares the cell. The control: with the cell at 0,
/// the same update lands. Break: the set of an update is built from the published zones with a
/// cell of its own.
#[test]
fn an_update_past_the_combined_budget_is_refused() {
    let (_dir, manager, live) = full();
    let refused = manager
        .zones()
        .submit_update(command("u1", add("h1", 1)), UnixSeconds::new(200))
        .unwrap_err();
    assert!(refused.to_string().contains(WORDS), "{refused}");
    live.record_reserve().set(0);
    manager
        .zones()
        .submit_update(command("u2", add("h2", 2)), UnixSeconds::new(210))
        .unwrap();
}

/// A reader of the generation that runs the replay with the cell above 0, such as the export of a
/// zone at its head or the commands of the witness, counts the copy of the root too. Break: the
/// replay takes its fresh set with a cell of its own.
#[test]
fn the_replay_of_a_reader_counts_the_combined_budget() {
    let (_dir, manager, live) = full();
    let running = manager.generations.current().unwrap().unwrap();
    let unserved = manager.snapshot_of(running).unwrap();
    let refused = manager
        .replay_journals_as(unserved, ReadFor::Generation)
        .expect_err("the replay is refused");
    assert!(refused.to_string().contains(WORDS), "{refused}");
    live.record_reserve().set(0);
    let unserved = manager.snapshot_of(running).unwrap();
    assert!(
        manager
            .replay_journals_as(unserved, ReadFor::Generation)
            .is_ok()
    );
}

/// A test build refuses a publish of a set with a cell of its own while the copy of the root holds
/// records, at both publishes of `Live`. Break: the check at a publish left out.
#[cfg(debug_assertions)]
#[test]
fn a_publish_of_a_set_with_a_cell_of_its_own_fails_a_test_build() {
    let (_dir, _manager, live) = serving();
    live.record_reserve().set(1);
    let own = Arc::new(
        live.snapshot()
            .zones
            .with_reserve(&zone::RecordReserve::new()),
    );
    let zones = Arc::clone(&own);
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        live.publish_zones(zones, |_| {});
    }));
    assert!(caught.is_err(), "publish_zones");
    let snapshot = Snapshot {
        zones: own,
        ..(*live.snapshot()).clone()
    };
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        live.publish(snapshot);
    }));
    assert!(caught.is_err(), "publish");
    let shared = Arc::new(live.snapshot().zones.with_reserve(live.record_reserve()));
    live.publish_zones(shared, |_| {});
}
