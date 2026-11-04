//! The whole-zone time at run time (`docs/12-zone-replication/03-ixfr.md`, tasks 11a and 11b,
//! ADR-195 point 6). After `reset`, `accept` or `raise`, each publish of the apex before the
//! `until` of its quarantine row starts its list empty with the reason `whole-zone-time`, so
//! `Zones::in_whole_zone_time` holds, which the pipeline reads (task 13). The clock of the
//! publishes is the wall clock of the manager, which each test sets on its own thread.

use std::cell::Cell;

use state::SerialWitness;

use super::*;
use crate::command::MoveOutcome;
use crate::command::updates::tests::generation;

/// The time of the first start of each test, in seconds since 1970.
const NOW: i64 = 1_791_374_400;
/// The EXPIRE of the SOA of [`padded`].
const EXPIRE: i64 = 604_800;

thread_local! {
    /// The wall clock of the managers of this thread.
    static WALL: Cell<i64> = const { Cell::new(NOW) };
}

fn wall() -> i64 {
    WALL.with(Cell::get)
}

/// Set the wall clock of this thread to `now`.
fn wall_at(now: i64) {
    WALL.with(|wall| wall.set(now));
}

/// A start over `dir` at `now` in the order of the binary, with a manager that keeps the lists,
/// and what the replay of the start logged.
fn start(dir: &tempfile::TempDir, now: i64) -> (Arc<ConfigManager>, Arc<Live>, String) {
    wall_at(now);
    let live = Arc::new(Live::starting());
    let manager = Arc::new(
        ConfigManager::open(&roots_of(dir))
            .unwrap()
            .with_live(Arc::clone(&live))
            .with_difference_lists(DifferenceLists::Kept),
    );
    manager.set_wall_clock_for_tests(wall);
    manager.open_witness(now).unwrap();
    manager.recover(now).unwrap();
    manager.adopt(now).unwrap();
    crate::watcher::Reconciler::new(Arc::clone(&manager))
        .reconcile_at_start(now)
        .unwrap();
    let running = manager.generations.current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    let logs = logged_debug(|| {
        manager
            .replay_and_publish(snapshot, |snapshot| {
                live.publish(snapshot);
                Ok::<(), CommandError>(())
            })
            .unwrap();
    });
    (manager, live, logs)
}

/// A manager over `dir` with no witness, as the command line has it with the server stopped.
fn stopped(dir: &tempfile::TempDir) -> ConfigManager {
    ConfigManager::open(&roots_of(dir)).unwrap()
}

/// `example.test` of [`kept`], and `lab.test` beside it where `lab`, after a start that seeded
/// their rows and one update that served `example.test` at 3, with the server stopped. The row of
/// `example.test` then holds F at 2 and W at 3, so a reset changes it and writes its quarantine
/// row: a reset of a row whose F is W already changes nothing.
fn served_once(lab: bool) -> tempfile::TempDir {
    let (dir, manager, live) = kept();
    if lab {
        let (meta, records) = (policy("lab.test", ""), padded("lab.test", 5));
        generation(&manager, "add-lab", zone_files("lab", &meta, &records), 110);
    }
    drop((manager, live));
    let (manager, live, _) = start(&dir, NOW);
    update(&manager, EXAMPLE, "h03", NOW + 6);
    assert_eq!(zone_of(&live, "example-test").soa().serial, 3);
    drop((manager, live));
    dir
}

/// `reset example.test` at `now`, with the server stopped.
fn reset(dir: &tempfile::TempDir, now: i64) {
    stopped(dir)
        .reset_witness("example.test", "test", now)
        .unwrap();
}

/// One update at `now` of zone `zone` at `apex` that adds the host `name`.
fn update(manager: &ConfigManager, (zone, apex): (&str, &str), name: &str, now: i64) {
    wall_at(now);
    let update = update_of(apex, &[(name, 60, true)]);
    manager
        .submit_update(sent(name, zone, update), now)
        .unwrap();
}

const EXAMPLE: (&str, &str) = ("example-test", "example.test");

/// Whether the list of zone `zone` that `live` serves is inside its whole-zone time.
fn waits(live: &Live, zone: &str) -> bool {
    let snapshot = live.load();
    let held = snapshot
        .zones
        .iter()
        .find(|held| held.origin() == Origin::Operator && held.id().as_str() == zone)
        .unwrap();
    snapshot.zones.in_whole_zone_time(held)
}

/// After a reset, the start empties the list with the reason `whole-zone-time`, and an update
/// keeps it empty. The control: the same run with no reset starts with `start`, and its update
/// adds a difference. Break: the precedence dropped, so the start names `Start` and the list
/// starts with `start`.
#[test]
fn after_a_reset_each_publish_keeps_the_whole_zone_time() {
    let dir = served_once(false);
    reset(&dir, NOW + 10);
    let (manager, live, logs) = start(&dir, NOW + 60);
    assert_eq!(
        emptied(&logs, "example-test"),
        ["whole-zone-time"],
        "{logs}"
    );
    assert!(waits(&live, "example-test"));
    update(&manager, EXAMPLE, "u1", NOW + 120);
    assert_eq!(serials(&live, "example-test"), Some(Vec::new()));
    assert!(waits(&live, "example-test"));

    let dir = served_once(false);
    let (manager, live, logs) = start(&dir, NOW + 60);
    assert_eq!(emptied(&logs, "example-test"), ["start"], "{logs}");
    assert!(!waits(&live, "example-test"));
    update(&manager, EXAMPLE, "u1", NOW + 120);
    assert_eq!(
        serials(&live, "example-test").map(|list| list.len()),
        Some(1)
    );
}

/// At `until - 1` a change keeps the list empty, and at `until` the first change adds a
/// difference that applies strictly to the zone before it. Break: `<=` in place of `<` keeps the
/// list empty at `until`.
#[test]
fn the_first_change_at_until_adds_a_difference_again() {
    let dir = served_once(false);
    reset(&dir, NOW + 10);
    let until = NOW + 10 + EXPIRE;
    let (manager, live, _) = start(&dir, NOW + 60);
    update(&manager, EXAMPLE, "u1", until - 1);
    assert_eq!(serials(&live, "example-test"), Some(Vec::new()));
    assert!(waits(&live, "example-test"));
    let before = zone_of(&live, "example-test");
    update(&manager, EXAMPLE, "u2", until);
    let serial = before.soa().serial;
    assert_eq!(
        serials(&live, "example-test"),
        Some(vec![(serial, serial + 1)])
    );
    assert!(!waits(&live, "example-test"));
    applies(&live, "example-test", &before);
}

/// The row of `example.test` in `dir` at `first` and `serial`, written by hand with the server
/// stopped, as a restore can leave it.
fn example_row_at(dir: &tempfile::TempDir, first: u32, serial: u32) {
    let (store, _) = SerialWitness::open(&dir.path().join("state")).unwrap();
    let apex = Name::from_text("example.test").unwrap().wire().to_vec();
    let rows = store.read_all().unwrap();
    let mut held = rows
        .rows
        .iter()
        .find(|row| row.apex == apex)
        .unwrap()
        .clone();
    (held.first, held.serial) = (first, serial);
    store.write_row_as_is(&held).unwrap();
}

/// What a `SerialMove` of `example.test` from 3 logs, after a start over `dir` behind a row at 8,
/// and the live set after it.
fn moved(dir: &tempfile::TempDir) -> (String, Arc<Live>) {
    example_row_at(dir, 3, 8);
    let (manager, live, _) = start(dir, NOW + 100);
    assert_eq!(serials(&live, "example-test"), None, "a zone that waits");
    wall_at(NOW + 150);
    let mut moves = Vec::new();
    let logs = logged_debug(|| moves = manager.run_serial_moves(NOW + 150));
    assert!(
        matches!(moves[0].1, MoveOutcome::Moved { from: 3, .. }),
        "{moves:?}"
    );
    (logs, live)
}

/// A `SerialMove` inside the whole-zone time starts its list with `whole-zone-time`, not `move`,
/// so a client at N, a serial that an old copy can hold, still gets the whole zone (IX5P-001 of
/// the plan pass). The control: the same move with no reset gives `move`. Break: the `Fresh` of
/// the caller before the deadline gives `move` in both.
#[test]
fn a_move_inside_the_whole_zone_time_keeps_its_reason() {
    let dir = served_once(false);
    reset(&dir, NOW + 10);
    let (logs, live) = moved(&dir);
    assert_eq!(
        emptied(&logs, "example-test"),
        ["whole-zone-time"],
        "{logs}"
    );
    assert!(waits(&live, "example-test"));

    let dir = served_once(false);
    let (logs, live) = moved(&dir);
    assert_eq!(emptied(&logs, "example-test"), ["move"], "{logs}");
    assert!(!waits(&live, "example-test"));
}

/// The reset of `example.test` leaves `lab.test` with its list: an update of it inside the
/// whole-zone time of the other apex adds a difference. The control: `example.test` stays in its
/// whole-zone time. Break: a publish that names every zone `Fresh(WholeZoneTime)` once any apex
/// waits leaves `lab.test` empty.
#[test]
fn a_zone_at_another_apex_keeps_its_list() {
    let dir = served_once(true);
    reset(&dir, NOW + 10);
    let (manager, live, _) = start(&dir, NOW + 60);
    update(&manager, ("lab-test", "lab.test"), "l1", NOW + 120);
    update(&manager, EXAMPLE, "u1", NOW + 130);
    assert_eq!(serials(&live, "lab-test"), Some(vec![(5, 6)]));
    assert!(!waits(&live, "lab-test"));
    assert!(waits(&live, "example-test"));
}

/// A publish of another zone leaves a zone that serves inside its whole-zone time as it is: the
/// same `Arc` keeps its empty list through rule 3, with no new line (R-IX15A-002 of the review).
/// The control: an update of that zone itself starts its list empty again, with the line. Break:
/// naming `Fresh(WholeZoneTime)` for every waiting zone at every publish logs the line of
/// `example-test` at the update of `lab.test`.
#[test]
fn a_publish_of_another_zone_leaves_a_waiting_zone_as_it_is() {
    let dir = served_once(true);
    reset(&dir, NOW + 10);
    let (manager, live, _) = start(&dir, NOW + 60);
    let list = list_at(&live.load().zones, "example-test").unwrap();
    let logs = logged_debug(|| update(&manager, ("lab-test", "lab.test"), "l1", NOW + 120));
    assert_eq!(
        emptied(&logs, "example-test"),
        Vec::<String>::new(),
        "{logs}"
    );
    assert!(waits(&live, "example-test"));
    assert_eq!(list_at(&live.load().zones, "example-test"), Some(list));
    let logs = logged_debug(|| update(&manager, EXAMPLE, "u1", NOW + 130));
    assert_eq!(
        emptied(&logs, "example-test"),
        ["whole-zone-time"],
        "{logs}"
    );
    assert!(waits(&live, "example-test"));
}

/// The EXPIRE that `example.test` serves in the test of a reset with no zone.
const LONG_EXPIRE: i64 = 1_209_600;

/// The files of `example.test` at `serial`, padded, with the update policy and an EXPIRE of
/// [`LONG_EXPIRE`].
fn long_lived(serial: u32) -> Payload {
    let records = padded("example.test", serial).replace("604800", "1209600");
    zone_files("example", &policy("example.test", ""), &records)
}

/// A generation over `dir` at `now` from a manager with no witness, as with the server stopped.
fn offline(dir: &tempfile::TempDir, name: &str, payload: Payload, now: i64) {
    let manager = stopped(dir);
    manager.recover(now).unwrap();
    generation(&manager, name, payload, now);
}

/// The run of a reset with no zone, and its control: `example.test` served with an EXPIRE of
/// 1,209,600, then deleted, then, where `reset`, `reset` with no zone at the apex, which drops
/// its witness row and keeps its quarantine row, then made again at serial 20. Gives the manager
/// and the set of a start after it, at `NOW + 60`, with the directory that holds them.
fn deleted_and_made_again(reset: bool) -> (tempfile::TempDir, Arc<ConfigManager>, Arc<Live>) {
    let (dir, manager, live) = manager_with(DifferenceLists::Kept);
    generation(&manager, "add-example", long_lived(2), 100);
    drop((manager, live));
    drop(start(&dir, NOW));
    let files = ["zone.toml", "records.zone"].map(|name| Payload::DeleteFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
    });
    offline(
        &dir,
        "delete-example",
        Payload::Batch(files.into()),
        NOW + 5,
    );
    if reset {
        let (store, _) = SerialWitness::open(&dir.path().join("state")).unwrap();
        let rows = store.read_all().unwrap();
        drop(store);
        assert_eq!(rows.rows.len(), 1, "the row before the reset");
        stopped(&dir)
            .reset_witness("example.test", "test", NOW + 10)
            .unwrap();
        let (store, _) = SerialWitness::open(&dir.path().join("state")).unwrap();
        let rows = store.read_all().unwrap();
        assert!(rows.rows.is_empty(), "a reset with no zone drops the row");
        assert_eq!(rows.quarantine.len(), 1, "and keeps the quarantine row");
    }
    offline(&dir, "make-example", long_lived(20), NOW + 20);
    let (manager, live, _) = start(&dir, NOW + 60);
    assert_eq!(zone_of(&live, "example-test").soa().serial, 20);
    (dir, manager, live)
}

/// A reset with no zone keeps the quarantine row, so the zone made again at the apex waits for
/// the deadline of the reset plus the largest EXPIRE that the apex served, 1,209,600 seconds, and
/// gets a difference after it. The control, at the same time before the deadline, is the same
/// apex with no quarantine row: the zone deleted and made again with no reset, whose first
/// change adds a difference at once (IX5P-002 of the plan pass). Break: the start holds the
/// deadline of an apex only where its witness row stands, and the reset dropped that row, so the
/// zone gets a difference at once.
#[test]
fn a_zone_made_again_after_a_reset_with_no_zone_waits_for_the_deadline() {
    let until = NOW + 10 + LONG_EXPIRE;
    let (_dir, manager, live) = deleted_and_made_again(true);
    assert!(waits(&live, "example-test"));
    update(&manager, EXAMPLE, "u1", NOW + 120);
    update(&manager, EXAMPLE, "u2", NOW + 10 + EXPIRE);
    update(&manager, EXAMPLE, "u3", until - 1);
    assert_eq!(serials(&live, "example-test"), Some(Vec::new()));
    assert!(waits(&live, "example-test"));
    let before = zone_of(&live, "example-test");
    update(&manager, EXAMPLE, "u4", until);
    assert_eq!(serials(&live, "example-test"), Some(vec![(23, 24)]));
    applies(&live, "example-test", &before);

    let (_dir, manager, live) = deleted_and_made_again(false);
    assert!(!waits(&live, "example-test"));
    update(&manager, EXAMPLE, "u1", NOW + 120);
    assert_eq!(serials(&live, "example-test"), Some(vec![(20, 21)]));
}

/// After a lost witness, the run of `accept` with `max_expire`, then a start at `NOW + 60`, with
/// the directory that holds them.
fn accepted(max_expire: Option<u32>) -> (tempfile::TempDir, Arc<ConfigManager>, Arc<Live>) {
    let (dir, manager, live) = kept();
    drop((manager, live));
    drop(start(&dir, NOW));
    for name in ["serials.sqlite", "serials.sqlite-wal", "serials.sqlite-shm"] {
        let _ = std::fs::remove_file(dir.path().join("state").join(name));
    }
    let accepted = stopped(&dir)
        .accept_witness(max_expire, "test", NOW + 10)
        .unwrap();
    assert!(accepted.left_out.is_empty(), "{:?}", accepted.left_out);
    assert!(accepted.written.is_some());
    let (manager, live, _) = start(&dir, NOW + 60);
    (dir, manager, live)
}

/// After a lost witness, `accept` with 3,628,800 seconds keeps the zone in the whole-zone time
/// until the command time plus 3,628,800 seconds, past the EXPIRE of its SOA, and a change after
/// it adds a difference. The control: `accept` with no value counts the EXPIRE of the SOA,
/// 604,800, and a change at its deadline adds a difference. Break, in `state`: the write of the
/// quarantine row leaves out the stated value, so the first run ends its wait at
/// `NOW + 10 + 604,800`.
#[test]
fn the_statement_of_accept_sets_the_whole_zone_time() {
    let until = NOW + 10 + 3_628_800;
    let (_dir, manager, live) = accepted(Some(3_628_800));
    assert!(waits(&live, "example-test"));
    update(&manager, EXAMPLE, "u1", NOW + 10 + EXPIRE);
    update(&manager, EXAMPLE, "u2", until - 1);
    assert_eq!(serials(&live, "example-test"), Some(Vec::new()));
    let before = zone_of(&live, "example-test");
    update(&manager, EXAMPLE, "u3", until);
    assert_eq!(serials(&live, "example-test"), Some(vec![(4, 5)]));
    applies(&live, "example-test", &before);

    let (_dir, manager, live) = accepted(None);
    assert!(waits(&live, "example-test"));
    update(&manager, EXAMPLE, "u1", NOW + 10 + EXPIRE - 1);
    assert_eq!(serials(&live, "example-test"), Some(Vec::new()));
    update(&manager, EXAMPLE, "u2", NOW + 10 + EXPIRE);
    assert_eq!(serials(&live, "example-test"), Some(vec![(3, 4)]));
}

/// The first start of the witness seeds the row of each zone that it serves and marks its apex
/// uncovered, because the zone served serials before it that no row holds (decision 122,
/// A-14B-001), so a reset after it writes every serial. The control: a zone made after the first
/// start, in the same process, is served with no mark, and its reset writes its first and last
/// serial. Break: seed with a plain serve, and the reset of the seed writes 2 to 3.
#[test]
fn the_seeds_of_a_first_start_are_uncovered() {
    let (dir, manager, live) = kept();
    drop((manager, live));
    let (manager, _live, _) = start(&dir, NOW);
    let (meta, records) = (policy("lab.test", ""), padded("lab.test", 5));
    generation(
        &manager,
        "add-lab",
        zone_files("lab", &meta, &records),
        NOW + 5,
    );
    update(&manager, EXAMPLE, "e1", NOW + 6);
    update(&manager, ("lab-test", "lab.test"), "l1", NOW + 7);
    drop(manager);
    let wire = |name: &str| Name::from_text(name).unwrap().wire().to_vec();
    let read = |dir: &tempfile::TempDir| {
        let (store, _) = SerialWitness::open(&dir.path().join("state")).unwrap();
        store.read_all().unwrap()
    };
    let before = read(&dir);
    assert_eq!(before.rows.len(), 2, "{:?}", before.rows);
    assert_eq!(before.uncovered, [wire("example.test")]);
    for apex in ["example.test", "lab.test"] {
        stopped(&dir).reset_witness(apex, "test", NOW + 10).unwrap();
    }
    let arc = |name: &str| {
        read(&dir)
            .quarantine
            .into_iter()
            .find(|row| row.apex == wire(name))
            .map(|row| row.old)
    };
    assert_eq!(arc("example.test"), Some(state::OldSerials::EVERY));
    assert_eq!(arc("lab.test"), Some(state::OldSerials::new(5, 6)));
}
