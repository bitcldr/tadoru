//! The whole-zone time at run time. After `reset`, `accept` or `raise`, each publish of the apex
//! before the `until` of its quarantine row starts its list empty with the reason
//! `whole-zone-time`, so `Zones::in_whole_zone_time` holds, which the pipeline reads. The clock of
//! the publishes is the wall clock of the manager, which each test sets on its own thread.

use std::cell::Cell;
use tadoru_core::UnixSeconds;

use dns_proto::Serial;

use super::*;
use crate::command::MoveOutcome;
use crate::command::journal::updates::tests::generation;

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
    manager
        .witness()
        .open_witness(UnixSeconds::new(now))
        .unwrap();
    manager.recover(UnixSeconds::new(now)).unwrap();
    manager.adopt(UnixSeconds::new(now)).unwrap();
    crate::watcher::Reconciler::new(Arc::clone(&manager))
        .reconcile_at_start(UnixSeconds::new(now))
        .unwrap();
    let running = manager.generations.current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    let logs = logged_debug(|| {
        manager
            .zones()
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

/// Take every mark of the table `uncovered` in `dir` out by hand, with the server stopped. The
/// first start seeds the zones of these tests, which marks them, so a reset would count every
/// serial. A test of the arc of a reset takes them out, as for a zone that was
/// first served after the witness, whose history the witness knows whole.
fn known(dir: &tempfile::TempDir) {
    rusqlite::Connection::open(dir.path().join("state").join("state.sqlite"))
        .unwrap()
        .execute("DELETE FROM uncovered", [])
        .unwrap();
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
    known(&dir);
    dir
}

/// `reset example.test` at `now`, with the server stopped.
fn reset(dir: &tempfile::TempDir, now: i64) {
    stopped(dir)
        .witness()
        .reset_witness("example.test", "test", UnixSeconds::new(now))
        .unwrap();
}

/// One update at `now` of zone `zone` at `apex` that adds the host `name`.
fn update(manager: &ConfigManager, (zone, apex): (&str, &str), name: &str, now: i64) {
    wall_at(now);
    let update = update_of(apex, &[(name, 60, true)]);
    manager
        .zones()
        .submit_update(sent(name, zone, update), UnixSeconds::new(now))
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
        Some(vec![(serial.value(), serial.plus(1).value())])
    );
    assert!(!waits(&live, "example-test"));
    applies(&live, "example-test", &before);
}

/// The row of `example.test` in `dir` at `first` and `serial`, written by hand with the server
/// stopped, as a restore can leave it.
fn example_row_at(dir: &tempfile::TempDir, first: u32, serial: u32) {
    let store = state::testing::witness(&dir.path().join("state")).unwrap();
    let apex = Name::from_text("example.test").unwrap().wire().to_vec();
    let rows = store.read_all().unwrap();
    let mut held = rows
        .rows
        .iter()
        .find(|row| row.apex == apex)
        .unwrap()
        .clone();
    (held.first, held.serial) = (Serial::new(first), Serial::new(serial));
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
    let logs = logged_debug(|| {
        moves = manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 150))
    });
    assert!(
        matches!(moves[0].1, MoveOutcome::Moved { from, .. } if from == 3),
        "{moves:?}"
    );
    (logs, live)
}

/// A `SerialMove` inside the whole-zone time starts its list with `whole-zone-time`, not `move`, so
/// a client at N, a serial that an old copy can hold, still gets the whole zone. The control: the
/// same move with no reset gives `move`. Break: the `Fresh` of the caller before the deadline gives
/// `move` in both.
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
/// same `Arc` keeps its empty list through rule 3, with no new line. The control: an update of that
/// zone itself starts its list empty again, with the line. Break: naming `Fresh(WholeZoneTime)` for
/// every waiting zone at every publish logs the line of `example-test` at the update of `lab.test`.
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
    manager.recover(UnixSeconds::new(now)).unwrap();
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
    known(&dir);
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
        let store = state::testing::witness(&dir.path().join("state")).unwrap();
        let rows = store.read_all().unwrap();
        drop(store);
        assert_eq!(rows.rows.len(), 1, "the row before the reset");
        stopped(&dir)
            .witness()
            .reset_witness("example.test", "test", UnixSeconds::new(NOW + 10))
            .unwrap();
        let store = state::testing::witness(&dir.path().join("state")).unwrap();
        let rows = store.read_all().unwrap();
        assert!(rows.rows.is_empty(), "a reset with no zone drops the row");
        assert_eq!(rows.quarantine.len(), 1, "and keeps the quarantine row");
    }
    offline(&dir, "make-example", long_lived(20), NOW + 20);
    let (manager, live, _) = start(&dir, NOW + 60);
    assert_eq!(zone_of(&live, "example-test").soa().serial, 20);
    (dir, manager, live)
}

/// A reset with no zone keeps the quarantine row, so the zone made again at the apex waits for the
/// deadline of the reset plus the largest EXPIRE that the apex served, 1,209,600 seconds, and gets
/// a difference after it. The control, at the same time before the deadline, is the same apex with
/// no quarantine row: the zone deleted and made again with no reset, whose first change adds a
/// difference at once. Break: the start holds the deadline of an apex only where its witness row
/// stands, and the reset dropped that row, so the zone gets a difference at once.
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

/// After a lost witness, the run of `accept` with `max_expire`, then the arc of the serial that it
/// wrote, by hand, as `raise --old-serials` states one, then a start at `NOW + 60`, with the
/// directory that holds them. The arc of `accept` alone holds every serial.
fn accepted(max_expire: Option<u32>) -> (tempfile::TempDir, Arc<ConfigManager>, Arc<Live>) {
    let (dir, manager, live) = kept();
    drop((manager, live));
    drop(start(&dir, NOW));
    state::testing::witness_dropped(&dir.path().join("state")).unwrap();
    // Only a start makes the witness again after a loss, with the mark of a lost history.
    ConfigManager::open(&roots_of(&dir))
        .unwrap()
        .witness()
        .open_witness(UnixSeconds::new(NOW + 5))
        .unwrap();
    let accepted = stopped(&dir)
        .witness()
        .accept_witness(max_expire, "test", UnixSeconds::new(NOW + 10))
        .unwrap();
    assert!(accepted.left_out.is_empty(), "{:?}", accepted.left_out);
    assert!(accepted.written.is_some());
    example_old_at(&dir, state::OldSerials::one(Serial::new(2)));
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
/// uncovered, because the zone served serials before it that no row holds, so a reset after it
/// writes every serial. The control: a zone made after the first start, in the same process, is
/// served with no mark, and its reset writes its first and last serial. Break: seed with a plain
/// serve, and the reset of the seed writes 2 to 3.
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
        let store = state::testing::witness(&dir.path().join("state")).unwrap();
        store.read_all().unwrap()
    };
    let before = read(&dir);
    assert_eq!(before.rows.len(), 2, "{:?}", before.rows);
    assert_eq!(before.uncovered, [wire("example.test")]);
    for apex in ["example.test", "lab.test"] {
        stopped(&dir)
            .witness()
            .reset_witness(apex, "test", UnixSeconds::new(NOW + 10))
            .unwrap();
    }
    let arc = |name: &str| {
        read(&dir)
            .quarantine
            .into_iter()
            .find(|row| row.apex == wire(name))
            .map(|row| row.old)
    };
    assert_eq!(arc("example.test"), Some(state::OldSerials::EVERY));
    assert_eq!(
        arc("lab.test"),
        Some(state::OldSerials::new(Serial::new(5), Serial::new(6)))
    );
}

/// Write the arc of old serials of the quarantine row of `example.test` in `dir` by hand, with the
/// server stopped, as `raise --old-serials` writes it.
fn example_old_at(dir: &tempfile::TempDir, old: state::OldSerials) {
    let apex = Name::from_text("example.test").unwrap().wire().to_vec();
    let changed = rusqlite::Connection::open(dir.path().join("state").join("state.sqlite"))
        .unwrap()
        .execute(
            "UPDATE quarantine SET old_first = ?1, old_last = ?2 WHERE apex = ?3",
            rusqlite::params![old.first().value(), old.last().value(), apex],
        )
        .unwrap();
    assert_eq!(changed, 1);
}

/// Delete each quarantine row in `dir` by hand: the control of a run with no row.
fn no_quarantine(dir: &tempfile::TempDir) {
    rusqlite::Connection::open(dir.path().join("state").join("state.sqlite"))
        .unwrap()
        .execute("DELETE FROM quarantine", [])
        .unwrap();
}

/// The quarantine rows in `dir`.
fn quarantined(dir: &tempfile::TempDir) -> usize {
    let store = state::testing::witness(&dir.path().join("state")).unwrap();
    store.read_all().unwrap().quarantine.len()
}

/// The delete of `example.test` at `now`, with the server stopped, as the command `name`.
fn delete_example(dir: &tempfile::TempDir, name: &str, now: i64) {
    let files = ["zone.toml", "records.zone"].map(|name| Payload::DeleteFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
    });
    offline(dir, name, Payload::Batch(files.into()), now);
}

/// `count` updates of `example.test` from `now` on, one second apart, and the list after each.
fn updates(manager: &ConfigManager, live: &Live, count: u8, now: i64) -> Vec<Vec<(u32, u32)>> {
    (0..count)
        .map(|at| {
            update(manager, EXAMPLE, &format!("n{at}"), now + i64::from(at));
            serials(live, "example-test").unwrap()
        })
        .collect()
}

/// An apex served from 100 to 104 is deleted and reset with no zone, which keeps the arc from 100
/// to 104, and a zone made again at 101 sends whole zones past `until` too. The changes from 101 to
/// 105 leave the list empty, so no difference starts at a serial of the arc; the change from 105 to
/// 106 adds the first one. The change from 104 to 105 is the check of the zone before: its zone
/// after is ahead of the arc. The control, the same run with the quarantine row deleted by hand,
/// adds a difference at the first change. Breaks: drop the check of the serials, and the list holds
/// a difference from 101; check the zone after alone, and it holds one from 104.
#[test]
fn a_zone_made_again_inside_its_old_serials_waits_until_it_serves_past_them() {
    for kept in [true, false] {
        let (dir, manager, live) = manager_with(DifferenceLists::Kept);
        generation(&manager, "add-example", long_lived(100), 100);
        drop((manager, live));
        drop(start(&dir, NOW));
        known(&dir);
        example_row_at(&dir, 100, 104);
        delete_example(&dir, "delete-example", NOW + 5);
        reset(&dir, NOW + 10);
        if !kept {
            no_quarantine(&dir);
        }
        offline(&dir, "make-example", long_lived(101), NOW + 20);
        let (manager, live, _) = start(&dir, NOW + 60);
        let lists = updates(&manager, &live, 5, NOW + 10 + LONG_EXPIRE);
        assert_eq!(zone_of(&live, "example-test").soa().serial, 106);
        match kept {
            true => {
                assert_eq!(lists[..4], [vec![], vec![], vec![], vec![]], "{lists:?}");
                assert_eq!(lists[4], [(105, 106)]);
            }
            false => assert_eq!(lists[0], [(101, 102)]),
        }
    }
}

/// After a lost witness, `accept` at 100 holds every serial, because a secondary can hold a serial
/// of the old history, such as 103, that no statement names. The zone serves 101 before `until`,
/// then 102 to 105 after it, and its list stays empty: no difference starts at
/// 103. The control writes the arc from 100 to 103 by hand, as `raise --old-serials 100..103`
/// states it: the zone passes the arc at 104, and the change from 104 to 105 adds the difference.
/// Break, in `state`: `accept` writes the one serial that it writes as its arc, and the run adds a
/// difference from 103.
#[test]
fn after_accept_no_difference_starts_at_a_serial_that_no_statement_names() {
    for stated in [false, true] {
        let (dir, manager, live) = manager_with(DifferenceLists::Kept);
        generation(&manager, "add-example", long_lived(100), 100);
        drop((manager, live));
        drop(start(&dir, NOW));
        state::testing::witness_dropped(&dir.path().join("state")).unwrap();
        // Only a start makes the witness again after a loss, with the mark of a lost history.
        ConfigManager::open(&roots_of(&dir))
            .unwrap()
            .witness()
            .open_witness(UnixSeconds::new(NOW + 5))
            .unwrap();
        stopped(&dir)
            .witness()
            .accept_witness(None, "test", UnixSeconds::new(NOW + 10))
            .unwrap();
        if stated {
            example_old_at(
                &dir,
                state::OldSerials::new(Serial::new(100), Serial::new(103)),
            );
        }
        let (manager, live, _) = start(&dir, NOW + 60);
        update(&manager, EXAMPLE, "u1", NOW + 120);
        let lists = updates(&manager, &live, 4, NOW + 10 + LONG_EXPIRE);
        assert_eq!(zone_of(&live, "example-test").soa().serial, 105);
        let last = match stated {
            false => vec![],
            true => vec![(104, 105)],
        };
        assert_eq!(lists, [vec![], vec![], vec![], last], "{stated}");
    }
}

/// A quarantine row stays through a start after its deadline while a witness row stands at its
/// apex, so a second reset takes its arc with the next history. The history: 10, deleted and reset;
/// made again at 2^31 + 20, which a secondary at 10 sees behind its own serial, so it keeps its old
/// copy; past the deadline, deleted and reset again; made again at 10. The change from 10 to 11
/// stays `Fresh`: the shortest arc that holds 10 and 2^31 + 20 runs from 2^31 + 20 to 10. The
/// control deletes the first quarantine row before the second reset: 10 is ahead of the arc of
/// 2^31 + 20 alone, and the change adds a difference. Break, in `state`: the prune by the deadline
/// alone deletes the first row at the start after its deadline.
#[test]
fn a_row_past_its_deadline_holds_its_old_serials_for_a_later_reset() {
    let high = (1_u32 << 31) + 20;
    for kept in [true, false] {
        let (dir, manager, live) = manager_with(DifferenceLists::Kept);
        generation(&manager, "add-example", long_lived(10), 100);
        drop((manager, live));
        drop(start(&dir, NOW));
        known(&dir);
        delete_example(&dir, "delete-example", NOW + 5);
        reset(&dir, NOW + 10);
        offline(&dir, "make-example", long_lived(high), NOW + 20);
        drop(start(&dir, NOW + 60));
        let past = NOW + 10 + LONG_EXPIRE;
        drop(start(&dir, past + 10));
        assert_eq!(quarantined(&dir), 1, "the row stays past its deadline");
        if !kept {
            no_quarantine(&dir);
        }
        delete_example(&dir, "delete-again", past + 20);
        reset(&dir, past + 30);
        offline(&dir, "make-again", long_lived(10), past + 40);
        let (manager, live, _) = start(&dir, past + 60);
        update(&manager, EXAMPLE, "u1", past + 30 + LONG_EXPIRE);
        let expected = match kept {
            true => Vec::new(),
            false => vec![(10, 11)],
        };
        assert_eq!(serials(&live, "example-test"), Some(expected), "{kept}");
    }
}

/// A passed quarantine row of every serial whose apex has no witness row goes at the start, and the
/// start holds the rows that the prune left, so a zone made at the apex in the same process adds a
/// difference at its first update. The control: before the deadline, the same run keeps the row,
/// and the zone sends whole zones. Break: hold the rows that the start read before its prune, and
/// the list after the deadline stays empty.
#[test]
fn a_row_that_the_start_prunes_holds_no_whole_zone_time() {
    for passed in [true, false] {
        let (dir, manager, live) = manager_with(DifferenceLists::Kept);
        generation(&manager, "add-example", long_lived(2), 100);
        drop((manager, live));
        drop(start(&dir, NOW));
        delete_example(&dir, "delete-example", NOW + 5);
        reset(&dir, NOW + 10);
        assert_eq!(quarantined(&dir), 1);
        let at = match passed {
            true => NOW + 10 + LONG_EXPIRE,
            false => NOW + 20,
        };
        let (manager, live, _) = start(&dir, at);
        assert_eq!(quarantined(&dir), usize::from(!passed));
        wall_at(at + 1);
        generation(&manager, "make-example", long_lived(20), at + 1);
        update(&manager, EXAMPLE, "u1", at + 2);
        let expected = match passed {
            true => vec![(20, 21)],
            false => Vec::new(),
        };
        assert_eq!(serials(&live, "example-test"), Some(expected), "{passed}");
    }
}

/// A counter per labelled name, for the tests that read what a publish counted.
#[derive(Default)]
struct Counts(
    std::sync::Mutex<std::collections::HashMap<String, Arc<std::sync::atomic::AtomicU64>>>,
);

impl Counts {
    /// The count of `dns_zone_differences_emptied_total` with the reason `reason`.
    fn emptied(&self, reason: &str) -> u64 {
        let key = format!(
            "{}{{reason={reason}}}",
            crate::telemetry::DIFFERENCES_EMPTIED
        );
        self.0
            .lock()
            .unwrap()
            .get(&key)
            .map_or(0, |count| count.load(Ordering::Relaxed))
    }

    /// Every count of `dns_zone_differences_emptied_total`.
    fn total(&self) -> u64 {
        let name = crate::telemetry::DIFFERENCES_EMPTIED;
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|(key, _)| key.starts_with(name))
            .map(|(_, count)| count.load(Ordering::Relaxed))
            .sum()
    }
}

impl metrics::Recorder for Counts {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        let labels: Vec<String> = key
            .labels()
            .map(|label| format!("{}={}", label.key(), label.value()))
            .collect();
        let name = format!("{}{{{}}}", key.name(), labels.join(","));
        let mut counts = self.0.lock().unwrap();
        metrics::Counter::from_arc(Arc::clone(counts.entry(name).or_default())
            as Arc<dyn metrics::CounterFn + Send + Sync>)
    }

    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }

    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

/// Each list that starts empty counts once in `dns_zone_differences_emptied_total`, by its reason:
/// a start of two zones counts `start` twice, a start after a reset counts `whole-zone-time` for
/// the apex of the reset and `start` for the other, and a `SerialMove` counts `move`. Break: count
/// one reason for every list.
#[test]
fn each_list_that_starts_empty_counts_once_by_its_reason() {
    let counts = Counts::default();
    let dir = served_once(true);
    metrics::with_local_recorder(&counts, || drop(start(&dir, NOW + 60)));
    assert_eq!((counts.emptied("start"), counts.total()), (2, 2));

    let counts = Counts::default();
    let dir = served_once(true);
    reset(&dir, NOW + 10);
    metrics::with_local_recorder(&counts, || drop(start(&dir, NOW + 60)));
    assert_eq!(counts.emptied("whole-zone-time"), 1);
    assert_eq!((counts.emptied("start"), counts.total()), (1, 2));

    let counts = Counts::default();
    let dir = served_once(false);
    // The start publishes the zone stopped, behind its row, so its list starts at the move alone.
    metrics::with_local_recorder(&counts, || drop(moved(&dir)));
    assert_eq!((counts.emptied("move"), counts.total()), (1, 1));
}

/// A list that starts empty at a publish that fails after its lists were decided counts nothing,
/// and the same change once it lands counts once. An update that deletes 20 of the 24 hosts empties
/// the list with `bound`. Break: count where the lists are decided, not where their line goes out.
#[test]
fn a_publish_that_fails_counts_no_empty_list() {
    let (_dir, manager, live) = kept();
    let prime = update_of("example.test", &[("p", 50, true)]);
    manager
        .zones()
        .submit_update(sent("u0", "example-test", prime), UnixSeconds::new(200))
        .unwrap();
    let owners: Vec<String> = (0..20).map(|host| format!("h{host:02}")).collect();
    let records: Vec<(&str, u8, bool)> = owners
        .iter()
        .zip(100..)
        .map(|(owner, last)| (owner.as_str(), last, false))
        .collect();
    let counts = Counts::default();
    let crash = crate::command::witness::writer::WriterCrash::Row;
    crate::command::witness::hooks::WRITER_CRASH.with(|step| step.set(Some(crash)));
    metrics::with_local_recorder(&counts, || {
        let update = update_of("example.test", &records);
        assert!(
            manager
                .zones()
                .submit_update(sent("u1", "example-test", update), UnixSeconds::new(210))
                .is_err()
        );
    });
    assert_eq!(counts.total(), 0);
    metrics::with_local_recorder(&counts, || {
        let update = update_of("example.test", &records);
        manager
            .zones()
            .submit_update(sent("u2", "example-test", update), UnixSeconds::new(220))
            .unwrap();
    });
    assert_eq!((counts.emptied("bound"), counts.total()), (1, 1));
    assert_eq!(serials(&live, "example-test"), Some(Vec::new()));
}

/// The lines of `logs` that say that an apex sends whole zones after a new history.
fn histories(logs: &str) -> Vec<&str> {
    logs.lines()
        .filter(|line| line.contains("an apex sends whole zones after a new history"))
        .collect()
}

/// The command id of the quarantine row of `example.test` in `dir`, in hexadecimal.
fn quarantine_command(dir: &tempfile::TempDir) -> String {
    let store = state::testing::witness(&dir.path().join("state")).unwrap();
    let rows = store.read_all().unwrap().quarantine;
    let row = rows.first().unwrap();
    row.command
        .iter()
        .map(|octet| format!("{octet:02x}"))
        .collect()
}

/// After a reset, the start says once that the apex sends whole zones after a new history, with
/// its `until`, its arc of old serials and the command of the reset. An update inside the time
/// says it no more, and the zone at another apex never says it. The arc from 2 to 3 is passed by a
/// serial, so the line names no way out. The control: `lab.test` has no row and says nothing.
/// Break: drop the set of the apexes said, and the update says it again.
#[test]
fn a_new_history_says_once_that_its_apex_sends_whole_zones() {
    let dir = served_once(true);
    reset(&dir, NOW + 10);
    let command = quarantine_command(&dir);
    let (manager, _live, logs) = start(&dir, NOW + 60);
    let said = histories(&logs);
    assert_eq!(said.len(), 1, "{logs}");
    let until = super::super::utc_text(NOW + 10 + EXPIRE);
    for field in [
        "apex=example.test.".to_owned(),
        format!("until={until}"),
        "old_first=2 old_last=3".to_owned(),
        format!("command={command}"),
    ] {
        assert!(said[0].contains(&field), "{field}: {logs}");
    }
    assert!(!said[0].contains("way_out"), "{logs}");
    let logs = logged_debug(|| update(&manager, EXAMPLE, "u1", NOW + 120));
    assert_eq!(
        emptied(&logs, "example-test"),
        ["whole-zone-time"],
        "{logs}"
    );
    assert_eq!(histories(&logs), Vec::<&str>::new(), "{logs}");
    let logs = logged_debug(|| update(&manager, ("lab-test", "lab.test"), "l1", NOW + 130));
    assert_eq!(histories(&logs), Vec::<&str>::new(), "{logs}");
}

/// Where no serial passes the arc of old serials, as after a reset that counts every serial, the
/// line names `tadoru zone witness raise` with `--old-serials`, since no wait ends it alone. The
/// control is the passable arc of the test above. Break: drop the way out.
#[test]
fn a_new_history_that_no_serial_passes_names_its_way_out() {
    let dir = served_once(false);
    reset(&dir, NOW + 10);
    example_old_at(&dir, state::OldSerials::EVERY);
    let (_manager, _live, logs) = start(&dir, NOW + 60);
    let said = histories(&logs);
    assert_eq!(said.len(), 1, "{logs}");
    assert!(said[0].contains("old_first=1 old_last=0"), "{logs}");
    assert!(
        said[0].contains("way_out=tadoru zone witness raise example.test. <serial> --old-serials"),
        "{logs}"
    );
}

/// The line of a new history goes out at the first publish that lands inside the whole-zone time,
/// and a publish that fails after its lists were decided says nothing and marks nothing. The zone
/// served past its arc and its `until` at the start, so the start says nothing; then the wall
/// clock goes back before `until`, as a clock can, and the next update enters the whole-zone time.
/// The first try stops at the row of the witness; the next update lands and says it, once.
/// Break: say it and mark it where the lists are decided, and the failed try says it.
#[test]
fn the_line_of_a_new_history_goes_out_once_its_publish_lands() {
    let dir = served_once(false);
    reset(&dir, NOW + 10);
    let until = NOW + 10 + EXPIRE;
    let (manager, live, _) = start(&dir, NOW + 60);
    update(&manager, EXAMPLE, "u1", NOW + 120);
    assert_eq!(zone_of(&live, "example-test").soa().serial, 4);
    drop((manager, live));
    let (manager, live, logs) = start(&dir, until + 60);
    assert_eq!(histories(&logs), Vec::<&str>::new(), "{logs}");
    assert!(!waits(&live, "example-test"));
    let crash = crate::command::witness::writer::WriterCrash::Row;
    crate::command::witness::hooks::WRITER_CRASH.with(|step| step.set(Some(crash)));
    let logs = logged_debug(|| {
        wall_at(until - 100);
        let update = update_of("example.test", &[("f1", 61, true)]);
        assert!(
            manager
                .zones()
                .submit_update(
                    sent("f1", "example-test", update),
                    UnixSeconds::new(until - 100)
                )
                .is_err()
        );
    });
    assert_eq!(histories(&logs), Vec::<&str>::new(), "{logs}");
    let logs = logged_debug(|| update(&manager, EXAMPLE, "f2", until - 90));
    assert_eq!(histories(&logs).len(), 1, "{logs}");
    assert!(waits(&live, "example-test"));
    let logs = logged_debug(|| update(&manager, EXAMPLE, "f3", until - 80));
    assert_eq!(histories(&logs), Vec::<&str>::new(), "{logs}");
}

/// `zone.toml` of `example.test` with the update policy, turned on or off, as a generation.
fn example_meta(enabled: bool) -> Payload {
    let off = match enabled {
        true => "",
        false => "enabled = false\n",
    };
    Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/example-test/zone.toml"),
        content: format!("{off}{}", policy("example.test", "")),
    }
}

/// A zone turned off inside its whole-zone time sends nothing, so the publish of it says nothing of
/// a new history and marks nothing; the generation that turns it on, which serves it inside the
/// time, says it once. Break: take the rows of the line from the zones that the publish names,
/// before the rule that gives a zone turned off no list, and the start says it.
#[test]
fn a_zone_that_serves_nothing_says_nothing_of_its_new_history() {
    let dir = served_once(false);
    reset(&dir, NOW + 10);
    offline(&dir, "turn-off", example_meta(false), NOW + 20);
    let (manager, live, logs) = start(&dir, NOW + 60);
    assert_eq!(histories(&logs), Vec::<&str>::new(), "{logs}");
    let logs = logged_debug(|| generation(&manager, "turn-on", example_meta(true), NOW + 70));
    assert_eq!(histories(&logs).len(), 1, "{logs}");
    assert!(waits(&live, "example-test"));
    let logs = logged_debug(|| update(&manager, EXAMPLE, "u1", NOW + 80));
    assert_eq!(histories(&logs), Vec::<&str>::new(), "{logs}");
}

/// A publish whose lists are refused still starts the list of each zone that waits empty for its
/// whole-zone time, so the pipeline sends it whole, a client at its serial included, and every
/// other zone keeps what the set after holds for it. The control: the same update with no refusal.
/// Break: publish the set with no list at all, and the zone leaves its whole-zone time.
#[test]
fn a_refused_publish_keeps_each_waiting_zone_in_its_whole_zone_time() {
    for refused in [true, false] {
        let dir = served_once(true);
        reset(&dir, NOW + 10);
        let (manager, live, _) = start(&dir, NOW + 60);
        update(&manager, ("lab-test", "lab.test"), "l1", NOW + 70);
        assert_eq!(serials(&live, "lab-test"), Some(vec![(5, 6)]));
        crate::command::witness::hooks::REFUSE_NEXT_PUBLISH.with(|refuse| refuse.set(refused));
        update(&manager, EXAMPLE, "u1", NOW + 80);
        assert!(waits(&live, "example-test"), "{refused}");
        assert_eq!(serials(&live, "example-test"), Some(Vec::new()));
        // The other zone serves as it did, and the set keeps its list for it either way.
        assert_eq!(serials(&live, "lab-test"), Some(vec![(5, 6)]));
    }
}
