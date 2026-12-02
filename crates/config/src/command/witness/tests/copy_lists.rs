//! The lists of differences of a secondary that holds no copy, inside the whole-zone time of its
//! apex. The zone with no copy is `Zone::unloaded`, whose SOA is a stand-in at serial 0 that it
//! never served: a revision that adds it gives it no list and says no line, and the wait of the
//! first copy after it reads no serial of the zone with no copy.

use std::cell::Cell;

use super::copies::{copy_meta, copy_of, load, start};
use super::*;
use crate::command::witness::lists::tests::{emptied, logged_debug};

/// The `until` of the quarantine row of `copy.test`: after the start of each test and the revision
/// that adds the secondary, so the start keeps the row.
const UNTIL: i64 = NOW + 1_000;

thread_local! {
    /// The wall clock of the manager of this thread, which the wait of a whole-zone time reads.
    static WALL: Cell<i64> = const { Cell::new(NOW) };
}

fn wall() -> i64 {
    WALL.with(Cell::get)
}

/// The quarantine row of `copy.test` in `dir`, until [`UNTIL`], with the arc of old serials from
/// 100 to 104, written by hand with the server stopped. A reset of the apex with no zone leaves
/// such a row, and a secondary of the apex comes after it. The stand-in serial 0 of a zone with no
/// copy is behind the arc, so a reader of it would hold the apex inside its whole-zone time.
fn quarantined_copy_test(dir: &tempfile::TempDir) {
    let apex = dns_proto::Name::from_text("copy.test")
        .unwrap()
        .wire()
        .to_vec();
    rusqlite::Connection::open(state_root(dir).join("serials.sqlite"))
        .unwrap()
        .execute(
            "INSERT INTO quarantine (apex, name, until, max_expire, command, old_first, old_last)
             VALUES (?1, 'copy.test', ?2, 604800, ?3, 100, 104)",
            rusqlite::params![apex, UNTIL, vec![7_u8; 16]],
        )
        .unwrap();
}

/// The primary `example.test`, with a first start at `NOW + 50` that seeds the witness, then the
/// quarantine row of `copy.test`, then a start at `NOW + 100` that takes secondaries and keeps the
/// lists, and a revision at `NOW + 110`, inside the whole-zone time, that adds the secondary
/// `copy.test` with no copy. With what that revision logged. The start publishes on the real
/// clock, which holds no zone at the apex yet; each publish after it reads [`WALL`].
fn secondary_inside_its_whole_zone_time() -> (tempfile::TempDir, ConfigManager, Arc<Live>, String) {
    let (dir, manager, _live) = serving();
    drop(manager);
    drop(start(&dir, NOW + 50));
    quarantined_copy_test(&dir);
    let (manager, live) = start(&dir, NOW + 100);
    manager.set_wall_clock_for_tests(wall);
    WALL.with(|clock| clock.set(NOW + 110));
    let logs = logged_debug(|| {
        generation(&manager, "secondary", copy_meta(&["192.0.2.53"]), NOW + 110);
    });
    (dir, manager, live, logs)
}

/// The operator's zone `copy-test` of `live`, whether it holds a list of differences, and whether
/// its apex is inside its whole-zone time.
fn list_of_copy(live: &Live) -> (Option<u32>, bool, bool) {
    let snapshot = live.load();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.origin() == zone::Origin::Operator && zone.id().as_str() == "copy-test")
        .unwrap();
    (
        zone.held_soa().map(|soa| soa.serial.value()),
        snapshot.zones.differences(zone).is_some(),
        snapshot.zones.in_whole_zone_time(zone),
    )
}

/// Each line of `logs` that says that `copy.test` sends whole zones after a new history.
fn histories_of_copy(logs: &str) -> Vec<&str> {
    logs.lines()
        .filter(|line| line.contains("an apex sends whole zones after a new history"))
        .filter(|line| line.contains("apex=copy.test"))
        .collect()
}

/// A revision that adds a secondary with no copy at an apex inside its whole-zone time gives the
/// zone no list and says nothing of it: no list that starts empty, and no new history. A zone
/// with no copy serves nothing, so it holds no list to wait with. The control is the first copy
/// of [`the_first_copy_waits_by_its_own_serial_alone`] inside the same time, which says both.
/// Two guards hold it, each where the other fails: the stop in the first rule of
/// `Zones::with_published`, which names no zone that does not serve, and the skip of a zone with
/// no copy in `EmptiedLists::of`. Break: both taken out, and the revision says that the list of
/// the zone starts empty at serial 0.
#[test]
fn a_secondary_with_no_copy_holds_no_list_inside_its_whole_zone_time() {
    let (_dir, _manager, live, logs) = secondary_inside_its_whole_zone_time();
    assert_eq!(list_of_copy(&live), (None, false, false));
    assert_eq!(emptied(&logs, "copy-test"), Vec::<String>::new(), "{logs}");
    assert_eq!(histories_of_copy(&logs), Vec::<&str>::new(), "{logs}");
    assert_eq!(emptied(&logs, "example-test"), Vec::<String>::new());
}

/// The first copy of a secondary, at 200, ahead of the arc from 100 to 104, waits by its own serial
/// and its `until` alone: the zone before it holds no copy, so its stand-in serial 0, which is
/// behind the arc, holds back nothing. Past `until`, the list starts empty with the reason
/// `served-nothing`, and the apex sends differences again. The control: the same copy before
/// `until` starts its list with `whole-zone-time`, and says the new history of its apex once.
/// Break: the zone before read by its SOA in place of `held_soa` in the wait of `with_lists`, which
/// holds the apex inside its whole-zone time past `until`.
#[test]
fn the_first_copy_waits_by_its_own_serial_alone() {
    for past in [true, false] {
        let (_dir, manager, live, _logs) = secondary_inside_its_whole_zone_time();
        let now = match past {
            true => UNTIL + 100,
            false => UNTIL - 100,
        };
        WALL.with(|clock| clock.set(now));
        let logs = logged_debug(|| {
            load(&manager, copy_of(200, ""), now).unwrap();
        });
        let (serial, listed, waits) = list_of_copy(&live);
        assert_eq!((serial, listed), (Some(200), true), "{past}");
        let (reason, histories) = match past {
            true => ("served-nothing", 0),
            false => ("whole-zone-time", 1),
        };
        assert_eq!(waits, !past, "{past} {logs}");
        assert_eq!(emptied(&logs, "copy-test"), [reason], "{past} {logs}");
        assert_eq!(histories_of_copy(&logs).len(), histories, "{past} {logs}");
    }
}
