//! The times of the records in the view of the zones: one shared map
//! per zone, published with the change that made it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use super::super::tests::replace;
use super::*;
use crate::command::journal::updates::tests::{add, command, generation, note};
use settings::live::Live;

fn example() -> zone::ZoneId {
    zone::ZoneId::new("example-test").unwrap()
}

fn other() -> zone::ZoneId {
    zone::ZoneId::new("other-test").unwrap()
}

/// The fixture of two zones, with a row of the other zone, so that both have a point.
fn two_zones() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = super::view_fixture::two_zones();
    crate::command::hand_edit::uncheck_hand_edits();
    generation(
        &manager,
        "other-row",
        replace(
            "zones/other-test/records.zone",
            "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. ( 1 3600 600 604800 300 )\n\
             @ IN NS ns.other.test.\nns IN A 192.0.2.2\nx IN A 192.0.2.3\n",
        ),
        160,
    );
    (dir, manager, live)
}

/// The published view.
fn view(manager: &ConfigManager) -> Arc<super::super::view::ZoneView> {
    manager.view.load_full().unwrap()
}

/// The view gives the times of a zone with the change that made them, and keeps them after a
/// change of a setting, as the page of the records reads them. Break: leave the times out of what
/// a view is built from, so the view of the change holds the map before it.
#[test]
fn the_view_gives_the_times_with_their_change() {
    let (_dir, manager, _live) = two_zones();
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200))
        .unwrap();
    let rows = view(&manager)
        .times_of(&example())
        .expect("times")
        .rows
        .len();
    assert_eq!(rows, 2, "the record and the SOA");
    generation(&manager, "note", note(), 300);
    assert_eq!(
        view(&manager)
            .times_of(&example())
            .expect("times after a setting")
            .rows
            .len(),
        rows
    );
}

/// A change makes a new map for its zone alone: the map of the other zone is the same one. Break:
/// copy every map at each write.
#[test]
fn a_change_makes_a_new_map_for_its_zone_alone() {
    let (_dir, manager, _live) = two_zones();
    let before = Arc::clone(&view(&manager).times_of(&other()).unwrap().rows);
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200))
        .unwrap();
    let after = Arc::clone(&view(&manager).times_of(&other()).unwrap().rows);
    assert!(Arc::ptr_eq(&before, &after));
}

/// A write that fails drops the map of the zone from the next view. Break: keep the map that the
/// zone had.
#[test]
fn a_write_that_fails_drops_the_map_from_the_view() {
    let (_dir, manager, _live) = two_zones();
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200))
        .unwrap();
    assert!(view(&manager).times_of(&example()).is_some(), "control");
    FAIL_WRITES.with(|fail| fail.set(true));
    manager
        .zones()
        .submit_update(command("u2", add("b", 8)), UnixSeconds::new(210))
        .unwrap();
    FAIL_WRITES.with(|fail| fail.set(false));
    assert!(view(&manager).times_of(&example()).is_none());
    assert!(
        view(&manager).times_of(&other()).is_some(),
        "the other zone keeps its times"
    );
}

/// A map whose point is of another version of the zone gives no times, so a page never takes a
/// time from other records. Break: give the map whatever its version.
#[test]
fn a_map_of_another_version_gives_no_times() {
    let (_dir, manager, _live) = two_zones();
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200))
        .unwrap();
    {
        let applying = manager.hold_applying().unwrap();
        applying.locked().zone_book().times_for_tests(|times| {
            let Some(Known::Rows(rows)) = times.zones.get(&example()).cloned() else {
                panic!("known");
            };
            let mut point = rows.point.unwrap();
            point.version = [0; 16];
            times.zones.insert(
                example(),
                Known::Rows(Arc::new(KnownTimes {
                    point: Some(point),
                    rows: Arc::clone(&rows.rows),
                })),
            );
            // Counted as a writer counts a change of the maps, so the next view is built again.
            times.maps_changed += 1;
        });
        let view = applying.locked().built_view().unwrap();
        assert!(view.times_of(&example()).is_none());
    }
}

/// The cost of a change of a zone of 99 990 records, near the most that one zone holds: the copy
/// of its map, and an update with the store and without it. Not a gate; its numbers go into the
/// report of the task.
#[test]
#[ignore = "a measurement, run by hand"]
fn measure_the_copy_of_a_large_map() {
    let mut text = String::from(super::super::tests::ZONE_RECORDS);
    for at in 0..99_990u32 {
        text.push_str(&format!(
            "h{at} IN A 10.{}.{}.{}\n",
            at >> 16,
            (at >> 8) & 255,
            at & 255
        ));
    }
    let mut took = Vec::new();
    for with_times in [true, false] {
        let (_dir, manager, _live) = two_zones();
        if !with_times {
            manager.locked_for_tests(|locked| {
                locked
                    .zone_book()
                    .times_for_tests(|times| times.mode = Mode::Unopened);
            });
        }
        crate::command::hand_edit::uncheck_hand_edits();
        generation(
            &manager,
            "big",
            replace("zones/example-test/records.zone", &text),
            300,
        );
        if with_times {
            let rows = manager
                .locked_for_tests(|locked| locked.times_known(&example()).flatten().unwrap());
            let started = std::time::Instant::now();
            let copy = (*rows.rows).clone();
            took.push(format!("rows {} copy {:?}", copy.len(), started.elapsed()));
        }
        let started = std::time::Instant::now();
        manager
            .zones()
            .submit_update(command("u1", add("a", 9)), UnixSeconds::new(400))
            .unwrap();
        took.push(format!(
            "update with times {with_times}: {:?}",
            started.elapsed()
        ));
    }
    println!("MEASURE {}", took.join("; "));
}
