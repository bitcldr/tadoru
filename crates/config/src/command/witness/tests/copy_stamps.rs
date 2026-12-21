//! The stamp of a copy, which names its primary, its transfer and its last check, across a load, a
//! check and a start: the book and the set share one stamp, and a start reads it from the header of
//! the copy and from `secondary.checked`, where that file gives the deadline too.

use std::net::SocketAddr;
use std::time::SystemTime;

use super::copies::*;
use super::*;
use crate::command::copies::{CheckDone, CopyLoaded};
use zone_store::secondary_copies::{Checked, checked_path};

/// The stamp of the zone that `live` serves at `copy-test`.
fn served_stamp(live: &Live) -> zone::copy::CopyStamp {
    let snapshot = live.snapshot();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &copy_id())
        .unwrap();
    zone.copy_stamp().unwrap().clone()
}

/// The stamp that the book holds, where it is the stamp that `live` serves, as `(from,
/// transferred, checked)`.
fn shared(manager: &ConfigManager, live: &Live) -> (SocketAddr, SystemTime, SystemTime) {
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    let stamp = served_stamp(live);
    assert_eq!(held.stamp(), &stamp, "the book and the set hold one stamp");
    assert_eq!(held.from(), stamp.from());
    (stamp.from(), stamp.transferred(), stamp.checked())
}

/// A check of serial `serial` that worked at `now`, with the deadline of a week.
fn check_at(serial: u32, now: i64) -> Checked {
    Checked::new(
        Serial::new(serial),
        at(now),
        at(now + i64::from(WEEK)),
        primary(),
    )
}

/// After a load, after a check and after a start, the book and the set hold one stamp. The load
/// stamps its primary and its transfer, a check moves the last check alone, and a start takes the
/// last check of `secondary.checked`. Break: a new stamp in the book, or a start that takes the
/// transfer as the last check.
#[test]
fn the_book_and_the_set_share_one_stamp() {
    let (dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let loaded = (primary(), at(NOW + 200), at(NOW + 200));
    assert_eq!(shared(&manager, &live), loaded);
    let checked = manager.zones().checked(
        &copy_id(),
        &check_at(5, NOW + 300),
        UnixSeconds::new(NOW + 300),
    );
    assert_eq!(checked.unwrap(), CheckDone::Checked);
    assert_eq!(
        shared(&manager, &live),
        (primary(), at(NOW + 200), at(NOW + 300))
    );
    drop(manager);
    let (manager, live) = start(&dir, NOW + 400);
    assert_eq!(
        shared(&manager, &live),
        (primary(), at(NOW + 200), at(NOW + 300))
    );
}

/// A start whose `secondary.checked` counts for nothing, because it names a check before the
/// transfer or another serial, takes the transfer as the last check, as it takes the deadline of
/// the header. A check whose clock stepped back before the transfer leaves the last check at the
/// transfer in memory too. Break: no clamp, or the last check of a `secondary.checked` of another
/// serial.
#[test]
fn a_start_with_a_check_that_counts_for_nothing_takes_the_transfer() {
    let (dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let transferred = (primary(), at(NOW + 200), at(NOW + 200));
    let checked = manager.zones().checked(
        &copy_id(),
        &check_at(5, NOW + 100),
        UnixSeconds::new(NOW + 100),
    );
    assert_eq!(checked.unwrap(), CheckDone::Checked);
    assert_eq!(
        shared(&manager, &live),
        transferred,
        "a check before the transfer"
    );
    drop(manager);
    let (manager, live) = start(&dir, NOW + 400);
    assert_eq!(
        shared(&manager, &live),
        transferred,
        "a check before the transfer"
    );
    let checked = manager.zones().checked(
        &copy_id(),
        &check_at(5, NOW + 450),
        UnixSeconds::new(NOW + 450),
    );
    assert_eq!(checked.unwrap(), CheckDone::Checked);
    let path = checked_path(&manager.roots.state.path, &copy_id());
    drop(manager);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("serial = 5\n"), "{text}");
    std::fs::write(&path, text.replace("serial = 5\n", "serial = 4\n")).unwrap();
    let (manager, live) = start(&dir, NOW + 500);
    assert_eq!(shared(&manager, &live), transferred, "another serial");
}

/// After a whole transfer at the same serial, which keeps the copy of T0 and puts its own end T1 in
/// the header on the disk, a check whose clock stepped back between T0 and T1 leaves the last check
/// at T1, which a restart reads too. Break: the clamp to the transfer of the stamp, T0.
#[test]
fn a_check_after_a_transfer_at_the_same_serial_clamps_to_that_transfer() {
    let (dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let loaded = load(&manager, copy_of(5, ""), NOW + 240).unwrap();
    assert!(matches!(loaded, CopyLoaded::Current { .. }), "{loaded:?}");
    let checked = manager.zones().checked(
        &copy_id(),
        &check_at(5, NOW + 220),
        UnixSeconds::new(NOW + 220),
    );
    assert_eq!(checked.unwrap(), CheckDone::Checked);
    let in_memory = shared(&manager, &live);
    assert_eq!(in_memory, (primary(), at(NOW + 200), at(NOW + 240)));
    drop(manager);
    let (manager, live) = start(&dir, NOW + 400);
    assert_eq!(shared(&manager, &live).2, in_memory.2, "a restart");
}

/// A stop that is no expiry, here one of the start that holds every zone, keeps the stamp of the
/// copy in the set, shared with the book. A check that finds the copy current keeps the stop and
/// moves the last check of the stopped zone. Break: the stop drops the stamp, or the check leaves
/// the cell.
#[test]
fn a_stop_keeps_the_stamp_and_a_check_moves_it() {
    let (dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    drop(manager);
    let (manager, live) = start_with(&dir, NOW + 400, |manager| {
        manager
            .locked_for_tests(|locked| locked.stop_every_zone_at_start("a test stops every zone"));
    });
    let stopped = Some((5, Some(String::from("a test stops every zone"))));
    assert_eq!(standing(&manager, &live).0, stopped);
    assert_eq!(
        shared(&manager, &live),
        (primary(), at(NOW + 200), at(NOW + 200))
    );
    let checked = manager.zones().checked(
        &copy_id(),
        &check_at(5, NOW + 500),
        UnixSeconds::new(NOW + 500),
    );
    assert_eq!(checked.unwrap(), CheckDone::Checked);
    assert_eq!(standing(&manager, &live).0, stopped);
    assert_eq!(
        shared(&manager, &live),
        (primary(), at(NOW + 200), at(NOW + 500))
    );
}
