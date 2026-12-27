//! A change that a start could not end, and that the running server takes to its end.

use std::panic::{AssertUnwindSafe, catch_unwind};

use super::faults::{held, let_proofs, stop_proofs};
use super::*;
use crate::command::applying::owner::State;
use crate::command::signing::start::STOP_FILES;
use crate::command::signing::start::hooks::UNREAD;
use crate::command::signing::start::tests::{NO_ROOM_TABLE, TAKES_NONE};
use crate::watcher::Reconciler;
use zone::Emptied;

/// Leave the change `edit` decided on a disk whose key file does not read, before its pointer or after
/// it, and start on that disk.
fn left_open(is_after: bool) -> (Disk, u32, Server) {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    match is_after {
        false => stop_proofs(&disk, None),
        true => BEFORE_POINTER.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(|_| fail_pointer_sync_for_tests(true)));
        }),
    }
    let refused = server.edit("edit", 2, 9).unwrap_err();
    BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
    assert!(matches!(refused, CommandError::NotSettled { .. }));
    drop(server);
    match is_after {
        false => let_proofs(&disk),
        true => fail_pointer_sync_for_tests(false),
    }
    *disk.keys.fault.lock().unwrap() = Some(("current", disk_fault()));
    let server = disk.start(T0);
    assert_eq!(held(&server), [State::Walking], "{is_after}");
    assert!(server.serves().is_err(), "{is_after}");
    assert_eq!(server.state("edit"), CommandState::Staged, "{is_after}");
    (disk, serial, server)
}

pub(super) fn pass(server: &Server, offset: i64) {
    let watcher = Reconciler::new(Arc::clone(&server.manager));
    watcher.reconcile_on_timer(at(offset)).unwrap();
}

/// Why this process keeps the zone stopped.
fn kept_stop(server: &Server) -> Option<Arc<str>> {
    let manager = &server.manager;
    manager.locked_for_tests(|locked| locked.zone_book().stop_reason(&id()))
}

/// A key file that did not read at the start keeps the change open, and each writer waits. Once it
/// reads, a pass of the watcher takes the change to its end: the new version serves, the ledger says
/// so, and the next writers are taken. No start is needed, and one that comes changes nothing.
/// Breaks: the pass leaves the change of a start. The bar goes before the clients have the version. The
/// stop of the zone stays with the process.
#[test]
fn a_change_that_a_start_left_ends_with_a_pass() {
    for is_after in [false, true] {
        let (disk, serial, server) = left_open(is_after);
        server.update("u1", 7).unwrap_err();
        // The fault of a test goes with its first look.
        *disk.keys.fault.lock().unwrap() = Some(("current", disk_fault()));
        pass(&server, 40);
        assert_eq!(held(&server), [State::Walking], "{is_after}");
        assert!(server.serves().is_err(), "{is_after}");

        *disk.keys.fault.lock().unwrap() = None;
        pass(&server, 50);
        assert!(held(&server).is_empty(), "{is_after}");
        assert!(!disk.is_open(), "{is_after}");
        assert_eq!(server.state("edit"), CommandState::Activated, "{is_after}");
        let served = server.serves().unwrap();
        assert!(served > serial, "{is_after}");
        assert_eq!(served, disk.row(APEX).serial.value(), "{is_after}");
        let revision = server.row("edit").revision.unwrap();
        assert_eq!(server.live.revision(), revision, "{is_after}");
        assert_eq!(disk.files(), (true, false), "{is_after}");
        assert!(server.has_lab(), "{is_after}");

        server.update("u2", 5).unwrap();
        server.edit("later", 3, 10).unwrap();
        let served = server.serves().unwrap();
        drop(server);
        assert_eq!(disk.start(T0).serves(), Ok(served), "{is_after}");
    }
}

/// A change that fails once its inputs read gives the zone the version of before, with no start.
/// Break: only a change that was made is published again.
#[test]
fn a_change_of_a_start_that_fails_gives_the_old_version_back() {
    let (disk, serial, server) = left_open(false);
    std::fs::write(disk.path(Which::Next), b"no version").unwrap();
    *disk.keys.fault.lock().unwrap() = None;
    pass(&server, 50);
    assert!(held(&server).is_empty());
    assert_eq!(server.state("edit"), CommandState::Failed);
    assert_eq!(server.serves(), Ok(serial));
    server.update("u1", 7).unwrap();
}

/// A publication that does not end keeps the bar, though the ledger has its last word already. The
/// next pass gives the clients the set.
/// Break: a change with no decision left counts as one that is served.
#[test]
fn a_publication_after_a_start_is_tried_again() {
    for is_after in [false, true] {
        let (disk, serial, server) = left_open(is_after);
        *disk.keys.fault.lock().unwrap() = None;
        server.hands.panics.store(1, Ordering::SeqCst);
        let crashed = catch_unwind(AssertUnwindSafe(|| pass(&server, 50)));
        assert!(crashed.is_err(), "{is_after}");
        assert_eq!(held(&server), [State::Publishing], "{is_after}");
        assert!(server.serves().is_err(), "{is_after}");
        server.update("u1", 7).unwrap_err();
        pass(&server, 60);
        assert!(held(&server).is_empty(), "{is_after}");
        assert!(server.serves().unwrap() > serial, "{is_after}");
        server.update("u2", 5).unwrap();
    }
}

/// The second judgment fails at its proof of the rows. The zone keeps its stop, the bar stays, and the
/// clients have the set of before, though the ledger has its last word. A later pass publishes.
/// Breaks: the stop is lifted before the judgment passed. The bar goes with the end of the change.
#[test]
fn a_second_judgment_that_fails_keeps_the_stop() {
    let (disk, serial, server) = left_open(false);
    let before = server.live.revision();
    *disk.keys.fault.lock().unwrap() = None;
    disk.outside(
        "CREATE TRIGGER no_judgment BEFORE UPDATE ON witness
         WHEN NOT EXISTS (SELECT 1 FROM signing_decisions)
         BEGIN SELECT RAISE(ABORT, 'the disk takes no write, for a test'); END",
    );
    pass(&server, 50);
    assert_eq!(server.state("edit"), CommandState::Activated);
    assert!(!disk.is_open());
    assert_eq!(held(&server), [State::Publishing]);
    assert_eq!(server.live.revision(), before);
    let reason = kept_stop(&server).unwrap();
    assert!(reason.starts_with(STOP_FILES), "{reason}");
    assert_eq!(server.serves(), Err(String::from(STOP_FILES)));
    server.update("u1", 7).unwrap_err();

    disk.outside("DROP TRIGGER no_judgment");
    pass(&server, 60);
    assert!(held(&server).is_empty());
    assert_eq!(kept_stop(&server), None);
    assert!(server.serves().unwrap() > serial);
    server.update("u2", 5).unwrap();
}

/// A read of the committed file fails right after the end of the change. The bar, the stop and the
/// owner stay, also where the clients have the running revision already, and the next pass publishes.
/// Where the file turns out to be damaged, no later pass can do more: the zone gives no answer, and
/// each other change is taken again.
/// Breaks: the bar goes though nothing was published. A failed read counts as no version.
#[test]
fn a_file_that_does_not_read_after_a_start_keeps_the_bar() {
    for (is_after, is_damaged) in [(false, false), (true, false), (true, true)] {
        let case = format!("{is_after}, {is_damaged}");
        let (disk, serial, server) = left_open(is_after);
        *disk.keys.fault.lock().unwrap() = None;
        UNREAD.set(Some(Which::Committed));
        for offset in [50, 60] {
            pass(&server, offset);
            assert!(!disk.is_open(), "{case}");
            assert_eq!(server.state("edit"), CommandState::Activated, "{case}");
            assert_eq!(held(&server), [State::Publishing], "{case}");
            assert!(kept_stop(&server).is_some(), "{case}");
            assert_eq!(server.serves(), Err(String::from(STOP_FILES)), "{case}");
            server.update("u1", 7).unwrap_err();
        }
        UNREAD.set(None);
        if is_damaged {
            // The row names the version that still waits at the other name.
            assert_eq!(disk.files(), (true, true), "{case}");
            std::fs::write(disk.path(Which::Next), b"no version").unwrap();
        }
        pass(&server, 70);
        assert!(held(&server).is_empty(), "{case}");
        assert_eq!(kept_stop(&server), None, "{case}");
        // The state, its reason and the serial.
        let says = |server: &Server| {
            let zone = server.zone();
            let is_signed = zone.signed().is_some();
            (
                answers(&server.live, APEX),
                zone.served_soa().serial.value(),
                is_signed,
            )
        };
        let said = says(&server);
        match is_damaged {
            false => assert_eq!((said.0.as_str(), said.2), ("serves", true), "{case}"),
            true => assert_eq!(
                (said.0.as_str(), said.2),
                (Zone::WAITS_FOR_SIGNATURE, false),
                "{case}"
            ),
        }
        assert_eq!(said.1 > serial, !is_damaged, "{case}: {said:?}");
        server.update("u2", 5).unwrap();
        drop(server);
        assert_eq!(says(&disk.start(T0)), said, "{case}");
    }
}

/// The second publication gives each zone an empty list, as a start does, so a secondary with an
/// older serial takes the whole zone once. The next change adds the first difference.
/// Break: the lists are made twice.
#[test]
fn a_secondary_takes_the_whole_zone_after_a_change_of_a_start() {
    let (disk, serial, server) = left_open(true);
    *disk.keys.fault.lock().unwrap() = None;
    pass(&server, 50);
    let list = || {
        let zones = server.live.snapshot().zones.clone();
        let zone = zones.iter().find(|zone| *zone.id() == id()).unwrap();
        let list = zones.differences(zone).unwrap();
        (list.len(), list.started())
    };
    assert!(server.serves().unwrap() > serial);
    assert_eq!(list(), (0, Emptied::Start));
    server.edit("later", 3, 10).unwrap();
    assert_eq!(list(), (1, Emptied::Start));
}

/// The disk takes no write for the proof of one signed zone at a start. The other zones of the server
/// answer and take their changes, and the zone gives no answer until a restart on a disk that works.
/// Break: the start ends with the error.
#[test]
fn a_start_with_one_proof_that_fails_serves_the_other_zones() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    server.edit("edit", 2, 9).unwrap();
    drop(server);
    // As a cut leaves it that kept the row and not the last change of a name.
    std::fs::rename(disk.path(Which::Committed), disk.path(Which::Next)).unwrap();
    disk.outside(NO_ROOM_TABLE);
    // The row of `lab.test` moves with its update, so only the one of the zone stays.
    disk.outside(&format!(
        "CREATE TRIGGER no_proof BEFORE UPDATE ON witness WHEN OLD.name LIKE 'example.test%'
         BEGIN {TAKES_NONE}; END"
    ));
    let (row, files) = (disk.row(APEX), disk.files());
    assert!(row.serial.value() > serial);

    let server = disk.start(T0);
    assert!(server.has_lab());
    server.update("u1", 7).unwrap();
    server.manager.zones().signing().settle_open(at(50));
    assert_eq!(server.serves(), Err(String::from(STOP_FILES)));
    assert!(kept_stop(&server).is_some());
    assert_eq!((disk.row(APEX), disk.files()), (row.clone(), files));
    drop(server);

    let_proofs(&disk);
    let server = disk.start(T0);
    assert_eq!(server.serves(), Ok(row.serial.value()));
    assert_eq!(disk.files(), (true, false));
    server.update("u2", 5).unwrap();
    server.edit("later", 3, 10).unwrap();
    assert!(server.serves().unwrap() > row.serial.value());
}
