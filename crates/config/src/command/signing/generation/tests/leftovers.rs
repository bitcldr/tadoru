//! The prepared version that a stop leaves before the decision of its change: which look deletes it, and
//! what a step of that look that fails leaves for the next one.

use std::panic::{AssertUnwindSafe, catch_unwind};

use super::faults::{held, let_proofs, stop_proofs};
use super::*;
use crate::command::applying::owner::State;
use crate::command::hooks::{CRASH_BEFORE, CrashBefore};
use crate::command::signing::end::tests::{UNREAD, UNSYNCED};

/// A disk on which the server stopped before the decision of `edit`, with the serial that it serves.
fn stopped() -> (Disk, u32) {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    server
        .save("new", super::rounds::new_zone_of(&disk))
        .unwrap();
    // It makes the directory of the zone that is not signed.
    server.update("u0", 3).unwrap();
    CRASH_BEFORE.with(|crash| crash.set(Some(CrashBefore::Rows)));
    let crashed = catch_unwind(AssertUnwindSafe(|| server.edit("edit", 2, 9)));
    CRASH_BEFORE.with(|crash| crash.set(None));
    assert!(crashed.is_err());
    drop(server);
    assert_eq!(disk.files(), (true, true));
    (disk, serial)
}

/// The change `edit` is not written off: its row and its generation are there, and no other
/// generation is taken.
fn stays_open(disk: &Disk, server: &Server, case: &str) {
    let row = server.row("edit");
    assert_ne!(row.state, CommandState::Failed, "{case}");
    assert!(disk.has(row.revision.unwrap()), "{case}");
    assert_eq!(held(server), [State::Dropping], "{case}");
}

/// The change `edit` is gone whole, and a save works.
fn is_gone(disk: &Disk, server: &Server, serial: u32, case: &str) {
    let row = server.row("edit");
    assert_eq!(row.state, CommandState::Failed, "{case}");
    assert!(!disk.has(row.revision.unwrap()), "{case}");
    assert_eq!(disk.files(), (true, false), "{case}");
    assert!(held(server).is_empty(), "{case}");
    assert_eq!(server.serves(), Ok(serial), "{case}");
    server.edit("again", 2, 9).unwrap();
    assert!(server.serves().unwrap() > serial, "{case}");
}

/// With no proof that the store holds no decision of it, the version stays, and so does its change.
/// The next pass or start that has the proof deletes both.
/// Breaks: the proof writes no page. The write-off deletes with no proof.
#[test]
fn a_version_stays_while_nothing_proves_that_it_was_not_decided() {
    for by in ["pass", "restart"] {
        let (disk, serial) = stopped();
        stop_proofs(&disk, None);
        let mut server = disk.start(T0);
        assert_eq!(disk.files(), (true, true), "{by}");
        stays_open(&disk, &server, by);
        let_proofs(&disk);
        match by {
            "pass" => server.manager.settle_signing(at(40)),
            _ => {
                drop(server);
                server = disk.start(T0);
            }
        }
        is_gone(&disk, &server, serial, by);
    }
}

/// A directory that did not sync after the delete can give the file back. So the change stays open,
/// also at a next look that finds no file, until one sync worked. A file that comes back later is one
/// that no decision names, and the next start deletes it.
/// Break: a file that is absent counts as one that is gone for certain.
#[test]
fn a_deleted_version_is_gone_only_after_its_sync() {
    for by in ["pass", "restart"] {
        let (disk, serial) = stopped();
        let octets = std::fs::read(disk.path(Which::Next)).unwrap();
        // The look of the start, and then the write-off of the row.
        UNSYNCED.set(2);
        let mut server = disk.start(T0);
        assert_eq!(UNSYNCED.get(), 0, "{by}");
        assert_eq!(disk.files(), (true, false), "{by}");
        stays_open(&disk, &server, by);
        UNSYNCED.set(1);
        server.manager.settle_signing(at(30));
        assert_eq!(UNSYNCED.get(), 0, "{by}");
        stays_open(&disk, &server, by);
        match by {
            "pass" => server.manager.settle_signing(at(40)),
            _ => {
                drop(server);
                server = disk.start(T0);
                assert_eq!(server.state("edit"), CommandState::Failed);
                drop(server);
                std::fs::write(disk.path(Which::Next), octets).unwrap();
                server = disk.start(T0);
            }
        }
        is_gone(&disk, &server, serial, by);
    }
}

/// A file of a later form can be whole, and this build cannot say whose it is. So the change that can
/// have made it stays open, with a warning, and the file stays. A build that reads it ends the change.
/// Break: such a file counts as none.
#[test]
fn a_version_of_a_later_form_holds_its_change() {
    let (disk, serial) = stopped();
    let path = disk.path(Which::Next);
    let octets = std::fs::read(&path).unwrap();
    let mut later = octets.clone();
    // The low octet of the form.
    later[9] = 2;
    std::fs::write(&path, later).unwrap();
    let mut server = None;
    let warned = crate::testing::logged(|| server = Some(disk.start(T0)));
    let server = server.unwrap();
    let line = "does not read, and the next start looks again";
    let names = |text: &str| text.contains(line) && text.contains(id().as_str());
    assert!(warned.lines().any(names), "{warned}");
    stays_open(&disk, &server, "later form");
    assert_eq!(disk.files(), (true, true));
    drop(server);
    std::fs::write(&path, octets).unwrap();
    let server = disk.start(T0);
    is_gone(&disk, &server, serial, "later form");
}

/// A file of another zone that does not read holds no command back and keeps no other version. One
/// that the change itself can have made does, until it reads.
/// Breaks: the look ends at the first file that does not read. Each file that does not read counts as
/// one of the command. None does.
#[test]
fn a_file_that_does_not_read_holds_only_its_own_change() {
    // No signed zone, and a signed one that the change leaves as it is.
    for other in ["lab-test", "new-test"] {
        let (disk, serial) = stopped();
        UNREAD.set(Some(ZoneId::new(other).unwrap()));
        let (server, warned) = {
            let mut server = None;
            let warned = crate::testing::logged(|| server = Some(disk.start(T0)));
            (server.unwrap(), warned)
        };
        assert!(warned.contains(other), "{other}: {warned}");
        is_gone(&disk, &server, serial, other);
        UNREAD.set(None);
    }
    let (disk, serial) = stopped();
    UNREAD.set(Some(id()));
    let server = disk.start(T0);
    assert_eq!(disk.files(), (true, true));
    stays_open(&disk, &server, "own");
    UNREAD.set(None);
    server.manager.settle_signing(at(40));
    assert_eq!(disk.files(), (true, false));
    assert_eq!(server.state("edit"), CommandState::Failed);
    drop(server);
    let server = disk.start(T0);
    is_gone(&disk, &server, serial, "own");
}
