//! The last turn of a save: what the walk reads of the change that this process just made.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use super::turns::outside;
use super::*;
use crate::command::signing::run::hooks as parts;

type Counts = Rc<RefCell<BTreeMap<&'static str, usize>>>;

/// How often each part began since the last call: the whole set of a decision ("set"), the records of
/// one target ("source") and the body of a version ("body").
pub(super) struct Reads(Counts);

impl Reads {
    pub(super) fn count() -> Self {
        let own = Counts::default();
        let counts = Rc::clone(&own);
        parts::at_each_part(move |part| *counts.borrow_mut().entry(part).or_default() += 1);
        Self(own)
    }

    pub(super) fn take(&self) -> [usize; 3] {
        let counts = std::mem::take(&mut *self.0.borrow_mut());
        ["set", "source", "body"].map(|part| counts.get(part).copied().unwrap_or(0))
    }
}

impl Drop for Reads {
    fn drop(&mut self) {
        parts::at_each_part(|_| {});
    }
}

/// A save whose version was made with no lock reads no body and no record again under the lock, also
/// where an unsigned zone changes with it. A start that finds the same change reads all of it.
/// Breaks: the walk reads what the save proved. A start takes the word of the save.
#[test]
fn the_last_turn_of_a_save_reads_nothing_again() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    let reads = Reads::count();
    let (_hooked, runs) = outside(|_, _| {});
    server.edit("edit", 2, 9).unwrap();
    assert_eq!((runs.get(), reads.take()), (1, [0, 0, 0]));
    assert!(server.serves().unwrap() > serial);
    let policy = replace(META, &format!("{}\n# a note\n", signed_for(20)));
    server.save("days", policy).unwrap();
    assert_eq!((runs.get(), reads.take()), (1, [0, 0, 0]));
    let both = Payload::Batch(vec![
        replace(RECORDS, &records_at(APEX, 3, 10)),
        replace("zones/lab-test/zone.toml", &format!("{LAB}# a note\n")),
    ]);
    server.save("both", both).unwrap();
    assert_eq!((runs.get(), reads.take()), (2, [0, 0, 0]));

    BEFORE_POINTER.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|_| fail_pointer_sync_for_tests(true)));
    });
    let refused = server.edit("left", 4, 11).unwrap_err();
    BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
    fail_pointer_sync_for_tests(false);
    assert!(matches!(refused, CommandError::NotSettled { .. }));
    drop(server);
    reads.take();
    let server = disk.start(T0);
    let [sets, sources, bodies] = reads.take();
    assert!(sets > 0 && sources > 0 && bodies > 0);
    assert_eq!(server.zone().soa().serial.value(), 4);
}

/// The file of a new version changes after this process put it there and before the pointer moves. A
/// copy of it with the same octets is read whole and then serves. With other octets the zone fails
/// alone, as after each whole reading: it waits, and the next renewal signs it again from its files.
/// Break: the file counts by its name alone.
#[test]
fn a_file_that_changed_after_its_place_is_read_whole() {
    for is_copy in [true, false] {
        let (disk, serial) = Disk::signed();
        let server = disk.start(T0);
        let reads = Reads::count();
        let (_hooked, _) = outside(|_, _| {});
        let next = disk.path(Which::Next);
        BEFORE_POINTER.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |_| {
                let octets = match is_copy {
                    true => std::fs::read(&next).unwrap(),
                    false => b"no version".to_vec(),
                };
                std::fs::remove_file(&next).unwrap();
                std::fs::write(&next, octets).unwrap();
            }));
        });
        let saved = server.edit("edit", 2, 9);
        BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
        let [sets, sources, bodies] = reads.take();
        saved.unwrap();
        assert_eq!(server.state("edit"), CommandState::Activated, "{is_copy}");
        match is_copy {
            true => {
                assert_eq!(server.serves(), Ok(disk.row(APEX).serial.value()));
                assert_eq!(disk.files(), (true, false));
            }
            false => {
                assert_eq!(server.serves(), Err(String::from("waits-for-signature")));
                server.renew(T0 + 60);
            }
        }
        assert!(server.serves().unwrap() > serial, "{is_copy}");
        assert_eq!((sets, sources, bodies > 0), (0, 0, true), "{is_copy}");
    }
}

/// After its run a save judges its set once, before its row, and lands with that judgment. A set whose
/// reading stops a zone for its journal is judged again, because the save says it. Once the zone is
/// held stopped, one judgment is enough again.
/// Breaks: the save judges each set again. A stop that nobody says.
#[test]
fn the_last_turn_of_a_save_judges_once() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    let judged = Rc::new(Cell::new(0));
    let own = Rc::clone(&judged);
    let _reads = Reads::count();
    parts::at_each_part(move |part| own.set(own.get() + usize::from(part == "judgment")));
    let own = Rc::clone(&judged);
    let (_hooked, runs) = outside(move |_, _| own.set(0));
    server.edit("edit", 2, 9).unwrap();
    assert_eq!((runs.get(), judged.get()), (1, 1));
    assert!(server.serves().unwrap() > serial);

    server.update("u1", 7).unwrap();
    let journal = state_root(&disk.dir).join("zones/lab-test");
    let journal = journal.join(zone_store::journal::FILE);
    let mut octets = std::fs::read(&journal).unwrap();
    let last = octets.last_mut().unwrap();
    *last = !*last;
    std::fs::write(&journal, octets).unwrap();
    server.edit("edit2", 3, 10).unwrap();
    assert_eq!((runs.get(), judged.get()), (2, 2));
    assert_ne!(answers(&server.live, "lab.test"), "serves");
    server.edit("edit3", 4, 11).unwrap();
    assert_eq!((runs.get(), judged.get()), (3, 1));
    assert_eq!(server.zone().soa().serial.value(), 4);
}

/// A server with an update of `lab-test` and an edit of the signed zone, and the revision before both.
/// A rollback to it changes both zones, and lists the journal of `lab-test` as unmarked.
fn past_a_revision() -> (Disk, Server, Payload) {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let to = server.manager.generations.current().unwrap().unwrap();
    server.update("u1", 7).unwrap();
    server.edit("edit", 2, 9).unwrap();
    (disk, server, Payload::Rollback { to })
}

fn lists_lab(server: &Server) {
    let running = server.manager.generations.current().unwrap().unwrap();
    let record = server
        .manager
        .recorded_generation(running)
        .unwrap()
        .unwrap();
    assert_eq!(record.unmarked, ["lab-test"]);
}

/// A rollback of a signed zone past the room of the configuration activates and says so, once. The
/// look before its row says nothing, so the save judges again.
/// Break: a look whose set is over the room counts as the judgment of the save.
#[test]
fn a_rollback_past_the_room_still_warns() {
    let warnings = || crate::command::zone_files::room::ROOM_WARNINGS.with(Cell::get);
    for is_past in [false, true] {
        let (_disk, server, back) = past_a_revision();
        if is_past {
            server.manager.set_room_for_tests(u64::MAX, 1);
        }
        let judged = Rc::new(Cell::new(0));
        let _reads = Reads::count();
        let own = Rc::clone(&judged);
        parts::at_each_part(move |part| own.set(own.get() + usize::from(part == "judgment")));
        let own = Rc::clone(&judged);
        let (_hooked, runs) = outside(move |_, _| own.set(0));
        let before = warnings();
        server.save("back", back).unwrap();
        lists_lab(&server);
        let says = usize::from(is_past);
        assert_eq!((runs.get(), judged.get()), (1, 1 + says), "{is_past}");
        assert_eq!(warnings() - before, says, "{is_past}");
    }
}

/// A rollback moves the row of an unsigned zone too, whose journal the new generation lists as
/// unmarked. No frame of the decision says what that journal means, so the walk reads the whole set and
/// each source.
/// Break: a journal with no mark counts as one that the save proved.
#[test]
fn a_journal_with_no_mark_is_read_whole() {
    let (_disk, server, back) = past_a_revision();
    let reads = Reads::count();
    let (_hooked, runs) = outside(|_, _| {});
    server.save("back", back).unwrap();
    lists_lab(&server);
    let [sets, sources, _] = reads.take();
    assert!(sets > 0 && sources > 0, "{sets}, {sources}");
    assert_eq!(runs.get(), 1);
    // The same save with no such journal in its decision reads nothing.
    server.edit("edit2", 9, 11).unwrap();
    assert_eq!(reads.take(), [0, 0, 0]);
}
