//! The last turn of a save: what the walk reads of the change that this process just made.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use super::faults::{held, let_proofs, stop_proofs};
use super::thaws::with_another_first_frame;
use super::turns::outside;
use super::*;
use crate::command::applying::owner::State;
use crate::command::signing::run::hooks as parts;

type Counts = Rc<RefCell<BTreeMap<&'static str, usize>>>;

/// How often each part began since the last call: the whole set of a decision ("set"), the records of
/// one target ("source") and the body of a version ("body").
pub(super) struct Reads(Counts);

impl Reads {
    pub(super) fn count() -> Self {
        Self::count_with(|_| {})
    }

    /// As [`Self::count`], with a call of `f` as each part begins. The part "proof" comes before each
    /// proof of the targets, light or whole.
    fn count_with(mut f: impl FnMut(&'static str) + 'static) -> Self {
        let own = Counts::default();
        let counts = Rc::clone(&own);
        parts::at_each_read(move |part| {
            *counts.borrow_mut().entry(part).or_default() += 1;
            f(part);
        });
        Self(own)
    }

    pub(super) fn take(&self) -> [usize; 3] {
        let counts = std::mem::take(&mut *self.0.borrow_mut());
        ["set", "source", "body"].map(|part| counts.get(part).copied().unwrap_or(0))
    }
}

impl Drop for Reads {
    fn drop(&mut self) {
        parts::at_each_read(|_| {});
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
    parts::at_each_read(move |part| own.set(own.get() + usize::from(part == "judgment")));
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
        parts::at_each_read(move |part| own.set(own.get() + usize::from(part == "judgment")));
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

/// The witness takes no write before the pointer moves, so the save ends its hold of the lock with its
/// change open. Then one octet in the body of the prepared version changes in the same file. The next
/// hold reads the version whole and finds it, so the zone serves the last good one. With no such
/// change that hold reads it whole too, and the version serves.
/// Break: a later hold takes the word of the save.
#[test]
fn a_later_hold_reads_the_version_whole() {
    for is_changed in [false, true] {
        for by in ["writer", "pass"] {
            let case = format!("{is_changed}, {by}");
            let (disk, serial) = Disk::signed();
            let server = disk.start(T0);
            let committed = std::fs::read(disk.path(Which::Committed)).unwrap();
            let reads = Reads::count();
            let (_hooked, runs) = outside(|_, _| {});
            stop_proofs(&disk, None);
            let refused = server.edit("edit", 2, 9).unwrap_err();
            assert!(matches!(refused, CommandError::NotSettled { .. }), "{case}");
            assert_eq!((runs.get(), reads.take()), (1, [0, 0, 0]), "{case}");
            assert_eq!(held(&server), [State::Walking], "{case}");

            let next = disk.path(Which::Next);
            if is_changed {
                let before = std::fs::metadata(&next).unwrap();
                let mut octets = std::fs::read(&next).unwrap();
                let at = octets.len() - 40;
                octets[at] = !octets[at];
                let file = std::fs::OpenOptions::new().write(true).open(&next);
                std::os::unix::fs::FileExt::write_all_at(&file.unwrap(), &octets, 0).unwrap();
                let after = std::fs::metadata(&next).unwrap();
                assert_eq!(after.len(), before.len());
                let inode = std::os::unix::fs::MetadataExt::ino;
                assert_eq!(inode(&after), inode(&before));
            }
            let_proofs(&disk);
            match by {
                "writer" => server.update("u1", 7).unwrap(),
                _ => server.manager.settle_signing(at(40)),
            }
            let [sets, sources, bodies] = reads.take();
            assert!(sets > 0 && sources > 0 && bodies > 0, "{case}");
            assert!(held(&server).is_empty(), "{case}");
            assert!(!disk.is_open(), "{case}");
            match is_changed {
                true => {
                    assert_eq!(server.serves(), Ok(serial), "{case}");
                    assert_eq!(disk.row(APEX).serial.value(), serial, "{case}");
                    assert_eq!(server.state("edit"), CommandState::Failed, "{case}");
                    let now = std::fs::read(disk.path(Which::Committed)).unwrap();
                    assert_eq!(now, committed, "{case}");
                }
                false => {
                    assert!(server.serves().unwrap() > serial, "{case}");
                    assert_eq!(server.state("edit"), CommandState::Activated, "{case}");
                }
            }
        }
    }
}

/// A server whose unsigned zone has two updates, is off and lost its row, and the save that turns it on
/// beside a change of the signed one. The save writes the row, so its target has a journal that the save
/// replayed.
fn with_a_lost_row(server: &Server, disk: &Disk) -> Payload {
    server.update("u1", 7).unwrap();
    server.update("u2", 8).unwrap();
    let toml = "zones/lab-test/zone.toml";
    let off = replace(toml, &format!("enabled = false\n{LAB}"));
    server.save("off", off).unwrap();
    disk.outside("DELETE FROM witness WHERE zone_id = 'lab-test'");
    let lab = apex_key(&dns_proto::Name::from_text("lab.test").unwrap());
    let mut held_rows = server.manager.witness_lock();
    crate::command::witness::hooks::forget_row(held_rows.as_mut().unwrap(), &lab);
    Payload::Batch(vec![
        replace(RECORDS, &records_at(APEX, 3, 10)),
        replace(toml, LAB),
    ])
}

/// Count the reads, and give the first frame of the journal of `lab-test` another time right before the
/// proof with the number `at`, from one.
fn changed_before(disk: &Disk, at: Option<usize>) -> Reads {
    let path = state_root(&disk.dir).join("zones/lab-test");
    let path = path.join(zone_store::journal::FILE);
    let octets = with_another_first_frame(&std::fs::read(&path).unwrap());
    let mut proofs = 0;
    Reads::count_with(move |part| {
        proofs += usize::from(part == "proof");
        if part == "proof" && Some(proofs) == at {
            std::fs::write(&path, &octets).unwrap();
        }
    })
}

/// The save reads nothing again of a target whose journal it replayed. Where the first frame of that
/// journal is another one before the first proof, with the same end, the change waits, and the next hold
/// reads all of it.
/// Break: the end of the journal is enough.
#[test]
fn a_journal_with_another_history_is_read_whole() {
    for is_changed in [false, true] {
        let (disk, serial) = Disk::signed();
        let server = disk.start(T0);
        let both = with_a_lost_row(&server, &disk);
        let reads = changed_before(&disk, is_changed.then_some(1));
        let (_hooked, _) = outside(|_, _| {});
        let saved = server.save("both", both);
        assert_eq!(reads.take(), [0, 0, 0], "{is_changed}");
        if is_changed {
            let refused = saved.unwrap_err();
            assert!(
                matches!(refused, CommandError::NotSettled { .. }),
                "{refused:?}"
            );
            assert_eq!(server.serves(), Ok(serial));
            server.manager.settle_signing(at(40));
            let [sets, sources, _] = reads.take();
            assert!(sets > 0 && sources > 0, "{sets}, {sources}");
        } else {
            saved.unwrap();
        }
        assert!(held(&server).is_empty(), "{is_changed}");
        assert!(!disk.is_open(), "{is_changed}");
        assert_eq!(server.state("both"), CommandState::Activated);
        assert!(server.serves().unwrap() > serial, "{is_changed}");
        assert_eq!(answers(&server.live, "lab.test"), "serves", "{is_changed}");
        assert_eq!(disk.row("lab.test").serial.value(), 3, "{is_changed}");
    }
}

/// The first frame of that journal changes after the walk, right before the look of the publication. The
/// row has moved, so the save lands with the records that it judged, and one line of the log names the
/// zone. With no change there is no such line.
/// Break: the look says nothing.
#[test]
fn a_history_that_changed_after_the_walk_is_in_the_log() {
    let mut last = None;
    for is_changed in [false, true] {
        let (disk, serial) = Disk::signed();
        let server = disk.start(T0);
        let both = with_a_lost_row(&server, &disk);
        let at = last.filter(|_| is_changed);
        let reads = changed_before(&disk, at);
        let (_hooked, _) = outside(|_, _| {});
        let text = crate::testing::informed(|| drop(server.save("both", both).unwrap()));
        last = reads.0.borrow().get("proof").copied();
        assert_eq!(reads.take(), [0, 0, 0], "{is_changed}");
        let own = |line: &&str| line.contains("its journal changed after the save judged it");
        let lines: Vec<&str> = text.lines().filter(own).collect();
        assert_eq!(lines.len(), usize::from(is_changed), "{text}");
        let whole = |line: &&str| line.contains("ERROR") && line.contains("lab-test");
        assert!(lines.iter().all(whole), "{lines:?}");
        assert!(held(&server).is_empty(), "{is_changed}");
        assert!(server.serves().unwrap() > serial, "{is_changed}");
        assert_eq!(answers(&server.live, "lab.test"), "serves", "{is_changed}");
    }
}
