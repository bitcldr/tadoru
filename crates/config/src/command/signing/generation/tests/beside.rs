//! What goes on beside a run that holds no lock, and what a turn leaves before it asks for one.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::{Duration, Instant};

use super::turns::{Hooked, outside};
use super::*;
use crate::command::hooks::TURN_BEFORE;
use crate::command::signing::admission::{Asker, NoPass, Until};
use crate::command::signing::renew::hooks::BEFORE_SETTLE;
use crate::command::signing::run::{TurnBudget, hooks as parts};
use crate::command::signing::turn::hooks;
use crate::watcher::Reconciler;
use zone::sign::RunRoom;
use zone_store::secondary_copies::PlaceError;
use zone_store::signed_zones::SettleError;

/// The hook of the parts of a run, which goes with it.
struct Parted;

impl Drop for Parted {
    fn drop(&mut self) {
        parts::at_each_part(|_| {});
    }
}

/// How often each run or look of this thread begins the part `name`.
fn count_part(name: &'static str) -> (Parted, Rc<Cell<usize>>) {
    let count = Rc::new(Cell::new(0));
    let own = Rc::clone(&count);
    parts::at_each_part(move |part| {
        if part == name {
            own.set(own.get() + 1);
        }
    });
    (Parted, count)
}

/// During the run of a renewal and of a save, another signer waits for the place, and an update of
/// another zone is answered all the same.
/// Breaks: the run under the lock. The wait for the place under the lock.
#[test]
fn an_update_is_answered_while_two_signers_run() {
    for renews in [true, false] {
        let (disk, serial) = Disk::signed();
        let server = Arc::new(disk.start(T0));
        let wall = T0 + 12 * DAY;
        server.hands.wall.store(wall, Ordering::SeqCst);
        let second: Rc<RefCell<Option<std::thread::JoinHandle<_>>>> = Rc::default();
        let (own, slot) = (Arc::clone(&server), Rc::clone(&second));
        let (_hooked, _) = outside(move |manager, run| {
            if run > 1 {
                return;
            }
            let other = Arc::clone(&own);
            *slot.borrow_mut() = Some(std::thread::spawn(move || {
                // Both switches are of one thread.
                let _open = settings::open_signing_for_tests();
                hooks::set_budget(Some(TurnBudget::RENEWAL));
                other.edit("second", 7, 7).map(|_| ())
            }));
            let end = Instant::now() + Duration::from_secs(10);
            while manager.admission.waits_for_place() == 0 {
                assert!(Instant::now() < end, "the second signer does not wait");
                std::thread::sleep(Duration::from_millis(5));
            }
            own.update("u1", 7).unwrap();
        });
        match renews {
            true => {
                let renewed = server.renew(wall);
                let is_moved = matches!(renewed, crate::command::Renewed::Moved { .. });
                assert!(is_moved, "{renewed:?}");
            }
            false => {
                server.edit("first", 2, 9).unwrap();
            }
        }
        let second = second.borrow_mut().take().unwrap();
        second.join().unwrap().unwrap();
        // Two saves can land in either order. A renewal takes the records of the save.
        let source = server.zone().soa().serial.value();
        assert!(
            source == 7 || (!renews && source == 2),
            "{renews}: {source}"
        );
        assert!(server.serves().unwrap() > serial, "{renews}");
        assert_eq!(server.row("u1").state, CommandState::Activated, "{renews}");
    }
}

/// A save whose sources are too large for a turn asks once for the size of each one, over all its
/// turns: the source of the zone that is served, to know what changes, and the new source. Where
/// another save lands in between, the served one is another, and only that one is asked again.
/// Breaks: each turn asks. A look is found by its zone alone.
#[test]
fn a_save_looks_at_its_source_once() {
    for moves in [false, true] {
        let (disk, _) = Disk::signed();
        let server = disk.start(T0);
        let (_hooked, runs) = outside(move |manager, run| {
            if run == 1 && moves {
                // The gate of the serials puts the next save above this one.
                let text = records_at(APEX, 8, 8);
                let other = command("other", replace(RECORDS, &text));
                manager.submit(other, at(25)).unwrap();
            }
        });
        hooks::set_budget(Some(TurnBudget::of_records(0)));
        let (_parted, sizes) = count_part("size");
        server.edit("edit", 9, 9).unwrap();
        let expected = match moves {
            false => (1, 2),
            true => (2, 3),
        };
        assert_eq!((runs.get(), sizes.get()), expected, "{moves}");
    }
}

/// A rename that an earlier renewal left is done by the first turn of a save, so it is there though
/// the turn then ends with a question.
/// Break: the repairs wait for the turn that writes.
#[test]
fn a_turn_repairs_before_it_asks() {
    let (disk, _) = Disk::signed();
    let wall = T0 + 12 * DAY;
    let server = disk.start(wall);
    let path = disk.path(Which::Next);
    BEFORE_SETTLE.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            Some(SettleError::Place(PlaceError::Changed(path)))
        }));
    });
    let renewed = server.renew(wall);
    assert_eq!(disk.files(), (true, true), "{renewed:?}");
    let next = disk.path(Which::Next);
    let (_hooked, runs) = outside(move |_, _| assert!(!next.exists()));
    server.edit("edit", 2, 9).unwrap();
    assert_eq!(runs.get(), 1);
    assert_eq!(disk.files(), (true, false));
}

/// A save changes a small and a large signed zone. While the large one is made, the small one has no
/// file under a name that a start reads. A stop of the machine at that time leaves both zones with
/// what they had. A change of the small zone alone then makes only that one again.
/// Breaks: a version made under the lock is put in its place at once. A turn makes each version
/// again.
#[test]
fn a_small_zone_waits_for_the_large_one_beside_it() {
    let large = || {
        let hosts: String = (1..=40)
            .map(|host| format!("h{host} IN A 192.0.2.{host}\n"))
            .collect();
        format!("{}{hosts}", records_at("new.test", 1, 5))
    };
    let meta = "name = \"new.test\"\nkind = \"primary\"\n[signing]\nenabled = true\n";
    let create = super::rounds::create;
    for stops in [false, true] {
        let (disk, serial) = Disk::signed();
        let new = ZoneId::new("new-test").unwrap();
        disk.keys.put(&new, &key("new.test").0);
        let server = disk.start(T0);
        let next = disk.path(Which::Next);
        let (_hooked, runs) = outside(move |manager, run| {
            assert!(!next.exists());
            assert!(!stops, "a stop of the machine, for a test");
            if run == 1 {
                let text = records_at(APEX, 3, 3);
                let other = command("other", replace(RECORDS, &text));
                manager.submit(other, at(25)).unwrap();
            }
        });
        hooks::set_budget(Some(TurnBudget::of_records(60)));
        let both = Payload::Batch(vec![
            replace(RECORDS, &records_at(APEX, 5, 9)),
            create("zones/new-test/zone.toml", meta),
            create("zones/new-test/records.zone", &large()),
        ]);
        let saved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            server.save("both", both).map(|_| ())
        }));
        match stops {
            true => {
                assert!(saved.is_err());
                drop(server);
                hooks::clear();
                let server = disk.start(T0);
                assert_eq!(server.serves(), Ok(serial));
                assert_eq!(disk.files(), (true, false));
            }
            false => {
                saved.unwrap().unwrap();
                assert_eq!(runs.get(), 1);
                assert_eq!(server.zone().soa().serial.value(), 5);
                assert_eq!(answers(&server.live, "new.test"), "serves");
            }
        }
    }
}

/// The stop of the server wakes a caller that waits for its next turn, while another writer still has
/// the applier.
/// Break: the stop wakes nobody.
#[test]
fn a_stop_wakes_a_caller_that_waits_for_its_turn() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let manager = &server.manager;
    let end = Instant::now() + Duration::from_secs(20);
    std::thread::scope(|threads| {
        let held = manager.applier.lock();
        let waits = threads.spawn(|| {
            let runner = manager.runner(TurnBudget::RENEWAL);
            let until = Until {
                deadline: Some(end),
            };
            runner.hold_until(until, &manager.applier).map(drop)
        });
        while manager.applier.waiting() == 0 && !waits.is_finished() {
            std::thread::sleep(Duration::from_millis(1));
        }
        manager.stop_runs();
        assert_eq!(waits.join().unwrap(), Err(NoPass::Stopping));
        assert!(Instant::now() < end, "the stop came with the deadline");
        drop(held);
    });
}

/// The stop of the server ends a save that waits for its version, with no row and no file. A change
/// that needs no run is still taken.
/// Break: the runs of the callers do not ask for the stop.
#[test]
fn a_stop_ends_the_run_of_a_save() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    let (_hooked, runs) = outside(|manager, _| manager.stop_runs());
    let ended = server.edit("edit", 2, 9).unwrap_err();
    assert!(matches!(ended, CommandError::Stopping), "{ended:?}");
    assert_eq!(runs.get(), 1);
    let id = CommandId::new("edit").unwrap();
    assert!(server.manager.control.get(&id).unwrap().is_none());
    assert_eq!(server.serves(), Ok(serial));
    assert_eq!(disk.files(), (true, false));
    server.update("u1", 7).unwrap();
}

/// An edit of a signed zone that was made with the server stopped starts no run before the first
/// publication. The first pass after it does.
/// Break: a run in the pass of the start.
#[test]
fn the_pass_of_a_start_makes_no_run() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    let root = disk.dir.path().join("config");
    let text = records_at(APEX, 5, 9);
    std::fs::write(root.join(RECORDS), &text).unwrap();
    let (_hooked, runs) = outside(|_, _| {});
    let watcher = Reconciler::new(Arc::clone(&server.manager));
    let pass = watcher.reconcile_at_start(at(40)).unwrap();
    assert!(pass.refused.is_empty() && pass.applied.is_empty());
    assert_eq!((runs.get(), server.serves()), (0, Ok(serial)));
    assert_eq!(std::fs::read_to_string(root.join(RECORDS)).unwrap(), text);
    let pass = watcher.reconcile_on_timer(at(50)).unwrap();
    assert_eq!((pass.applied.len(), runs.get()), (1, 1), "{pass:?}");
    assert_eq!(server.zone().soa().serial.value(), 5);
}

/// A pass has an edit of a large signed zone, a deleted list and a changed list, which both sort
/// after the zone. The two lists wait with the zone, no file is put back, and all three land: after
/// the run, and also where each ticket is taken at the first try.
/// Breaks: a command that waits counts as refused. Only the zone waits.
#[test]
fn a_deletion_and_a_list_wait_with_the_zone() {
    let source = |id: &str| format!("[[source]]\nid = \"{id}\"\npath = \"zz/{id}.txt\"\n");
    for is_busy in [false, true] {
        let (disk, _) = Disk::signed();
        let server = disk.start(T0);
        let root = disk.dir.path().join("config");
        std::fs::create_dir_all(root.join("zz")).unwrap();
        std::fs::write(root.join("zz/a.txt"), "a.example\n").unwrap();
        std::fs::write(root.join("zz/b.txt"), "b.example\n").unwrap();
        let both = format!("{}{}", source("a"), source("b"));
        std::fs::write(root.join("blocking.toml"), both).unwrap();
        let watcher = Reconciler::new(Arc::clone(&server.manager));
        let pass = watcher.reconcile(at(35)).unwrap();
        assert!(pass.refused.is_empty(), "{pass:?}");

        std::fs::write(root.join(RECORDS), records_at(APEX, 5, 9)).unwrap();
        std::fs::write(root.join("blocking.toml"), source("b")).unwrap();
        std::fs::remove_file(root.join("zz/a.txt")).unwrap();
        let latin: &[u8] = b"b.example\n# caf\xe9\n";
        std::fs::write(root.join("zz/b.txt"), latin).unwrap();
        let (_hooked, runs) = outside(|_, _| {});
        let admission = &server.manager.admission;
        let tickets: Vec<_> = (0..8)
            .filter(|_| is_busy)
            .map(|_| {
                let room = RunRoom { keeps: 0, works: 0 };
                admission.pass(Asker::Command, None, room, Until::default())
            })
            .collect();
        assert!(tickets.iter().all(Result::is_ok));
        let pass = watcher.reconcile(at(40)).unwrap();
        assert!(
            pass.refused.is_empty() && pass.restored.is_empty(),
            "{is_busy}: {pass:?}"
        );
        if is_busy {
            assert_eq!(runs.get(), 0);
            assert!(!root.join("zz/a.txt").exists());
            assert_eq!(std::fs::read(root.join("zz/b.txt")).unwrap(), latin);
            assert_ne!(server.zone().soa().serial.value(), 5);
            drop(tickets);
            let pass = watcher.reconcile(at(50)).unwrap();
            assert!(pass.refused.is_empty(), "{pass:?}");
        }
        assert_eq!(runs.get(), 1, "{is_busy}");
        assert_eq!(server.zone().soa().serial.value(), 5, "{is_busy}");
        let file = |path: &str| {
            let revision = server.manager.generations.current().unwrap().unwrap();
            let path = std::path::Path::new(path);
            server.manager.file_of(revision, path).unwrap()
        };
        assert_eq!(file("zz/a.txt"), None, "{is_busy}");
        assert_eq!(file("zz/b.txt").as_deref(), Some(latin), "{is_busy}");
        assert!(!root.join("zz/a.txt").exists(), "{is_busy}");
        let left = watcher.reconcile(at(60)).unwrap();
        assert!(left.is_empty(), "{is_busy}: {left:?}");
    }
}

/// A pass has a change of `blocking.toml`, an edit of a small signed zone, a deleted zone and an owed
/// list, in this order. The server begins to stop before the look of the edit, or the clock allows no
/// signature from then on.
/// The edit has no row and is no refusal, so no deleted file comes back and the list stays owed. A
/// later pass, or the next start, takes all of it.
/// Breaks: such an end counts as a refusal. The next command of the pass is taken.
#[test]
fn an_edit_that_ended_before_its_row_waits_with_the_rest() {
    let source = "[[source]]\nid = \"b\"\npath = \"zz/b.txt\"\n";
    for is_stop in [true, false] {
        let (disk, _) = Disk::signed();
        let server = disk.start(T0);
        let root = disk.dir.path().join("config");
        std::fs::create_dir_all(root.join("zz")).unwrap();
        std::fs::write(root.join("zz/b.txt"), "b.example\n").unwrap();
        std::fs::write(root.join("blocking.toml"), source).unwrap();
        let watcher = Reconciler::new(Arc::clone(&server.manager));
        let pass = watcher.reconcile(at(35)).unwrap();
        assert!(pass.refused.is_empty(), "{pass:?}");

        // Each list after such a change is owed.
        std::fs::write(root.join("blocking.toml"), format!("{source}# a note\n")).unwrap();
        std::fs::write(root.join(RECORDS), records_at(APEX, 5, 9)).unwrap();
        std::fs::remove_dir_all(root.join("zones/lab-test")).unwrap();
        let latin: &[u8] = b"b.example\n# caf\xe9\n";
        std::fs::write(root.join("zz/b.txt"), latin).unwrap();
        let hands = Arc::clone(&server.hands);
        let begins = Box::new(move |locked: crate::command::Locked<'_>| match is_stop {
            true => locked.admission.stop(),
            false => hands.wall.store(T0 - 30 * DAY, Ordering::SeqCst),
        });
        TURN_BEFORE.with(|hook| *hook.borrow_mut() = Some((1, begins)));
        let pass = watcher.reconcile(at(40)).unwrap();
        assert!(
            pass.refused.is_empty() && pass.restored.is_empty() && pass.applied.len() == 1,
            "{is_stop}: {pass:?}"
        );
        assert!(server.has_lab(), "{is_stop}");
        assert_ne!(server.zone().soa().serial.value(), 5, "{is_stop}");
        assert!(!root.join("zones/lab-test").exists(), "{is_stop}");
        assert_eq!(std::fs::read(root.join("zz/b.txt")).unwrap(), latin);
        let state = state_root(&disk.dir);
        let digest = <sha2::Sha256 as sha2::Digest>::digest(latin).into();
        let is_owed = match crate::watcher::pending::Record::read(&state) {
            crate::watcher::pending::Record::Kept(_, owed) => {
                owed.owes(std::path::Path::new("zz/b.txt"), &digest)
            }
            other => panic!("{other:?}"),
        };
        assert!(is_owed, "{is_stop}");

        let server = match is_stop {
            true => {
                drop((watcher, server));
                disk.start(T0)
            }
            false => {
                server.hands.wall.store(T0, Ordering::SeqCst);
                server
            }
        };
        let watcher = Reconciler::new(Arc::clone(&server.manager));
        let pass = watcher.reconcile(at(50)).unwrap();
        assert!(pass.refused.is_empty(), "{is_stop}: {pass:?}");
        assert_eq!(server.zone().soa().serial.value(), 5, "{is_stop}");
        assert!(!server.has_lab() && !root.join("zones/lab-test").exists());
        let left = watcher.reconcile(at(60)).unwrap();
        assert!(left.is_empty(), "{is_stop}: {left:?}");
    }
}

/// One command of a pass adds two signed zones and deletes a third zone. The first zone needs a look
/// with no lock, and the second one has no key file. The command is refused with that reason, and the
/// deleted files come back in the same pass. Nothing is made for it.
/// Break: the question of the first zone stays with the turn.
#[test]
fn a_refusal_beside_a_question_is_a_refusal() {
    let (disk, serial) = Disk::signed();
    disk.keys
        .put(&ZoneId::new("new-test").unwrap(), &key("new.test").0);
    let server = disk.start(T0);
    let root = disk.dir.path().join("config");
    for (id, apex) in [("new-test", "new.test"), ("other-test", "other.test")] {
        let zone = root.join("zones").join(id);
        std::fs::create_dir_all(&zone).unwrap();
        let meta = format!("name = \"{apex}\"\nkind = \"primary\"\n[signing]\nenabled = true\n");
        std::fs::write(zone.join("zone.toml"), meta).unwrap();
        std::fs::write(zone.join("records.zone"), records_at(apex, 1, 5)).unwrap();
    }
    let lab = root.join("zones/lab-test");
    std::fs::remove_dir_all(&lab).unwrap();
    hooks::set_budget(Some(TurnBudget::of_records(0)));
    let _hooked = Hooked;
    let (_parted, sizes) = count_part("size");
    let watcher = Reconciler::new(Arc::clone(&server.manager));
    let pass = watcher.reconcile(at(40)).unwrap();
    let [(_, reason)] = &pass.refused[..] else {
        panic!("{pass:?}");
    };
    assert!(
        reason.contains("other-test") && reason.contains("no key file"),
        "{reason}"
    );
    assert!(lab.join("zone.toml").exists() && lab.join("records.zone").exists());
    assert_eq!(pass.restored.len(), 2, "{pass:?}");
    // The look at the records of the two new zones, which comes before each look at a key.
    assert_eq!(sizes.get(), 2);
    assert_eq!(server.serves(), Ok(serial));
}

/// A pass whose edit lost its version after it has a row refuses that edit with the reason of the row,
/// and takes the command after it.
/// Break: such an edit waits as one with no row does.
#[test]
fn an_edit_that_asks_after_its_row_is_refused() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    let root = disk.dir.path().join("config");
    std::fs::create_dir_all(root.join("zz")).unwrap();
    std::fs::write(root.join("zz/b.txt"), "b.example\n").unwrap();
    let source = "[[source]]\nid = \"b\"\npath = \"zz/b.txt\"\n";
    std::fs::write(root.join("blocking.toml"), source).unwrap();
    let watcher = Reconciler::new(Arc::clone(&server.manager));
    let pass = watcher.reconcile(at(35)).unwrap();
    assert!(pass.refused.is_empty(), "{pass:?}");

    std::fs::write(root.join(RECORDS), records_at(APEX, 5, 9)).unwrap();
    std::fs::write(root.join("zz/b.txt"), "c.example\n").unwrap();
    let _hooked = Hooked;
    hooks::after_each_look(|_, turn| turn.forgets(usize::MAX));
    let pass = watcher.reconcile(at(40)).unwrap();
    assert_eq!(pass.applied.len(), 1, "{pass:?}");
    let [(_, reason)] = &pass.refused[..] else {
        panic!("{pass:?}");
    };
    assert!(reason.contains("were judged twice"), "{reason}");
    assert_eq!(server.serves(), Ok(serial));
}

/// The server begins to stop after a save has its row, and the clock moved by then, so its version is
/// made again. The row says that the save failed, so a pass says it too. The first pass after a start
/// that can sign takes the edit.
/// Break: the stop counts as one before the row.
#[test]
fn a_stop_after_the_row_is_a_refusal() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    let root = disk.dir.path().join("config");
    std::fs::write(root.join(RECORDS), records_at(APEX, 5, 9)).unwrap();
    let _hooked = Hooked;
    let hands = Arc::clone(&server.hands);
    hooks::after_each_look(move |manager, _| {
        hands.wall.store(T0 + 20 * DAY, Ordering::SeqCst);
        manager.admission.stop();
    });
    let watcher = Reconciler::new(Arc::clone(&server.manager));
    let pass = watcher.reconcile(at(40)).unwrap();
    assert_eq!(pass.refused.len(), 1, "{pass:?}");
    let failed = server.manager.last_failure().unwrap().unwrap();
    assert_eq!(failed.state, CommandState::Failed);
    assert_eq!(failed.id, pass.refused[0].0);
    assert_eq!(server.serves(), Ok(serial));
    hooks::clear();
    drop((watcher, server));

    let server = disk.start(T0 + 20 * DAY);
    let watcher = Reconciler::new(Arc::clone(&server.manager));
    watcher.reconcile_at_start(at(50)).unwrap();
    watcher.reconcile_on_timer(at(60)).unwrap();
    assert_eq!(server.zone().soa().serial.value(), 5);
}

/// Each ticket is taken. A save whose source is too large for a look under the lock asks for no size
/// then: it is busy, with no row.
/// Break: the size needs no ticket.
#[test]
fn a_size_takes_a_ticket() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    let admission = &server.manager.admission;
    let none = RunRoom { keeps: 0, works: 0 };
    let tickets: Vec<_> = (0..8)
        .map(|_| admission.pass(Asker::Command, None, none, Until::default()))
        .collect();
    assert!(tickets.iter().all(Result::is_ok));
    hooks::set_budget(Some(TurnBudget::of_records(0)));
    let (_parted, sizes) = count_part("size");
    let busy = server.edit("edit", 2, 9).unwrap_err();
    assert!(matches!(busy, CommandError::Busy), "{busy:?}");
    assert_eq!(sizes.get(), 0);
    let id = CommandId::new("edit").unwrap();
    assert!(server.manager.control.get(&id).unwrap().is_none());
    assert_eq!(server.serves(), Ok(serial));
    drop(tickets);
    server.edit("edit", 2, 9).unwrap();
    // The source that is served and the new one.
    assert_eq!(sizes.get(), 2);
    hooks::clear();
}
