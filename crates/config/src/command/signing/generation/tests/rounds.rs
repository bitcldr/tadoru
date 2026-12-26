//! A stop in the middle of a save, an edit that comes while a change waits, and the zones beside the
//! signed one.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

use super::faults::{held, let_proofs, stop_proofs};
use super::*;
use crate::command::CheckedChange;
use crate::command::applying::owner::State;
use crate::command::hooks::{CRASH_BEFORE, CrashBefore};
use crate::command::signing::key_look::tests::disk_fault;
use crate::watcher::Reconciler;

pub(super) fn create(path: &str, content: &str) -> Payload {
    Payload::CreateFile {
        path: path.into(),
        content: String::from(content),
    }
}

/// The files of the new zone `new.test`, which is signed.
fn new_zone() -> Payload {
    let meta = "name = \"new.test\"\nkind = \"primary\"\n[signing]\nenabled = true\n";
    Payload::Batch(vec![
        create("zones/new-test/zone.toml", meta),
        create("zones/new-test/records.zone", &records_at("new.test", 1, 5)),
    ])
}

/// [`new_zone`], once its key file is on `disk`.
pub(super) fn new_zone_of(disk: &Disk) -> Payload {
    let new = ZoneId::new("new-test").unwrap();
    disk.keys.put(&new, &key("new.test").0);
    new_zone()
}

/// A publication that panics leaves the clients with the set of before, and the change open. The
/// next writer publishes the set, and only then the ledger says so.
/// Breaks: the set leaves the book before the publication. A change with no set counts as published.
#[test]
fn a_publication_that_panics_is_tried_again() {
    for is_lost in [false, true] {
        let (disk, serial) = Disk::signed();
        let server = disk.start(T0);
        server.hands.panics.store(1, Ordering::SeqCst);
        let crashed = catch_unwind(AssertUnwindSafe(|| server.edit("edit", 2, 9)));
        assert!(crashed.is_err());
        assert_eq!(server.serves(), Ok(serial));
        assert_eq!(server.state("edit"), CommandState::Staged);
        assert_eq!(held(&server), [State::Publishing]);
        if is_lost {
            {
                let applying = server
                    .manager
                    .hold_for(crate::command::applying::Purpose::Ledger)
                    .unwrap();
                applying.locked().change_book().pending().take();
            }
            assert!(server.update("u1", 7).is_err());
            assert_eq!(server.state("edit"), CommandState::Staged);
            assert_eq!(held(&server), [State::Publishing]);
            drop(server);
            let server = disk.start(T0);
            assert!(server.serves().unwrap() > serial);
            assert_eq!(server.state("edit"), CommandState::Activated);
            continue;
        }
        server.update("u1", 7).unwrap();
        assert!(server.serves().unwrap() > serial);
        assert_eq!(server.live.revision(), server.row("edit").revision.unwrap());
        assert_eq!(server.state("edit"), CommandState::Activated);
        assert!(held(&server).is_empty());
    }
}

/// A stop between the first file of a change and its decision leaves a prepared version that nobody
/// names. The next start deletes it, also of a zone that no generation has, and then the row says
/// `failed`. A save works after it.
/// Break: the file stays, and each later version of the zone waits for its name.
#[test]
fn a_stop_before_the_decision_leaves_no_version() {
    for step in [CrashBefore::Mark, CrashBefore::Rows] {
        for is_new in [false, true] {
            let case = format!("{step:?}, {is_new}");
            let (disk, serial) = Disk::signed();
            let new = ZoneId::new("new-test").unwrap();
            disk.keys.put(&new, &key("new.test").0);
            let zone = match is_new {
                true => &new,
                false => &id(),
            };
            let next = state_root(&disk.dir)
                .join("zones")
                .join(zone.as_str())
                .join(Which::Next.name());
            let server = disk.start(T0);
            let save = |server: &Server, name: &str| match is_new {
                true => server.save(name, new_zone()),
                false => server.edit(name, 2, 9),
            };
            CRASH_BEFORE.with(|crash| crash.set(Some(step)));
            let crashed = catch_unwind(AssertUnwindSafe(|| save(&server, "edit")));
            CRASH_BEFORE.with(|crash| crash.set(None));
            assert!(crashed.is_err(), "{case}");
            assert!(next.exists(), "{case}");
            drop(server);

            let server = disk.start(T0);
            assert!(!next.exists(), "{case}");
            let row = server.row("edit");
            assert_eq!(row.state, CommandState::Failed, "{case}");
            assert!(!disk.has(row.revision.unwrap()), "{case}");
            assert_eq!(server.serves(), Ok(serial), "{case}");
            save(&server, "again").unwrap();
            let apex = zone.as_str().replace('-', ".");
            assert_eq!(answers(&server.live, &apex), "serves", "{case}");
        }
    }
}

/// A hold that is in the store, and that this process did not read yet, stops its zone with the
/// first read of the next try, though a step fails right after it or the proof itself fails. The other
/// zone answers.
/// Breaks: the stop waits for the end of the walk, for the proof, or for the read of the decision.
#[test]
fn a_hold_stops_its_zone_before_the_next_step() {
    for fails in ["key", "proof", "decision"] {
        let (disk, serial) = Disk::signed();
        let server = disk.start(T0);
        stop_proofs(&disk, None);
        let refused = server.edit("edit", 2, 9).unwrap_err();
        assert!(matches!(refused, CommandError::NotSettled { .. }));
        let_proofs(&disk);
        hold(&disk.dir, APEX);
        assert_eq!(server.serves(), Ok(serial), "{fails}");
        match fails {
            "key" => *disk.keys.fault.lock().unwrap() = Some(("current", disk_fault())),
            "proof" => stop_proofs(&disk, None),
            // The proof itself makes the target one that no read takes.
            _ => disk.outside(
                "CREATE TRIGGER damage AFTER UPDATE ON witness BEGIN
                 UPDATE signing_targets SET problem = CAST(X'FF' AS TEXT); END",
            ),
        }
        assert!(server.update("u1", 7).is_err(), "{fails}");
        assert_eq!(held(&server), [State::Walking], "{fails}");
        let says = Err(String::from("signing-held"));
        assert_eq!(server.serves(), says, "{fails}");
        assert_eq!(answers(&server.live, "lab.test"), "serves", "{fails}");
    }
}

/// The write of a hold commits and gives an error, and then no proof works. The read between them
/// showed the hold, so its zone stops.
/// Break: the stop comes after the error.
#[test]
fn a_hold_with_no_known_end_stops_its_zone() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    stop_proofs(&disk, None);
    let refused = server.edit("edit", 2, 9).unwrap_err();
    assert!(matches!(refused, CommandError::NotSettled { .. }));
    server.store(|store| store.fail_next_write_after_commit());
    {
        let applying = server
            .manager
            .hold_for(crate::command::applying::Purpose::Ledger);
        let applying = applying.unwrap();
        let locked = applying.locked();
        let decision = locked.decision_of(&CommandId::new("edit").unwrap());
        let targets = decision.unwrap().unwrap().targets;
        let active = Some(server.live.revision());
        let own = [&targets[0].target];
        locked.hold(active, &own, &targets, at(40)).unwrap_err();
    }
    assert_eq!(server.serves(), Err(String::from("signing-held")));
    assert_eq!(answers(&server.live, "lab.test"), "serves");
}

/// A pass has an edit of a signed zone, whose change waits, and a later edit or deletion of another
/// zone. The end of the change writes over neither, and the next pass takes it. An edit and a deletion
/// that come while the change waits have the same fate.
/// Break: the projection of the retry takes each edit for one that is older.
#[test]
fn a_change_that_waited_keeps_the_edits_of_the_root() {
    let lab = "zones/lab-test";
    for case in ["edit", "deletion", "later edit", "later deletion"] {
        let (disk, serial) = Disk::signed();
        let root = disk.dir.path().join("config");
        let server = disk.start(T0);
        let watcher = Reconciler::new(Arc::clone(&server.manager));
        std::fs::write(root.join(RECORDS), records_at(APEX, 2, 9)).unwrap();
        let text = format!("{LAB}# a note\n");
        let change = || match case {
            "deletion" | "later deletion" => std::fs::remove_dir_all(root.join(lab)).unwrap(),
            _ => std::fs::write(root.join(lab).join("zone.toml"), &text).unwrap(),
        };
        if !case.starts_with("later") {
            change();
        }
        stop_proofs(&disk, None);
        let pass = watcher.reconcile(at(40)).unwrap();
        assert!(
            pass.applied.is_empty() && pass.refused.is_empty(),
            "{case}: {pass:?}"
        );
        assert_eq!(pass.restored, Vec::<std::path::PathBuf>::new(), "{case}");
        if case.starts_with("later") {
            change();
        }
        let_proofs(&disk);
        let _ = watcher.reconcile(at(50)).unwrap();
        let _ = watcher.reconcile(at(60)).unwrap();
        assert!(server.serves().unwrap() > serial, "{case}");
        match case {
            "deletion" | "later deletion" => {
                assert!(!root.join(lab).exists(), "{case}");
                assert!(!server.has_lab(), "{case}");
            }
            _ => {
                let now = std::fs::read_to_string(root.join(lab).join("zone.toml")).unwrap();
                assert_eq!(now, text, "{case}");
                let revision = server.live.revision();
                let running = server.manager.generations.directory(revision);
                let running = running.join(lab).join("zone.toml");
                assert_eq!(std::fs::read_to_string(running).unwrap(), text, "{case}");
            }
        }
    }
}

/// While an edit waits for the clock, a save of another file leaves its text, and it brings back no
/// file of an unsigned zone that was deleted beside it. A good clock then takes both. Where the record
/// of what the server wrote does not read, the files that a person puts back end the wait.
/// A new zone that a person made waits too, and no save takes its files away.
/// Breaks: the projection does not know which zones wait for the clock. It asks only with a record.
#[test]
fn a_save_keeps_the_edits_that_wait_for_the_clock() {
    for reads in [true, false] {
        let (disk, serial) = Disk::signed();
        let root = disk.dir.path().join("config");
        let (text, before) = (
            records_at(APEX, 2, 9),
            std::fs::read_to_string(root.join(RECORDS)).unwrap(),
        );
        let server = disk.start(T0);
        let watcher = Reconciler::new(Arc::clone(&server.manager));
        server.hands.wall.store(T0 - DAY, Ordering::SeqCst);
        std::fs::write(root.join(RECORDS), &text).unwrap();
        let (lab, aside) = (root.join("zones/lab-test"), disk.dir.path().join("aside"));
        std::fs::rename(&lab, &aside).unwrap();
        let new = root.join("zones/new-test");
        std::fs::create_dir(&new).unwrap();
        let made = "name = \"new.test\"\nkind = \"primary\"\n";
        std::fs::write(new.join("zone.toml"), made).unwrap();
        std::fs::write(new.join("records.zone"), records_at("new.test", 1, 5)).unwrap();
        let pass = watcher.reconcile(at(40)).unwrap();
        assert!(
            pass.applied.is_empty() && pass.refused.is_empty(),
            "{pass:?}"
        );
        assert_eq!(pass.waiting.len(), 3, "{pass:?}");
        if !reads {
            std::fs::write(state_root(&disk.dir).join("projected.toml"), "no record").unwrap();
        }

        server
            .save("other", create("notes/a.md", "a note\n"))
            .unwrap();
        assert_eq!(std::fs::read_to_string(root.join(RECORDS)).unwrap(), text);
        assert!(!lab.exists(), "{reads}");
        let now = std::fs::read_to_string(new.join("zone.toml"));
        assert_eq!(now.unwrap(), made, "{reads}");
        assert!(new.join("records.zone").exists(), "{reads}");
        assert_eq!(server.serves(), Ok(serial));

        server.hands.wall.store(T0, Ordering::SeqCst);
        if !reads {
            std::fs::write(root.join(RECORDS), before).unwrap();
            std::fs::rename(&aside, &lab).unwrap();
            std::fs::remove_dir_all(&new).unwrap();
            let _ = watcher.reconcile(at(50)).unwrap();
            let _ = watcher.reconcile(at(60)).unwrap();
            server.edit("edit", 2, 9).unwrap();
            assert!(server.serves().unwrap() > serial);
            continue;
        }
        let pass = watcher.reconcile(at(50)).unwrap();
        assert!(
            pass.refused.is_empty() && pass.waiting.is_empty(),
            "{pass:?}"
        );
        assert!(server.serves().unwrap() > serial);
        assert!(!server.has_lab(), "{pass:?}");
        assert_eq!(answers(&server.live, "new.test"), "serves", "{pass:?}");
        assert_eq!(std::fs::read_to_string(root.join(RECORDS)).unwrap(), text);
    }
}

/// While an edit by hand of a zone waits for the clock, each change of a file of that zone is
/// refused with the reason, also after the clock is good, and also of an unsigned zone that waits
/// beside it. The pass then takes the edit, and a change works again. So it does once the files are
/// back.
/// Break: the change is taken, and the next pass writes the older edit over it.
#[test]
fn a_zone_that_waits_for_the_clock_takes_no_other_change() {
    let refuses = |server: &Server, name: &str, payload: Payload, zone: &str| {
        let running = server.live.revision();
        let mut answers = Vec::new();
        // No dry run takes a rollback.
        if !matches!(payload, Payload::Rollback { .. }) {
            let dry = command("dry", payload.clone());
            answers.push(server.manager.check(&dry, false, at(20)).outcome.map(drop));
        }
        answers.push(server.save(name, payload).map(drop));
        for refused in answers {
            let refused = refused.unwrap_err();
            assert!(matches!(refused, CommandError::Invalid(_)), "{refused:?}");
            let says = refused.to_string();
            assert!(
                says.contains(&format!("zone {zone} takes no change")) && says.contains("clock"),
                "{name}: {says}"
            );
        }
        assert_eq!(server.live.revision(), running, "{name}");
    };
    let lab = "zones/lab-test/zone.toml";
    let noted = format!("{LAB}# a note\n");
    for case in ["signed", "unsigned", "put back"] {
        let (disk, _) = Disk::signed();
        let root = disk.dir.path().join("config");
        let server = disk.start(T0);
        let first = server.live.revision();
        server.save("note", replace(lab, &noted)).unwrap();
        let watcher = Reconciler::new(Arc::clone(&server.manager));
        server.hands.wall.store(T0 - DAY, Ordering::SeqCst);
        let edited = match case {
            "signed" => META,
            _ => RECORDS,
        };
        let before = std::fs::read_to_string(root.join(edited)).unwrap();
        let text = match case {
            "signed" => format!("{}# by hand\n", signed_for(14)),
            _ => records_at(APEX, 2, 9),
        };
        std::fs::write(root.join(edited), &text).unwrap();
        let (own, aside) = (root.join("zones/lab-test"), disk.dir.path().join("aside"));
        if case != "signed" {
            std::fs::rename(&own, &aside).unwrap();
        }
        let pass = watcher.reconcile(at(40)).unwrap();
        assert_eq!(pass.waiting.len(), 1 + usize::from(case != "signed"));

        // The look at the clock is as old as the last pass.
        server.hands.wall.store(T0, Ordering::SeqCst);
        refuses(
            &server,
            "days",
            replace(META, &signed_for(30)),
            "example-test",
        );
        if case == "signed" {
            // A zone that does not wait takes its change.
            server.save("lab", replace(lab, LAB)).unwrap();
        } else {
            refuses(&server, "lab", replace(lab, LAB), "lab-test");
            refuses(&server, "back", Payload::Rollback { to: first }, "lab-test");
        }
        if case == "put back" {
            std::fs::write(root.join(edited), &before).unwrap();
            std::fs::rename(&aside, &own).unwrap();
        }
        let pass = watcher.reconcile(at(50)).unwrap();
        assert!(
            pass.refused.is_empty() && pass.waiting.is_empty(),
            "{case}: {pass:?}"
        );
        let runs = server
            .manager
            .running_text(server.live.revision(), edited.as_ref());
        let expected = match case {
            "put back" => &before,
            _ => &text,
        };
        assert_eq!(runs.as_ref(), Some(expected), "{case}");
        assert_eq!(server.has_lab(), case != "unsigned", "{case}");
        server
            .save("days-2", replace(META, &signed_for(30)))
            .unwrap();
    }
}

/// A clock that no time client set and that reads earlier than the signatures of the zone lets an
/// edit wait with no row, as the save would refuse it.
/// Break: the look before the command does not know the signatures of the zone.
#[test]
fn an_edit_waits_for_a_clock_behind_its_signatures() {
    let (disk, serial) = Disk::signed();
    let root = disk.dir.path().join("config");
    let server = disk.start_by(Clock::Assumed, T0 - DAY);
    std::fs::write(root.join(RECORDS), records_at(APEX, 2, 9)).unwrap();
    let pass = Reconciler::new(Arc::clone(&server.manager)).reconcile(at(40));
    let pass = pass.unwrap();
    assert!(
        pass.applied.is_empty() && pass.refused.is_empty(),
        "{pass:?}"
    );
    assert_eq!(pass.waiting, [id()]);
    drop(server);
    let server = disk.start_by(Clock::Assumed, T0);
    let pass = Reconciler::new(Arc::clone(&server.manager)).reconcile(at(50));
    assert_eq!(pass.unwrap().applied.len(), 1);
    assert!(server.serves().unwrap() > serial);
}

/// A save that turns off a signed zone is refused. A zone that was turned off takes its changes with
/// no signature, and it is signed by the save that turns it on.
/// Breaks: the state of the zone is no part of the judgment. A zone that answers nothing is signed.
#[test]
fn a_signed_zone_is_not_turned_off() {
    let off = signed_for(14).replacen("kind =", "enabled = false\nkind =", 1);
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    let revision = server.live.revision();
    let refused = server.save("off", replace(META, &off)).unwrap_err();
    assert!(refused.to_string().contains("cannot turn off"), "{refused}");
    assert_eq!(server.live.revision(), revision);
    assert_eq!(server.serves(), Ok(serial));
    drop(server);

    let disk = Disk::new();
    let server = disk.start(T0);
    let plain = PLAIN.replacen("kind =", "enabled = false\nkind =", 1);
    server.save("off", replace(META, &plain)).unwrap();
    server.save("policy", replace(META, &off)).unwrap();
    server.edit("edit", 2, 9).unwrap();
    assert_eq!(server.looks(), 0);
    assert_eq!(disk.files(), (false, false));
    server.save("on", replace(META, &signed_for(14))).unwrap();
    assert!(server.serves().is_ok());
    assert!(server.zone().signed().is_some());
}

/// The last row of the ledger does not go in: the clients have the new version, and the caller does
/// not hear of a success before the ledger has it. The same command then gives the recorded success.
/// Break: the save says `applied` with the row at `staged`.
#[test]
fn no_success_is_said_before_the_ledger_has_it() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    disk.outside(
        "CREATE TRIGGER no_end BEFORE UPDATE ON commands WHEN NEW.state = 'activated'
         BEGIN SELECT RAISE(ABORT, 'no last row, for a test'); END",
    );
    let refused = server.edit("edit", 2, 9).unwrap_err();
    assert!(
        matches!(refused, CommandError::NotSettled { .. }),
        "{refused:?}"
    );
    assert!(server.serves().unwrap() > serial);
    assert_eq!(server.state("edit"), CommandState::Staged);
    assert_eq!(held(&server), [State::Result]);
    // Only another generation waits for the row.
    server.update("u1", 7).unwrap();
    disk.outside("DROP TRIGGER no_end");
    let again = server.edit("edit", 2, 9).unwrap_err();
    assert!(
        matches!(again, CommandError::AlreadyApplied(_)),
        "{again:?}"
    );
    assert_eq!(server.state("edit"), CommandState::Activated);
    assert!(held(&server).is_empty());
}

/// A dry run of the change that waits past its pointer does not say that it runs already.
/// Break: the dry run compares with the pointer alone.
#[test]
fn a_dry_run_beside_an_open_change_says_nothing_of_no_change() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    BEFORE_POINTER.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|_| fail_pointer_sync_for_tests(true)));
    });
    server.edit("edit", 2, 9).unwrap_err();
    BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
    let files = disk.files();
    let pointer = server.manager.generations.current().unwrap();
    let same = command("dry", replace(RECORDS, &records_at(APEX, 2, 9)));
    let checked = server.manager.check_without_key(&same, at(40)).outcome;
    assert!(
        !matches!(checked, Ok(CheckedChange::Unchanged { .. })),
        "{checked:?}"
    );
    assert_eq!(server.manager.generations.current().unwrap(), pointer);
    assert_eq!(disk.files(), files);
    assert_eq!(server.state("edit"), CommandState::Staged);
    assert_eq!(server.serves(), Ok(serial));
    fail_pointer_sync_for_tests(false);
    server.update("u1", 7).unwrap();
    let checked = server.manager.check_without_key(&same, at(50)).outcome;
    assert!(
        matches!(checked, Ok(CheckedChange::Unchanged { .. })),
        "{checked:?}"
    );
}

/// A save signs a member of a catalog zone, and more than a second goes by before its walk. The
/// catalog zone serves the serial of its target, with a row before the change and with none, and
/// after a stop between the decision and the walk. The log says that its serial moved.
/// Break: the walk builds the catalog zone at the time of now.
#[test]
fn a_catalog_zone_moves_with_its_signed_member() {
    let cat =
        "name = \"cat.invalid\"\nkind = \"catalog\"\n[[transfer.allow]]\nfrom = [\"192.0.2.53\"]\n";
    for (has_row, by) in [
        (true, "writer"),
        (false, "writer"),
        (true, "restart"),
        (true, "stop at the pointer"),
    ] {
        let case = format!("{has_row}, {by}");
        let disk = Disk::new();
        let server = disk.start(T0);
        let zone = create("zones/cat/zone.toml", cat);
        let meta = signed_for(14).replacen("[signing]", "catalog = \"cat\"\n[signing]", 1);
        let member = replace(META, &meta);
        let payload = match has_row {
            true => {
                server.save("catalog", zone).unwrap();
                member
            }
            false => Payload::Batch(vec![zone, member]),
        };
        let is_stopped = by == "stop at the pointer";
        if is_stopped {
            // The row of the catalog zone moved before it.
            BEFORE_POINTER.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(|_| panic!("the crash of the test")));
            });
            let run = || server.save("edit", payload);
            assert!(catch_unwind(AssertUnwindSafe(run)).is_err());
            BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
        } else {
            stop_proofs(&disk, None);
            let refused = server.save("edit", payload).unwrap_err();
            assert!(
                matches!(refused, CommandError::NotSettled { .. }),
                "{case}: {refused:?}"
            );
        }
        std::thread::sleep(Duration::from_millis(1_100));
        if !is_stopped {
            let_proofs(&disk);
        }
        let mut runs = Some(server);
        let logged = crate::testing::informed(|| match by {
            "restart" | "stop at the pointer" => {
                runs.take();
                runs = Some(disk.start(T0));
            }
            _ => runs.as_ref().unwrap().update("u1", 7).unwrap(),
        });
        let lines = logged.matches("a catalog zone moved its serial").count();
        assert_eq!(lines, usize::from(has_row), "{case}: {logged}");
        let server = runs.unwrap();
        assert_eq!(server.state("edit"), CommandState::Activated, "{case}");
        assert!(server.serves().is_ok(), "{case}");
        let zones = server.live.snapshot().zones.clone();
        let own = zones.iter().find(|zone| zone.id().as_str() == "cat");
        let serves = own.unwrap().served_soa().serial;
        assert_eq!(disk.row("cat.invalid").serial, serves, "{case}");
    }
}

/// Two edits of a pass, the first of them open: the second is a deletion, which gets no row and is
/// not taken back. Another command of the pass is judged again once the first one ended.
/// Break: the gate stands at the head of the pass alone.
#[test]
fn a_pass_behind_an_open_change_records_nothing() {
    let (disk, _) = Disk::signed();
    let root = disk.dir.path().join("config");
    let server = disk.start(T0);
    std::fs::write(root.join(RECORDS), records_at(APEX, 2, 9)).unwrap();
    std::fs::remove_dir_all(root.join("zones/lab-test")).unwrap();
    let before = server
        .manager
        .audit(UnixSeconds::new(0), 100)
        .unwrap()
        .len();
    stop_proofs(&disk, None);
    let pass = Reconciler::new(Arc::clone(&server.manager)).reconcile(at(40));
    let pass = pass.unwrap();
    assert!(
        pass.refused.is_empty() && pass.restored.is_empty(),
        "{pass:?}"
    );
    assert!(!root.join("zones/lab-test").exists());
    let after = server
        .manager
        .audit(UnixSeconds::new(0), 100)
        .unwrap()
        .len();
    assert_eq!(after, before + 1, "only the open change has a row");
    let_proofs(&disk);
}

/// Saves that sign, updates of another zone, renewals and looks at the clock run beside each other,
/// and each of them ends.
/// Break: one of them takes the lock of the applier while it has the clock.
#[test]
fn a_save_and_the_other_writers_do_not_wait_for_each_other() {
    let (disk, serial) = Disk::signed();
    let server = Arc::new(disk.start(T0));
    let (ends, ended) = std::sync::mpsc::channel();
    let run = |name: &'static str, step: fn(&Server, u8)| {
        let (server, ends) = (Arc::clone(&server), ends.clone());
        std::thread::spawn(move || {
            // The switch is of one thread.
            let _open = settings::open_signing_for_tests();
            (1..=6).for_each(|round| step(&server, round));
            ends.send(name).unwrap();
        });
    };
    run("saves", |server, round| {
        let name = format!("edit-{round}");
        server.edit(&name, 1 + u32::from(round), 9 + round).unwrap();
    });
    run("updates", |server, round| {
        server.update(&format!("u-{round}"), round).unwrap();
    });
    run("renewals", |server, round| {
        server.manager.settle_signing(at(40 + i64::from(round)));
        let clock = server.manager.signing_clock.get().unwrap();
        let _ = server.manager.zones().renew_signatures(&id(), clock);
    });
    run("looks", |server, _| {
        assert_eq!(server.manager.no_signing_now([&id()]), None);
    });
    // A writer that failed sends no end, and the last one that goes closes the channel.
    drop(ends);
    for left in (0..4).rev() {
        let end = ended.recv_timeout(Duration::from_secs(120));
        assert!(
            end.is_ok(),
            "{left} more writers did not end, or one failed"
        );
    }
    assert!(server.serves().unwrap() > serial);
    assert!(!disk.is_open());
}
