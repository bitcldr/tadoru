//! A save whose versions are made with no lock: what comes between its turns, and what is left where
//! a run gives nothing. Each turn takes no record here, so no zone has to be large.

use std::cell::Cell;
use std::rc::Rc;

use tadoru_core::Role;

use super::*;
use crate::command::grants_tests::by;
use crate::command::signing::run::TurnBudget;
use crate::command::signing::turn::hooks;
use crate::command::signing::version::hooks::with_most;
use crate::watcher::Reconciler;

/// The hooks of a test, which go with it.
pub(super) struct Hooked;

impl Drop for Hooked {
    fn drop(&mut self) {
        hooks::clear();
    }
}

/// Have each version made outside, and count the runs. `f` gets the number of each run, from one.
pub(super) fn outside(
    mut f: impl FnMut(&ConfigManager, usize) + 'static,
) -> (Hooked, Rc<Cell<usize>>) {
    hooks::set_budget(Some(TurnBudget::RENEWAL));
    let runs = Rc::new(Cell::new(0));
    let own = Rc::clone(&runs);
    hooks::before_each_run(move |manager| {
        own.set(own.get() + 1);
        f(manager, own.get());
    });
    (Hooked, runs)
}

fn has_row(manager: &ConfigManager, name: &str) -> bool {
    let id = CommandId::new(name).unwrap();
    manager.control.get(&id).unwrap().is_some()
}

/// The records of the zone with a changed host, as a save of another client.
fn other(manager: &ConfigManager, name: &str, serial: u32) {
    let host = u8::try_from(serial).unwrap();
    let payload = replace(RECORDS, &records_at(APEX, serial, host));
    manager.submit(command(name, payload), at(25)).unwrap();
}

/// During the run of a save nobody holds the lock, the ledger has no row of it, and the zone has no
/// new file. A change of another zone lands in that time. The save then lands on that revision, with
/// one run, and its file and its row name the version that is served, also after a start.
/// Breaks: the run under the lock. The row before the run. A version that is made again.
#[test]
fn a_run_of_a_save_holds_no_lock() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    let next = disk.path(Which::Next);
    let (_hooked, runs) = outside(move |manager, _| {
        assert!(!has_row(manager, "edit") && !next.exists());
        let note = replace("zones/lab-test/zone.toml", &format!("{LAB}# a note\n"));
        manager.submit(command("note", note), at(20)).unwrap();
    });
    let made = server.edit("edit", 2, 9).unwrap();
    assert_eq!(runs.get(), 1);
    assert_eq!(
        server.row("note").revision.unwrap().value() + 1,
        made.revision.value()
    );
    let second = server.serves().unwrap();
    assert!(second > serial);
    assert_eq!(disk.row(APEX).serial.value(), second);
    assert_eq!(disk.files(), (true, false));
    drop(server);
    assert_eq!(disk.start(T0).serves(), Ok(second));
}

/// The records of the zone change during the run. The save is judged again on them, and what it
/// serves is made from its own files. No version of before is used.
/// Break: a run is found by its zone alone.
#[test]
fn a_run_for_other_records_is_not_used() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let (_hooked, runs) = outside(|manager, run| {
        if run == 1 {
            other(manager, "other", 3);
        }
    });
    let text = records_at(APEX, 4, 9);
    server.save("edit", replace(RECORDS, &text)).unwrap();
    assert_eq!(runs.get(), 2);
    assert!(server.row("other").revision < server.row("edit").revision);
    let served = server.zone();
    assert_eq!(disk.row(APEX).digest, Some(served.digest().octets()));
    assert_eq!(served.soa().serial.value(), 4);
}

/// A setting of the zone changes during the run, and its records do not, so it serves the same version.
/// The save then makes its version again, and the zone that it serves has the new setting.
/// Break: a run is found by the records and the policy alone.
#[test]
fn a_run_with_an_older_setting_is_not_used() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let (_hooked, runs) = outside(|manager, run| {
        if run == 1 {
            let meta = signed_for(14)
                .replace("[signing]", "query_from = [\"198.51.100.0/24\"]\n[signing]");
            manager
                .submit(command("setting", replace(META, &meta)), at(25))
                .unwrap();
        }
    });
    server.edit("edit", 2, 9).unwrap();
    assert_eq!(runs.get(), 2);
    let settings = format!("{:?}", server.zone().overrides());
    assert!(settings.contains("198.51.100.0"), "{settings}");
}

/// Three changes of the zone during three runs end the save as busy, with no row and no file. The
/// same identifier lands later.
/// Breaks: a fourth run. A row before the versions are there.
#[test]
fn a_save_whose_zone_moves_each_time_is_busy() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let (hooked, runs) = outside(|manager, run| {
        let serial = u32::try_from(run).unwrap() + 2;
        other(manager, &format!("other{run}"), serial);
    });
    let busy = server.edit("edit", 9, 9).unwrap_err();
    assert!(matches!(busy, CommandError::Busy), "{busy}");
    assert_eq!(runs.get(), 3);
    assert!(!has_row(&server.manager, "edit"));
    assert_eq!(disk.files(), (true, false));
    drop(hooked);
    server.edit("edit", 9, 9).unwrap();
    assert_eq!(server.state("edit"), CommandState::Activated);
}

/// Where the versions or the digests of the sources are gone after the row, against the look before it,
/// the save ends with a refusal that its row holds. A repeat gets that refusal. The look and the row
/// have one revision and one hold of the lock.
/// Breaks: the save asks for a run with a row in the ledger. The lock goes between the two.
#[test]
fn a_look_that_was_wrong_ends_in_the_row() {
    for walked in [usize::MAX, 0] {
        let (disk, serial) = Disk::signed();
        let server = disk.start(T0);
        let _hooked = Hooked;
        let looked = Rc::new(Cell::new(0));
        let own = Rc::clone(&looked);
        hooks::after_each_look(move |manager, turn| {
            assert!(manager.applier.held_for_tests());
            let next = manager.control.next_revision().unwrap().value();
            own.set(next);
            turn.forgets(walked);
        });
        let refused = server.edit("edit", 2, 9).unwrap_err().to_string();
        assert!(refused.contains("were judged twice"), "{refused}");
        let row = server.row("edit");
        assert_eq!(row.state, CommandState::Failed);
        assert_eq!(row.revision.unwrap().value(), looked.get());
        assert_eq!(server.serves(), Ok(serial));
        assert_eq!(disk.files(), (true, false));
        hooks::clear();
        let again = server.edit("edit", 2, 9).unwrap_err();
        assert!(
            matches!(again, CommandError::AlreadyFailed { .. }),
            "{again}"
        );
    }
}

/// An operator changes a signed zone and marks a list as private in one save, and nobody asked for the
/// grant before. The save makes its version outside, and the turn with the row refuses the grant. No
/// generation and no file of it stays. An admin gets both with the same save.
/// Break: a save that had a run does not ask for the grants.
#[test]
fn a_save_with_a_run_asks_for_the_grants_of_its_change() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    let list = "[[source]]\nid = \"nas\"\nurl = \"https://nas.example/l.txt\"\nprivate = true\n";
    let save = |role, name: &str| {
        let records = replace(RECORDS, &records_at(APEX, 2, 9));
        let change = Payload::Batch(vec![records, replace("blocking.toml", list)]);
        server
            .manager
            .submit(by(role, command(name, change)), at(20))
    };
    let running = server.manager.generations.current().unwrap();
    let (_hooked, runs) = outside(|_, _| {});
    let refused = save(Role::Operator, "operator").unwrap_err();
    assert!(
        matches!(refused, CommandError::NotAllowed { .. }),
        "{refused:?}"
    );
    assert_eq!(runs.get(), 1);
    assert_eq!(server.state("operator"), CommandState::Failed);
    assert_eq!(server.manager.generations.current().unwrap(), running);
    assert_eq!(server.serves(), Ok(serial));
    assert_eq!(disk.files(), (true, false));
    assert!(!disk.is_open());

    save(Role::Admin, "admin").unwrap();
    assert_eq!(runs.get(), 2);
    assert!(server.serves().unwrap() > serial);
}

/// The same command comes twice, and the second one lands during the run of the first one, with another
/// save after it. The first one gets the stored answer with no other run, and the ledger has one row.
/// Break: the turn after a run does not ask for the answer.
#[test]
fn a_repeat_during_a_run_gets_the_stored_answer() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let edit = || command("edit", replace(RECORDS, &records_at(APEX, 2, 9)));
    let own = edit();
    let (_hooked, runs) = outside(move |manager, _| {
        manager.submit(own.clone(), at(25)).unwrap();
        // So the first one would need a version of its own again.
        other(manager, "later", 3);
    });
    let repeat = server.manager.submit(edit(), at(20)).unwrap_err();
    assert!(
        matches!(repeat, CommandError::AlreadyApplied(_)),
        "{repeat}"
    );
    assert_eq!(runs.get(), 1);
    assert_eq!(server.state("edit"), CommandState::Activated);
}

/// The clock of the zones steps during the run. The version is made again by the new time, and the
/// save lands with one row. A clock that allows no signature then ends the save with no row.
/// Break: no question to the clock before the row.
#[test]
fn a_step_of_the_clock_makes_the_version_again() {
    for stops in [false, true] {
        let (disk, serial) = Disk::signed();
        let server = disk.start(T0);
        let hands = Arc::clone(&server.hands);
        let (_hooked, runs) = outside(move |_, run| {
            if run == 1 {
                let to = match stops {
                    true => T0 - DAY,
                    false => T0 + 360,
                };
                hands.wall.store(to, Ordering::SeqCst);
            }
        });
        let saved = server.edit("edit", 2, 9);
        match stops {
            false => {
                saved.unwrap();
                assert_eq!(server.state("edit"), CommandState::Activated);
                assert!(server.serves().unwrap() > serial);
            }
            true => {
                saved.unwrap_err();
                assert!(!has_row(&server.manager, "edit"));
                assert_eq!(server.serves(), Ok(serial));
            }
        }
        assert_eq!(disk.files(), (true, false), "{stops}, {runs:?}");
    }
}

/// A run that gives no version ends the save with a refusal in its row, and the run is not made again.
/// Break: the refusal of a run leaves no row, so a pass of the watcher tries it for ever.
#[test]
fn a_run_that_fails_is_a_refusal_with_a_row() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    let zone = disk.path(Which::Next);
    let zone = zone.parent().unwrap().to_owned();
    let own = zone.clone();
    let (_hooked, runs) = outside(move |_, _| {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o500)).unwrap();
    });
    let refused = server.edit("edit", 2, 9);
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&zone, std::fs::Permissions::from_mode(0o700)).unwrap();
    let refused = refused.unwrap_err().to_string();
    assert_eq!(runs.get(), 1, "{refused}");
    assert_eq!(server.state("edit"), CommandState::Failed);
    assert_eq!(server.serves(), Ok(serial));
}

/// A signed zone has a bound of its records. A larger one is refused before a signature, with a row,
/// at a first signature and at an edit. A zone above the bound can shrink, and its signatures are
/// renewed.
/// Breaks: the renewal asks for the bound. The bound with no look at what is served.
#[test]
fn a_signed_zone_has_a_bound() {
    let disk = Disk::new();
    let server = disk.start(T0);
    let policy = || replace(META, &signed_for(14));
    let few = |name: &str| with_most(5, || server.save(name, policy()));
    let refused = few("first").unwrap_err().to_string();
    assert!(refused.contains("a signed zone has 5 at most"), "{refused}");
    assert_eq!(server.state("first"), CommandState::Failed);
    server.save("policy", policy()).unwrap();

    let mut more = records_at(APEX, 2, 9);
    more.push_str("more IN A 192.0.2.77\n");
    let refused = with_most(5, || server.save("more", replace(RECORDS, &more))).unwrap_err();
    assert!(refused.to_string().contains("at most"), "{refused}");
    server.save("grows", replace(RECORDS, &more)).unwrap();
    let grown = server.zone().served_count();
    with_most(5, || server.edit("shrinks", 3, 9)).unwrap();
    assert!(server.zone().served_count() < grown);
    with_most(5, || match server.renew(T0 + 12 * DAY) {
        crate::command::Renewed::Moved { .. } => {}
        other => panic!("{other:?}"),
    });
}

/// The pass of the watcher has a settings file, a large signed zone and a file that sorts after it.
/// The settings land first. The zone and what comes after it wait for the run, and land in the next
/// pass, which begins at once. The run is made once, though the zone got another command by then.
/// Breaks: only the zone waits. A run is found by its command.
#[test]
fn a_pass_waits_for_the_run_of_its_zone() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    let root = disk.dir.path().join("config");
    std::fs::write(root.join("server.toml"), "max_retries = 5\n").unwrap();
    std::fs::write(root.join(RECORDS), records_at(APEX, 2, 9)).unwrap();
    let lab = "zones/lab-test/zone.toml";
    std::fs::write(root.join(lab), format!("{LAB}# a note\n")).unwrap();
    let (_hooked, runs) = outside(|_, _| {});
    let watcher = Reconciler::new(Arc::clone(&server.manager));
    let pass = watcher.reconcile(at(40)).unwrap();
    assert!(
        pass.refused.is_empty() && pass.restored.is_empty(),
        "{pass:?}"
    );
    assert_eq!(pass.applied.len(), 2, "{pass:?}");
    assert_eq!(runs.get(), 1);
    assert!(server.serves().unwrap() > serial);
    let left = watcher.reconcile(at(50)).unwrap();
    assert!(left.is_empty(), "{left:?}");
}

/// Where the runs never fit, the edit stays in its file and waits. A pass on the timer makes no run
/// before the time of the next try. A pass for a new event tries it at once.
/// Break: the edit counts as refused. Each pass on the timer makes the runs again.
#[test]
fn an_edit_that_got_no_run_waits_in_its_file() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let root = disk.dir.path().join("config");
    let text = records_at(APEX, 50, 9);
    std::fs::write(root.join(RECORDS), &text).unwrap();
    let (path, own) = (root.join(RECORDS), text.clone());
    let (hooked, runs) = outside(move |manager, run| {
        let set = format!("max_retries = {run}\n");
        let zone = format!("{PLAIN}# {run}\n[signing]\nenabled = true\nsignature_days = 14\n");
        let both = Payload::Batch(vec![replace("server.toml", &set), replace(META, &zone)]);
        manager
            .submit(command(&format!("o{run}"), both), at(25))
            .unwrap();
        // A command of the API wins over an edit that waits, so the editor saves it again.
        std::fs::write(&path, &own).unwrap();
    });
    let watcher = Reconciler::new(Arc::clone(&server.manager));
    let pass = watcher.reconcile(at(40)).unwrap();
    assert!(pass.refused.is_empty(), "{pass:?}");
    let first = runs.get();
    assert_eq!(first, 3, "{pass:?}");
    let pass = watcher.reconcile_on_timer(at(70)).unwrap();
    assert!(
        pass.refused.is_empty() && pass.applied.is_empty(),
        "{pass:?}"
    );
    assert_eq!(runs.get(), first);
    assert_eq!(std::fs::read_to_string(root.join(RECORDS)).unwrap(), text);
    drop(hooked);
    let pass = watcher.reconcile(at(80)).unwrap();
    assert_eq!(pass.applied.len(), 1, "{pass:?}");
    assert_eq!(server.zone().soa().serial.value(), 50);
}
