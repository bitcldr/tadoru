//! A dry run, and the look for the rights of a save, over a source that is too large for the lock.

use std::cell::Cell;
use std::rc::Rc;

use super::turns::Hooked;
use super::*;
use crate::command::signing::run::{TurnBudget, hooks as runs};
use crate::command::signing::turn::hooks;

/// Have each source looked at with no lock, and count the looks. `f` gets the number of each look,
/// from one, before it.
fn looked(
    server: &Server,
    mut f: impl FnMut(&ConfigManager, usize) + 'static,
) -> (Hooked, Rc<Cell<usize>>) {
    hooks::set_budget(Some(TurnBudget::of_records(1)));
    let count = Rc::new(Cell::new(0));
    let (own, manager) = (Rc::clone(&count), Arc::clone(&server.manager));
    runs::at_each_part(move |part| {
        assert_eq!(part, "size", "a dry run signs nothing");
        assert!(!manager.applier.held_for_tests());
        own.set(own.get() + 1);
        f(&manager, own.get());
    });
    (Hooked, count)
}

fn ended(_hooked: Hooked) {
    runs::at_each_part(|_| {});
}

/// The look at a large source holds no lock, and a change of another zone lands in that time. The
/// answer is that of a small zone, judged on the newest revision.
/// Breaks: the dry run has a turn with no limit. The look at the size has one. The answer names the
/// revision of the first turn.
#[test]
fn a_dry_run_looks_at_a_large_source_with_no_lock() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    let (hooked, count) = looked(&server, |manager, number| {
        if number == 1 {
            let budget = hooks::budget();
            hooks::set_budget(None);
            let note = replace("zones/lab-test/zone.toml", &format!("{LAB}# a note\n"));
            manager.submit(command("note", note), at(20)).unwrap();
            hooks::set_budget(budget);
        }
    });
    let edit = command("dry", replace(RECORDS, &records_at(APEX, 2, 9)));
    let checked = server.manager.check(&edit, false, at(20)).outcome.unwrap();
    let crate::command::CheckedChange::Passed {
        signs, revision, ..
    } = checked
    else {
        panic!("{checked:?}");
    };
    assert_eq!(signs, [id()]);
    assert_eq!(revision, server.row("note").revision);
    // The source that is served and the new one, once each.
    assert_eq!(count.get(), 2);
    ended(hooked);
    assert_eq!(server.serves(), Ok(serial));
    assert_eq!(disk.files(), (true, false));
    assert!(server.manager.control.get(&edit.id).unwrap().is_none());
}

/// Where the zone changes at each look, the dry run ends as busy, as the save does.
/// Break: no count of the looks.
#[test]
fn a_dry_run_whose_zone_moves_each_time_is_busy() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let (hooked, _) = looked(&server, |manager, number| {
        let budget = hooks::budget();
        hooks::set_budget(None);
        let serial = u32::try_from(number).unwrap() + 2;
        let text = records_at(APEX, serial, 40 + u8::try_from(number).unwrap());
        let name = format!("other-{number}");
        let edit = command(&name, replace(RECORDS, &text));
        // Of the two looks of a turn, each one changes the zone.
        manager.submit(edit, at(25)).unwrap();
        hooks::set_budget(budget);
    });
    let edit = command("dry", replace(RECORDS, &records_at(APEX, 99, 9)));
    let checked = server.manager.check(&edit, false, at(20)).outcome;
    ended(hooked);
    assert!(matches!(checked, Err(CommandError::Busy)), "{checked:?}");
}

/// What a save gives that needs an admin is found after the look at a large source of the same
/// save.
/// Break: a turn that asks for a look counts as a refusal, so the save gives nothing.
#[test]
fn the_rights_of_a_save_are_judged_after_the_look() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let marked =
        "[[source]]\nid = \"house\"\nurl = \"https://nas.example/l.txt\"\nprivate = true\n";
    let both = Payload::Batch(vec![
        replace("blocking.toml", marked),
        replace(RECORDS, &records_at(APEX, 2, 9)),
    ]);
    let save = command("both", both);
    let passes = server.manager.check(&save, false, at(20)).outcome;
    assert!(passes.is_ok(), "the save can land: {passes:?}");
    let small = server.manager.grants_of(&save, true, at(20)).unwrap();
    assert!(!small.grants.is_empty());
    let (hooked, count) = looked(&server, |_, _| {});
    let large = server.manager.grants_of(&save, true, at(20)).unwrap();
    ended(hooked);
    assert_eq!(count.get(), 2);
    assert_eq!(large.revision, small.revision);
    assert_eq!(large.grants, small.grants);
}
