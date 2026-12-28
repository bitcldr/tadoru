//! The way out of a stopped zone whose journal ends in a freeze: the texts move the journal away only
//! where the start stops the zone for damage of the journal itself, and the steps work with no
//! restore too.

use super::freeze::seeded_pair;
use super::held_edits::{edit_lab, frozen_lab, lab, lab_journal};
use super::start::a_start;
use super::*;
use crate::command::witness::journal_aside;
use crate::command::{Stated, StatementDecision};
use tadoru_core::UnixSeconds;

/// The refusal of a hand edit of the records of `lab.test`.
fn refused_edit(dir: &tempfile::TempDir, manager: &ConfigManager, now: i64) -> String {
    let path = "zones/lab-test/records.zone";
    let text = std::fs::read_to_string(roots_of(dir).config.path.join(path)).unwrap();
    let edit = crate::command::tests::replace(path, &format!("{text}www IN A 192.0.2.80\n"));
    let command = crate::command::tests::command("edit", edit);
    let refused = manager.submit(command, UnixSeconds::new(now));
    refused.map(drop).unwrap_err().to_string()
}

/// The refusals of the cut and of the remake of `lab.test`, with the server stopped.
fn refused_commands(dir: &tempfile::TempDir) -> [String; 2] {
    let manager = ConfigManager::open(&roots_of(dir)).unwrap();
    let cut = manager.stopped().decide_cut(&lab(), None).map(drop);
    let remake = manager.stopped().decide_remake(&lab()).map(drop);
    [cut, remake].map(|refused| refused.unwrap_err().to_string())
}

/// Each text says to start the server again, and none moves the journal away.
fn keeps_the_journal(texts: impl IntoIterator<Item = String>) {
    for text in texts {
        assert!(
            text.contains("start the server again") && !text.contains("another name"),
            "{text}"
        );
    }
}

/// A frozen zone that the serial witness stops keeps its journal: the refusals of a hand edit, of
/// the cut and of the remake name no move of it. Break: the move for each refusal of the cut.
#[test]
fn a_stop_of_the_witness_leaves_a_whole_frozen_journal_in_its_place() {
    let dir = seeded_pair();
    frozen_lab(&dir);
    let (manager, live, _) = a_start(&dir, NOW + 100);
    {
        let mut witness = manager.witness_lock();
        let held = witness.as_mut().unwrap();
        let mut row = held.rows.get(&wire("lab.test")).unwrap().clone();
        row.state = WitnessState::Fenced;
        held.store
            .record(&[state::WitnessWrite::Import(row)])
            .unwrap();
    }
    drop((manager, live));
    let (manager, live, _) = a_start(&dir, NOW + 200);
    let stop = stop_in(&live, "lab-test").unwrap().unwrap();
    assert!(stop.starts_with("witness-fenced"), "{stop}");
    let edit = refused_edit(&dir, &manager, NOW + 210);
    assert!(edit.contains("it was frozen before"), "{edit}");
    drop((manager, live));
    keeps_the_journal(refused_commands(&dir));
    keeps_the_journal([edit]);
}

/// A start that cannot open the journal of a frozen zone stops the zone and leaves its freeze state
/// in doubt. The journal can be whole, so the stop and the refusals name no move of it, and the next
/// start finds the zone frozen. Break: the doubt of a damaged journal for a read that failed.
#[cfg(unix)]
#[test]
fn a_read_that_failed_once_leaves_a_whole_frozen_journal_in_its_place() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = seeded_pair();
    frozen_lab(&dir);
    let mode = |mode| {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(lab_journal(&dir), mode).unwrap();
    };
    mode(0o444);
    let (manager, live, _) = a_start(&dir, NOW + 100);
    mode(0o644);
    let stop = stop_in(&live, "lab-test").unwrap().unwrap();
    assert!(
        stop.contains(crate::command::witness::STOP_FREEZE_UNCERTAIN),
        "{stop}"
    );
    let edit = refused_edit(&dir, &manager, NOW + 110);
    drop((manager, live));
    keeps_the_journal([stop, edit]);
    keeps_the_journal(refused_commands(&dir));
    let (_manager, live, _) = a_start(&dir, NOW + 200);
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
}

/// A journal that ends in a freeze and is not the current journal of its zone can be an old copy, so
/// the cut and the remake say to put the current one back before they give the steps. Break: the
/// steps alone.
#[test]
fn a_wrong_journal_is_put_right_before_it_moves_away() {
    let dir = seeded_pair();
    frozen_lab(&dir);
    let journal = lab_journal(&dir);
    let bytes = std::fs::read(&journal).unwrap();
    let (mut header, length) = zone::journal::Header::read(&bytes).unwrap();
    header.id = zone_store::journal::new_id();
    let mut changed = Vec::new();
    header.write(&mut changed);
    changed.extend_from_slice(&bytes[length..]);
    std::fs::write(&journal, &changed).unwrap();
    let steps = journal_aside(&lab());
    for text in refused_commands(&dir) {
        let back = text.find("put that file back first").expect(&text);
        assert!(back < text.find(&steps).expect(&text), "{text}");
    }
}

/// The steps work where no restore ran: the ledger keeps another base checksum than the journal of a
/// frozen zone with a damaged end, so no command keeps the freeze in that journal. After the move and
/// the remake, the zone takes either statement: with `--frozen-at` the next start finds it frozen and
/// an edit still waits, and with `--not-frozen` it serves with no freeze. Break: the steps with
/// `--not-frozen` alone, or with no move.
#[test]
fn the_steps_bring_a_zone_back_with_no_restore() {
    for frozen in [true, false] {
        let dir = seeded_pair();
        frozen_lab(&dir);
        let journal = lab_journal(&dir);
        let bytes = std::fs::read(&journal).unwrap();
        let (mut header, length) = zone::journal::Header::read(&bytes).unwrap();
        header.base_checksum[0] ^= 1;
        let mut changed = Vec::new();
        header.write(&mut changed);
        changed.extend_from_slice(&bytes[length..]);
        changed.extend_from_slice(&[0xff; 64]);
        std::fs::write(&journal, &changed).unwrap();
        let (manager, live, _) = a_start(&dir, NOW + 100);
        let stop = stop_in(&live, "lab-test").unwrap().unwrap();
        let edit = refused_edit(&dir, &manager, NOW + 110);
        let serial = served(&live, "lab-test").0;
        drop((manager, live));
        let steps = journal_aside(&lab());
        for text in refused_commands(&dir).into_iter().chain([stop, edit]) {
            assert!(text.contains(&steps), "{text}");
        }
        edit_lab(&dir);

        std::fs::rename(&journal, journal.with_extension("jnl.aside")).unwrap();
        let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
        let (id, origin) = (
            crate::command::tests::id("remake"),
            crate::command::tests::by_hand(),
        );
        let command = state::JournalCommand {
            id: &id,
            origin: &origin,
            by: &tadoru_core::Acting::server(),
            summary: "zone journal remake lab-test",
            now: UnixSeconds::new(NOW + 150),
        };
        let decision = manager.stopped().decide_remake(&lab()).unwrap();
        let crate::command::RemakeDecision::Remake(made) = decision else {
            panic!("a remake");
        };
        assert!(made.freeze_line().is_some(), "the remake asks for it");
        manager.stopped().make_remake(made, &command).unwrap();
        let stated = match frozen {
            true => Stated::FrozenAt(Serial::new(serial)),
            false => Stated::NotFrozen,
        };
        let now = UnixSeconds::new(NOW + 160);
        let decision = manager.stopped().decide_statement(&lab(), stated, now);
        let StatementDecision::Statement(statement) = decision.unwrap() else {
            panic!("a statement to make");
        };
        let settle = crate::command::tests::id("settle-lab");
        manager
            .stopped()
            .make_statement(
                statement,
                &settle,
                ("uid:1000", &tadoru_core::Acting::server()),
                now,
            )
            .unwrap();
        drop(manager);

        let (manager, live, _) = a_start(&dir, NOW + 200);
        crate::watcher::Reconciler::new(Arc::clone(&manager))
            .reconcile(UnixSeconds::new(NOW + 210))
            .unwrap();
        assert_eq!(stop_in(&live, "lab-test"), Some(None));
        assert_eq!(served(&live, "lab-test").0 > serial, !frozen);
        let refused = manager.frozen.lock().unwrap().contains_key(&lab());
        assert_eq!(refused, frozen);
    }
}
