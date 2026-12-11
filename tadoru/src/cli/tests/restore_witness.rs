//! The serial witness of `tadoru restore` that the command line holds: the ledger that the restore
//! puts in place carries what the preflight wrote into it, a log that does not fold refuses before
//! the mark, and the dry run runs under the claim of the state root. The tests of the steps after
//! the call are in other files.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::{restore, restore_reporting};
use dns_proto::Serial;

/// [`adopted`] with an archive of it taken before its first start of the witness, so the ledger
/// of the archive holds no mark that the witness exists and the archive carries no copy. Then the
/// witness is made, as the first start of this build makes it, and lost where `lose` says.
fn lost_after_the_backup(lose: bool) -> (tempfile::TempDir, Roots, PathBuf) {
    let (dir, roots) = adopted();
    let archive = dir.path().join("before-the-witness.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    super::witness_commands::a_start(&roots);
    if lose {
        std::fs::remove_file(roots.state.path.join(state::STATE_FILE)).unwrap();
    }
    (dir, roots, archive)
}

/// Whether the witness of `roots` holds the mark of a lost history, as `list` reads it, or `None`
/// where it holds no store that reads.
fn history_lost(roots: &Roots) -> Option<bool> {
    match config::witness_list(roots).unwrap() {
        config::WitnessListing::Read { file, .. } => Some(file.history_lost.is_some()),
        _ => None,
    }
}

/// Where the witness of this node is lost, the preflight writes the mark that a witness exists into
/// the ledger of the archive, which held none, in its log. The restore folds that log into the file
/// before it puts the file in place, so the restored ledger holds the mark, and the merge reads the
/// loss: it makes the witness again with the mark of a lost history. The control: a node whose
/// witness stands keeps it, with no lost history. Break: keep the staged ledger open until its file
/// is in place, so the mark stays in the log of the staging directory, and no store stands after
/// the restore.
#[test]
fn the_mark_that_the_preflight_writes_reaches_the_state_root() {
    for lose in [true, false] {
        let (_dir, roots, archive) = lost_after_the_backup(lose);
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        let control = state::ControlStore::open(&roots.state.path).unwrap();
        assert!(control.witness_since().unwrap().is_some(), "{lose}");
        drop(control);
        assert_eq!(history_lost(&roots), Some(lose), "{lose}");
    }
}

/// A log of the staged ledger that does not fold into its file refuses the restore before its mark,
/// and replaces nothing. The control: the same archive again restores. Break: put the file in place
/// without the check of the fold.
#[cfg(debug_assertions)]
#[test]
fn a_ledger_whose_log_does_not_fold_refuses_before_the_mark() {
    let (_dir, roots, archive) = lost_after_the_backup(true);
    let root = &roots.state.path;
    let pointer = std::fs::read(root.join("generations/current")).unwrap();
    state::ControlStore::fail_next_close_for_tests();
    let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(
        refused.contains("could not be written whole in the staging directory")
            && refused.contains("a test failed the checkpoint")
            && refused.contains("Nothing was replaced"),
        "{refused}"
    );
    assert!(!state::backup::unfinished(root), "the mark of the restore");
    assert!(!root.join(state::STATE_FILE).exists(), "the merge ran");
    assert_eq!(
        std::fs::read(root.join("generations/current")).unwrap(),
        pointer
    );

    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert_eq!(history_lost(&roots), Some(true));
}

/// The dry run copies the stores as plain files, which is sound only while no writer of SQLite
/// runs, so it runs under the claim of the state root: a writer that tries to take the claim then,
/// as a start does, is refused. The control: the claim is free once the dry run ends. Break: run
/// the dry run before the claim.
#[test]
fn the_dry_run_runs_under_the_claim_of_the_state_root() {
    let (_dir, roots, archive) = lost_after_the_backup(false);
    let root = roots.state.path.clone();
    let taken: std::rc::Rc<std::cell::RefCell<Option<String>>> = std::rc::Rc::default();
    let seen = std::rc::Rc::clone(&taken);
    let run: Box<dyn FnMut()> = Box::new(move || {
        *seen.borrow_mut() = Some(match Owner::take(&root) {
            Ok(_) => String::from("taken"),
            Err(error) => error.to_string(),
        });
    });
    super::super::restore::RESTORE_RUNS_AT
        .with(|at| *at.borrow_mut() = Some(("before the dry run", run)));
    let previewed = restore(&roots, &archive, None, false, "0.1.0");
    super::super::restore::RESTORE_RUNS_AT.with(|at| *at.borrow_mut() = None);
    previewed.unwrap();
    let taken = taken.borrow().clone().expect("the dry run ran");
    assert_ne!(taken, "taken", "a writer took the claim during the dry run");
    assert!(
        Owner::take(&roots.state.path).is_ok(),
        "the claim stays held"
    );
}

/// The roots of an empty data directory, as on a new machine.
pub(super) fn empty_roots(dir: &Path) -> Roots {
    let decided = |name: &str| Decided {
        path: dir.join(name),
        source: Source::Flag,
    };
    Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    }
}

/// The copy of the archive reaches the merge: a restore onto a new machine, with no witness of its
/// own, makes one with the mark of a lost history, and the row of the zone of the archive comes in
/// fenced. No file of the copy is placed. The control: an archive taken before the first start of
/// the witness, with no copy and no mark, makes no witness there, so the next start is a first
/// start. Break: skip the merge of the copy.
#[test]
fn the_copy_of_an_archive_reaches_the_merge_on_a_new_machine() {
    for copied in [true, false] {
        let (dir, roots) = adopted_with_zone(ZONE);
        let archive = dir.path().join("node.tar.gz");
        if copied {
            super::witness_commands::a_start(&roots);
            backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        } else {
            // Before the first start: the ledger and no copy of the witness, as an older build
            // wrote the archive of a root with no state file.
            super::archive_with_no_witness(&roots, &archive);
        }
        let new = tempfile::tempdir().unwrap();
        let fresh = empty_roots(new.path());
        restore(&fresh, &archive, None, true, "0.1.0").unwrap();
        assert!(!fresh.state.path.join("witness-copy").exists(), "{copied}");
        match config::witness_list(&fresh).unwrap() {
            config::WitnessListing::Read { file, rows, .. } if copied => {
                assert!(file.history_lost.is_some());
                let row = rows
                    .rows
                    .iter()
                    .find(|row| row.apex == b"\x04home\x04arpa\x00")
                    .expect("the row of the archive");
                assert_eq!(
                    (row.serial, row.state),
                    (Serial::new(1), state::WitnessState::Fenced)
                );
            }
            config::WitnessListing::NotMade if !copied => {}
            other => panic!("{copied}: {other:?}"),
        }
    }
}

/// A restore with its report written to a buffer, and the report as text.
fn reported(roots: &Roots, archive: &Path) -> String {
    let mut report = Vec::new();
    restore_reporting(roots, archive, None, true, "0.1.0", &mut report).unwrap();
    String::from_utf8(report).unwrap()
}

/// On a new machine, the merge says what the preflight found: the node had no serial witness of its
/// own, and not that its witness was lost, although the ledger that the restore put in place holds
/// the mark of the archive. The control: a node whose witness was deleted says that it was lost.
/// Break: print the kind that the open of the merge found.
#[test]
fn the_merge_on_a_new_machine_says_that_the_node_had_no_witness() {
    let (dir, roots) = adopted_with_zone(ZONE);
    super::witness_commands::a_start(&roots);
    let archive = dir.path().join("node.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let new = tempfile::tempdir().unwrap();
    let said = reported(&empty_roots(new.path()), &archive);
    assert!(
        said.contains("this node had no serial witness of its own"),
        "{said}"
    );
    assert!(!said.contains("was lost"), "{said}");

    let (_dir, roots, archive) = lost_after_the_backup(true);
    let said = reported(&roots, &archive);
    assert!(
        said.contains("the serial witness of this node was lost"),
        "{said}"
    );
    assert!(!said.contains("of its own"), "{said}");
}
