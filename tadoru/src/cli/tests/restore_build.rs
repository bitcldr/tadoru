//! `tadoru restore` on its build: the preflight runs on copies and on the build alone, so the files
//! of the node keep each byte until the mark, and the build is published after every other file.
//! The ledger is the part `control` of the build.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::restore_witness::empty_roots;
use super::witness_commands::a_start;
#[cfg(debug_assertions)]
use super::witness_commands::{audit_ids, audit_state};
use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::{RESTORE_STOPS_AT, restore};
use crate::cli::zone_command::ZoneWitnessCommand;
use config::WitnessCommandStop as Stop;
use dns_proto::Serial;
use state::{AppliedState, AuditState};

/// The apex of no zone in wire form, whose row a `raise` writes.
const OTHER: &[u8] = b"\x05other\x04test\x00";

/// A raise of `other.test` to `serial`.
fn raise(serial: u32) -> ZoneWitnessCommand {
    ZoneWitnessCommand::Raise {
        apex: String::from("other.test"),
        serial,
        max_expire: Some(3600),
        old_serials: None,
    }
}

/// The last serial of the row of `apex` in the witness of `roots`, or `None`.
fn serial_of(roots: &Roots, apex: &[u8]) -> Option<Serial> {
    let store = state::testing::witness(&roots.state.path).unwrap();
    let rows = store.read_all().unwrap().rows;
    rows.into_iter()
        .find(|row| row.apex == apex)
        .map(|row| row.serial)
}

/// A node that served `home.arpa` through one start, and an archive of it taken while its witness
/// held a row of `other.test` at 40, which a reset then forgot. Only the merge of the copy brings
/// that row back.
fn archived_with_other() -> (tempfile::TempDir, Roots, PathBuf) {
    let (dir, roots) = adopted_with_zone(ZONE);
    a_start(&roots);
    witness::run(&roots, raise(40)).unwrap();
    let archive = dir.path().join("node.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let forget = ZoneWitnessCommand::Reset {
        apex: String::from("other.test"),
    };
    witness::run(&roots, forget).unwrap();
    assert_eq!(serial_of(&roots, OTHER), None);
    (dir, roots, archive)
}

/// The names that a run leaves in the state root and that no finished run leaves: a build and a
/// marker.
fn leftovers(roots: &Roots) -> Vec<String> {
    std::fs::read_dir(&roots.state.path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| {
            name.starts_with(state::state_file::BUILD_PREFIX)
                || name.starts_with(state::publish::RESTORE_FILE)
                || name.starts_with(state::publish::MARKER)
        })
        .collect()
}

/// f1: a restore over an absent, a valid and a damaged state file of the node, with the ledger
/// still a file of its own, ends with the build published: the row that only the copy of the
/// archive holds stands, the file of the node went aside where one stood, and no build and no
/// marker are left. Break: merge into the state file of the node in place.
#[test]
fn a_restore_over_each_kind_of_node_file_publishes_its_build() {
    for kind in ["absent", "valid", "damaged"] {
        let (dir, node, archive) = archived_with_other();
        let fresh = tempfile::tempdir().unwrap();
        let roots = match kind {
            "absent" => empty_roots(fresh.path()),
            _ => node.clone(),
        };
        if kind == "damaged" {
            rusqlite::Connection::open(roots.state.path.join(state::STATE_FILE))
                .unwrap()
                .execute_batch("DELETE FROM store")
                .unwrap();
        }
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        assert!(!state::backup::unfinished(&roots.state.path), "{kind}");
        assert_eq!(leftovers(&roots), Vec::<String>::new(), "{kind}");
        assert_eq!(serial_of(&roots, OTHER), Some(Serial::new(40)), "{kind}");
        let aside = roots.state.path.join("state.sqlite.replaced");
        assert_eq!(aside.exists(), kind != "absent", "{kind}");
        drop(dir);
    }
}

/// The bytes of the state file of the node, which holds its ledger, with its side files.
fn node_files(roots: &Roots) -> Vec<(String, Option<Vec<u8>>)> {
    let mut found = Vec::new();
    for side in ["", "-wal", "-journal"] {
        let name = format!("{}{side}", state::STATE_FILE);
        found.push((
            name.clone(),
            std::fs::read(roots.state.path.join(&name)).ok(),
        ));
    }
    found
}

/// f2: a run that stops after its preflight, over a node with an audit row at `received` and its
/// open entry, which the settle of the preflight settles, leaves the state file of the node, which
/// holds its ledger, the same byte for byte: the settle, the prunes and the merge ran on copies and
/// on the build. The baseline is taken before the call of the restore. Breaks: settle on the ledger
/// of the node; merge into the state file of the node.
#[test]
fn a_failed_run_leaves_each_file_of_the_node_as_it_was() {
    let (_dir, roots, archive) = archived_with_other();
    config::stop_next_witness_command_for_tests(Stop::AfterStepTwo);
    witness::run(&roots, raise(30)).unwrap_err();
    let before = node_files(&roots);
    RESTORE_STOPS_AT.with(|at| at.set(Some("after the preflight")));
    let stopped = restore(&roots, &archive, None, true, "0.1.0");
    RESTORE_STOPS_AT.with(|at| at.set(None));
    assert!(stopped.unwrap_err().contains("after the preflight"));
    for ((name, after), (_, was)) in node_files(&roots).iter().zip(&before) {
        assert!(after == was, "{name} changed");
    }
    assert!(!state::backup::unfinished(&roots.state.path));
    // A run again deletes the build that the stop left, and ends.
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert_eq!(leftovers(&roots), Vec::<String>::new());
}

/// f3: an archive that replaces the ledger, over a node with an audit row at `received` that the
/// archive does not hold, and its open entry: the entry settles by the audit row of the node,
/// `applied`, and the ledger after the restore holds the rows of the archive alone. Break: settle
/// the witness of the node against the ledger of the archive, and the entry settles `unknown`.
#[cfg(debug_assertions)]
#[test]
fn the_witness_of_the_node_settles_by_the_audit_rows_of_the_node() {
    let (_dir, roots, archive) = archived_with_other();
    let archived = audit_ids(&roots);
    config::stop_next_witness_command_for_tests(Stop::AfterStepTwo);
    witness::run(&roots, raise(30)).unwrap_err();
    let id = *audit_ids(&roots)
        .iter()
        .find(|id| !archived.contains(id))
        .unwrap();
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    let store = state::testing::witness(&roots.state.path).unwrap();
    let entry = store.applied(id).unwrap().map(|entry| entry.settled);
    assert_eq!(entry, Some(AppliedState::Applied));
    assert!(!audit_ids(&roots).contains(&id));
    assert_eq!(audit_state(&roots, id), None::<AuditState>);
}

/// f3 with a stop after the mark, then a run again of the same archive: the run again settles no
/// audit row of the node as `unknown` in its copy of the ledger of the node, so the entry still
/// settles by the audit row of the node, `applied`. Break: the preflight of a run again settles the
/// rows at `received` of that copy, and the entry settles `unknown`.
#[cfg(debug_assertions)]
#[test]
fn a_run_again_after_the_mark_settles_by_the_audit_rows_of_the_node() {
    let (_dir, roots, archive) = archived_with_other();
    let archived = audit_ids(&roots);
    config::stop_next_witness_command_for_tests(Stop::AfterStepTwo);
    witness::run(&roots, raise(30)).unwrap_err();
    let id = *audit_ids(&roots)
        .iter()
        .find(|id| !archived.contains(id))
        .unwrap();
    RESTORE_STOPS_AT.with(|at| at.set(Some("after the mark")));
    let stopped = restore(&roots, &archive, None, true, "0.1.0");
    RESTORE_STOPS_AT.with(|at| at.set(None));
    assert!(stopped.unwrap_err().contains("after the mark"));
    assert!(state::backup::unfinished(&roots.state.path));
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    let store = state::testing::witness(&roots.state.path).unwrap();
    let entry = store.applied(id).unwrap().map(|entry| entry.settled);
    assert_eq!(entry, Some(AppliedState::Applied));
}

/// A run with `--yes` deletes the folder of a check that a crash left in the state root, which
/// holds a copy of the accounts of the node, and a preview deletes none. Break: the run deletes no
/// such folder.
#[test]
fn a_run_deletes_the_folder_of_a_check_that_a_crash_left() {
    let (_dir, roots, archive) = archived_with_other();
    let left = roots
        .state
        .path
        .join(format!("{}left", state::state_file::SCRATCH_PREFIX));
    std::fs::create_dir(&left).unwrap();
    std::fs::write(left.join(state::STATE_FILE), b"the accounts of the node").unwrap();
    let mut said = Vec::new();
    crate::cli::restore::restore_reporting(&roots, &archive, None, false, "0.1.0", &mut said)
        .unwrap();
    assert!(
        left.join(state::STATE_FILE).exists(),
        "the preview deleted it"
    );
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(!left.exists(), "the run left it");
}

/// f9: a restore over a state root that holds no state file beside `generations/current`, from an
/// archive that replaces the ledger and carries no witness: the
/// node mark is unknown, so the witness comes back with the mark of a lost history, and it stands
/// after a start. The control: the same archive over a root that shows a first start gets no
/// witness, and its start is a first start with no mark. Break: read no ledger as a first start.
#[test]
fn no_ledger_beside_a_generation_gives_the_mark_of_a_lost_history() {
    for first in [false, true] {
        let (dir, source) = adopted_with_zone(ZONE);
        let archive = dir.path().join("bare.tar.gz");
        archive_with_no_witness(&source, &archive);
        let fresh = tempfile::tempdir().unwrap();
        let roots = match first {
            true => empty_roots(fresh.path()),
            false => {
                let (other, roots) = adopted_with_zone(ZONE);
                std::mem::forget(other);
                for side in ["", "-wal", "-shm"] {
                    let path = roots
                        .state
                        .path
                        .join(format!("{}{side}", state::STATE_FILE));
                    let _ = std::fs::remove_file(path);
                }
                roots
            }
        };
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        let lost = || {
            state::testing::witness(&roots.state.path)
                .ok()
                .and_then(|store| store.file().unwrap().history_lost)
        };
        assert_eq!(lost().is_some(), !first, "{first}");
        a_start(&roots);
        assert_eq!(lost().is_some(), !first, "{first}");
    }
}

/// The acts of a publication after which a stop leaves its marker in the state root: the place of
/// the marker to the sync of the rename, with no move of a side file, since the build has none.
const MARKED_ACTS: [usize; 6] = [3, 4, 8, 9, 10, 11];

/// f7: a preview at each state of the marker of a restore that a stop cut short changes no file and
/// says how to finish it. Then a run with `--yes` finishes the publication and goes on at the steps
/// after the files. A stop that leaves no marker fails the run with the words of the stop alone,
/// and the acts that leave one are those of [`MARKED_ACTS`]. Breaks: let the preview finish the
/// marker; no stop of the publication, and no act leaves a marker.
#[test]
fn a_preview_beside_a_marker_changes_nothing_and_the_run_finishes_it() {
    let mut marked = Vec::new();
    for act in 1..state::publish::ACTS_OF_A_PUBLICATION {
        let (_dir, roots, archive) = archived_with_other();
        state::publish::stop_after_act(act);
        let stopped = restore(&roots, &archive, None, true, "0.1.0");
        let marker = roots.state.path.join(state::publish::MARKER);
        let stop = "the test stops the publication here";
        if !marker.exists() {
            // The stop came before the marker or after its delete, or the act was skipped and the
            // run ended.
            if let Err(error) = stopped {
                assert!(error.contains(stop), "{act}: {error}");
            }
            continue;
        }
        let error = stopped.unwrap_err();
        assert!(error.contains(stop), "{act}: {error}");
        marked.push(act);
        let before = super::tree_of(&roots.state.path);
        let mut said = Vec::new();
        crate::cli::restore::restore_reporting(&roots, &archive, None, false, "0.1.0", &mut said)
            .unwrap();
        let said = String::from_utf8(said).unwrap();
        assert!(
            said.contains("Run the same restore with --yes"),
            "{act}: {said}"
        );
        assert_eq!(super::tree_of(&roots.state.path), before, "{act}");
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        assert!(!state::backup::unfinished(&roots.state.path), "{act}");
        assert_eq!(leftovers(&roots), Vec::<String>::new(), "{act}");
        assert_eq!(serial_of(&roots, OTHER), Some(Serial::new(40)), "{act}");
    }
    assert_eq!(marked, MARKED_ACTS);
}

/// A run again after a stop after the publication, when the build with the ledger of the archive
/// is in place: N is then a copy of the ledger that the first run put in, whose rows at `received`
/// its merge settled `unknown`. So the line of the command that the archive holds at `received`
/// says `unknown` in the run again, and no line says that it did not finish. The open entry of the
/// command settled `applied` in the first run, by the audit row of the node, before the
/// publication, and the run again keeps it. Break: the merge settles no row at `received` of L.
#[cfg(debug_assertions)]
#[test]
fn a_run_again_after_the_files_settles_the_rows_of_the_archive_unknown() {
    let (dir, roots) = adopted_with_zone(ZONE);
    a_start(&roots);
    witness::run(&roots, raise(40)).unwrap();
    let before = audit_ids(&roots);
    config::stop_next_witness_command_for_tests(Stop::AfterStepTwo);
    witness::run(&roots, raise(50)).unwrap_err();
    let id = *audit_ids(&roots)
        .iter()
        .find(|id| !before.contains(id))
        .unwrap();
    let archive = dir.path().join("node.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    RESTORE_STOPS_AT.with(|at| at.set(Some("after the publication")));
    let stopped = restore(&roots, &archive, None, true, "0.1.0");
    RESTORE_STOPS_AT.with(|at| at.set(None));
    let stopped = stopped.unwrap_err();
    assert!(stopped.contains("after the publication"), "{stopped}");
    let mut report = Vec::new();
    crate::cli::restore::restore_reporting(&roots, &archive, None, true, "0.1.0", &mut report)
        .unwrap();
    let report = String::from_utf8(report).unwrap();
    let command = format!("command {}", hex(id));
    let of_it: Vec<&str> = report
        .lines()
        .filter(|line| line.contains(&command))
        .collect();
    assert!(!of_it.is_empty(), "{report}");
    for line in &of_it {
        assert!(line.contains(" as unknown"), "{report}");
        assert!(!line.contains("which did not finish"), "{report}");
    }
    let store = state::testing::witness(&roots.state.path).unwrap();
    let entry = store.applied(id).unwrap().map(|entry| entry.settled);
    assert_eq!(entry, Some(AppliedState::Applied));
}

/// `id` in lower-case hex, as the lines of a settle name a command.
#[cfg(debug_assertions)]
fn hex(id: [u8; 16]) -> String {
    id.iter().map(|octet| format!("{octet:02x}")).collect()
}

/// Record a command in the ledger of the node, and leave it in the `-wal` of the state file alone:
/// the file and its side files as they were before the close of the ledger, which folds the log
/// in. Gives the id of the command.
#[cfg(debug_assertions)]
fn in_the_log_alone(roots: &Roots) -> String {
    let path = roots.state.path.join(state::STATE_FILE);
    let names = [String::new(), String::from("-wal"), String::from("-shm")];
    let control = state::testing::control(&roots.state.path).unwrap();
    let id = tadoru_core::CommandId::new("in-the-log").unwrap();
    control
        .record(
            &id,
            &tadoru_core::ChangeOrigin::Api {
                user: String::from("operator"),
            },
            "a command that only the log of the node holds",
            tadoru_core::UnixSeconds::new(10),
        )
        .unwrap();
    let held: Vec<Vec<u8>> = names
        .iter()
        .map(|side| std::fs::read(format!("{}{side}", path.display())).unwrap())
        .collect();
    drop(control);
    for (side, bytes) in names.iter().zip(held) {
        std::fs::write(format!("{}{side}", path.display()), bytes).unwrap();
    }
    String::from("in-the-log")
}

/// g14: a stop before the build goes to `state.sqlite.restore`, and a stop after it and before the
/// mark, each with an archive that carries no ledger and a command of the ledger of the node only
/// in the `-wal` of the node, then a run again. The `-wal` of the node still stands after the
/// stop, so the run again builds from the node's file whole, and the command ends in the ledger
/// of the new state file. Breaks: copy the file of the node with no `-wal`, and delete the `-wal`
/// of the node before the stop.
#[cfg(debug_assertions)]
#[test]
fn a_row_of_the_node_only_in_its_log_ends_in_the_new_ledger_across_a_stop() {
    for stop in ["before the build is placed", "after the preflight"] {
        let (dir, roots) = adopted();
        let archive = dir.path().join("no-ledger.tar.gz");
        super::restore_era::archive_with_no_ledger(&roots, &archive);
        let id = in_the_log_alone(&roots);
        let wal = roots.state.path.join(format!("{}-wal", state::STATE_FILE));
        let log = std::fs::read(&wal).unwrap();
        RESTORE_STOPS_AT.with(|at| at.set(Some(stop)));
        let stopped = restore(&roots, &archive, None, true, "0.1.0");
        RESTORE_STOPS_AT.with(|at| at.set(None));
        assert!(stopped.unwrap_err().contains(stop), "{stop}");
        assert_eq!(
            std::fs::read(&wal).ok().as_ref(),
            Some(&log),
            "{stop}: the log of the node stands as it was"
        );
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        let found: i64 = rusqlite::Connection::open(roots.state.path.join(state::STATE_FILE))
            .unwrap()
            .query_row(
                "SELECT count(*) FROM commands WHERE id = ?1",
                [id.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            found, 1,
            "{stop}: the command of the log of the node is in the new ledger"
        );
    }
}
