//! The serial witness of a restore: the preflight
//! before the mark, the order of the settles, the merge after the files and the mark.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use dns_proto::Serial;
use state::{StoreError, WitnessFound, WitnessWrite};
use tadoru_core::UnixSeconds;

use super::*;
use crate::command::witness::{RestoreStage, WitnessHereKind, WitnessRestore, WitnessRestoreError};

/// The copy of the witness of `dir` that a backup carries, opened as a restore opens it, with the
/// directory that holds it.
pub(super) fn copy_of(dir: &tempfile::TempDir) -> (tempfile::TempDir, SerialWitness) {
    let copy = tempfile::tempdir().unwrap();
    state::backup::online_backup(
        &state_root(dir).join(state::witness::FILE),
        &copy.path().join(state::witness::FILE),
    )
    .unwrap();
    let opened = SerialWitness::open_copy(copy.path()).unwrap();
    (copy, opened)
}

/// A ledger of its own, as the staged `control.sqlite` of an archive.
pub(super) fn ledger() -> (tempfile::TempDir, ControlStore) {
    let dir = tempfile::tempdir().unwrap();
    let ledger = ControlStore::open(dir.path()).unwrap();
    (dir, ledger)
}

/// A node that served `example.test` through one start, stopped again.
pub(super) fn served_node() -> tempfile::TempDir {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    dir
}

/// The served row of `name` at F and W `serial`.
pub(super) fn served_row(name: &str, serial: u32) -> WitnessRow {
    WitnessRow {
        apex: wire(name),
        first: Serial::new(serial),
        serial: Serial::new(serial),
        digest: Some([7; 32]),
        digest_version: 1,
        state: WitnessState::Served,
        zone_id: None,
        served_at: UnixSeconds::new(NOW),
        max_expire: Some(604_800),
        spent_at: None,
    }
}

/// A store under `dir` with `count` served rows of the names `<prefix>N.test`.
fn store_of(dir: &std::path::Path, prefix: &str, count: usize) -> SerialWitness {
    let (store, _) = SerialWitness::open(dir).unwrap();
    let writes: Vec<WitnessWrite> = (0..count)
        .map(|n| WitnessWrite::Serve(served_row(&format!("{prefix}{n}.test"), 40)))
        .collect();
    for batch in writes.chunks(10_000) {
        store.record(batch).unwrap();
    }
    store
}

/// A witness here of 60,000 apexes and a copy of 60,000 others: the preflight refuses with the
/// count over the limit and the reset, and the witness here keeps every row. The control: 50,000
/// and 50,000 pass. Break: give the refusal of the store as it stands, which names no way out.
#[test]
fn the_preflight_refuses_a_union_past_the_limit_with_its_way_out_and_changes_nothing() {
    for (each, refused) in [(60_000, true), (50_000, false)] {
        let here = tempfile::tempdir().unwrap();
        let local = store_of(here.path(), "here", each);
        let before = local.read_all().unwrap();
        drop(local);
        let there = tempfile::tempdir().unwrap();
        let copy = store_of(there.path(), "there", each);
        let (_ledger_dir, ledger_here) = ledger();
        let (_staged_dir, staged) = ledger();
        let scratch = tempfile::tempdir().unwrap();
        let restore = WitnessRestore {
            state_root: here.path(),
            ledger: &ledger_here,
            copy: Some(&copy),
            now: NOW,
        };
        let preflight = restore.preflight(&staged, false, scratch.path());
        let (local, _) = SerialWitness::open(here.path()).unwrap();
        assert_eq!(local.read_all().unwrap(), before, "{each}");
        match refused {
            true => {
                let error = preflight.unwrap_err();
                assert!(
                    matches!(
                        &error.error,
                        WitnessRestoreError::Merge(StoreError::WitnessFull { .. })
                    ),
                    "{error}"
                );
                let text = error.to_string();
                assert!(text.contains("20000 over its limit of 100000"), "{text}");
                assert!(text.contains("tadoru zone witness reset <apex>"), "{text}");
            }
            false => {
                let preflight = preflight.unwrap();
                assert_eq!(preflight.here, WitnessHereKind::Own { lost: false });
                assert_eq!(preflight.rows.len(), 2 * each);
            }
        }
    }
}

/// Each refusal of a merge names its way out: a reset of the row here, the earliest deadline of the
/// quarantine with no reset, or another archive for damage of the copy or one id of two intents.
#[test]
fn each_refusal_of_a_merge_names_its_way_out() {
    let cases = [
        (
            StoreError::WitnessCommandConflict {
                command: String::from("42"),
            },
            "Restore another archive",
        ),
        (
            StoreError::WitnessAppliedFull {
                entries: 99_001,
                limit: 99_000,
            },
            "30 days after its command settles",
        ),
        (
            StoreError::WitnessCopyPastBound {
                apex: String::from("home.arpa."),
                first: 0,
                serial: 1 << 31,
            },
            "Restore another archive",
        ),
        (
            StoreError::WitnessPastBound {
                apex: String::from("home.arpa."),
                wire: wire("home.arpa"),
                first: 0,
                serial: 1 << 31,
            },
            "tadoru zone witness reset home.arpa.",
        ),
        (
            StoreError::QuarantineUnionFull {
                rows: 100_001,
                limit: 100_000,
                earliest: NOW + 60,
            },
            "the first one goes at",
        ),
        (
            StoreError::QuarantineCopyPastBound {
                apex: String::from("home.arpa."),
                until: NOW,
                bound: NOW,
            },
            "Restore another archive",
        ),
    ];
    for (error, way_out) in cases {
        let text = WitnessRestoreError::Merge(error).to_string();
        assert!(text.contains(way_out), "{way_out}: {text}");
    }
}

/// The preflight settles an audit row of this node that a crash left at `received` against the
/// ledger here: `failed` where its rows did not land, and `applied` where they did. A run again,
/// where the mark of an unfinished restore stands, settles a row at `received` of the ledger in
/// place as `unknown` first, since that ledger can be the archive's. Break: settle by the entries
/// on a run again, and the row reads `failed`.
#[test]
fn the_preflight_settles_the_audit_rows_of_this_node_first() {
    for (landed, rerun, state) in [
        (false, false, AuditState::Failed),
        (true, false, AuditState::Applied),
        (false, true, AuditState::Unknown),
    ] {
        let dir = served_node();
        let control = ControlStore::open(&state_root(&dir)).unwrap();
        let command = [0x42; 16];
        super::commands::raised_by_hand(&dir, &control, command, 50, NOW + 1, landed);
        let (_staged_dir, staged) = ledger();
        let scratch = tempfile::tempdir().unwrap();
        let restore = WitnessRestore {
            state_root: &state_root(&dir),
            ledger: &control,
            copy: None,
            now: NOW + 2,
        };
        let preflight = restore.preflight(&staged, rerun, scratch.path()).unwrap();
        let settled: Vec<_> = preflight
            .settled
            .iter()
            .map(|settled| (settled.command, settled.state))
            .collect();
        assert_eq!(
            settled,
            [(command, state)],
            "landed {landed}, rerun {rerun}"
        );
        assert_eq!(
            control
                .witness_command(command)
                .unwrap()
                .map(|audit| audit.state),
            Some(state)
        );
    }
}

/// An archive whose copy holds the mark of a lost history, restored onto a node with no such mark:
/// the merge sets the mark here, and a zone at an apex with no row stops until `accept`. The
/// control: a copy with no such mark leaves the history here, and the new zone serves.
#[test]
fn a_copy_with_a_lost_history_stops_each_apex_with_no_row_until_accept() {
    for lost in [true, false] {
        let dir = served_node();
        let there = tempfile::tempdir().unwrap();
        let copy = match lost {
            true => SerialWitness::lost_scratch(there.path(), UnixSeconds::new(NOW - 50)).unwrap(),
            false => SerialWitness::open(there.path()).unwrap().0,
        };
        let control = ControlStore::open(&state_root(&dir)).unwrap();
        let restored = WitnessRestore {
            state_root: &state_root(&dir),
            ledger: &control,
            copy: Some(&copy),
            now: NOW + 1,
        }
        .merge()
        .unwrap();
        assert_eq!(restored.merge.unwrap().marked_lost, lost);
        assert_eq!(restored.found, Some(WitnessFound::Marked));
        drop(control);
        let (manager, live, _witness, replayed) = started(&dir, NOW + 10, |_| {});
        replayed.unwrap();
        add_zone(&manager, "other", 7, NOW + 11);
        let stop = stop_in(&live, "other-test").unwrap();
        assert_eq!(stop_in(&live, "example-test"), Some(None), "lost {lost}");
        match lost {
            false => assert_eq!(stop, None),
            true => {
                let stop = stop.unwrap();
                assert!(stop.starts_with("witness-history-lost: "), "{stop}");
                drop(manager);
                ConfigManager::open(&roots_of(&dir))
                    .unwrap()
                    .witness()
                    .accept_witness(None, "uid:1000", NOW + 20)
                    .unwrap();
                let (manager, live, _witness, replayed) = started(&dir, NOW + 30, |_| {});
                replayed.unwrap();
                assert_eq!(stop_in(&live, "other-test"), Some(None));
                drop(manager);
            }
        }
    }
}

/// A node with no witness of its own, and an archive with a copy: the merge makes the store with
/// the mark of a lost history, each restored zone stops fenced, and `accept` lifts it. The control:
/// the same copy restored onto the node that made it serves.
#[test]
fn a_node_with_no_witness_of_its_own_stops_each_restored_zone_until_accept() {
    let origin = served_node();
    for own in [false, true] {
        let dir = match own {
            true => served_node(),
            false => {
                let (dir, manager, _live) = serving();
                drop(manager);
                dir
            }
        };
        let (_copy_dir, copy) = match own {
            true => copy_of(&dir),
            false => copy_of(&origin),
        };
        let control = ControlStore::open(&state_root(&dir)).unwrap();
        let restored = WitnessRestore {
            state_root: &state_root(&dir),
            ledger: &control,
            copy: Some(&copy),
            now: NOW + 1,
        }
        .merge()
        .unwrap();
        drop(control);
        let (manager, live, _witness, replayed) = started(&dir, NOW + 10, |_| {});
        replayed.unwrap();
        let stop = stop_in(&live, "example-test").unwrap();
        drop(manager);
        if own {
            assert_eq!(restored.found, Some(WitnessFound::Marked));
            assert_eq!(stop, None);
            continue;
        }
        assert_eq!(
            restored.found,
            Some(WitnessFound::Unowned { moved: Vec::new() })
        );
        let rows = rows_of(&dir);
        assert_eq!(rows.rows[0].state, WitnessState::Fenced);
        let stop = stop.unwrap();
        assert!(stop.starts_with("witness-fenced: "), "{stop}");
        ConfigManager::open(&roots_of(&dir))
            .unwrap()
            .witness()
            .accept_witness(None, "uid:1000", NOW + 20)
            .unwrap();
        let (manager, live, _witness, replayed) = started(&dir, NOW + 30, |_| {});
        replayed.unwrap();
        assert_eq!(stop_in(&live, "example-test"), Some(None));
        drop(manager);
    }
}

/// With no copy and no witness, the restore makes no store and writes no mark, so the next start
/// is the first start of this build. With the mark in the ledger, the witness is lost, and the
/// restore makes it again as a start does. A store with no mark gets the mark. The control: a copy
/// makes the store. Break: make a store for a node with neither, and the first case finds a file.
#[test]
fn a_restore_writes_the_witness_and_its_mark_only_where_a_store_stands_or_comes() {
    let origin = served_node();
    let (_copy_dir, copy) = copy_of(&origin);
    for case in ["neither", "copy", "mark", "store"] {
        let (dir, manager, _live) = serving();
        drop(manager);
        let control = ControlStore::open(&state_root(&dir)).unwrap();
        match case {
            "mark" => {
                control
                    .mark_witness_since(UnixSeconds::new(NOW - 10))
                    .unwrap();
            }
            "store" => drop(SerialWitness::open(&state_root(&dir)).unwrap()),
            _ => {}
        }
        let restored = WitnessRestore {
            state_root: &state_root(&dir),
            ledger: &control,
            copy: (case == "copy").then_some(&copy),
            now: NOW + 1,
        }
        .merge()
        .unwrap();
        let file = state_root(&dir).join(state::witness::FILE);
        match case {
            "neither" => {
                assert_eq!(restored.found, None);
                assert!(!restored.marked);
                assert!(!file.exists());
                assert_eq!(control.witness_since().unwrap(), None);
            }
            "copy" => assert!(matches!(restored.found, Some(WitnessFound::Unowned { .. }))),
            "mark" => assert!(matches!(restored.found, Some(WitnessFound::Lost { .. }))),
            _ => assert_eq!(restored.found, Some(WitnessFound::Unmarked)),
        }
        if case != "neither" {
            assert!(restored.marked, "{case}");
            assert!(control.witness_since().unwrap().is_some(), "{case}");
        }
        drop(control);
        let (manager, _live, witness, replayed) = started(&dir, NOW + 10, |_| {});
        replayed.unwrap();
        let first = matches!(witness.found, WitnessFound::First);
        assert_eq!(first, case == "neither", "{case}: {:?}", witness.found);
        assert_eq!(
            witness.history_lost,
            case == "copy" || case == "mark",
            "{case}"
        );
        drop(manager);
    }
}

/// Put the ledger at `staged` in place in the state root of `dir`, as the files of a restore go.
fn put_ledger(dir: &tempfile::TempDir, staged: &std::path::Path) {
    for side in ["", "-wal", "-shm"] {
        let _ =
            std::fs::remove_file(state_root(dir).join(format!("{}{side}", state::control::FILE)));
    }
    state::backup::online_backup(
        &staged.join(state::control::FILE),
        &state_root(dir).join(state::control::FILE),
    )
    .unwrap();
}

/// A node whose witness is lost, restored from an archive whose ledger holds no mark and that
/// carries no copy: the preflight writes the mark into the staged ledger, so the merge reads the
/// loss and makes the store again, and the next start keeps the lost history. The control: a node
/// with no mark comes back as a first start. Break: write no mark into the staged ledger, and the
/// lost node comes back as a first start too.
#[test]
fn a_lost_witness_stays_lost_over_an_archive_with_no_mark() {
    for lost in [true, false] {
        let dir = match lost {
            true => {
                let dir = served_node();
                std::fs::remove_file(state_root(&dir).join(state::witness::FILE)).unwrap();
                dir
            }
            false => {
                let (dir, manager, _live) = serving();
                drop(manager);
                dir
            }
        };
        // The archive: the ledger of this node, with no mark, as a build before the witness left it.
        let staged_dir = tempfile::tempdir().unwrap();
        state::backup::online_backup(
            &state_root(&dir).join(state::control::FILE),
            &staged_dir.path().join(state::control::FILE),
        )
        .unwrap();
        rusqlite::Connection::open(staged_dir.path().join(state::control::FILE))
            .unwrap()
            .execute("DELETE FROM witness_since", [])
            .unwrap();
        let staged = ControlStore::open(staged_dir.path()).unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let preflight = {
            let control = ControlStore::open(&state_root(&dir)).unwrap();
            WitnessRestore {
                state_root: &state_root(&dir),
                ledger: &control,
                copy: None,
                now: NOW + 1,
            }
            .preflight(&staged, false, scratch.path())
            .unwrap()
        };
        assert_eq!(preflight.lost, lost);
        assert_eq!(staged.witness_since().unwrap().is_some(), lost);
        drop(staged);
        put_ledger(&dir, staged_dir.path());
        let control = ControlStore::open(&state_root(&dir)).unwrap();
        let restored = WitnessRestore {
            state_root: &state_root(&dir),
            ledger: &control,
            copy: None,
            now: NOW + 2,
        }
        .merge()
        .unwrap();
        drop(control);
        let (manager, _live, witness, replayed) = started(&dir, NOW + 10, |_| {});
        replayed.unwrap();
        drop(manager);
        match lost {
            true => {
                assert!(matches!(restored.found, Some(WitnessFound::Lost { .. })));
                assert!(witness.history_lost);
            }
            false => {
                assert_eq!(restored.found, None);
                assert_eq!(witness.found, WitnessFound::First);
            }
        }
    }
}

/// A store under `dir` whose one row lies at 2^31 from its first serial, which no write makes.
fn past_the_bound_copy(dir: &std::path::Path) -> SerialWitness {
    let (copy, _) = SerialWitness::open(dir).unwrap();
    copy.write_row_as_is(&WitnessRow {
        first: Serial::new(0),
        serial: Serial::new(1 << 31),
        ..served_row("far.test", 0)
    })
    .unwrap();
    copy
}

/// The settles that a step wrote before a later refusal stand, and the refusal carries them for
/// their lines, in the preflight and in the merge. The control: a copy that merges gives the same
/// settles. Break: give the refusal with no settles.
#[test]
fn the_settles_before_a_refusal_come_with_it() {
    for refused in [true, false] {
        let dir = served_node();
        let control = ControlStore::open(&state_root(&dir)).unwrap();
        let command = [0x42; 16];
        super::commands::raised_by_hand(&dir, &control, command, 50, NOW + 1, false);
        let there = tempfile::tempdir().unwrap();
        let copy = match refused {
            true => past_the_bound_copy(there.path()),
            false => SerialWitness::open(there.path()).unwrap().0,
        };
        let (_staged_dir, staged) = ledger();
        let scratch = tempfile::tempdir().unwrap();
        let restore = WitnessRestore {
            state_root: &state_root(&dir),
            ledger: &control,
            copy: Some(&copy),
            now: NOW + 2,
        };
        let settled = match restore.preflight(&staged, false, scratch.path()) {
            Ok(preflight) => preflight.settled,
            Err(error) => {
                assert!(refused, "{error}");
                assert!(
                    matches!(
                        error.error,
                        WitnessRestoreError::Merge(StoreError::WitnessCopyPastBound { .. })
                    ),
                    "{error}"
                );
                error.settled
            }
        };
        let states: Vec<_> = settled.iter().map(|one| (one.command, one.state)).collect();
        assert_eq!(states, [(command, AuditState::Failed)], "refused {refused}");

        // The merge, over a ledger with a row at `received` of the archive.
        let other = [0x43; 16];
        super::commands::raised_by_hand(&dir, &control, other, 60, NOW + 3, false);
        let settled = match restore.merge() {
            Ok(restored) => restored.settled,
            Err(error) => {
                assert!(refused, "{error}");
                error.settled
            }
        };
        let states: Vec<_> = settled.iter().map(|one| (one.command, one.state)).collect();
        assert_eq!(states, [(other, AuditState::Unknown)], "refused {refused}");
    }
}

/// A name of the witness here that is not the state root's alone names the way out of where the
/// restore stands: the restore again before the mark, the same archive again on a run again and
/// after the files.
#[test]
fn a_name_of_the_witness_here_names_the_way_out_of_its_stage() {
    let dir = served_node();
    let outside = tempfile::tempdir().unwrap();
    let elsewhere = outside.path().join("elsewhere");
    std::fs::rename(state_root(&dir).join(state::witness::FILE), &elsewhere).unwrap();
    std::fs::hard_link(&elsewhere, state_root(&dir).join(state::witness::FILE)).unwrap();
    let control = ControlStore::open(&state_root(&dir)).unwrap();
    let (_staged_dir, staged) = ledger();
    let scratch = tempfile::tempdir().unwrap();
    let restore = WitnessRestore {
        state_root: &state_root(&dir),
        ledger: &control,
        copy: None,
        now: NOW + 2,
    };
    let texts = [
        (
            RestoreStage::Preflight,
            restore
                .preflight(&staged, false, scratch.path())
                .unwrap_err(),
            "Nothing was replaced",
        ),
        (
            RestoreStage::Rerun,
            restore
                .preflight(&staged, true, scratch.path())
                .unwrap_err(),
            "still unfinished",
        ),
        (
            RestoreStage::Merge,
            restore.merge().unwrap_err(),
            "are in place",
        ),
    ];
    for (stage, refused, said) in texts {
        assert!(
            matches!(refused.error, WitnessRestoreError::NotPlain { stage: at, .. } if at == stage),
            "{refused}"
        );
        let text = refused.to_string();
        assert!(text.contains(said), "{stage:?}: {text}");
        assert!(!text.contains("run the command again"), "{text}");
    }
}
