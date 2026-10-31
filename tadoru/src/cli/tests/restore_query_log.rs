//! What a restore does when the probe of the staged query log leaves frames in its write-ahead
//! log (`10-web-console/06-query-log.md`). The check runs on the staged copy, as the restore runs it.

use state::telemetry::gate;

use super::*;

/// An archive with a version 9 log, taken by the backup and staged by the restore, goes through
/// `usable` and installs a log that opens at the latest version with its rows. The control of the test below.
#[test]
fn a_restore_of_an_archive_at_version_9_installs_an_upgraded_log() {
    let (dir, roots) = adopted();
    state::telemetry::write_old_log(&roots.state.path, 9, 50);
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), true, None, "0.1.0").unwrap();
    std::fs::remove_file(roots.state.path.join(state::telemetry::FILE)).unwrap();

    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    usable(&staged).unwrap();
    drop(staged);
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(gate::version(&roots.state.path).unwrap() > 9);
    let log =
        state::TelemetryStore::open(&roots.state.path, state::telemetry::Retention::default())
            .unwrap();
    assert_eq!(log.store.reader().unwrap().count().unwrap(), 50);
}

/// The size of the write-ahead log beside the query log under `root`.
fn wal_of(root: &Path) -> u64 {
    std::fs::metadata(root.join("telemetry.sqlite-wal")).map_or(0, |found| found.len())
}

/// Frames left in the staged write-ahead log would be lost at the install, which copies the main
/// file alone. A read held on the staged log keeps the checkpoint from cutting the frames that the
/// probe writes (they cannot exist before the probe, which is what writes them), and the checks
/// refuse, with frames left in the log, and say how to go on. The control has no reader and
/// passes. Break: drop the `settle` call, and the checks accept a file that mixes versions.
#[test]
fn frames_left_in_the_staged_log_stop_the_checks() {
    let (dir, roots) = adopted();
    state::telemetry::write_old_log(&roots.state.path, 9, 50);
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), true, None, "0.1.0").unwrap();

    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let root = staged.directory.path().join("state");
    let held = state::telemetry::hold_read(&root);
    let refused = usable(&staged).expect_err("frames are left");
    assert!(
        refused.contains("Free space on the disk of TMPDIR"),
        "{refused}"
    );
    assert!(refused.contains("Nothing was replaced"), "{refused}");
    assert!(
        wal_of(&root) > 0,
        "the refusal is for frames that are there"
    );
    drop(held);
    drop(staged);

    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    usable(&staged).unwrap();
}

/// The same refusal through the restore: it replaces nothing, and the state root is as it was.
/// Break: drop the `settle` call, and the restore installs the log.
#[test]
fn a_restore_with_frames_left_in_the_staged_log_changes_nothing() {
    let (dir, roots) = adopted();
    state::telemetry::write_old_log(&roots.state.path, 9, 50);
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), true, None, "0.1.0").unwrap();
    let log = std::fs::read(roots.state.path.join(state::telemetry::FILE)).unwrap();
    let ledger = std::fs::read(roots.state.path.join(state::control::FILE)).unwrap();

    let held = std::rc::Rc::new(std::cell::RefCell::new(Vec::<Box<dyn std::any::Any>>::new()));
    let keep = std::rc::Rc::clone(&held);
    STAGED_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |root: &Path| {
            keep.borrow_mut()
                .push(Box::new(state::telemetry::hold_read(root)));
        }));
    });
    let refused = restore(&roots, &archive, None, true, "0.1.0").expect_err("frames are left");
    assert!(refused.contains("could not be written whole"), "{refused}");
    held.borrow_mut().clear();

    assert!(!state::backup::unfinished(&roots.state.path));
    let after = std::fs::read(roots.state.path.join(state::telemetry::FILE)).unwrap();
    assert_eq!(after, log);
    let after = std::fs::read(roots.state.path.join(state::control::FILE)).unwrap();
    assert_eq!(after, ledger);
}
