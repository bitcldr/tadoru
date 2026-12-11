//! Every open of a database of `state`, through each way that it opens one: a state root under a
//! directory that is a link opens, and a link at the name of the database is refused. SQLite
//! refuses a link in any part of a path under `SQLITE_OPEN_NOFOLLOW`, so each open resolves the
//! directory first, and each open that sets its own flags is held to the flag by a case here.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use query_log::{Retention, TelemetryStore};
use state::{ControlStore, Owner, StoreError};

/// A state root `real/state` under the directory `real`, and the same root as `alias/state`,
/// where `alias` is a link to `real`.
fn linked(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let real = dir.join("real").join("state");
    std::fs::create_dir_all(&real).unwrap();
    std::os::unix::fs::symlink(dir.join("real"), dir.join("alias")).unwrap();
    (real, dir.join("alias").join("state"))
}

/// Put a link at `name` in `root`, to a copy of the file there in `elsewhere`, and give the
/// bytes of that copy.
fn swap_for_a_link(root: &Path, name: &str, elsewhere: &Path) -> Vec<u8> {
    std::fs::create_dir_all(elsewhere).unwrap();
    let target = elsewhere.join(name);
    std::fs::copy(root.join(name), &target).unwrap();
    std::fs::remove_file(root.join(name)).unwrap();
    for side in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(root.join(format!("{name}{side}")));
    }
    std::os::unix::fs::symlink(&target, root.join(name)).unwrap();
    std::fs::read(&target).unwrap()
}

/// The refusal of an open: the ledger refuses a link at the name of the state file as not the
/// state file, and the other opens refuse it as a file that does not open.
fn refused<T>(found: Result<T, StoreError>, what: &str) {
    let found = found.map(|_| ());
    assert!(
        matches!(
            found,
            Err(StoreError::Unopenable { .. } | StoreError::NotTheStateFile { .. })
        ),
        "{what}: {found:?}"
    );
}

/// The ledger, the read-only ledger, the lock of the owner both ways, the telemetry and its
/// reader, and both ends of the online backup, through a linked directory.
#[test]
fn every_open_takes_a_state_root_under_a_linked_directory() {
    let dir = tempfile::tempdir().unwrap();
    let (_real, root) = linked(dir.path());
    drop(ledger(&root));
    drop(ControlStore::open_read_only(&root).unwrap());
    drop(Owner::take(&root).unwrap());
    drop(Owner::take_existing(&root).unwrap());
    let telemetry = TelemetryStore::open(&root, Retention::default()).unwrap();
    drop(telemetry.store.reader().unwrap());
    drop(telemetry);
    state::backup::online_backup(&root.join(state::STATE_FILE), &root.join("copy.sqlite")).unwrap();
    assert!(root.join("copy.sqlite").exists());
}

/// A link at the name of the database is refused by each open that sets its own flags, and the
/// file it points at keeps its bytes.
#[test]
fn every_open_refuses_a_link_at_the_name_of_its_database() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    std::fs::create_dir_all(&root).unwrap();
    let elsewhere = dir.path().join("elsewhere");

    drop(ledger(&root));
    let before = swap_for_a_link(&root, state::STATE_FILE, &elsewhere);
    refused(ControlStore::open_read_only(&root), "the read-only ledger");
    refused(ControlStore::open(&root), "the ledger");
    refused(
        state::backup::online_backup(&root.join(state::STATE_FILE), &dir.path().join("a")),
        "the source of a backup",
    );
    assert_eq!(
        std::fs::read(elsewhere.join(state::STATE_FILE)).unwrap(),
        before
    );

    drop(Owner::take(&root).unwrap());
    let before = swap_for_a_link(&root, state::owner::FILE, &elsewhere);
    refused(Owner::take(&root), "the lock of the owner");
    refused(
        Owner::take_existing(&root),
        "the existing lock of the owner",
    );
    assert_eq!(
        std::fs::read(elsewhere.join(state::owner::FILE)).unwrap(),
        before
    );

    let telemetry = TelemetryStore::open(&root, Retention::default()).unwrap();
    let before = swap_for_a_link(&root, query_log::FILE, &elsewhere);
    refused(
        telemetry.store.reader().map(|_| ()),
        "the reader of the telemetry",
    );
    drop(telemetry);
    assert_eq!(
        std::fs::read(elsewhere.join(query_log::FILE)).unwrap(),
        before
    );

    let source = dir.path().join("source");
    std::fs::create_dir_all(&source).unwrap();
    drop(ledger(&source));
    let destination = dir.path().join("destination.sqlite");
    let nowhere = elsewhere.join("nowhere.sqlite");
    std::os::unix::fs::symlink(&nowhere, &destination).unwrap();
    refused(
        state::backup::online_backup(&source.join(state::STATE_FILE), &destination),
        "the destination of a backup",
    );
    assert!(!nowhere.exists());
}

/// The ledger of the state file of `state_root`, made as a start makes it where none stands.
fn ledger(state_root: &std::path::Path) -> state::ControlStore {
    let mut opened = state::state_file::open_at_start(state_root, &mut |_| {}).unwrap();
    opened.control().unwrap()
}
