//! The record of the place fails closed (task 18b of `11-console-parity/04-logs-and-stats.md`,
//! review PB-R-001): a start runs its store only where `telemetry.place` durably names it, so every
//! store that took rows is at the place that the file names or at its pending record. The mount is
//! a temporary directory with a fake of its kind and figures, as for the tests of task 16.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use super::place_file::{self, BootId, Cleanup, Step, hook};
use super::place_file_start_tests::{
    Roots, asked, directory, named, recorded, roots, rows, started, tmpfs,
};
use super::placing::{boot_for_tests, sync_fails_for_tests};
use super::*;

const BOOT: BootId = BootId::from_bytes([7; 16]);
const OTHER_BOOT: BootId = BootId::from_bytes([8; 16]);

/// The rows of the query log in the file of the store at `file`, read by a connection of its own,
/// or 0 where the file holds no table of rows yet.
fn rows_in(file: &Path) -> i64 {
    let connection = rusqlite::Connection::open(file).unwrap();
    connection
        .query_row("SELECT count(*) FROM queries", [], |row| row.get(0))
        .unwrap_or(0)
}

/// The file of the store at the place of `storage`.
fn store_at(roots: &Roots, storage: Storage) -> std::path::PathBuf {
    match storage {
        Storage::Disk => roots.state.join(FILE),
        Storage::Memory => directory(roots, recorded(roots).place.id()).join(FILE),
    }
}

fn unrecorded(telemetry: &Telemetry) -> bool {
    matches!(telemetry.store.off(), Some(Off::PlaceUnrecorded { .. }))
}

/// A change each way whose record fails before its rename, or after it at the sync of the state
/// root: the log is off at that start, and a row that comes is not written at the new place. The
/// file keeps its old text before the rename, and holds the new one after it. The next start runs
/// (review PB-R-007). Break: warn and go on where the write failed, as task 17 did, and the log is
/// ready.
#[test]
fn a_record_of_a_change_that_is_not_durable_keeps_the_log_off() {
    for (from, to) in [
        (Storage::Disk, Storage::Memory),
        (Storage::Memory, Storage::Disk),
    ] {
        for step in [Step::BeforeRename, Step::SyncDirectory] {
            let roots = roots();
            let _fake = tmpfs(&roots);
            let telemetry = started(asked(&roots, from));
            telemetry.log.record(named(1_000));
            assert_eq!(rows(&telemetry.store, 1), 1);
            drop(telemetry);
            let before = recorded(&roots);
            hook::arm(&roots.state, step, hook::Outcome::Fail);
            let telemetry = started(asked(&roots, to));
            assert!(
                unrecorded(&telemetry),
                "{from:?} {step:?}: {:?}",
                telemetry.store.off()
            );
            assert_ne!(telemetry.store.lifecycle(), Lifecycle::Ready);
            telemetry.log.record(named(2_000));
            drop(telemetry);
            match step {
                Step::BeforeRename => assert_eq!(recorded(&roots), before, "{from:?}"),
                _ => assert_eq!(
                    recorded(&roots).place.root(),
                    Root::of(to),
                    "{from:?} {step:?}"
                ),
            }
            let new = match to {
                Storage::Disk => roots.state.join(FILE),
                Storage::Memory => directory(&roots, before.place.id()).join(FILE),
            };
            assert_eq!(rows_in(&new), 0, "{from:?} {step:?}");
            let telemetry = started(asked(&roots, to));
            assert_eq!(
                telemetry.store.lifecycle(),
                Lifecycle::Ready,
                "{from:?} {step:?}"
            );
            assert_eq!(recorded(&roots).place.root(), Root::of(to));
        }
    }
}

/// A store in memory whose directory went with a reboot, and whose record of the new identity and
/// boot fails before its rename: the log is off, so no row goes into a store that the file names
/// with the identity and the boot of before (review PB-R-001). A second start records it, and the
/// log runs. Break: compare the root alone, and the first start takes rows.
#[test]
fn a_new_identity_after_a_reboot_that_is_not_durable_keeps_the_log_off() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    boot_for_tests::set(&roots.state, Some(BOOT));
    let telemetry = started(asked(&roots, Storage::Memory));
    telemetry.log.record(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    let before = recorded(&roots);
    assert_eq!(before.boot, Some(BOOT));
    // The reboot: a new boot, and the tmpfs empty.
    std::fs::remove_dir_all(directory(&roots, before.place.id())).unwrap();
    boot_for_tests::set(&roots.state, Some(OTHER_BOOT));
    hook::arm(&roots.state, Step::BeforeRename, hook::Outcome::Fail);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert!(unrecorded(&telemetry), "{:?}", telemetry.store.off());
    telemetry.log.record(named(2_000));
    drop(telemetry);
    assert_eq!(recorded(&roots), before);
    assert_eq!(rows_in(&store_at(&roots, Storage::Memory)), 0);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    assert_eq!(recorded(&roots).boot, Some(OTHER_BOOT));
}

/// A record that changes the pending record alone, and fails: the file still names the store that
/// runs, so the log is ready, with a warning. The control of the two tests above. Break: fail
/// closed on any write, and the log is off.
#[test]
fn a_change_of_the_pending_record_alone_that_fails_keeps_the_log_ready() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    boot_for_tests::set(&roots.state, Some(BOOT));
    drop(started(asked(&roots, Storage::Memory)));
    let mut with_record = recorded(&roots);
    // A pending record of the root that runs, which the start drops.
    with_record.cleanup = Some(Cleanup {
        place: Place::new(Root::Runtime, StoreId::from_bytes([0x33; 16])),
        identity: (1, 1),
        boot: Some(BOOT),
        runtime_root: None,
    });
    place_file::write(&roots.state, &with_record).unwrap();
    hook::arm(&roots.state, Step::BeforeRename, hook::Outcome::Fail);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(
        telemetry.store.lifecycle(),
        Lifecycle::Ready,
        "{:?}",
        telemetry.store.off()
    );
    assert_eq!(recorded(&roots), with_record);
}

/// The sync of the state root after the read of `telemetry.place` is a gate: where it fails, the
/// log is off at that start, on the disk too. The control: the same start with the sync working.
/// Break: warn where the sync fails, as before.
#[test]
fn a_sync_after_the_read_that_fails_keeps_the_log_off() {
    let roots = roots();
    drop(started(asked(&roots, Storage::Disk)));
    sync_fails_for_tests::set(&roots.state, true);
    let telemetry = started(asked(&roots, Storage::Disk));
    assert!(unrecorded(&telemetry), "{:?}", telemetry.store.off());
    drop(telemetry);
    sync_fails_for_tests::set(&roots.state, false);
    let telemetry = started(asked(&roots, Storage::Disk));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
}

/// A missing file whose write takes its rename and fails at the sync: in memory the log is off,
/// with `PlaceUnrecorded`, since the id of its directory is not durable yet. On the disk the log runs, since a missing file
/// names the state root. Break: run memory on a rename whose sync failed, as before.
#[test]
fn a_missing_file_whose_sync_fails_keeps_memory_off_and_runs_the_disk() {
    for (storage, ready) in [(Storage::Memory, false), (Storage::Disk, true)] {
        let roots = roots();
        let _fake = tmpfs(&roots);
        hook::arm(&roots.state, Step::SyncDirectory, hook::Outcome::Fail);
        let telemetry = started(asked(&roots, storage));
        assert_eq!(
            telemetry.store.lifecycle() == Lifecycle::Ready,
            ready,
            "{storage:?}: {:?}",
            telemetry.store.off()
        );
        if !ready {
            // The rename took, so the file holds the new id, which is not durable yet (review
            // PB-A-112).
            assert!(
                matches!(telemetry.store.off(), Some(Off::PlaceUnrecorded { .. })),
                "{:?}",
                telemetry.store.off()
            );
        }
        assert_eq!(recorded(&roots).place.root(), Root::State, "{storage:?}");
    }
}

/// On the disk only the root counts (review PB-X-101): a state root whose identity is not the one
/// that the file holds, as after a copy of the state root, with the write of the new identity
/// failed before its rename and at its sync, keeps the log ready, and it takes a row. The control:
/// the same in memory, where the identity of the directory counts, and the log is off. Break:
/// compare the identity on the disk too, and the log is off there.
#[test]
fn on_the_disk_another_identity_of_the_state_root_keeps_the_log_ready() {
    for step in [Step::BeforeRename, Step::SyncDirectory] {
        let roots = roots();
        drop(started(asked(&roots, Storage::Disk)));
        let mut other = recorded(&roots);
        other.identity = (1, 1);
        place_file::write(&roots.state, &other).unwrap();
        hook::arm(&roots.state, step, hook::Outcome::Fail);
        let telemetry = started(asked(&roots, Storage::Disk));
        assert_eq!(
            telemetry.store.lifecycle(),
            Lifecycle::Ready,
            "{step:?}: {:?}",
            telemetry.store.off()
        );
        telemetry.log.record(named(1_000));
        assert_eq!(rows(&telemetry.store, 1), 1, "{step:?}");
    }
    let roots = roots();
    let _fake = tmpfs(&roots);
    drop(started(asked(&roots, Storage::Memory)));
    let mut other = recorded(&roots);
    other.identity = (1, 1);
    place_file::write(&roots.state, &other).unwrap();
    hook::arm(&roots.state, Step::BeforeRename, hook::Outcome::Fail);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert!(unrecorded(&telemetry), "{:?}", telemetry.store.off());
}

/// A new boot alone, with the same identity of the directory in memory, as a new tmpfs can give it
/// (Zeus decision 672): the record of the new boot that fails keeps the log off, since a command
/// would take the boot of the file as another boot (review PB-A-109). Break: compare the identity
/// alone in memory.
#[test]
fn a_new_boot_alone_that_is_not_durable_keeps_the_log_off() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    boot_for_tests::set(&roots.state, Some(BOOT));
    drop(started(asked(&roots, Storage::Memory)));
    let before = recorded(&roots);
    boot_for_tests::set(&roots.state, Some(OTHER_BOOT));
    hook::arm(&roots.state, Step::BeforeRename, hook::Outcome::Fail);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert!(unrecorded(&telemetry), "{:?}", telemetry.store.off());
    drop(telemetry);
    assert_eq!(recorded(&roots), before);
}
