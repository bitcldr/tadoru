//! The record of the place fails closed: a start runs its store only where `telemetry.place`
//! durably names it, so every store that took rows is at the place that the file names or at its
//! pending record. The mount is a temporary directory with a fake of its kind and figures, as in
//! `place_file_start_tests.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::place_file::{self, BootId, Cleanup, Step, hook};
use super::place_file_start_tests::{
    asked, directory, named, recorded, roots, rows, started, tmpfs,
};
use super::placing::{boot_for_tests, sync_fails_for_tests};
use super::*;

const BOOT: BootId = BootId::from_bytes([7; 16]);
const OTHER_BOOT: BootId = BootId::from_bytes([8; 16]);

fn unrecorded(telemetry: &crate::Running) -> bool {
    matches!(
        super::place_file_start_tests::off_of(&telemetry.store),
        Some(Off::PlaceUnrecorded { .. })
    )
}

/// A change each way whose record fails before its rename, or after it at the sync of the state
/// root: the log is off at that start, and a row that comes is not written at the new place. The
/// file keeps its old text before the rename, and holds the new one after it. The next start runs.
/// Break: warn and go on where the write failed, and the log is ready.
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
            telemetry.log.record_stamped(named(1_000));
            assert_eq!(rows(&telemetry.store, 1), 1);
            drop(telemetry);
            let before = recorded(&roots);
            hook::arm(&roots.state, step, hook::Outcome::Fail);
            let telemetry = started(asked(&roots, to));
            assert!(
                unrecorded(&telemetry),
                "{from:?} {step:?}: {:?}",
                super::place_file_start_tests::off_of(&telemetry.store)
            );
            assert_ne!(telemetry.store.lifecycle(), Lifecycle::Ready);
            telemetry.log.record_stamped(named(2_000));
            drop(telemetry);
            match step {
                Step::BeforeRename => assert_eq!(recorded(&roots), before, "{from:?}"),
                _ => assert_eq!(
                    recorded(&roots).place.root(),
                    Root::of(to),
                    "{from:?} {step:?}"
                ),
            }
            // The next start at the new place runs, and its log holds no row: the row that came
            // while the log was off went nowhere.
            let telemetry = started(asked(&roots, to));
            assert_eq!(
                telemetry.store.lifecycle(),
                Lifecycle::Ready,
                "{from:?} {step:?}"
            );
            assert_eq!(rows(&telemetry.store, 0), 0, "{from:?} {step:?}");
            assert_eq!(recorded(&roots).place.root(), Root::of(to));
        }
    }
}

/// A store in memory whose directory went with a reboot, and whose record of the new identity and
/// boot fails before its rename: the log is off, so no row goes into a store that the file names
/// with the identity and the boot of before. A second start records it, and the
/// log runs. Break: compare the root alone, and the first start takes rows.
#[test]
fn a_new_identity_after_a_reboot_that_is_not_durable_keeps_the_log_off() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    boot_for_tests::set(&roots.state, Some(BOOT));
    let telemetry = started(asked(&roots, Storage::Memory));
    telemetry.log.record_stamped(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    let before = recorded(&roots);
    assert_eq!(before.boot, Some(BOOT));
    // The reboot: a new boot, and the tmpfs empty.
    std::fs::remove_dir_all(directory(&roots, before.place.id())).unwrap();
    boot_for_tests::set(&roots.state, Some(OTHER_BOOT));
    hook::arm(&roots.state, Step::BeforeRename, hook::Outcome::Fail);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert!(
        unrecorded(&telemetry),
        "{:?}",
        super::place_file_start_tests::off_of(&telemetry.store)
    );
    telemetry.log.record_stamped(named(2_000));
    drop(telemetry);
    assert_eq!(recorded(&roots), before);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    // The reboot emptied the directory, and the row that came while the log was off went nowhere.
    assert_eq!(rows(&telemetry.store, 0), 0);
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
    // A pending record of the store that runs, its place under the runtime root that holds it,
    // which the start drops: so the start writes the file, and that write alone changes the
    // pending record.
    with_record.cleanup = Some(Cleanup {
        place: with_record.place,
        identity: (1, 1),
        boot: Some(BOOT),
        runtime_root: with_record.runtime_root,
    });
    place_file::write(&roots.state, &with_record).unwrap();
    hook::arm(&roots.state, Step::BeforeRename, hook::Outcome::Fail);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(
        telemetry.store.lifecycle(),
        Lifecycle::Ready,
        "{:?}",
        super::place_file_start_tests::off_of(&telemetry.store)
    );
    assert_eq!(recorded(&roots), with_record);
    drop(telemetry);
    // The control: the next start, with the write working, drops the pending record. So the
    // start above did write, and its write failed.
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    assert_eq!(recorded(&roots).cleanup, None);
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
    assert!(
        unrecorded(&telemetry),
        "{:?}",
        super::place_file_start_tests::off_of(&telemetry.store)
    );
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
            super::place_file_start_tests::off_of(&telemetry.store)
        );
        if !ready {
            // The rename took, so the file holds the new id, which is not durable yet.
            assert!(
                matches!(
                    super::place_file_start_tests::off_of(&telemetry.store),
                    Some(Off::PlaceUnrecorded { .. })
                ),
                "{:?}",
                super::place_file_start_tests::off_of(&telemetry.store)
            );
        }
        assert_eq!(recorded(&roots).place.root(), Root::State, "{storage:?}");
    }
}

/// On the disk only the root counts: a state root whose identity is not the one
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
            super::place_file_start_tests::off_of(&telemetry.store)
        );
        telemetry.log.record_stamped(named(1_000));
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
    assert!(
        unrecorded(&telemetry),
        "{:?}",
        super::place_file_start_tests::off_of(&telemetry.store)
    );
}

/// A new boot alone, with the same identity of the directory in memory, as a new tmpfs can give it:
/// the record of the new boot that fails keeps the log off, since a command would take the boot of
/// the file as another boot. Break: compare the identity alone in memory.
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
    assert!(
        unrecorded(&telemetry),
        "{:?}",
        super::place_file_start_tests::off_of(&telemetry.store)
    );
    drop(telemetry);
    assert_eq!(recorded(&roots), before);
}
