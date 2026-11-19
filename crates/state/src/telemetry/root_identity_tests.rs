//! The runtime root of an old copy in memory (task 17d of `11-console-parity/04-logs-and-stats.md`,
//! review PC-Y-002): `telemetry.place` keeps the device and the inode of the runtime root that held
//! the store, from the start in memory, and carries them into the cleanup of a change. In one boot,
//! a runtime root that is another directory keeps the record, so a copy under a root renamed aside
//! stays reported. Each test checks that the old copy keeps its bytes. The mount is a temporary
//! directory with a fake of its kind and figures, as for the tests of task 16.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use super::place_file::{self, BootId, PLACE_FILE, Recorded, Step, hook};
use super::place_file_start_tests::{
    Roots, asked, directory, identity, named, recorded, roots, rows, started, tmpfs,
};
use super::placing::{Runs, boot_for_tests, pending_record};
use super::*;

const BOOT: BootId = BootId::from_bytes([7; 16]);
const OTHER_BOOT: BootId = BootId::from_bytes([8; 16]);

/// Every byte of each file under `directory`, by name.
fn bytes_under(directory: &Path) -> Vec<(String, Vec<u8>)> {
    let mut all: Vec<(String, Vec<u8>)> = std::fs::read_dir(directory)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().unwrap().is_file())
        .map(|entry| {
            (
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path()).unwrap(),
            )
        })
        .collect();
    all.sort();
    all
}

/// A store in memory with a row, in the boot [`BOOT`], stopped. Gives the directory of its id.
fn in_memory_with_a_row(roots: &Roots) -> PathBuf {
    boot_for_tests::set(&roots.state, Some(BOOT));
    let telemetry = started(asked(roots, Storage::Memory));
    telemetry.log.record(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    directory(roots, recorded(roots).place.id())
}

/// The same roots with another runtime root.
fn with_runtime(roots: &Roots, runtime: &Path) -> Asked {
    Asked {
        runtime_root: runtime.to_path_buf(),
        ..asked(roots, Storage::Disk)
    }
}

/// The problem of the report, where the old place does not read because the runtime root is not
/// the one that held the copy. Such a report names no directory: the path under the root of now is
/// known not to be the copy (review PI-A-102).
fn unread(telemetry: &Telemetry) -> String {
    match telemetry.store.old_copy() {
        Some(OldCopy::Unread {
            problem,
            directory: None,
            ..
        }) => problem,
        other => panic!("{other:?}"),
    }
}

fn is_left(telemetry: &Telemetry) -> bool {
    matches!(telemetry.store.old_copy(), Some(OldCopy::Left(_)))
}

/// Rename the runtime root aside, and make a new empty directory at its path, as a person can in
/// one boot. Gives the directory of the copy aside.
fn swap_the_runtime_root(roots: &Roots, copy: &Path) -> PathBuf {
    let aside = roots._dir.path().join("run-aside");
    std::fs::rename(&roots.runtime, &aside).unwrap();
    std::fs::create_dir(&roots.runtime).unwrap();
    aside.join(copy.file_name().unwrap())
}

/// Undo [`swap_the_runtime_root`].
fn swap_back(roots: &Roots) {
    std::fs::remove_dir(&roots.runtime).unwrap();
    std::fs::rename(roots._dir.path().join("run-aside"), &roots.runtime).unwrap();
}

/// A start in memory records the runtime root that it held, in a text of version 3 since it also
/// records its state root (task 19a), and a restart on the same root writes nothing. Break: record the identity of the directory of the store as the
/// root, or write the file at each start.
#[test]
fn a_start_in_memory_records_its_runtime_root() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let copy = in_memory_with_a_row(&roots);
    let first = recorded(&roots);
    assert_eq!(first.runtime_root, Some(identity(&roots.runtime)));
    assert_ne!(first.runtime_root, Some(identity(&copy)));
    let text = std::fs::read_to_string(roots.state.join(PLACE_FILE)).unwrap();
    assert!(text.contains("version = 3\n"), "{text}");
    let inode = identity(&roots.state.join(PLACE_FILE));
    drop(started(asked(&roots, Storage::Memory)));
    assert_eq!(identity(&roots.state.join(PLACE_FILE)), inode);
    assert_eq!(recorded(&roots), first);
}

/// A change to the disk carries the runtime root of the store in memory into the cleanup, and the
/// end of the record drops it with the cleanup, so the file of a store on the disk is of version 1
/// again. The rule is that of a restore too (task 18c). Break: take no runtime root into the
/// cleanup, or keep it after the end.
#[test]
fn a_change_carries_the_runtime_root_and_the_end_drops_it() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let copy = in_memory_with_a_row(&roots);
    let held = recorded(&roots).runtime_root;
    assert!(held.is_some());
    assert_eq!(
        pending_record(
            Some(&recorded(&roots)),
            &Runs {
                root: Root::State,
                id: recorded(&roots).place.id(),
                memory: None,
                boot: Some(BOOT),
            },
        )
        .cleanup
        .map(|cleanup| cleanup.runtime_root),
        Some(held)
    );
    let telemetry = started(asked(&roots, Storage::Disk));
    assert!(is_left(&telemetry));
    let cleanup = recorded(&roots).cleanup.unwrap();
    assert_eq!(cleanup.runtime_root, held);
    assert_eq!(recorded(&roots).runtime_root, None);
    drop(telemetry);

    std::fs::remove_dir_all(&copy).unwrap();
    drop(started(asked(&roots, Storage::Disk)));
    assert_eq!(recorded(&roots).cleanup, None);
    let text = std::fs::read_to_string(roots.state.join(PLACE_FILE)).unwrap();
    assert!(text.contains("version = 1\n"), "{text}");
    assert!(!text.contains("runtime_root"), "{text}");
}

/// The case of review PC-Y-002, turned round: after a change to the disk, the runtime root is
/// renamed aside and a new empty one is made at its path, in one boot. The look keeps the record
/// with the reason, and the copy aside keeps its bytes. With the root back at its path, the copy is
/// reported again, and a deletion by hand ends the record. Break: drop the runtime root from the
/// look, and the record ends while the copy stays aside.
#[test]
fn a_runtime_root_swapped_after_the_change_keeps_the_record() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let copy = in_memory_with_a_row(&roots);
    let telemetry = started(asked(&roots, Storage::Disk));
    assert!(is_left(&telemetry));
    drop(telemetry);
    let aside = swap_the_runtime_root(&roots, &copy);
    let kept = bytes_under(&aside);

    let telemetry = started(asked(&roots, Storage::Disk));
    assert!(
        unread(&telemetry).contains("another directory than the one that held the copy"),
        "{}",
        unread(&telemetry)
    );
    assert!(recorded(&roots).cleanup.is_some());
    drop(telemetry);
    assert_eq!(bytes_under(&aside), kept);

    swap_back(&roots);
    let telemetry = started(asked(&roots, Storage::Disk));
    assert!(is_left(&telemetry), "{:?}", telemetry.store.old_copy());
    drop(telemetry);
    std::fs::remove_dir_all(&copy).unwrap();
    let telemetry = started(asked(&roots, Storage::Disk));
    assert_eq!(telemetry.store.old_copy(), None);
    assert_eq!(recorded(&roots).cleanup, None);
}

/// The case that only the root of the store in memory catches (option (a) of the plan, review
/// PI-P-004): the runtime root is swapped while the server is stopped, before the start that
/// changes the place to the disk. The change keeps the record of the root that held the store, not
/// of the one there now. Break: take the runtime root of the start of the change, and the record
/// ends at once.
#[test]
fn a_runtime_root_swapped_before_the_change_keeps_the_record() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let copy = in_memory_with_a_row(&roots);
    let held = recorded(&roots).runtime_root;
    let aside = swap_the_runtime_root(&roots, &copy);
    let kept = bytes_under(&aside);

    let telemetry = started(asked(&roots, Storage::Disk));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    assert!(
        unread(&telemetry).contains("another directory"),
        "{}",
        unread(&telemetry)
    );
    let cleanup = recorded(&roots).cleanup.unwrap();
    assert_eq!(cleanup.runtime_root, held);
    drop(telemetry);
    assert_eq!(bytes_under(&aside), kept);
}

/// Another runtime root on the same mount, as a changed `--runtime-dir` gives it, keeps the record,
/// and so does one where a directory that sits inside the state root has the name of the old one:
/// its overlap says nothing of the copy under the root that held it (review PI-P-001). Neither
/// report names a directory, so none inside the state root is offered to a person to delete (review
/// PI-A-102). A link to the root that held the copy names the same directory, so the copy is
/// reported (review PI-P-003). Break: judge the overlap before the root, so the second start ends
/// the record; name the directory under the root of now, so the report offers the one inside the
/// state root; or compare the path of the root, so the link keeps the record as unread.
#[test]
fn another_runtime_root_keeps_the_record_and_a_link_to_the_old_one_is_the_same() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let copy = in_memory_with_a_row(&roots);
    drop(started(asked(&roots, Storage::Disk)));
    let kept = bytes_under(&copy);
    let name = copy.file_name().unwrap().to_owned();

    let other = roots._dir.path().join("run-other");
    std::fs::create_dir(&other).unwrap();
    let telemetry = started(with_runtime(&roots, &other));
    assert!(unread(&telemetry).contains("another directory"));
    assert!(recorded(&roots).cleanup.is_some());
    drop(telemetry);

    // A runtime root inside the state root, whose directory of the id holds a person's file.
    let inside = roots.state.join("run");
    std::fs::create_dir_all(inside.join(&name)).unwrap();
    std::fs::write(inside.join(&name).join("note"), b"a person's").unwrap();
    let telemetry = started(with_runtime(&roots, &inside));
    assert!(
        unread(&telemetry).contains("another directory"),
        "{}",
        unread(&telemetry)
    );
    let named = match telemetry.store.old_copy() {
        Some(OldCopy::Unread { directory, .. }) => directory,
        other => panic!("{other:?}"),
    };
    assert!(
        named
            .as_ref()
            .is_none_or(|named| !named.starts_with(&roots.state)),
        "{named:?}"
    );
    assert!(recorded(&roots).cleanup.is_some());
    drop(telemetry);
    assert_eq!(
        std::fs::read(inside.join(&name).join("note")).unwrap(),
        b"a person's"
    );

    let link = roots._dir.path().join("run-link");
    std::os::unix::fs::symlink(&roots.runtime, &link).unwrap();
    let telemetry = started(with_runtime(&roots, &link));
    assert!(is_left(&telemetry), "{:?}", telemetry.store.old_copy());
    drop(telemetry);
    assert_eq!(bytes_under(&copy), kept);
}

/// A record in memory of version 1, which a build before task 17d wrote, holds no runtime root and
/// no state root. Task 19a replaces the limit of decision 815: such a record is bound to no state
/// root, so a change to the disk at the first start of this build takes a new id, keeps no pending
/// record and reports no old copy, and the copy stays byte for byte (review SB-P-001, decision
/// 820). Break: read a missing state root as bound, and the start reports the copy and keeps its
/// record.
#[test]
fn a_record_of_version_one_is_bound_to_no_state_root() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let copy = in_memory_with_a_row(&roots);
    let older = Recorded {
        runtime_root: None,
        state_root: None,
        ..recorded(&roots)
    };
    place_file::write(&roots.state, &older).unwrap();
    let text = std::fs::read_to_string(roots.state.join(PLACE_FILE)).unwrap();
    assert!(text.contains("version = 1\n"), "{text}");
    let kept = bytes_under(&copy);
    let telemetry = started(asked(&roots, Storage::Disk));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    assert_eq!(telemetry.store.old_copy(), None);
    let after = recorded(&roots);
    assert_eq!(after.cleanup, None);
    assert_ne!(after.place.id(), older.place.id());
    drop(telemetry);
    assert_eq!(bytes_under(&copy), kept);
}

/// The record after a reboot ends, whatever the runtime root is: a reboot took the copy in memory.
/// Break: judge the root before the boot.
#[test]
fn a_reboot_ends_the_record_of_a_swapped_root() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let copy = in_memory_with_a_row(&roots);
    drop(started(asked(&roots, Storage::Disk)));
    let aside = swap_the_runtime_root(&roots, &copy);
    let kept = bytes_under(&aside);
    boot_for_tests::set(&roots.state, Some(OTHER_BOOT));
    let telemetry = started(asked(&roots, Storage::Disk));
    assert_eq!(telemetry.store.old_copy(), None);
    assert_eq!(recorded(&roots).cleanup, None);
    drop(telemetry);
    assert_eq!(bytes_under(&aside), kept);
}

/// A write in memory that only adds the runtime root, and fails (review PI-P-002). Since task 19a a
/// file of version 1 in memory is bound to no state root, so this is a bound file that lacks only
/// its runtime root. Where the file names the store that runs, by its place, the identity of its
/// directory and its boot, the store runs: before the rename the file stays as it was, and after
/// it, where the sync fails, the file holds the runtime root. Where the file names another boot or another
/// directory, the log is off at that start, before and after the rename. Break: let a write that
/// fails run the store whatever the file names, or keep the log off for a missing runtime root.
#[test]
fn an_upgrade_that_fails_runs_the_store_only_where_the_file_names_it() {
    for step in [Step::BeforeRename, Step::SyncDirectory] {
        let roots = roots();
        let _fake = tmpfs(&roots);
        let copy = in_memory_with_a_row(&roots);
        let found = recorded(&roots);
        let older = Recorded {
            runtime_root: None,
            ..found
        };
        place_file::write(&roots.state, &older).unwrap();
        hook::arm(&roots.state, step, hook::Outcome::Fail);
        let telemetry = started(asked(&roots, Storage::Memory));
        assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready, "{step:?}");
        telemetry.log.record(named(2_000));
        assert_eq!(rows(&telemetry.store, 2), 2, "{step:?}");
        drop(telemetry);
        let expected = match step {
            Step::BeforeRename => older,
            Step::SyncDirectory => found,
        };
        assert_eq!(recorded(&roots), expected, "{step:?}");
        assert!(copy.join(FILE).exists());

        for changed in [
            Recorded {
                boot: Some(OTHER_BOOT),
                ..older
            },
            Recorded {
                identity: (older.identity.0, older.identity.1.wrapping_add(1)),
                ..older
            },
        ] {
            place_file::write(&roots.state, &changed).unwrap();
            hook::arm(&roots.state, step, hook::Outcome::Fail);
            let telemetry = started(asked(&roots, Storage::Memory));
            assert!(
                matches!(telemetry.store.off(), Some(Off::PlaceUnrecorded { .. })),
                "{step:?} {changed:?}: {:?}",
                telemetry.store.off()
            );
            drop(telemetry);
        }
    }
}
