//! The binding of the store in memory to its state root: a copy of a state root, beside its
//! original on one runtime root, never takes or reports the store in memory of the original. The
//! mount is a temporary directory with a fake of its kind and figures, as in
//! `place_file_start_tests.rs`. Each wait has an outer limit that only a hung test meets.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use super::place_file::{self, PLACE_FILE, QueryLogRoot, Recorded, Step, hook};
use super::place_file_start_tests::{
    Roots, asked, directory, identity, named, recorded, roots, rows, started, tmpfs,
};
use super::placing::identity_for_tests;
use super::*;

/// Every byte of each file under `directory`, by name, to show that nothing there changed.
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

/// The directories `telemetry-<id>` of the runtime root.
fn stores_in(runtime: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(runtime)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("telemetry-"))
        .collect();
    names.sort();
    names
}

/// A copy of the state root of `original`, file by file, as `cp -r` makes it, in a directory of
/// its own beside the same runtime root.
fn copy_of(original: &Roots) -> Roots {
    fn copy(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            match entry.file_type().unwrap().is_dir() {
                true => copy(&entry.path(), &target),
                false => {
                    std::fs::copy(entry.path(), &target).unwrap();
                }
            }
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("copy");
    copy(&original.state, &state);
    Roots {
        state: std::fs::canonicalize(state).unwrap(),
        runtime: original.runtime.clone(),
        _dir: dir,
    }
}

/// A store in memory with a row under `roots`, stopped: its record and its directory.
fn in_memory_with_a_row(roots: &Roots) -> (Recorded, PathBuf) {
    let telemetry = started(asked(roots, Storage::Memory));
    telemetry.log.record_stamped(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    let record = recorded(roots);
    let at = directory(roots, record.place.id());
    (record, at)
}

/// Whether the writer owes no look at an old copy, so no later look can end or report one.
fn watches_nothing(telemetry: &crate::Running) -> bool {
    !telemetry.store.watches_old_copy()
}

/// A copy that starts in memory beside its original, which runs: the copy gets an id and a
/// directory of its own, with no row, and records its own state root. The original keeps its
/// rows, and its directory is the one it had. Break: skip the binding, and the copy takes the id
/// and the rows of its original.
#[test]
fn a_copy_in_memory_beside_its_original_gets_a_store_of_its_own() {
    let a = roots();
    let _fake = tmpfs(&a);
    let original = started(asked(&a, Storage::Memory));
    original.log.record_stamped(named(1_000));
    assert_eq!(rows(&original.store, 1), 1);
    let a_record = recorded(&a);
    let b = copy_of(&a);
    let copy = started(asked(&b, Storage::Memory));
    assert_eq!(
        copy.store.lifecycle(),
        Lifecycle::Ready,
        "{:?}",
        super::place_file_start_tests::off_of(&copy.store)
    );
    let b_record = recorded(&b);
    assert_ne!(b_record.place.id(), a_record.place.id());
    assert_eq!(b_record.place.root(), Root::Runtime);
    assert_eq!(b_record.state_root, Some(identity(&b.state)));
    assert!(b_record.to_text().contains("version = 3\n"));
    assert_eq!(super::place_file_start_tests::rows(&copy.store, 0), 0);
    assert_eq!(rows(&original.store, 1), 1);
    assert_eq!(recorded(&a), a_record);
    assert_eq!(stores_in(&a.runtime), {
        let mut both = vec![
            a_record.place.id().directory_name(),
            b_record.place.id().directory_name(),
        ];
        both.sort();
        both
    });
}

/// A copy that starts on the disk, beside its original in memory that runs and that is stopped:
/// the copy reports no old copy, keeps no pending record, takes a new id, and owes no look. After
/// a pass of its writer the file is still so. The directory of the original stays byte for byte.
/// Break: keep the runtime place of the copied file as a pending record, and the copy reports the
/// store of its original as its own old copy.
#[test]
fn a_copy_on_the_disk_reports_nothing_of_the_store_of_its_original() {
    for running in [true, false] {
        let a = roots();
        let _fake = tmpfs(&a);
        let original = started(asked(&a, Storage::Memory));
        original.log.record_stamped(named(1_000));
        assert_eq!(rows(&original.store, 1), 1);
        let a_record = recorded(&a);
        let a_directory = directory(&a, a_record.place.id());
        let original = match running {
            true => Some(original),
            false => {
                drop(original);
                None
            }
        };
        let before = bytes_under(&a_directory);
        let b = copy_of(&a);
        let copy = started(asked(&b, Storage::Disk));
        assert_eq!(copy.store.lifecycle(), Lifecycle::Ready, "{running}");
        assert_eq!(copy.store.old_copy(), None, "{running}");
        assert!(watches_nothing(&copy), "{running}");
        let b_record = recorded(&b);
        assert_eq!(b_record.place.root(), Root::State, "{running}");
        assert_ne!(b_record.place.id(), a_record.place.id(), "{running}");
        assert_eq!(b_record.cleanup, None, "{running}");
        copy.log.record_stamped(named(2_000));
        assert_eq!(rows(&copy.store, 1), 1, "{running}");
        assert_eq!(copy.store.old_copy(), None, "{running}");
        assert_eq!(recorded(&b).cleanup, None, "{running}");
        drop(copy);
        if let Some(original) = original {
            assert_eq!(rows(&original.store, 1), 1);
            drop(original);
        } else {
            assert_eq!(bytes_under(&a_directory), before);
        }
        assert_eq!(recorded(&a), a_record, "{running}");
    }
}

/// The original moved from memory to the disk, and its old copy in memory stays: a copy of its
/// state root starts on the disk, and reports nothing, and keeps no pending record. The original
/// still reports its old copy at its next start. Break: carry the pending record of the copied file
/// over, and the copy reports the old copy of its original.
#[test]
fn a_copy_of_a_state_root_with_an_old_copy_in_memory_reports_nothing() {
    let a = roots();
    let _fake = tmpfs(&a);
    let (_, old) = in_memory_with_a_row(&a);
    let original = started(asked(&a, Storage::Disk));
    assert!(matches!(original.store.old_copy(), Some(OldCopy::Left(_))));
    drop(original);
    let before = bytes_under(&old);
    let b = copy_of(&a);
    assert!(recorded(&b).cleanup.is_some());
    let copy = started(asked(&b, Storage::Disk));
    assert_eq!(copy.store.lifecycle(), Lifecycle::Ready);
    assert_eq!(copy.store.old_copy(), None);
    assert!(watches_nothing(&copy));
    assert_eq!(recorded(&b).cleanup, None);
    drop(copy);
    assert_eq!(bytes_under(&old), before);
    let original = started(asked(&a, Storage::Disk));
    assert!(matches!(original.store.old_copy(), Some(OldCopy::Left(_))));
}

/// A copy that starts on the disk, and later in memory, never takes the directory of its original:
/// its start on the disk drew a new id. Break: keep the id of the copied file on the disk and drop
/// its pending record alone, and the start in memory takes the store of the original.
#[test]
fn a_copy_on_the_disk_then_in_memory_never_takes_the_directory_of_its_original() {
    let a = roots();
    let _fake = tmpfs(&a);
    let (a_record, a_directory) = in_memory_with_a_row(&a);
    let before = bytes_under(&a_directory);
    let b = copy_of(&a);
    drop(started(asked(&b, Storage::Disk)));
    let copy = started(asked(&b, Storage::Memory));
    assert_eq!(copy.store.lifecycle(), Lifecycle::Ready);
    assert_ne!(recorded(&b).place.id(), a_record.place.id());
    assert_eq!(super::place_file_start_tests::rows(&copy.store, 0), 0);
    drop(copy);
    assert_eq!(bytes_under(&a_directory), before);
}

/// The original starts in memory again after its copy ran there: it takes its own store with its
/// row, and its file is not written again. Break: compare another identity than the state root's,
/// such as the runtime root's, and the original takes a new id.
#[test]
fn the_original_keeps_its_store_after_its_copy_ran() {
    let a = roots();
    let _fake = tmpfs(&a);
    let (a_record, _) = in_memory_with_a_row(&a);
    let inode = std::fs::metadata(a.state.join(PLACE_FILE)).unwrap().ino();
    let b = copy_of(&a);
    drop(started(asked(&b, Storage::Memory)));
    let original = started(asked(&a, Storage::Memory));
    assert_eq!(original.store.lifecycle(), Lifecycle::Ready);
    assert_eq!(rows(&original.store, 1), 1);
    assert_eq!(recorded(&a), a_record);
    assert_eq!(
        std::fs::metadata(a.state.join(PLACE_FILE)).unwrap().ino(),
        inode
    );
}

/// A record in memory of version 1 or of version 2 holds no state root, so it is bound to none and
/// gets a new id, and its directory stays byte for byte. In the sequence of that
/// review, a copy of such a file starts after its original upgraded: it takes neither the old
/// directory nor the new one. Break: read a place in memory with no state root as bound, and the
/// copy takes the store that the original took again.
#[test]
fn a_record_in_memory_of_version_one_or_two_gets_a_new_id() {
    for version in [1, 2] {
        let a = roots();
        let _fake = tmpfs(&a);
        let (a_record, old) = in_memory_with_a_row(&a);
        let older = Recorded {
            state_root: None,
            runtime_root: (version == 2).then_some(identity(&a.runtime)),
            ..a_record
        };
        place_file::write(&a.state, &older).unwrap();
        assert!(older.to_text().contains(&format!("version = {version}\n")));
        let before = bytes_under(&old);
        let b = copy_of(&a);
        let original = started(asked(&a, Storage::Memory));
        assert_eq!(original.store.lifecycle(), Lifecycle::Ready, "{version}");
        let upgraded = recorded(&a);
        assert_ne!(upgraded.place.id(), a_record.place.id(), "{version}");
        assert_eq!(upgraded.state_root, Some(identity(&a.state)), "{version}");
        assert_eq!(
            super::place_file_start_tests::rows(&original.store, 0),
            0,
            "{version}"
        );
        drop(original);
        let copy = started(asked(&b, Storage::Memory));
        assert_eq!(copy.store.lifecycle(), Lifecycle::Ready, "{version}");
        let b_id = recorded(&b).place.id();
        assert_ne!(b_id, a_record.place.id(), "{version}");
        assert_ne!(b_id, upgraded.place.id(), "{version}");
        drop(copy);
        assert_eq!(bytes_under(&old), before, "{version}");
    }
}

/// The record of the state root that a start writes for a store in memory of another state root
/// fails before its rename, the hook armed twice, so a second write would fail too. In memory and
/// on the disk the log is off, the file is as it was, and no directory of a new id is made: on the
/// disk the file still names the runtime root, so the store of the state root is not the log.
/// The next start writes the new id and runs. Break: run the
/// disk where the write failed, as for a missing file, and its log is ready.
#[test]
fn a_new_id_whose_write_fails_before_its_rename_keeps_the_log_off() {
    for storage in [Storage::Memory, Storage::Disk] {
        let a = roots();
        let _fake = tmpfs(&a);
        let (a_record, _) = in_memory_with_a_row(&a);
        let b = copy_of(&a);
        let text = std::fs::read(b.state.join(PLACE_FILE)).unwrap();
        hook::arm(&b.state, Step::BeforeRename, hook::Outcome::Fail);
        hook::arm(&b.state, Step::BeforeRename, hook::Outcome::Fail);
        let copy = started(asked(&b, storage));
        assert!(
            matches!(
                super::place_file_start_tests::off_of(&copy.store),
                Some(Off::PlaceUnwritten { .. })
            ),
            "{storage:?}: {:?}",
            super::place_file_start_tests::off_of(&copy.store)
        );
        assert_eq!(copy.store.old_copy(), None, "{storage:?}");
        assert!(watches_nothing(&copy), "{storage:?}");
        drop(copy);
        assert_eq!(
            std::fs::read(b.state.join(PLACE_FILE)).unwrap(),
            text,
            "{storage:?}"
        );
        assert_eq!(
            stores_in(&a.runtime),
            vec![a_record.place.id().directory_name()],
            "{storage:?}"
        );
        // The second armed failure meets the write of the next start, which keeps the log off
        // once more; the start after it writes the new id and runs.
        drop(started(asked(&b, storage)));
        let copy = started(asked(&b, storage));
        assert_eq!(copy.store.lifecycle(), Lifecycle::Ready, "{storage:?}");
        assert_ne!(recorded(&b).place.id(), a_record.place.id(), "{storage:?}");
        assert_eq!(copy.store.old_copy(), None, "{storage:?}");
    }
}

/// The record of the state root that a start writes for a store in memory of another state root
/// takes its rename, and its sync fails, armed twice. In memory and on the disk the log is off,
/// since a loss of power could bring back the file that names the runtime root, and the file names
/// the state root with the new id. The next start takes that id and runs. Break: run the disk where
/// the sync failed.
#[test]
fn a_new_id_whose_sync_fails_keeps_the_log_off_and_runs_at_the_next_start() {
    for storage in [Storage::Memory, Storage::Disk] {
        let a = roots();
        let _fake = tmpfs(&a);
        let (a_record, _) = in_memory_with_a_row(&a);
        let b = copy_of(&a);
        hook::arm(&b.state, Step::SyncDirectory, hook::Outcome::Fail);
        hook::arm(&b.state, Step::SyncDirectory, hook::Outcome::Fail);
        let copy = started(asked(&b, storage));
        assert!(
            matches!(
                super::place_file_start_tests::off_of(&copy.store),
                Some(Off::PlaceUnrecorded { .. })
            ),
            "{storage:?}: {:?}",
            super::place_file_start_tests::off_of(&copy.store)
        );
        assert_eq!(copy.store.old_copy(), None, "{storage:?}");
        let written = recorded(&b);
        assert_eq!(written.place.root(), Root::State, "{storage:?}");
        assert_ne!(written.place.id(), a_record.place.id(), "{storage:?}");
        drop(copy);
        // In memory the next start writes its place in memory, whose sync meets the second armed
        // failure, so its log is off once more; on the disk it writes nothing. The start after it
        // runs with the id written here.
        drop(started(asked(&b, storage)));
        let copy = started(asked(&b, storage));
        assert_eq!(copy.store.lifecycle(), Lifecycle::Ready, "{storage:?}");
        assert_eq!(recorded(&b).place.id(), written.place.id(), "{storage:?}");
    }
}

/// The control of the two tests above: a record of the state root that is not bound to this state
/// root, with the same failures, runs on the disk, since the file names the state root whatever the
/// write left. Break: keep the disk off for any record that is not bound.
#[test]
fn a_record_of_the_state_root_of_another_identity_runs_on_the_disk_when_its_write_fails() {
    for step in [Step::BeforeRename, Step::SyncDirectory] {
        let a = roots();
        drop(started(asked(&a, Storage::Disk)));
        let mut other = recorded(&a);
        other.identity = (1, 1);
        place_file::write(&a.state, &other).unwrap();
        hook::arm(&a.state, step, hook::Outcome::Fail);
        hook::arm(&a.state, step, hook::Outcome::Fail);
        let telemetry = started(asked(&a, Storage::Disk));
        assert_eq!(
            telemetry.store.lifecycle(),
            Lifecycle::Ready,
            "{step:?}: {:?}",
            super::place_file_start_tests::off_of(&telemetry.store)
        );
        telemetry.log.record_stamped(named(1_000));
        assert_eq!(rows(&telemetry.store, 1), 1, "{step:?}");
    }
}

/// A state root whose device and inode do not read: the start cannot tell whether the file is its
/// own, so it writes nothing. In memory the log is off with a reason that names the read and not a
/// deletion of the file; on the disk the store runs in the state root, and the old copy is not
/// known, with that reason. Break: read the failure as a file that does not read,
/// and the reason asks a person to delete it.
#[test]
fn a_state_root_whose_identity_does_not_read_writes_nothing() {
    for storage in [Storage::Memory, Storage::Disk] {
        let a = roots();
        let _fake = tmpfs(&a);
        in_memory_with_a_row(&a);
        let text = std::fs::read(a.state.join(PLACE_FILE)).unwrap();
        identity_for_tests::set(&a.state, None);
        let telemetry = started(asked(&a, storage));
        let words = match storage {
            Storage::Memory => {
                let off = super::place_file_start_tests::off_of(&telemetry.store);
                assert!(matches!(off, Some(Off::PlaceUnrecorded { .. })), "{off:?}");
                off.unwrap().to_string()
            }
            Storage::Disk => {
                assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
                match telemetry.store.old_copy() {
                    Some(OldCopy::Unknown { problem }) => problem,
                    other => panic!("{other:?}"),
                }
            }
        };
        assert!(
            words.contains("the device and the inode of the state root"),
            "{words}"
        );
        assert!(!words.contains("delete"), "{words}");
        drop(telemetry);
        identity_for_tests::set(&a.state, Some(identity(&a.state)));
        assert_eq!(
            std::fs::read(a.state.join(PLACE_FILE)).unwrap(),
            text,
            "{storage:?}"
        );
    }
}

/// One state root by two paths, a link and a rename on its file system: the identity is the same,
/// so the record is bound and the store keeps its row. Break: read the identity with no link
/// followed, or compare the path, and the start takes a new id.
#[test]
fn a_link_to_the_state_root_and_a_rename_keep_the_store() {
    let a = roots();
    let _fake = tmpfs(&a);
    let (a_record, _) = in_memory_with_a_row(&a);
    let link = a.state.with_file_name("state-link");
    std::os::unix::fs::symlink(&a.state, &link).unwrap();
    let through = Roots {
        state: link,
        runtime: a.runtime.clone(),
        _dir: tempfile::tempdir().unwrap(),
    };
    let telemetry = started(asked(&through, Storage::Memory));
    assert_eq!(rows(&telemetry.store, 1), 1);
    assert_eq!(recorded(&through), a_record);
    drop(telemetry);
    let renamed_path = a.state.with_file_name("state-renamed");
    std::fs::rename(&a.state, &renamed_path).unwrap();
    let renamed = Roots {
        state: renamed_path,
        runtime: a.runtime.clone(),
        _dir: tempfile::tempdir().unwrap(),
    };
    let telemetry = started(asked(&renamed, Storage::Memory));
    assert_eq!(rows(&telemetry.store, 1), 1);
    assert_eq!(recorded(&renamed).place.id(), a_record.place.id());
}

/// A record of the state root with another identity, as after a reboot that gave the disk another
/// device number: a new id, and the store on the disk runs with its row. Break:
/// keep the log off for a record that is not bound.
#[test]
fn a_record_on_the_disk_of_another_identity_takes_a_new_id_and_runs() {
    let a = roots();
    let telemetry = started(asked(&a, Storage::Disk));
    telemetry.log.record_stamped(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    let before = recorded(&a);
    let mut other = before;
    other.identity = (1, 1);
    other.boot = None;
    place_file::write(&a.state, &other).unwrap();
    let telemetry = started(asked(&a, Storage::Disk));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    assert_eq!(rows(&telemetry.store, 1), 1);
    let after = recorded(&a);
    assert_ne!(after.place.id(), before.place.id());
    assert_eq!(after.identity, identity(&a.state));
}

/// The cost that the maintainer accepts: a copy whose state root has the identity of its original,
/// as the system can give the identity of a removed directory to a later one, takes the store in
/// memory of the original, with its row. The test gives the copy that identity. The control: the
/// same copy with its own identity gets a store of its own. Break: a change of the binding that
/// tells these two apart.
#[test]
fn a_copy_with_the_identity_of_its_original_takes_its_store() {
    let a = roots();
    let _fake = tmpfs(&a);
    let (a_record, _) = in_memory_with_a_row(&a);
    let control = copy_of(&a);
    let telemetry = started(asked(&control, Storage::Memory));
    assert_ne!(recorded(&control).place.id(), a_record.place.id());
    drop(telemetry);
    let b = copy_of(&a);
    identity_for_tests::set(&b.state, Some(identity(&a.state)));
    let copy = started(asked(&b, Storage::Memory));
    assert_eq!(copy.store.lifecycle(), Lifecycle::Ready);
    assert_eq!(recorded(&b).place.id(), a_record.place.id());
    assert_eq!(rows(&copy.store, 1), 1);
}

/// A copy whose file names the store in memory of its original, before it starts: a backup and a
/// rewrite read the query log as in memory, so a backup leaves it out and a rewrite does not take
/// it. Break: read a record that is not bound as the state root.
#[test]
fn a_copy_that_has_not_started_reads_its_query_log_as_in_memory() {
    let a = roots();
    let _fake = tmpfs(&a);
    in_memory_with_a_row(&a);
    let b = copy_of(&a);
    assert!(!recorded(&b).is_bound_to(identity(&b.state)));
    assert_eq!(place_file::query_log_root(&b.state), QueryLogRoot::Runtime);
}
