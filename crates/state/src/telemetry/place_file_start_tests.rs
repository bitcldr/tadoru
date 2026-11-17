//! The start of the store at the place that `telemetry.place` records (task 16b of
//! `11-console-parity/04-logs-and-stats.md`): a missing file at an upgrade, a damaged file, a
//! restart, a reboot, a change each way, and a write of the file that fails or crashes. The mount
//! is a temporary directory with a fake of its kind and figures. Each wait has an outer limit that
//! only a hung test meets.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;

use super::mount::{Figures, fake};
use super::place_file::{
    self, BootId, PLACE_FILE, PLACE_FILE_NEW, PlaceFile, Recorded, Step, hook,
};
use super::placing::boot_for_tests;
use super::*;

const OUTER: Duration = Duration::from_secs(60);
const MIB: u64 = 1024 * 1024;
const TMPFS: u64 = 0x0102_1994;

struct Roots {
    _dir: tempfile::TempDir,
    state: PathBuf,
    runtime: PathBuf,
}

fn roots() -> Roots {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let runtime = dir.path().join("run");
    std::fs::create_dir(&state).unwrap();
    std::fs::create_dir(&runtime).unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o755)).unwrap();
    Roots {
        state: std::fs::canonicalize(state).unwrap(),
        runtime: std::fs::canonicalize(runtime).unwrap(),
        _dir: dir,
    }
}

fn retention() -> Retention {
    Retention {
        max_age: Duration::from_secs(30 * 86_400),
        max_bytes: 512 * MIB,
        stats_max_age: Duration::from_secs(30 * 86_400),
    }
}

/// What the server asks for: the place in `storage`, with the id of `telemetry.place`.
fn asked(roots: &Roots, storage: Storage) -> Asked {
    Asked {
        storage,
        room: Room::new(64).unwrap(),
        id: IdFrom::PlaceFile,
        retention: retention(),
        state_root: roots.state.clone(),
        runtime_root: roots.runtime.clone(),
    }
}

fn tmpfs(roots: &Roots) -> fake::Given {
    fake::give(
        &roots.runtime,
        Some(TMPFS),
        Some(Figures {
            blocks: 1 << 20,
            free: 512 * MIB,
        }),
        mount::AfterMake::Nothing,
    )
}

/// A log placed as `asked` says, once its place settled.
fn started(asked: Asked) -> Telemetry {
    let mut telemetry = TelemetryStore::start_unplaced(retention());
    telemetry.store.reload(retention(), true, true);
    telemetry.writer.place(asked);
    telemetry.store.stage.wait_while_opening(OUTER);
    telemetry
}

fn named(at: i64) -> QueryRow {
    QueryRow {
        name: Some(String::from("www.example.com.")),
        ..QueryRow::new(at, 1, 0, Source::Forwarded)
    }
}

/// The rows of a store once the writer wrote `want` of them.
fn rows(store: &TelemetryStore, want: u64) -> u64 {
    let reader = store.reader().unwrap();
    let began = Instant::now();
    while reader.count().unwrap() < want && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(20));
    }
    reader.count().unwrap()
}

fn recorded(roots: &Roots) -> Recorded {
    match place_file::read(&roots.state) {
        PlaceFile::Read(recorded) => recorded,
        other => panic!("{other:?}"),
    }
}

fn identity(path: &std::path::Path) -> (u64, u64) {
    let metadata = std::fs::metadata(path).unwrap();
    (metadata.dev(), metadata.ino())
}

fn directory(roots: &Roots, id: StoreId) -> PathBuf {
    roots.runtime.join(id.directory_name())
}

/// A missing file at an upgrade: the store with its rows stays in the state root, and the file is
/// written for it with a new id. A second start writes nothing and keeps the id (review LG-A-010).
/// Break: write the file at each start.
#[test]
fn a_missing_file_is_the_state_root_and_a_restart_keeps_it() {
    let roots = roots();
    let telemetry = started(Asked {
        id: IdFrom::None,
        ..asked(&roots, Storage::Disk)
    });
    telemetry.log.record(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    assert_eq!(place_file::read(&roots.state), PlaceFile::Missing);

    let telemetry = started(asked(&roots, Storage::Disk));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    assert_eq!(rows(&telemetry.store, 1), 1);
    let first = recorded(&roots);
    assert_eq!(first.place.root(), Root::State);
    assert_eq!(first.identity, identity(&roots.state));
    assert_eq!(first.cleanup, None);
    assert_eq!(telemetry.store.old_copy(), None);
    let inode = std::fs::metadata(roots.state.join(PLACE_FILE))
        .unwrap()
        .ino();
    drop(telemetry);

    let telemetry = started(asked(&roots, Storage::Disk));
    assert_eq!(rows(&telemetry.store, 1), 1);
    assert_eq!(recorded(&roots), first);
    assert_eq!(
        std::fs::metadata(roots.state.join(PLACE_FILE))
            .unwrap()
            .ino(),
        inode
    );
}

/// A damaged file on the disk: the store runs in the state root, the file stays byte for byte, and
/// a directory of an older store in memory stays too. Break: write over a damaged file.
#[test]
fn a_damaged_file_on_the_disk_runs_the_state_root_and_deletes_nothing() {
    let roots = roots();
    let damaged = b"version = 1\nroot = \"runtime\"\n";
    std::fs::write(roots.state.join(PLACE_FILE), damaged).unwrap();
    let old = directory(&roots, StoreId::from_bytes([9; 16]));
    std::fs::create_dir(&old).unwrap();
    std::fs::write(old.join(FILE), b"old rows").unwrap();

    let telemetry = started(asked(&roots, Storage::Disk));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    telemetry.log.record(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    assert!(matches!(
        telemetry.store.old_copy(),
        Some(OldCopy::Unknown { problem }) if problem.contains("damaged")
    ));
    drop(telemetry);
    assert_eq!(
        std::fs::read(roots.state.join(PLACE_FILE)).unwrap(),
        damaged
    );
    assert_eq!(std::fs::read(old.join(FILE)).unwrap(), b"old rows");
}

/// A damaged file in memory: telemetry is off, nothing is made in the runtime root, and the file
/// stays (decision 662). Break: draw a new id in its place.
#[test]
fn a_damaged_file_in_memory_turns_telemetry_off_and_makes_nothing() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    std::fs::write(roots.state.join(PLACE_FILE), b"\xff").unwrap();
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Failed);
    assert!(matches!(
        telemetry.store.off(),
        Some(Off::PlaceUnread { .. })
    ));
    assert_eq!(std::fs::read_dir(&roots.runtime).unwrap().count(), 0);
    assert_eq!(
        std::fs::read(roots.state.join(PLACE_FILE)).unwrap(),
        b"\xff"
    );
}

/// The first start in memory writes the id first, then the runtime root with the cleanup of the
/// state root, and deletes nothing (decision 662). A restart keeps the directory, its rows and the
/// file. Break: forget the cleanup of the old place.
#[test]
fn a_start_in_memory_records_its_place_and_a_restart_keeps_its_rows() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    telemetry.log.record(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    let first = recorded(&roots);
    let id = first.place.id();
    assert_eq!(first.place.root(), Root::Runtime);
    assert_eq!(first.identity, identity(&directory(&roots, id)));
    let cleanup = first.cleanup.unwrap();
    assert_eq!(cleanup.place, Place::new(Root::State, id));
    assert_eq!(cleanup.identity, identity(&roots.state));
    assert_eq!(
        telemetry.store.old_copy(),
        Some(OldCopy::Pending {
            place: Place::new(Root::State, id),
            directory: roots.state.clone(),
        })
    );
    let inode = std::fs::metadata(roots.state.join(PLACE_FILE))
        .unwrap()
        .ino();
    drop(telemetry);

    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(rows(&telemetry.store, 1), 1);
    assert_eq!(recorded(&roots), first);
    assert_eq!(
        std::fs::metadata(roots.state.join(PLACE_FILE))
            .unwrap()
            .ino(),
        inode
    );
}

/// A reboot in memory: the runtime root is new, so the start makes the directory again with the
/// same id, the store starts empty, and the file names the new identity. Nothing else changes
/// (review LG-A-010). Break: draw a new id after a reboot.
#[test]
fn after_a_reboot_the_store_in_memory_starts_empty_with_the_same_id() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let telemetry = started(asked(&roots, Storage::Memory));
    telemetry.log.record(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    let before = recorded(&roots);
    std::fs::remove_dir_all(&roots.runtime).unwrap();
    std::fs::create_dir(&roots.runtime).unwrap();
    std::fs::set_permissions(&roots.runtime, std::fs::Permissions::from_mode(0o755)).unwrap();

    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    assert_eq!(rows(&telemetry.store, 0), 0);
    let after = recorded(&roots);
    assert_eq!(after.place, before.place);
    assert_eq!(
        after.identity,
        identity(&directory(&roots, before.place.id()))
    );
    // No assert that the identity changed: a new tmpfs, and a new directory on this one, can give
    // the new directory the inode of the old one. The empty store is what shows the new directory.
    assert_eq!(after.cleanup, before.cleanup);
    assert!(roots.state.join(PLACE_FILE).exists());
}

/// A directory of this id with another identity, as a crash after its make and before the write
/// leaves it: taken, with its rows, and the file written with its identity. Break: refuse it.
#[test]
fn a_directory_of_this_id_with_another_identity_is_taken() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let telemetry = started(asked(&roots, Storage::Memory));
    telemetry.log.record(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    let id = recorded(&roots).place.id();
    let path = directory(&roots, id);
    let aside = roots.runtime.join("aside");
    std::fs::rename(&path, &aside).unwrap();
    std::fs::create_dir(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    for entry in std::fs::read_dir(&aside).unwrap() {
        let entry = entry.unwrap();
        std::fs::rename(entry.path(), path.join(entry.file_name())).unwrap();
    }

    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(rows(&telemetry.store, 1), 1);
    assert_eq!(recorded(&roots).identity, identity(&path));
}

/// A change each way records the old place with its identity, and deletes nothing: the old copy
/// stays byte for byte (decision 662). Break: drop the cleanup at a change.
#[test]
fn a_change_each_way_records_the_old_place_and_deletes_nothing() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let telemetry = started(asked(&roots, Storage::Disk));
    telemetry.log.record(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    let on_disk = std::fs::read(roots.state.join(FILE)).unwrap();
    let id = recorded(&roots).place.id();

    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(rows(&telemetry.store, 0), 0);
    let to_memory = recorded(&roots);
    assert_eq!(to_memory.place, Place::new(Root::Runtime, id));
    assert_eq!(
        to_memory
            .cleanup
            .map(|cleanup| (cleanup.place, cleanup.identity)),
        Some((Place::new(Root::State, id), identity(&roots.state)))
    );
    telemetry.log.record(named(2_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    assert_eq!(std::fs::read(roots.state.join(FILE)).unwrap(), on_disk);
    let in_memory = std::fs::read(directory(&roots, id).join(FILE)).unwrap();

    let telemetry = started(asked(&roots, Storage::Disk));
    assert_eq!(rows(&telemetry.store, 1), 1);
    let to_disk = recorded(&roots);
    assert_eq!(to_disk.place, Place::new(Root::State, id));
    assert_eq!(
        to_disk
            .cleanup
            .map(|cleanup| (cleanup.place, cleanup.identity)),
        Some((Place::new(Root::Runtime, id), to_memory.identity))
    );
    assert_eq!(
        telemetry.store.old_copy(),
        Some(OldCopy::Pending {
            place: Place::new(Root::Runtime, id),
            directory: directory(&roots, id),
        })
    );
    drop(telemetry);
    assert_eq!(
        std::fs::read(directory(&roots, id).join(FILE)).unwrap(),
        in_memory
    );
}

/// The first write of a missing file fails: on the disk the store runs, and the write after the
/// open records the place. In memory telemetry is off, and no directory is made. Break: go on in
/// memory with an id that nothing records.
#[test]
fn a_missing_file_that_cannot_be_written_turns_only_memory_off() {
    let roots = roots();
    hook::arm(&roots.state, Step::BeforeRename, hook::Outcome::Fail);
    let telemetry = started(asked(&roots, Storage::Disk));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    assert_eq!(recorded(&roots).place.root(), Root::State);
    drop(telemetry);

    let roots = self::roots();
    let _fake = tmpfs(&roots);
    hook::arm(&roots.state, Step::BeforeRename, hook::Outcome::Fail);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Failed);
    assert!(matches!(
        telemetry.store.off(),
        Some(Off::PlaceUnwritten { .. })
    ));
    assert_eq!(std::fs::read_dir(&roots.runtime).unwrap().count(), 0);
    assert_eq!(place_file::read(&roots.state), PlaceFile::Missing);
}

/// A crash in the write of a change, before its rename: the store ran at the new place, and the
/// file still names the old one, with a `.new` beside it. The next start removes the `.new`, takes
/// the same steps with the same id, keeps the rows of the new place, and records it. Break: draw a
/// new id at the next start.
#[test]
fn a_crash_in_the_write_of_a_change_is_finished_by_the_next_start() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    drop(started(asked(&roots, Storage::Disk)));
    let before = recorded(&roots);
    hook::arm(&roots.state, Step::BeforeRename, hook::Outcome::Crash);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    telemetry.log.record(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    assert_eq!(recorded(&roots), before);
    assert!(roots.state.join(PLACE_FILE_NEW).exists());

    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(rows(&telemetry.store, 1), 1);
    assert!(!roots.state.join(PLACE_FILE_NEW).exists());
    let after = recorded(&roots);
    assert_eq!(after.place, Place::new(Root::Runtime, before.place.id()));
    assert!(after.cleanup.is_some());
}

/// Equal identities in another boot (Zeus decision 672): the directory of this id stays with its
/// identity while the boot changes, as a new tmpfs can do after a reboot. The start takes the
/// directory, records the new boot, and the cleanup that the file kept from the other boot may
/// delete nothing, though the identity of its directory is equal. Break: record no boot, so the
/// boots compare equal.
#[test]
fn an_equal_identity_in_another_boot_is_no_proof_of_the_old_directory() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let first = BootId::from_bytes([1; 16]);
    let second = BootId::from_bytes([2; 16]);
    boot_for_tests::set(&roots.state, Some(first));
    drop(started(asked(&roots, Storage::Disk)));
    let telemetry = started(asked(&roots, Storage::Memory));
    telemetry.log.record(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    let in_first = recorded(&roots);
    assert_eq!(in_first.boot, Some(first));
    let cleanup = in_first.cleanup.unwrap();
    assert_eq!(cleanup.boot, Some(first));
    assert!(cleanup.may_delete_in(identity(&roots.state), Some(first)));

    boot_for_tests::set(&roots.state, Some(second));
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(rows(&telemetry.store, 1), 1);
    let in_second = recorded(&roots);
    assert_eq!(in_second.identity, in_first.identity);
    assert_eq!(in_second.boot, Some(second));
    let cleanup = in_second.cleanup.unwrap();
    assert_eq!(cleanup.boot, Some(first));
    assert!(!cleanup.may_delete_in(identity(&roots.state), Some(second)));
}
