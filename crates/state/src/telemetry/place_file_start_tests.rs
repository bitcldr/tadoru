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

pub(super) const OUTER: Duration = Duration::from_secs(60);
const MIB: u64 = 1024 * 1024;
pub(super) const TMPFS: u64 = 0x0102_1994;

pub(super) struct Roots {
    pub(super) _dir: tempfile::TempDir,
    pub(super) state: PathBuf,
    pub(super) runtime: PathBuf,
}

pub(super) fn roots() -> Roots {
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

pub(super) fn retention() -> Retention {
    Retention {
        max_age: Duration::from_secs(30 * 86_400),
        max_bytes: 512 * MIB,
        stats_max_age: Duration::from_secs(30 * 86_400),
    }
}

/// What the server asks for: the place in `storage`, with the id of `telemetry.place`.
pub(super) fn asked(roots: &Roots, storage: Storage) -> Asked {
    Asked {
        storage,
        room: Room::new(64).unwrap(),
        id: IdFrom::PlaceFile,
        retention: retention(),
        state_root: roots.state.clone(),
        runtime_root: roots.runtime.clone(),
    }
}

pub(super) fn tmpfs(roots: &Roots) -> fake::Given {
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
pub(super) fn started(asked: Asked) -> Telemetry {
    let mut telemetry = TelemetryStore::start_unplaced(retention());
    telemetry.store.reload(retention(), true, true);
    telemetry.writer.place(asked);
    telemetry.store.stage.wait_while_opening(OUTER);
    telemetry
}

pub(super) fn named(at: i64) -> QueryRow {
    QueryRow {
        name: Some(String::from("www.example.com.")),
        ..QueryRow::new(at, 1, 0, Source::Forwarded)
    }
}

/// The rows of a store once the writer wrote `want` of them.
pub(super) fn rows(store: &TelemetryStore, want: u64) -> u64 {
    let reader = store.reader().unwrap();
    let began = Instant::now();
    while reader.count().unwrap() < want && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(20));
    }
    reader.count().unwrap()
}

pub(super) fn recorded(roots: &Roots) -> Recorded {
    match place_file::read(&roots.state) {
        PlaceFile::Read(recorded) => recorded,
        other => panic!("{other:?}"),
    }
}

pub(super) fn identity(path: &std::path::Path) -> (u64, u64) {
    let metadata = std::fs::metadata(path).unwrap();
    (metadata.dev(), metadata.ino())
}

pub(super) fn directory(roots: &Roots, id: StoreId) -> PathBuf {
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
/// state root. No store was ever in the state root, so the look finds no old copy and ends the
/// record (task 17). A restart keeps the directory, its rows and the file. Break: keep the record
/// of a copy that is not there.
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
    assert_eq!(first.cleanup, None);
    assert_eq!(telemetry.store.old_copy(), None);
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
/// (review LG-A-010). The boot changes too: a runtime root made again in the same boot is one that
/// replaced the old one, which keeps the record of its store (task 17e). Break: draw a new id after
/// a reboot.
#[test]
fn after_a_reboot_the_store_in_memory_starts_empty_with_the_same_id() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    boot_for_tests::set(&roots.state, Some(BootId::from_bytes([5; 16])));
    let telemetry = started(asked(&roots, Storage::Memory));
    telemetry.log.record(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    let before = recorded(&roots);
    std::fs::remove_dir_all(&roots.runtime).unwrap();
    std::fs::create_dir(&roots.runtime).unwrap();
    std::fs::set_permissions(&roots.runtime, std::fs::Permissions::from_mode(0o755)).unwrap();
    boot_for_tests::set(&roots.state, Some(BootId::from_bytes([6; 16])));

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
/// stays byte for byte, and the start reports it with its absolute directory and its files
/// (decisions 702 and 707). Break: drop the cleanup at a change.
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
    let Some(OldCopy::Left(left)) = telemetry.store.old_copy() else {
        panic!("{:?}", telemetry.store.old_copy());
    };
    assert_eq!(left.place, Place::new(Root::State, id));
    assert_eq!(left.directory, roots.state);
    assert!(left.files.iter().any(|file| file.name == FILE));
    assert!(left.bytes > 0);
    assert!(!left.boot_unknown);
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
    let Some(OldCopy::Left(left)) = telemetry.store.old_copy() else {
        panic!("{:?}", telemetry.store.old_copy());
    };
    assert_eq!(left.place, Place::new(Root::Runtime, id));
    assert_eq!(left.directory, directory(&roots, id));
    assert!(left.files.iter().any(|file| file.name == FILE));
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

/// A crash in the write of a change, before its rename: the file still names the old place, with a
/// `.new` beside it, so the log is off at that start and takes no row at the new place (task 18b,
/// review PB-R-001). The next start removes the `.new`, takes the same steps with the same id, and
/// records the new place. Break: draw a new id at the next start.
#[test]
fn a_crash_in_the_write_of_a_change_is_finished_by_the_next_start() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    drop(started(asked(&roots, Storage::Disk)));
    let before = recorded(&roots);
    hook::arm(&roots.state, Step::BeforeRename, hook::Outcome::Crash);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert!(
        matches!(telemetry.store.off(), Some(Off::PlaceUnrecorded { .. })),
        "{:?}",
        telemetry.store.off()
    );
    drop(telemetry);
    assert_eq!(recorded(&roots), before);
    assert!(roots.state.join(PLACE_FILE_NEW).exists());

    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    telemetry.log.record(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    assert!(!roots.state.join(PLACE_FILE_NEW).exists());
    let after = recorded(&roots);
    assert_eq!(after.place, Place::new(Root::Runtime, before.place.id()));
    assert!(after.cleanup.is_some());
}

/// Equal identities in another boot (Zeus decision 672): a copy in memory is left by a change to
/// the disk in one boot. In another boot the directory keeps its identity, as a new tmpfs can do
/// after a reboot, and the look takes the boot as the proof that the copy went: no report, the
/// record ends, and nothing at the old place is touched. Break: compare the identity alone.
#[test]
fn an_equal_identity_in_another_boot_is_no_proof_of_the_old_directory() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let first = BootId::from_bytes([1; 16]);
    let second = BootId::from_bytes([2; 16]);
    boot_for_tests::set(&roots.state, Some(first));
    let telemetry = started(asked(&roots, Storage::Memory));
    telemetry.log.record(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    let telemetry = started(asked(&roots, Storage::Disk));
    let cleanup = recorded(&roots).cleanup.unwrap();
    assert_eq!(cleanup.boot, Some(first));
    assert!(matches!(telemetry.store.old_copy(), Some(OldCopy::Left(_))));
    drop(telemetry);
    let id = recorded(&roots).place.id();
    let kept = std::fs::read(directory(&roots, id).join(FILE)).unwrap();

    boot_for_tests::set(&roots.state, Some(second));
    let telemetry = started(asked(&roots, Storage::Disk));
    assert_eq!(telemetry.store.old_copy(), None);
    let after = recorded(&roots);
    assert_eq!(after.cleanup, None);
    assert_eq!(identity(&directory(&roots, id)), cleanup.identity);
    assert_eq!(
        std::fs::read(directory(&roots, id).join(FILE)).unwrap(),
        kept
    );
}
