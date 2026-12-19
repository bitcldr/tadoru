//! The start of the store at the place that `telemetry.place` records: a missing file at an
//! upgrade, a damaged file, a restart, a reboot, a change each way, and a write of the file that
//! fails or crashes. The mount is a temporary directory with a fake of its kind and figures. Each
//! wait has an outer limit that only a hung test meets.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;

use super::mount::{Figures, fake};
use super::place_file::{
    self, BootId, PLACE_FILE, PLACE_FILE_NEW, PlaceFile, Recorded, Step, hook,
};
use super::placing::boot_for_tests;
use super::*;
use crate::QueryFacts;
use crate::testing as t;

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
        room: Room::DEFAULT,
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

/// A log of segments placed as `asked` says, with the part of the log made first, once its start
/// ended: its run has its ids and it is `Ready`, or it is `Failed` with its reason. It waits up to
/// [`OUTER`] for the end of the start, not for `Ready`, so a test of a refusal reads its outcome.
pub(super) fn started(asked: Asked) -> crate::Running {
    t::make_part(&asked.state_root);
    let mut running = crate::LogStore::start_unplaced();
    running.placer.place(
        asked,
        crate::Privacy::STORE_ALL,
        false,
        std::sync::Arc::new(|| Ok(Some(Box::new(()) as crate::Hold))),
    );
    let began = Instant::now();
    while running.store.lifecycle() == Lifecycle::Opening {
        assert!(began.elapsed() < OUTER, "the start did not end");
        std::thread::sleep(Duration::from_millis(5));
    }
    running
}

/// Why the log of `store` is off, where it is.
pub(super) fn off_of(store: &crate::LogStore) -> Option<Off> {
    store.reports().0.off
}

/// The bytes of each file under `dir`, by its path under it, so a test can show that a copy
/// stays as it was. A link is read as its target text.
pub(super) fn files_of(dir: &std::path::Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut files = std::collections::BTreeMap::new();
    let mut folders = vec![dir.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            let path = entry.path();
            if kind.is_dir() {
                folders.push(path);
            } else if kind.is_file() {
                let bytes = std::fs::read(&path).unwrap();
                files.insert(path.strip_prefix(dir).unwrap().to_path_buf(), bytes);
            }
        }
    }
    files
}

pub(super) fn named(at: i64) -> QueryRow {
    t::row(QueryFacts {
        name: Some(t::name("www.example.com.")),
        ..t::facts(at, 1, 0, Source::Forwarded)
    })
}

/// The rows that the reads of a store see, once they see `want` of them.
pub(super) fn rows(store: &crate::LogStore, want: u64) -> u64 {
    let rows = t::rows(store, usize::try_from(want).unwrap());
    u64::try_from(rows.len()).unwrap()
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
/// written for it with a new id. A second start writes nothing and keeps the id.
/// Break: write the file at each start.
#[test]
fn a_missing_file_is_the_state_root_and_a_restart_keeps_it() {
    let roots = roots();
    let telemetry = started(Asked {
        id: IdFrom::None,
        ..asked(&roots, Storage::Disk)
    });
    telemetry.log.record_stamped(named(1_000));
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
    telemetry.log.record_stamped(named(1_000));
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
/// stays. Break: draw a new id in its place.
#[test]
fn a_damaged_file_in_memory_turns_telemetry_off_and_makes_nothing() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    std::fs::write(roots.state.join(PLACE_FILE), b"\xff").unwrap();
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Failed);
    assert!(matches!(
        off_of(&telemetry.store),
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
/// record. A restart keeps the directory, its rows and the file. Break: keep the record
/// of a copy that is not there.
#[test]
fn a_start_in_memory_records_its_place_and_a_restart_keeps_its_rows() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    telemetry.log.record_stamped(named(1_000));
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
/// same id, the store starts empty, and the file names the new identity. Nothing else changes.
/// The boot changes too: a runtime root made again in the same boot is one that
/// replaced the old one, which keeps the record of its store. Break: draw a new id after
/// a reboot.
#[test]
fn after_a_reboot_the_store_in_memory_starts_empty_with_the_same_id() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    boot_for_tests::set(&roots.state, Some(BootId::from_bytes([5; 16])));
    let telemetry = started(asked(&roots, Storage::Memory));
    telemetry.log.record_stamped(named(1_000));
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
    telemetry.log.record_stamped(named(1_000));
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
/// stays byte for byte, and the start reports it with its absolute directory and its files.
/// Break: drop the cleanup at a change.
#[test]
fn a_change_each_way_records_the_old_place_and_deletes_nothing() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let telemetry = started(asked(&roots, Storage::Disk));
    telemetry.log.record_stamped(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    let on_disk = files_of(&roots.state.join(super::mount::TREE));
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
    assert!(
        left.files
            .iter()
            .any(|file| file.name.starts_with("telemetry/log/")),
        "{left:?}"
    );
    assert!(left.bytes > 0);
    assert!(!left.boot_unknown);
    telemetry.log.record_stamped(named(2_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    assert_eq!(files_of(&roots.state.join(super::mount::TREE)), on_disk);
    let in_memory = files_of(&directory(&roots, id));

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
    assert!(
        left.files.iter().any(|file| file.name.starts_with("log/")),
        "{left:?}"
    );
    drop(telemetry);
    assert_eq!(files_of(&directory(&roots, id)), in_memory);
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
        off_of(&telemetry.store),
        Some(Off::PlaceUnwritten { .. })
    ));
    assert_eq!(std::fs::read_dir(&roots.runtime).unwrap().count(), 0);
    assert_eq!(place_file::read(&roots.state), PlaceFile::Missing);
}

/// A crash in the write of a change, before its rename: the file still names the old place, with a
/// `.new` beside it, so the log is off at that start and takes no row at the new place. The next
/// start removes the `.new`, takes the same steps with the same id, and records the new place.
/// Break: draw a new id at the next start.
#[test]
fn a_crash_in_the_write_of_a_change_is_finished_by_the_next_start() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    drop(started(asked(&roots, Storage::Disk)));
    let before = recorded(&roots);
    hook::arm(&roots.state, Step::BeforeRename, hook::Outcome::Crash);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert!(
        matches!(off_of(&telemetry.store), Some(Off::PlaceUnrecorded { .. })),
        "{:?}",
        off_of(&telemetry.store)
    );
    drop(telemetry);
    assert_eq!(recorded(&roots), before);
    assert!(roots.state.join(PLACE_FILE_NEW).exists());

    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    telemetry.log.record_stamped(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    assert!(!roots.state.join(PLACE_FILE_NEW).exists());
    let after = recorded(&roots);
    assert_eq!(after.place, Place::new(Root::Runtime, before.place.id()));
    assert!(after.cleanup.is_some());
}

/// Equal identities in another boot: a copy in memory is left by a change to the disk in one boot.
/// In another boot the directory keeps its identity, as a new tmpfs can do after a reboot, and the
/// look takes the boot as the proof that the copy went: no report, the record ends, and nothing at
/// the old place is touched. Break: compare the identity alone.
#[test]
fn an_equal_identity_in_another_boot_is_no_proof_of_the_old_directory() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let first = BootId::from_bytes([1; 16]);
    let second = BootId::from_bytes([2; 16]);
    boot_for_tests::set(&roots.state, Some(first));
    let telemetry = started(asked(&roots, Storage::Memory));
    telemetry.log.record_stamped(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    let telemetry = started(asked(&roots, Storage::Disk));
    let cleanup = recorded(&roots).cleanup.unwrap();
    assert_eq!(cleanup.boot, Some(first));
    assert!(matches!(telemetry.store.old_copy(), Some(OldCopy::Left(_))));
    drop(telemetry);
    let id = recorded(&roots).place.id();
    let kept = files_of(&directory(&roots, id));

    boot_for_tests::set(&roots.state, Some(second));
    let telemetry = started(asked(&roots, Storage::Disk));
    assert_eq!(telemetry.store.old_copy(), None);
    let after = recorded(&roots);
    assert_eq!(after.cleanup, None);
    assert_eq!(identity(&directory(&roots, id)), cleanup.identity);
    assert_eq!(files_of(&directory(&roots, id)), kept);
}

/// The place where a start runs is known only once the store is `Ready`, from the reports.
fn effective_of(store: &crate::LogStore) -> Option<Effective> {
    store.reports().0.effective
}

/// A store whose place does not settle, or whose record of the place fails, has no effective
/// place. Moved from the tests of the store of before, where a database that did not open stood
/// for a place that does not settle. A run that fails after the record, before its ids, is the
/// test below. Break: set the effective place before the record of the place.
#[test]
fn a_store_whose_place_does_not_settle_or_whose_record_fails_has_no_effective_place() {
    // A place that does not settle: a file at the name of the directory of the store.
    let roots = roots();
    let _fake = tmpfs(&roots);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    let id = recorded(&roots).place.id();
    drop(telemetry);
    let folder = directory(&roots, id);
    std::fs::remove_dir_all(&folder).unwrap();
    std::fs::write(&folder, b"no folder").unwrap();
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Failed);
    assert!(off_of(&telemetry.store).is_some());
    assert_eq!(effective_of(&telemetry.store), None);
    drop(telemetry);

    // A record of the place that fails, where the identity of the directory changes.
    let roots = self::roots();
    let _fake = tmpfs(&roots);
    let first = started(asked(&roots, Storage::Memory));
    assert_eq!(first.store.lifecycle(), Lifecycle::Ready);
    let folder = effective_of(&first.store)
        .map(|effective| effective.directory().to_path_buf())
        .unwrap();
    drop(first);
    std::fs::rename(&folder, roots.runtime.join("aside")).unwrap();
    std::fs::create_dir(&folder).unwrap();
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).unwrap();
    hook::arm(&roots.state, Step::BeforeRename, hook::Outcome::Fail);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Failed);
    assert!(
        matches!(off_of(&telemetry.store), Some(Off::PlaceUnrecorded { .. })),
        "{:?}",
        off_of(&telemetry.store)
    );
    assert_eq!(effective_of(&telemetry.store), None);
}

/// A store whose tree settles and whose run then fails before its ids, at a regular file named
/// `log` in the directory of the store, has no effective place either. The place is recorded and
/// the flow is published before the run fails, and the reports keep the place while they say
/// `Failed`: the health then names a directory where no log runs. Ignored until a run that fails
/// before its ids clears its place. Then the test runs, with the break: set the effective place as
/// the flow is published.
#[test]
#[ignore = "a run that fails before its ids keeps its place"]
fn a_store_whose_run_fails_before_its_ids_has_no_effective_place() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    let id = recorded(&roots).place.id();
    drop(telemetry);
    let log = directory(&roots, id).join("log");
    std::fs::remove_dir_all(&log).unwrap();
    std::fs::write(&log, b"no log").unwrap();
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Failed);
    assert!(off_of(&telemetry.store).is_some());
    assert_eq!(effective_of(&telemetry.store), None);
}

/// In memory, a `telemetry.place` that does not read keeps the log off with `place_unread`, and
/// reports the place of an older copy as not known, as on the disk. The file and a store of the
/// runtime root stay byte for byte. Break: report the old copy on the disk alone.
#[test]
fn a_place_file_that_does_not_read_in_memory_reports_the_old_copy_as_not_known() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let place = roots.state.join(PLACE_FILE);
    std::fs::write(&place, b"version = 1\nroot = \"run").unwrap();
    let old = directory(&roots, StoreId::from_bytes([3; 16]));
    std::fs::create_dir(&old).unwrap();
    std::fs::write(old.join(FILE), b"old rows").unwrap();
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Failed);
    assert!(matches!(
        off_of(&telemetry.store),
        Some(Off::PlaceUnread { .. })
    ));
    assert!(matches!(
        telemetry.store.old_copy(),
        Some(OldCopy::Unknown { .. })
    ));
    drop(telemetry);
    assert_eq!(std::fs::read(&place).unwrap(), b"version = 1\nroot = \"run");
    assert_eq!(std::fs::read(old.join(FILE)).unwrap(), b"old rows");
}

/// A tmpfs of a million blocks with `free` octets free, for the tests of the room.
fn tmpfs_with(roots: &Roots, free: u64) -> fake::Given {
    fake::give(
        &roots.runtime,
        Some(TMPFS),
        Some(Figures {
            blocks: 1 << 20,
            free,
        }),
        mount::AfterMake::Nothing,
    )
}

/// The octets that the files under `dir` take on their mount.
fn held_bytes(dir: &std::path::Path) -> u64 {
    files_of(dir)
        .keys()
        .map(|path| std::fs::metadata(dir.join(path)).unwrap().blocks() * 512)
        .sum()
}

/// A store in memory and a restart on the same mount: the mount has less free than the room, the
/// tree that it kept makes up the rest, the log stays on, and the rows are there. One block less
/// free is off for room, and the refusal names the bytes that the tree holds. Another id with the
/// same free octets is off for room. Moved from the tests of the store of before, with the tree in
/// place of `telemetry.sqlite`. Breaks: leave the tree out of the room; no check of the room.
#[test]
fn a_restart_on_the_same_mount_keeps_telemetry_on_and_its_rows() {
    let roots = roots();
    let room = Room::DEFAULT.bytes();
    let at = |id: StoreId| Asked {
        id: IdFrom::Given(id),
        ..asked(&roots, Storage::Memory)
    };
    let id = StoreId::from_bytes([7; 16]);
    let first = tmpfs_with(&roots, room);
    let telemetry = started(at(id));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    for n in 0..20 {
        telemetry.log.record_stamped(t::row(QueryFacts {
            name: Some(t::name(&format!("host-{n}.example.com."))),
            ..t::facts(1_000 + n, 1, 0, Source::Forwarded)
        }));
    }
    assert_eq!(rows(&telemetry.store, 20), 20);
    drop(telemetry);
    drop(first);

    let held = held_bytes(&directory(&roots, id));
    assert!(held > 0);
    // One block of 512 octets short: the room of the tree and the free octets do not reach the
    // room, and the start refuses before it makes anything.
    let short = tmpfs_with(&roots, room - held - 512);
    let refused = started(at(id));
    assert_eq!(refused.store.lifecycle(), Lifecycle::Failed);
    match off_of(&refused.store) {
        Some(Off::NoRoom {
            free, held: found, ..
        }) => {
            assert_eq!(free, room - held - 512);
            assert_eq!(found, held, "the room counts the bytes that the tree holds");
        }
        other => panic!("not off for room: {other:?}"),
    }
    drop(refused);
    drop(short);
    let _again = tmpfs_with(&roots, room - held);
    let telemetry = started(at(id));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    assert_eq!(rows(&telemetry.store, 20), 20);

    let other = started(at(StoreId::from_bytes([9; 16])));
    assert_eq!(other.store.lifecycle(), Lifecycle::Failed);
    assert!(
        matches!(off_of(&other.store), Some(Off::NoRoom { .. })),
        "{:?}",
        off_of(&other.store)
    );
}

/// Two state roots on one runtime root: two directories, each with its own rows, and neither
/// reads the other's. Moved from the tests of the store of before.
#[test]
fn two_state_roots_on_one_runtime_root_keep_their_own_rows() {
    let roots = roots();
    let other_state = roots.runtime.parent().unwrap().join("other-state");
    std::fs::create_dir(&other_state).unwrap();
    let _fake = tmpfs(&roots);
    let first = started(Asked {
        id: IdFrom::Given(StoreId::from_bytes([7; 16])),
        ..asked(&roots, Storage::Memory)
    });
    let second = started(Asked {
        id: IdFrom::Given(StoreId::from_bytes([9; 16])),
        state_root: other_state.canonicalize().unwrap(),
        ..asked(&roots, Storage::Memory)
    });
    assert_eq!(first.store.lifecycle(), Lifecycle::Ready);
    assert_eq!(second.store.lifecycle(), Lifecycle::Ready);
    for n in 0..3 {
        first.log.record_stamped(named(1_000 + n));
    }
    second.log.record_stamped(named(5_000));
    assert_eq!(rows(&first.store, 3), 3);
    assert_eq!(rows(&second.store, 1), 1);
    let (first_at, second_at) = (
        effective_of(&first.store).unwrap(),
        effective_of(&second.store).unwrap(),
    );
    assert_ne!(first_at.directory(), second_at.directory());
    drop(first);
    drop(second);
    let again = started(Asked {
        id: IdFrom::Given(StoreId::from_bytes([7; 16])),
        ..asked(&roots, Storage::Memory)
    });
    assert_eq!(rows(&again.store, 3), 3);
}
