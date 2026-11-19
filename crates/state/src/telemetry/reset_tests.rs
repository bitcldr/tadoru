//! A store in memory whose migration does not fit its room starts empty (task 16e of
//! `11-console-parity/04-logs-and-stats.md`, reviews LG-A-004, SR-P-004, SR-P-005, SR-P-006 and
//! SR-P-009). The mount is a temporary directory with a fake of its kind and figures. Each wait has
//! an outer limit that only a hung test meets.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;

use super::admit::{self, hook};
use super::gate::{Gate, Point};
use super::mount::{Figures, fake};
use super::reset::{self, MARKER};
use super::*;

const OUTER: Duration = Duration::from_secs(120);
const MIB: u64 = 1024 * 1024;
const TMPFS: u64 = 0x0102_1994;
const ID: StoreId = StoreId::from_bytes([8; 16]);

pub(super) struct Roots {
    _dir: tempfile::TempDir,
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

pub(super) fn asked(roots: &Roots, storage: Storage) -> Asked {
    Asked {
        storage,
        room: Room::new(16).unwrap(),
        id: IdFrom::Given(ID),
        retention: retention(),
        state_root: roots.state.clone(),
        runtime_root: roots.runtime.clone(),
    }
}

/// The directory of the store in memory, made as a start makes it.
pub(super) fn directory(roots: &Roots) -> PathBuf {
    let directory = roots.runtime.join(ID.directory_name());
    if !directory.exists() {
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    directory
}

/// A query log of the schema before migration 10, the copy, with `rows` rows, in `directory`.
pub(super) fn old_log(directory: &Path, rows: i64) {
    let connection =
        crate::open::open(&directory.join(FILE), Durability::Relaxed, &MIGRATIONS[..9]).unwrap();
    connection.execute_batch("BEGIN").unwrap();
    for id in 1..=rows {
        connection
            .execute(
                "INSERT INTO queries (rowid, at, name, qtype, rcode, answers, elapsed_us, source)
                 VALUES (?1, ?2, ?3, 1, 0, 1, 10, 'forwarded')",
                params![id, 3_600 + id, format!("host-{id:06}.example.")],
            )
            .unwrap();
    }
    connection.execute_batch("COMMIT").unwrap();
}

pub(super) fn rows_in(path: &Path) -> i64 {
    let connection =
        Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    connection
        .query_row("SELECT count(*) FROM queries", [], |row| row.get(0))
        .unwrap()
}

pub(super) fn started(asked: Asked) -> Telemetry {
    let mut telemetry = TelemetryStore::start_unplaced(retention());
    telemetry.store.reload(retention(), true, true);
    telemetry.writer.place(asked);
    telemetry.store.stage.wait_while_opening(OUTER);
    telemetry
}

pub(super) fn version_of(store: &TelemetryStore) -> u32 {
    store
        .reader()
        .unwrap()
        .connection
        .query_row("SELECT MAX(version) FROM schema_version", [], |row| {
            row.get(0)
        })
        .unwrap()
}

/// LG-A-004: the copy of migration 10 needs twice the table and 8 MiB, which a room of 16 MiB less
/// the store does not hold, though the mount has 512 MiB. The store starts empty at the last
/// version, says why, and leaves no marker. A second start keeps what the first wrote. On the disk
/// the same store is off, and keeps every row. Break: turn memory off as the disk does.
#[test]
fn a_copy_that_does_not_fit_the_room_starts_the_store_empty() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let dir = directory(&roots);
    old_log(&dir, 60_000);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(
        telemetry.store.lifecycle(),
        Lifecycle::Ready,
        "{:?}",
        telemetry.store.off()
    );
    let Some(Emptied::Room {
        migration,
        needed,
        free,
    }) = telemetry.store.emptied()
    else {
        panic!("{:?}", telemetry.store.emptied());
    };
    assert_eq!(migration, 10);
    assert!(needed > free && free < 16 * MIB, "{needed} {free}");
    assert_eq!(
        version_of(&telemetry.store),
        MIGRATIONS.last().unwrap().version
    );
    assert_eq!(telemetry.store.reader().unwrap().count().unwrap(), 0);
    assert!(!dir.join(MARKER).exists());
    telemetry
        .log
        .record(QueryRow::new(1_000, 1, 0, Source::Forwarded));
    let reader = telemetry.store.reader().unwrap();
    let began = Instant::now();
    while reader.count().unwrap() == 0 && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(reader);
    drop(telemetry);

    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.emptied(), None);
    assert_eq!(telemetry.store.reader().unwrap().count().unwrap(), 1);
    drop(telemetry);

    let roots = self::roots();
    old_log(&roots.state, 1_000);
    let _room = gate::Room::report(&roots.state, gate::Reported::Free(MIB)).unwrap();
    let telemetry = started(asked(&roots, Storage::Disk));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Failed);
    assert_eq!(telemetry.store.emptied(), None);
    drop(telemetry);
    assert_eq!(rows_in(&roots.state.join(FILE)), 1_000);
}

/// SR-P-004: a stop that gives up while the reset waits before its first removal. Once the gate
/// lets go, nothing is removed and nothing is made: the store keeps its rows, and the marker stays
/// for the next start. Break: check the give-up once, before the reset.
#[test]
fn a_stop_during_the_reset_removes_nothing_more() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let dir = directory(&roots);
    old_log(&dir, 60_000);
    let gate = Gate::hold(&dir, Point::BeforeReset).unwrap();
    let mut telemetry = TelemetryStore::start_unplaced(retention());
    telemetry.writer.place(asked(&roots, Storage::Memory));
    assert!(gate.reached(OUTER));
    assert!(dir.join(MARKER).exists());
    let stage = Arc::clone(&telemetry.store.stage);
    drop(telemetry);
    drop(gate);
    let began = Instant::now();
    while stage.now() == Lifecycle::Opening && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(stage.now(), Lifecycle::Failed);
    assert_eq!(rows_in(&dir.join(FILE)), 60_000);
    assert!(dir.join(MARKER).exists());
}

/// The main file goes first: at the gate between the removals, it is gone and the marker is there.
/// The connection that the migration refused closed the side files already. Break: remove the main
/// file last.
#[test]
fn the_main_file_goes_first() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let dir = directory(&roots);
    old_log(&dir, 60_000);
    let gate = Gate::hold(&dir, Point::BetweenRemovals).unwrap();
    let telemetry = {
        let mut telemetry = TelemetryStore::start_unplaced(retention());
        telemetry.writer.place(asked(&roots, Storage::Memory));
        telemetry
    };
    assert!(gate.reached(OUTER));
    assert!(!dir.join(FILE).exists());
    assert!(dir.join(MARKER).exists());
    drop(gate);
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
}

/// SR-P-005: the state that a crash leaves at each point of a reset after its first removal, and
/// the next start. Each one finishes the reset: the store opens empty and sound, the reason comes
/// from the marker, and the marker goes. A marker beside the whole store is in
/// `reset_found_tests.rs` (task 19c). Break: read a marker as nothing to do.
#[test]
fn a_crash_at_each_point_of_a_reset_is_finished_by_the_next_start() {
    let reason = Emptied::Room {
        migration: 10,
        needed: 20 * MIB,
        free: 9 * MIB,
    };
    let leave = |state: &str| -> (Roots, fake::Given) {
        let roots = roots();
        let fake = tmpfs(&roots);
        let dir = directory(&roots);
        old_log(&dir, 100);
        let placed = mount::settle(&asked(&roots, Storage::Memory)).unwrap();
        reset::begin(placed.file.held().unwrap(), reason).unwrap();
        drop(placed);
        match state {
            "the side files" => {
                std::fs::remove_file(dir.join(FILE)).unwrap();
                std::fs::write(dir.join("telemetry.sqlite-shm"), b"left").unwrap();
                std::fs::write(dir.join("telemetry.sqlite-wal"), b"left").unwrap();
            }
            "the marker alone" => std::fs::remove_file(dir.join(FILE)).unwrap(),
            _ => panic!("{state}"),
        }
        (roots, fake)
    };
    for state in ["the side files", "the marker alone"] {
        let (roots, _fake) = leave(state);
        let telemetry = started(asked(&roots, Storage::Memory));
        assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready, "{state}");
        assert_eq!(telemetry.store.emptied(), Some(reason), "{state}");
        let reader = telemetry.store.reader().unwrap();
        assert_eq!(reader.count().unwrap(), 0, "{state}");
        let sound: String = reader
            .connection
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .unwrap();
        assert_eq!(sound, "ok", "{state}");
        assert!(!directory(&roots).join(MARKER).exists(), "{state}");
    }

    let roots = roots();
    let _fake = tmpfs(&roots);
    let dir = directory(&roots);
    old_log(&dir, 100);
    std::fs::write(dir.join(MARKER), b"half a mar").unwrap();
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.emptied(), Some(Emptied::MarkerUnread));
    assert_eq!(telemetry.store.reader().unwrap().count().unwrap(), 0);
}

/// A write-ahead log of another store, with no main file, as a crash in a reset can leave one. The
/// new store holds none of its rows: SQLite deletes a write-ahead log that it finds beside an empty
/// database, and the reset relies on that. A regression test of SQLite, so no break of this code
/// fails it.
#[test]
fn side_files_with_no_main_file_go_before_the_new_store() {
    let other = tempfile::tempdir().unwrap();
    let other_path = other.path().join(FILE);
    let writer = crate::open::open(&other_path, Durability::Relaxed, MIGRATIONS).unwrap();
    writer
        .execute_batch("PRAGMA wal_autocheckpoint = 0; PRAGMA journal_size_limit = -1;")
        .unwrap();
    let privacy = Privacy::default();
    privacy.set(true, true);
    let rows: Vec<QueryRow> = (0..50)
        .map(|at| QueryRow::new(at, 1, 0, Source::Forwarded))
        .collect();
    write_batch(&writer, &rows, &privacy, &Live::default()).unwrap();
    let roots = roots();
    let _fake = tmpfs(&roots);
    let dir = directory(&roots);
    std::fs::copy(
        other.path().join("telemetry.sqlite-wal"),
        dir.join("telemetry.sqlite-wal"),
    )
    .unwrap();
    std::fs::copy(
        other.path().join("telemetry.sqlite-shm"),
        dir.join("telemetry.sqlite-shm"),
    )
    .unwrap();
    drop(writer);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(
        telemetry.store.lifecycle(),
        Lifecycle::Ready,
        "{:?}",
        telemetry.store.off()
    );
    assert_eq!(telemetry.store.reader().unwrap().count().unwrap(), 0);
}

/// SR-P-009: a second name of the main file, made after the place settled, while the reset waits
/// before its first removal. The reset leaves that file, telemetry is off with the reason, and the
/// marker stays. Break: remove a file of more than one name.
#[test]
fn a_file_of_the_store_with_a_second_name_stops_the_reset() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let dir = directory(&roots);
    old_log(&dir, 60_000);
    let gate = Gate::hold(&dir, Point::BeforeReset).unwrap();
    let telemetry = {
        let mut telemetry = TelemetryStore::start_unplaced(retention());
        telemetry.writer.place(asked(&roots, Storage::Memory));
        telemetry
    };
    assert!(gate.reached(OUTER));
    std::fs::hard_link(dir.join(FILE), roots.runtime.join("second")).unwrap();
    drop(gate);
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Failed
    );
    assert!(matches!(
        telemetry.store.off(),
        Some(Off::StoreFile { problem, .. }) if problem.contains("one name")
    ));
    assert_eq!(rows_in(&dir.join(FILE)), 60_000);
    assert!(dir.join(MARKER).exists());
}

/// SR-P-006: a measure of a step of the migration that fails refuses the step: telemetry is off
/// with `Unmeasured`, every row stays, and no marker is written. Break: read a failed measure as
/// no room, and reset the store.
#[test]
fn a_measure_that_fails_before_a_migration_keeps_every_row() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let dir = directory(&roots);
    old_log(&dir, 1_000);
    hook::fail_call(&dir, "fstatvfs");
    let telemetry = started(asked(&roots, Storage::Memory));
    hook::clear(&dir);
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Failed);
    assert!(matches!(
        telemetry.store.off(),
        Some(Off::Unmeasured { problem }) if problem.contains("fstatvfs")
    ));
    drop(telemetry);
    assert_eq!(rows_in(&dir.join(FILE)), 1_000);
    assert!(!dir.join(MARKER).exists());
}

/// The free room of a step in memory is the smaller of the mount and the room less the store. Break:
/// take the mount alone.
#[test]
fn the_room_of_a_step_in_memory_is_the_smaller_of_the_mount_and_the_room_left() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = crate::open::open(&path, Durability::Relaxed, MIGRATIONS).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE ballast (b BLOB); INSERT INTO ballast VALUES (zeroblob(4194304));",
        )
        .unwrap();
    let room = Room::new(16).unwrap();
    let left = admit::free_for_a_step(&connection, &path, room, Some(512 * MIB)).unwrap();
    // The ballast is in the log and owed to the main file, so it counts twice: the peak of the
    // checkpoint holds both.
    assert!(left <= 12 * MIB && left > 4 * MIB, "{left}");
    assert_eq!(
        admit::free_for_a_step(&connection, &path, room, Some(MIB)).unwrap(),
        MIB
    );
    assert!(admit::free_for_a_step(&connection, &path, room, None).is_err());
}

/// SR-X-001 and SR-A-006: a marker that does not go, by a failed unlink or a failed sync of the
/// directory, keeps telemetry off for that start, so no store reaches `Ready` with a marker. The
/// next start finishes the reset, and the start after it keeps the rows that the store took.
/// Break: warn and go on to `Ready`.
#[test]
fn a_marker_that_does_not_go_keeps_telemetry_off_and_a_later_start_keeps_its_rows() {
    for step in ["unlink", "sync"] {
        let roots = roots();
        let _fake = tmpfs(&roots);
        let dir = directory(&roots);
        old_log(&dir, 60_000);
        reset::hook::fail_step(&dir, step);
        let telemetry = started(asked(&roots, Storage::Memory));
        reset::hook::clear(&dir);
        assert_eq!(telemetry.store.lifecycle(), Lifecycle::Failed, "{step}");
        assert!(
            matches!(telemetry.store.off(), Some(Off::StoreFile { .. })),
            "{step}: {:?}",
            telemetry.store.off()
        );
        drop(telemetry);

        let telemetry = started(asked(&roots, Storage::Memory));
        assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready, "{step}");
        // A marker that did not go says that the removals were done, so this start finishes the
        // reset with its reason (review QP-A-001). A sync that failed came after the marker went.
        match step {
            "unlink" => assert!(
                matches!(
                    telemetry.store.emptied(),
                    Some(Emptied::Room { migration: 10, .. })
                ),
                "{step}: {:?}",
                telemetry.store.emptied()
            ),
            _ => assert_eq!(telemetry.store.emptied(), None, "{step}"),
        }
        assert!(!dir.join(MARKER).exists(), "{step}");
        telemetry
            .log
            .record(QueryRow::new(1_000, 1, 0, Source::Forwarded));
        let reader = telemetry.store.reader().unwrap();
        let began = Instant::now();
        while reader.count().unwrap() == 0 && began.elapsed() < OUTER {
            std::thread::sleep(Duration::from_millis(20));
        }
        drop(reader);
        drop(telemetry);

        let telemetry = started(asked(&roots, Storage::Memory));
        assert_eq!(telemetry.store.emptied(), None, "{step}");
        assert_eq!(
            telemetry.store.reader().unwrap().count().unwrap(),
            1,
            "{step}"
        );
    }
}

/// A directory at the name of the marker reads as a marker that does not read, and cannot be
/// removed: telemetry stays off, and the directory stays for a person (review SR-X-001). Break:
/// warn and go on to `Ready`.
#[test]
fn a_directory_at_the_name_of_the_marker_keeps_telemetry_off() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let dir = directory(&roots);
    std::fs::create_dir(dir.join(MARKER)).unwrap();
    std::fs::write(dir.join(MARKER).join("inside"), b"x").unwrap();
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Failed);
    assert!(dir.join(MARKER).is_dir());
}

/// SR-X-007 and SR-A-007: a stop that gives up while the reset waits before its marker, or after
/// its last removal. Released, the writer writes no marker, or makes no new file. Break: write the
/// marker, or make the file, outside the lock.
#[test]
fn a_stop_before_the_marker_or_after_the_removals_makes_nothing() {
    for (point, marker_left) in [(Point::BeforeMarker, false), (Point::AfterRemovals, true)] {
        let roots = roots();
        let _fake = tmpfs(&roots);
        let dir = directory(&roots);
        old_log(&dir, 60_000);
        // After the removals the gate is reached a second time only by the reset: hold its
        // second reach, past the make of the open that runs before the migration.
        let gate = match point {
            Point::AfterRemovals => {
                let first = Gate::hold(&dir, point).unwrap();
                let mut telemetry = TelemetryStore::start_unplaced(retention());
                telemetry.writer.place(asked(&roots, Storage::Memory));
                assert!(first.reached(OUTER), "{point:?}");
                let second = Gate::hold(&dir, point).unwrap();
                drop(first);
                (telemetry, second)
            }
            _ => {
                let gate = Gate::hold(&dir, point).unwrap();
                let mut telemetry = TelemetryStore::start_unplaced(retention());
                telemetry.writer.place(asked(&roots, Storage::Memory));
                (telemetry, gate)
            }
        };
        let (telemetry, gate) = gate;
        assert!(gate.reached(OUTER), "{point:?}");
        let stage = Arc::clone(&telemetry.store.stage);
        drop(telemetry);
        drop(gate);
        let began = Instant::now();
        while stage.now() == Lifecycle::Opening && began.elapsed() < OUTER {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(stage.now(), Lifecycle::Failed, "{point:?}");
        assert_eq!(dir.join(MARKER).exists(), marker_left, "{point:?}");
        match point {
            Point::BeforeMarker => assert_eq!(rows_in(&dir.join(FILE)), 60_000),
            _ => assert!(
                !dir.join(FILE).exists(),
                "a new file after the stop gave up"
            ),
        }
    }
}
