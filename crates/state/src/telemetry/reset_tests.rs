//! The measure of a step of a migration of a store in memory (task 16e1 of
//! `11-console-parity/04-logs-and-stats.md`, review SR-P-006). The mount is a temporary directory
//! with a fake of its kind and figures. Each wait has an outer limit that only a hung test meets.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;

use super::admit::{self, hook};
use super::mount::{Figures, fake};
use super::*;

const OUTER: Duration = Duration::from_secs(120);
const MIB: u64 = 1024 * 1024;
const TMPFS: u64 = 0x0102_1994;
const ID: StoreId = StoreId::from_bytes([8; 16]);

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

fn asked(roots: &Roots, storage: Storage) -> Asked {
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
fn directory(roots: &Roots) -> PathBuf {
    let directory = roots.runtime.join(ID.directory_name());
    if !directory.exists() {
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    directory
}

/// A query log of the schema before migration 10, the copy, with `rows` rows, in `directory`.
fn old_log(directory: &Path, rows: i64) {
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

fn rows_in(path: &Path) -> i64 {
    let connection =
        Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    connection
        .query_row("SELECT count(*) FROM queries", [], |row| row.get(0))
        .unwrap()
}

fn started(asked: Asked) -> Telemetry {
    let mut telemetry = TelemetryStore::start_unplaced(retention());
    telemetry.store.reload(retention(), true, true);
    telemetry.writer.place(asked);
    telemetry.store.stage.wait_while_opening(OUTER);
    telemetry
}

/// SR-P-006: a measure of a step of the migration that fails refuses the step: telemetry is off
/// with `Unmeasured`, and every row stays. Break: read a failed measure as no room.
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
