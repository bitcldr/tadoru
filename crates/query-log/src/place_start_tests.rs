//! The start of the store at its place, on the writer thread: the wait for a place, the checks of
//! the held directory around the open, the reason of a log that is off, and the bound of the data
//! in memory. The mount is a temporary directory with a fake of its kind and figures. Each wait has
//! an outer limit that only a hung test meets.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;

use super::gate::{Gate, Point};
use super::mount::{AfterMake, Figures, fake};
use super::*;
use crate::QueryFacts;
use crate::testing as t;
use crate::writer::gave_up;

const OUTER: Duration = Duration::from_secs(60);
pub(super) const MIB: u64 = 1024 * 1024;
const TMPFS: u64 = 0x0102_1994;
pub(super) const ID: StoreId = StoreId::from_bytes([3; 16]);
const OTHER: StoreId = StoreId::from_bytes([4; 16]);

pub(super) struct Roots {
    _dir: tempfile::TempDir,
    state: PathBuf,
    runtime: PathBuf,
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

fn retention(mib: u64) -> Retention {
    Retention {
        max_age: Duration::from_secs(30 * 86_400),
        max_bytes: mib * MIB,
        stats_max_age: Duration::from_secs(30 * 86_400),
    }
}

pub(super) fn memory(roots: &Roots, id: StoreId) -> Asked {
    Asked {
        storage: Storage::Memory,
        room: Room::new(64).unwrap(),
        id: IdFrom::Given(id),
        retention: retention(512),
        state_root: roots.state.clone(),
        runtime_root: roots.runtime.clone(),
    }
}

pub(super) fn tmpfs(roots: &Roots, free: u64) -> fake::Given {
    fake::give(
        &roots.runtime,
        Some(TMPFS),
        Some(Figures {
            blocks: 1 << 20,
            free,
        }),
        AfterMake::Nothing,
    )
}

pub(super) fn directory(roots: &Roots, id: StoreId) -> PathBuf {
    roots.runtime.join(id.directory_name())
}

/// A log that waits for its place, which may write everything once it is open.
pub(super) fn unplaced() -> Telemetry {
    let telemetry = TelemetryStore::start_unplaced(retention(512));
    telemetry
        .store
        .reload(retention(512), crate::Privacy::STORE_ALL);
    telemetry
}

fn named(at: i64) -> QueryFacts<'static> {
    QueryFacts {
        name: Some(t::name("www.example.com.")),
        ..t::facts(at, 1, 0, Source::Forwarded)
    }
}

pub(super) fn settled(store: &TelemetryStore) -> Lifecycle {
    store.stage.wait_while_opening(OUTER)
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

fn entries(path: &Path) -> usize {
    std::fs::read_dir(path).unwrap().count()
}

/// A store in memory opens in its directory and writes there, and the state root holds no store.
/// Break: open the state root.
#[test]
fn a_store_in_memory_opens_and_writes_in_its_directory() {
    let roots = roots();
    let _fake = tmpfs(&roots, 64 * MIB);
    let mut telemetry = unplaced();
    telemetry.writer.place(memory(&roots, ID));
    assert_eq!(settled(&telemetry.store), Lifecycle::Ready);
    telemetry.log.record(t::row(named(1_000)));
    assert_eq!(rows(&telemetry.store, 1), 1);
    assert_eq!(
        telemetry.store.path().unwrap(),
        directory(&roots, ID).join(FILE)
    );
    assert!(!roots.state.join(FILE).exists());
    assert_eq!(telemetry.store.off(), None);
}

/// A place that does not settle turns the log off with its reason: `Failed`, each row counted as
/// lost, and no file at either root. Break: open the state root in its place.
#[test]
fn a_place_that_does_not_settle_turns_the_log_off_with_its_reason() {
    let roots = roots();
    let _fake = tmpfs(&roots, 64 * MIB);
    let mut telemetry = unplaced();
    telemetry.writer.place(Asked {
        id: IdFrom::None,
        ..memory(&roots, ID)
    });
    assert_eq!(settled(&telemetry.store), Lifecycle::Failed);
    assert_eq!(telemetry.store.off(), Some(Off::NoStoreId));
    telemetry.log.record(t::row(named(1_000)));
    let began = Instant::now();
    while telemetry.log.dropped() == 0 && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(telemetry.log.dropped(), 1);
    assert!(matches!(telemetry.store.reader(), Err(StoreError::Off)));
    assert_eq!((entries(&roots.state), entries(&roots.runtime)), (0, 0));
}

/// The counts of the default `stats_retention_days` do not fit 64 MiB: the log is off with
/// `Unfit`.
#[test]
fn counts_that_do_not_fit_turn_the_log_off_with_unfit() {
    let roots = roots();
    let _fake = tmpfs(&roots, 64 * MIB);
    let mut telemetry = unplaced();
    telemetry.writer.place(Asked {
        retention: Retention::default(),
        ..memory(&roots, ID)
    });
    assert_eq!(settled(&telemetry.store), Lifecycle::Failed);
    match telemetry.store.off() {
        Some(Off::Unfit(unfit)) => assert_eq!(unfit.days_that_fit(), 204),
        other => panic!("{other:?}"),
    }
}

/// A stop before the place ends the wait at once: the stop does not take the path that gives up
/// on an open, the log is `Failed`, and a row on the queue is counted as lost. A clone of the log
/// and the row outlive the writer, so nothing else closes the wait. Break: keep
/// the sender in `stop_within`, which then gives up after its 5 seconds.
#[test]
fn a_stop_before_the_place_ends_the_wait_at_once() {
    let telemetry = unplaced();
    let log = telemetry.log.clone();
    log.record(t::row(named(1_000)));
    let _ = gave_up::take();
    drop(telemetry.writer);
    assert!(!gave_up::take(), "the stop waited for an open");
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Failed);
    assert_eq!(telemetry.store.off(), None, "a stop is no reason");
    assert_eq!(log.dropped(), 1);
}

/// While the place settles, behind its gate, the log is `Opening`: a read answers `Starting`, and
/// a row waits. Released, the row is written. Break: settle before `start_unplaced` returns.
#[test]
fn the_log_waits_while_its_place_settles() {
    let roots = roots();
    let _fake = tmpfs(&roots, 64 * MIB);
    let gate = Gate::hold(&roots.state, Point::Settle).unwrap();
    let mut telemetry = unplaced();
    telemetry.writer.place(memory(&roots, ID));
    assert!(gate.reached(OUTER));
    assert!(matches!(
        telemetry.store.reader(),
        Err(StoreError::Starting)
    ));
    assert!(!directory(&roots, ID).exists(), "settled before the gate");
    telemetry.log.record(t::row(named(1_000)));
    gate.release();
    assert_eq!(settled(&telemetry.store), Lifecycle::Ready);
    assert_eq!(rows(&telemetry.store, 1), 1);
}

/// The directory of a store, made 0700 before the start, as a start before this one left it.
fn made(roots: &Roots, id: StoreId) -> PathBuf {
    let store = directory(roots, id);
    std::fs::create_dir(&store).unwrap();
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).unwrap();
    store
}

/// The directory of the store swapped after its checks and right before the open of SQLite: for a
/// link to another directory, for an empty directory, and for one with a store of its own. The log
/// is off with `Moved`, and nothing is made or written in what was swapped in. Break: open with a
/// create, or drop the check that SQLite holds the held file.
#[test]
fn a_directory_swapped_before_the_open_is_refused_and_gets_nothing() {
    for case in ["link", "empty", "foreign"] {
        let roots = roots();
        let _fake = tmpfs(&roots, 64 * MIB);
        let store = made(&roots, ID);
        let gate = Gate::hold(&store, Point::BeforeOpen).unwrap();
        let mut telemetry = unplaced();
        telemetry.writer.place(memory(&roots, ID));
        assert!(gate.reached(OUTER), "{case}");

        let elsewhere = roots.runtime.parent().unwrap().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::rename(&store, roots.runtime.join("aside")).unwrap();
        match case {
            "link" => std::os::unix::fs::symlink(&elsewhere, &store).unwrap(),
            "empty" => std::fs::create_dir(&store).unwrap(),
            _ => {
                std::fs::create_dir(&store).unwrap();
                std::fs::write(store.join(FILE), b"").unwrap();
            }
        }
        gate.release();
        assert_eq!(settled(&telemetry.store), Lifecycle::Failed, "{case}");
        assert!(
            matches!(telemetry.store.off(), Some(Off::Moved { .. })),
            "{case}: {:?}",
            telemetry.store.off()
        );
        assert_eq!(entries(&elsewhere), 0, "{case}");
        let swapped_in = match case {
            "foreign" => vec![String::from(FILE)],
            _ => Vec::new(),
        };
        if case != "link" {
            let mut names: Vec<String> = std::fs::read_dir(&store)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            assert_eq!(names, swapped_in, "{case}");
        }
        if case == "foreign" {
            assert_eq!(std::fs::metadata(store.join(FILE)).unwrap().len(), 0);
        }
    }
}

/// The last check runs before `Ready`: a read behind its gate answers `Starting`, and a directory
/// swapped there gives `Failed` with `Moved`, never `Ready`. Break: reach
/// `Ready` before the check.
#[test]
fn the_log_is_ready_only_after_the_last_check_of_its_directory() {
    let roots = roots();
    let _fake = tmpfs(&roots, 64 * MIB);
    let store = made(&roots, ID);
    let gate = Gate::hold(&store, Point::BeforeReady).unwrap();
    let mut telemetry = unplaced();
    telemetry.writer.place(memory(&roots, ID));
    assert!(gate.reached(OUTER));
    assert!(matches!(
        telemetry.store.reader(),
        Err(StoreError::Starting)
    ));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Opening);
    std::fs::rename(&store, roots.runtime.join("aside")).unwrap();
    std::fs::create_dir(&store).unwrap();
    gate.release();
    assert_eq!(settled(&telemetry.store), Lifecycle::Failed);
    assert!(matches!(telemetry.store.off(), Some(Off::Moved { .. })));
    assert_eq!(entries(&store), 0);
}

/// After `Ready`, a read of a directory swapped in is refused, and makes nothing in it. Break: no
/// check in `reader`.
#[test]
fn a_read_after_the_directory_was_swapped_is_refused() {
    let roots = roots();
    let _fake = tmpfs(&roots, 64 * MIB);
    let mut telemetry = unplaced();
    telemetry.writer.place(memory(&roots, ID));
    assert_eq!(settled(&telemetry.store), Lifecycle::Ready);
    assert!(telemetry.store.reader().is_ok());
    let store = directory(&roots, ID);
    std::fs::rename(&store, roots.runtime.join("aside")).unwrap();
    std::fs::create_dir(&store).unwrap();
    std::fs::copy(roots.runtime.join("aside").join(FILE), store.join(FILE)).unwrap();
    assert!(matches!(
        telemetry.store.reader(),
        Err(StoreError::Unopenable { .. })
    ));
    assert_eq!(entries(&store), 1);
}

/// A store that fills and a restart on the same mount: the mount has less free than the room, the
/// store that it kept makes up the rest, telemetry stays on, and the rows are there. Another id
/// with the same free octets is off. Break: leave the store out of the room.
#[test]
fn a_restart_on_the_same_mount_keeps_telemetry_on_and_its_rows() {
    let roots = roots();
    let first = tmpfs(&roots, 64 * MIB);
    let mut telemetry = unplaced();
    telemetry.writer.place(memory(&roots, ID));
    assert_eq!(settled(&telemetry.store), Lifecycle::Ready);
    for at in 0..2_000 {
        telemetry.log.record(t::row(QueryFacts {
            name: Some(t::name(&format!("host-{at}.example.com."))),
            ..named(1_000 + at)
        }));
    }
    assert_eq!(rows(&telemetry.store, 2_000), 2_000);
    drop(telemetry);
    drop(first);

    let store = directory(&roots, ID);
    let held: u64 = ["", "-wal", "-shm"]
        .iter()
        .filter_map(|end| std::fs::metadata(store.join(format!("{FILE}{end}"))).ok())
        .map(|file| file.blocks() * 512)
        .sum();
    assert!(held > 0);
    let _again = tmpfs(&roots, 64 * MIB - held);
    let mut telemetry = unplaced();
    telemetry.writer.place(memory(&roots, ID));
    assert_eq!(settled(&telemetry.store), Lifecycle::Ready);
    assert_eq!(rows(&telemetry.store, 2_000), 2_000);

    let mut other = unplaced();
    other.writer.place(memory(&roots, OTHER));
    assert_eq!(settled(&other.store), Lifecycle::Failed);
    assert!(matches!(other.store.off(), Some(Off::NoRoom { .. })));
}

/// Two state roots on one runtime root: two directories, each with its own rows, and neither
/// reads the other's.
#[test]
fn two_state_roots_on_one_runtime_root_keep_their_own_rows() {
    let roots = roots();
    let other_state = roots.runtime.parent().unwrap().join("other-state");
    std::fs::create_dir(&other_state).unwrap();
    let _fake = tmpfs(&roots, 64 * MIB);
    let mut first = unplaced();
    first.writer.place(memory(&roots, ID));
    let mut second = unplaced();
    second.writer.place(Asked {
        state_root: other_state.canonicalize().unwrap(),
        ..memory(&roots, OTHER)
    });
    assert_eq!(settled(&first.store), Lifecycle::Ready);
    assert_eq!(settled(&second.store), Lifecycle::Ready);
    for at in 0..3 {
        first.log.record(t::row(named(1_000 + at)));
    }
    second.log.record(t::row(named(5_000)));
    assert_eq!(rows(&first.store, 3), 3);
    assert_eq!(rows(&second.store, 1), 1);
    drop(first.writer);
    drop(second.writer);
    assert_eq!(first.store.reader().unwrap().count().unwrap(), 3);
    assert_eq!(second.store.reader().unwrap().count().unwrap(), 1);
    assert_ne!(first.store.path(), second.store.path());
}

/// In memory the data is bounded to three quarters of the room: from the place on, whatever a
/// reload asked before it or asks after it, and a smaller ask is kept. A reload before the place
/// keeps its switches. On the disk there is no bound. Break: set the bound into
/// the retention once, which the next reload undoes.
#[test]
fn the_bound_of_a_store_in_memory_holds_through_every_reload() {
    let roots = roots();
    let _fake = tmpfs(&roots, 64 * MIB);
    let mut telemetry = TelemetryStore::start_unplaced(retention(512));
    telemetry.store.reload(
        retention(512),
        crate::Privacy {
            store_names: false,
            store_clients: true,
        },
    );
    telemetry.writer.place(memory(&roots, ID));
    assert_eq!(settled(&telemetry.store), Lifecycle::Ready);
    assert_eq!(telemetry.store.retention().max_bytes, 50_331_648);
    telemetry.store.reload(
        retention(1024),
        crate::Privacy {
            store_names: false,
            store_clients: true,
        },
    );
    assert_eq!(telemetry.store.retention().max_bytes, 50_331_648);
    telemetry.store.reload(
        retention(16),
        crate::Privacy {
            store_names: false,
            store_clients: true,
        },
    );
    assert_eq!(telemetry.store.retention().max_bytes, 16 * MIB);

    telemetry.log.record(t::row(named(1_000)));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry.writer);
    let name: Option<String> = rusqlite::Connection::open(telemetry.store.path().unwrap())
        .unwrap()
        .query_row("SELECT name FROM queries", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        name, None,
        "the switch of the reload before the place was lost"
    );

    let disk = tempfile::tempdir().unwrap();
    let telemetry = TelemetryStore::start(disk.path(), retention(512));
    telemetry
        .store
        .reload(retention(1024), crate::Privacy::STORE_ALL);
    assert_eq!(settled(&telemetry.store), Lifecycle::Ready);
    assert_eq!(telemetry.store.retention().max_bytes, 1024 * MIB);
}

/// An open that fails at a place that settled gives `Unopenable`.
#[test]
fn an_open_that_fails_after_its_place_gives_its_reason() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(FILE)).unwrap();
    let telemetry = TelemetryStore::start(dir.path(), retention(512));
    assert_eq!(settled(&telemetry.store), Lifecycle::Failed);
    assert!(matches!(
        telemetry.store.off(),
        Some(Off::Unopenable { .. })
    ));
}

/// A writer that panics before the store opens leaves the log `Failed` with the reason `Panicked`,
/// so the health can say why. Break: no reason in the guard of the thread.
#[test]
fn a_writer_that_panics_before_the_open_gives_its_reason() {
    let roots = roots();
    let _fake = fake::give(
        &roots.runtime,
        Some(TMPFS),
        Some(Figures {
            blocks: 1 << 20,
            free: 64 * MIB,
        }),
        AfterMake::Panic,
    );
    let mut telemetry = unplaced();
    telemetry.writer.place(memory(&roots, ID));
    assert_eq!(settled(&telemetry.store), Lifecycle::Failed);
    assert_eq!(telemetry.store.off(), Some(Off::Panicked));
}
