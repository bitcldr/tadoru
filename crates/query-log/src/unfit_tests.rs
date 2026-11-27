//! A store in memory whose counts no longer fit its room turns off at the next pass of its writer.
//! The mount is a temporary directory with a fake of its kind and figures. Each wait, each answer
//! and each thread of a test has an outer limit that only a hung test meets: a thread answers
//! through a channel that the test reads with `recv_timeout`, and is never joined with no deadline.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;

use super::admit;
use super::folding_tests::held::{self, Stop};
use super::folding_tests::prune_now;
use super::gate::{Gate, Point};
use super::mount::{Figures, fake};
use super::*;
use crate::QueryFacts;
use crate::testing as t;
use crate::writer::Work;

const OUTER: Duration = Duration::from_secs(120);
const MIB: u64 = 1024 * 1024;
const TMPFS: u64 = 0x0102_1994;
const ID: StoreId = StoreId::from_bytes([9; 16]);
const DAY: u64 = 86_400;

struct Roots {
    _dir: tempfile::TempDir,
    state: PathBuf,
    runtime: PathBuf,
}

impl Roots {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let runtime = dir.path().join("run");
        std::fs::create_dir(&state).unwrap();
        std::fs::create_dir(&runtime).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o755)).unwrap();
        Self {
            state: std::fs::canonicalize(state).unwrap(),
            runtime: std::fs::canonicalize(runtime).unwrap(),
            _dir: dir,
        }
    }

    fn tmpfs(&self) -> fake::Given {
        fake::give(
            &self.runtime,
            Some(TMPFS),
            Some(Figures {
                blocks: 1 << 20,
                free: 512 * MIB,
            }),
            mount::AfterMake::Nothing,
        )
    }

    /// The directory of the store, which the start makes.
    fn directory(&self) -> PathBuf {
        self.runtime.join(ID.directory_name())
    }

    fn asked(&self, retention: Retention) -> Asked {
        Asked {
            storage: Storage::Memory,
            room: room(),
            id: IdFrom::Given(ID),
            retention,
            state_root: self.state.clone(),
            runtime_root: self.runtime.clone(),
        }
    }
}

fn room() -> Room {
    Room::new(16).unwrap()
}

/// Days of counts: 30 fit a room of 16 MiB, and 1826 do not.
fn retention(stats_days: u64) -> Retention {
    Retention {
        max_age: Duration::from_secs(30 * DAY),
        max_bytes: 512 * MIB,
        stats_max_age: Duration::from_secs(stats_days * DAY),
    }
}

fn started(roots: &Roots, retention: Retention) -> Telemetry {
    let mut telemetry = TelemetryStore::start_unplaced(retention);
    telemetry.store.reload(retention, crate::Privacy::STORE_ALL);
    telemetry.writer.place(roots.asked(retention));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    telemetry
}

/// Days of counts that fit, with rows kept for `days`.
fn kept_for(days: u64) -> Retention {
    Retention {
        max_age: Duration::from_secs(days * DAY),
        ..retention(30)
    }
}

fn now_ms() -> i64 {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    i64::try_from(since.as_millis()).unwrap()
}

fn record(telemetry: &Telemetry, rows: usize) {
    record_at(telemetry, rows, now_ms());
}

fn record_at(telemetry: &Telemetry, rows: usize, at: i64) {
    for n in 0..rows {
        telemetry.log.record(t::row(QueryFacts {
            name: Some(t::name(&format!("host-{n:04}.example."))),
            ..t::facts(at, 1, 0, Source::Forwarded)
        }));
    }
}

fn wait_for_count(store: &TelemetryStore, count: u64) {
    let began = Instant::now();
    while store.reader().unwrap().count().unwrap() != count {
        assert!(began.elapsed() < OUTER, "the rows never came");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_off(store: &TelemetryStore) {
    let began = Instant::now();
    while store.lifecycle() != Lifecycle::Failed {
        assert!(began.elapsed() < OUTER, "the store never turned off");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The rows of the file, read beside the store, which is off.
fn rows_in(path: &Path) -> i64 {
    let connection =
        Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    connection
        .query_row("SELECT count(*) FROM queries", [], |row| row.get(0))
        .unwrap()
}

fn unfit(stats_days: u64) -> Unfit {
    retention(stats_days)
        .at(Storage::Memory, room())
        .expect_err("these counts do not fit")
}

/// A gate held at the read of the bounds of the next pass, reached: a pass whose bounds are known.
fn held_at_the_bounds(roots: &Roots) -> Gate {
    let gate = Gate::hold(&roots.directory(), Point::AfterBounds).unwrap();
    assert!(gate.reached(OUTER), "the writer never read its bounds");
    gate
}

/// The answer of `answer`, within the outer limit.
fn answered<T>(answer: &std::sync::mpsc::Receiver<T>, what: &str) -> T {
    answer
        .recv_timeout(OUTER)
        .unwrap_or_else(|_| panic!("no answer of {what} within {OUTER:?}"))
}

/// A reload whose days of counts outgrow the room of a store in memory that runs turns it off at
/// the next pass, with the reason `Unfit` and the days that fit. The rows of the store stay, a read
/// answers `Off`, the effective place and its room stay, a stall that the store reported goes, and
/// a reload that fits again does not turn it on before a restart. Break: leave out the check of
/// `close_pass`.
#[test]
fn counts_that_outgrow_the_room_turn_the_store_off_at_the_next_pass() {
    let roots = Roots::new();
    let _fake = roots.tmpfs();
    let telemetry = started(&roots, retention(30));
    record(&telemetry, 12);
    wait_for_count(&telemetry.store, 12);
    let effective = telemetry.store.effective();
    assert_eq!(
        effective,
        Some(Effective::Memory {
            directory: roots.directory(),
            room: room(),
        })
    );

    // A pass that read fitting bounds, then one that read the bounds that do not fit, held before
    // its judgment, with a stall reported meanwhile.
    let fitting = held_at_the_bounds(&roots);
    let unfit_read = Gate::hold(&roots.directory(), Point::AfterBounds).unwrap();
    telemetry
        .store
        .reload(retention(1826), crate::Privacy::STORE_ALL);
    drop(fitting);
    assert!(unfit_read.reached(OUTER));
    telemetry
        .store
        .stage
        .stall(Some(admit::Stall::Full(Full::Sqlite)));
    assert_eq!(telemetry.store.full(), Some(Full::Sqlite));
    drop(unfit_read);

    wait_for_off(&telemetry.store);
    assert_eq!(telemetry.store.off(), Some(Off::Unfit(unfit(1826))));
    assert_eq!(unfit(1826).days_that_fit(), 51);
    assert!(matches!(telemetry.store.reader(), Err(StoreError::Off)));
    assert_eq!(telemetry.store.effective(), effective);
    assert_eq!(
        telemetry.store.full(),
        None,
        "a log that is off is not full"
    );

    telemetry
        .store
        .reload(retention(30), crate::Privacy::STORE_ALL);
    std::thread::sleep(BATCH_WAIT * 3);
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Failed);
    assert_eq!(rows_in(&roots.directory().join(FILE)), 12);
}

/// A reload after the writer read the bounds of a pass is judged at the next pass. The pass that
/// read fitting bounds stays on, though the reload that does not fit came before its judgment; the
/// next pass reads them and turns off. Break: read the bounds again to judge them.
#[test]
fn a_reload_after_the_read_of_the_bounds_waits_for_the_next_pass() {
    let roots = Roots::new();
    let _fake = roots.tmpfs();
    let telemetry = started(&roots, retention(30));
    let first = held_at_the_bounds(&roots);
    telemetry
        .store
        .reload(retention(1826), crate::Privacy::STORE_ALL);
    let second = Gate::hold(&roots.directory(), Point::AfterBounds).unwrap();
    drop(first);
    assert!(second.reached(OUTER));
    assert_eq!(
        telemetry.store.lifecycle(),
        Lifecycle::Ready,
        "the pass that read fitting bounds stays on"
    );
    drop(second);
    wait_for_off(&telemetry.store);
    assert_eq!(telemetry.store.off(), Some(Off::Unfit(unfit(1826))));
}

/// Bounds that did not fit when the pass read them turn the store off, though a reload that fits
/// came between the read and the judgment. The pass before is held first, so the reload comes
/// between two known reads. Break: read the bounds again to judge them.
#[test]
fn bounds_read_unfit_turn_the_store_off_whatever_comes_after_the_read() {
    let roots = Roots::new();
    let _fake = roots.tmpfs();
    let telemetry = started(&roots, retention(30));
    let fitting = held_at_the_bounds(&roots);
    let unfit_read = Gate::hold(&roots.directory(), Point::AfterBounds).unwrap();
    telemetry
        .store
        .reload(retention(1826), crate::Privacy::STORE_ALL);
    drop(fitting);
    assert!(unfit_read.reached(OUTER));
    telemetry
        .store
        .reload(retention(30), crate::Privacy::STORE_ALL);
    drop(unfit_read);
    wait_for_off(&telemetry.store);
    assert_eq!(telemetry.store.off(), Some(Off::Unfit(unfit(1826))));
}

/// The prune of a pass takes the bounds that the pass read. Rows 20 days old, between the limits of
/// 30 and 10 days: a reload to 10 days after the read of a pass leaves them to that pass, and the
/// next pass deletes them. The control: a reload before the read, and the first prune deletes them.
/// Break: read the bounds again for the prune.
#[test]
fn the_prune_of_a_pass_takes_the_bounds_that_the_pass_read() {
    let twenty_days_ago = now_ms() - i64::try_from(20 * DAY * 1000).unwrap();
    for reload_before_the_read in [false, true] {
        let roots = Roots::new();
        let _fake = roots.tmpfs();
        let telemetry = started(&roots, kept_for(30));
        record_at(&telemetry, 12, twenty_days_ago);
        wait_for_count(&telemetry.store, 12);
        let path = roots.directory().join(FILE);

        let first = held_at_the_bounds(&roots);
        let second = Gate::hold(&roots.directory(), Point::AfterBounds).unwrap();
        telemetry
            .store
            .reload(kept_for(10), crate::Privacy::STORE_ALL);
        if reload_before_the_read {
            // The pass held now read 30 days; the next one reads 10, and is asked to prune.
            drop(first);
            assert!(second.reached(OUTER));
            let pruned = prune_now::ask(&path, 0);
            drop(second);
            answered(&pruned, "the prune");
            assert_eq!(
                rows_in(&path),
                0,
                "the control: the first prune that read 10 days"
            );
            continue;
        }
        // The pass held read 30 days, and prunes with them.
        let pruned = prune_now::ask(&path, 0);
        drop(first);
        answered(&pruned, "the first prune");
        assert_eq!(
            rows_in(&path),
            12,
            "the pass that read 30 days keeps the rows"
        );
        assert!(second.reached(OUTER));
        let pruned = prune_now::ask(&path, 0);
        drop(second);
        answered(&pruned, "the second prune");
        assert_eq!(rows_in(&path), 0, "the next pass read 10 days");
    }
}

/// The move off in its order. A fold that reads on its own thread is cancelled and publishes
/// nothing. A reader that was admitted before the move finishes on its snapshot, and a new read
/// answers `Off`. A redaction and a fold put on the queue behind the move answer `Off` from the
/// queue, and a request after the move answers `Off` from the check of the log. Each row is in the
/// store or counted as lost, once, and the record of the drops of the last pass is in the store.
/// The stop ends within its deadline, and a restart that fits opens the same rows. Break: go on
/// with the pass after the move, record the drops after the read of the bounds, or leave the queue
/// with no writer.
#[test]
fn the_move_off_ends_the_pass_and_counts_the_queue() {
    let roots = Roots::new();
    let _fake = roots.tmpfs();
    // The first pass of the fold holds its snapshot until it is cancelled.
    let fold = held::cancellable(
        &roots.directory().join(FILE),
        &[Stop::Pending],
        Duration::from_millis(50),
    );
    let telemetry = started(&roots, retention(30));
    record(&telemetry, 10);
    wait_for_count(&telemetry.store, 10);
    fold.reached(Stop::Pending);

    // A reader that passed the check of the log, held before its connection, on a thread that
    // answers through a channel.
    let reading = Gate::hold(&roots.directory(), Point::Reader).unwrap();
    let (read_done, read) = std::sync::mpsc::channel();
    let store = telemetry.store.clone();
    std::thread::spawn(move || {
        let _ = read_done.send(store.reader().and_then(|reader| reader.count()));
    });
    assert!(reading.reached(OUTER));

    // The writer at the judgment of bounds that no longer fit, with work behind it on the queue.
    let fitting = held_at_the_bounds(&roots);
    let judged = Gate::hold(&roots.directory(), Point::AfterBounds).unwrap();
    // Three rows lost after the record of drops of the pass held now, so the pass that turns off
    // records them first.
    for _ in 0..3 {
        telemetry.log.dropped.record(now_ms());
    }
    telemetry
        .store
        .reload(retention(1826), crate::Privacy::STORE_ALL);
    drop(fitting);
    assert!(judged.reached(OUTER));
    record(&telemetry, 5);
    let (redaction_done, redaction) = std::sync::mpsc::channel();
    telemetry
        .log
        .rows
        .send(Work::Redact {
            column: Column::Name,
            purge: false,
            who: String::from("test"),
            at: 1,
            live: Arc::clone(&telemetry.log.live),
            done: redaction_done,
        })
        .unwrap();
    let (fold_done, folded) = std::sync::mpsc::channel();
    telemetry
        .log
        .rows
        .send(Work::Fold { done: fold_done })
        .unwrap();
    drop(judged);

    wait_for_off(&telemetry.store);
    assert!(matches!(
        answered(&redaction, "the redaction"),
        Err(StoreError::Off)
    ));
    assert!(matches!(
        answered(&folded, "the fold"),
        Err(StoreError::Off)
    ));
    assert!(matches!(telemetry.log.fold(), Err(StoreError::Off)));
    assert!(!fold.ended(), "the read of the fold was cancelled");
    drop(reading);
    assert_eq!(answered(&read, "the reader").unwrap(), 10);
    assert!(matches!(telemetry.store.reader(), Err(StoreError::Off)));
    let began = Instant::now();
    while telemetry.log.dropped_ever() < 8 {
        assert!(began.elapsed() < OUTER, "the queue was never counted");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        telemetry.log.dropped_ever(),
        8,
        "three before the move, five behind it"
    );
    let path = roots.directory().join(FILE);
    assert_eq!(rows_in(&path), 10);
    let reading =
        Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let hours: i64 = reading
        .query_row("SELECT count(*) FROM stats_hourly", [], |row| row.get(0))
        .unwrap();
    assert_eq!(hours, 0, "the fold that was read published nothing");
    let recorded: i64 = reading
        .query_row("SELECT coalesce(sum(lost), 0) FROM drops", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(recorded, 3, "the drops of the last pass are recorded");
    drop(reading);

    let (stopped, stop) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        drop(telemetry);
        let _ = stopped.send(());
    });
    stop.recv_timeout(Duration::from_secs(30))
        .expect("the stop ends within 30 s");
    let again = started(&roots, retention(30));
    assert_eq!(again.store.reader().unwrap().count().unwrap(), 10);
}

/// A store whose directory moves before `Ready`, whose open fails, or whose record of the place
/// fails, has no effective place. Break: set the effective place where the file of the store is
/// set.
#[test]
fn a_store_that_never_got_ready_has_no_effective_place() {
    // A directory moved before `Ready`.
    let roots = Roots::new();
    let _fake = roots.tmpfs();
    // The directory that a start makes, made first so the gate can name it.
    std::fs::create_dir(roots.directory()).unwrap();
    std::fs::set_permissions(roots.directory(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let gate = Gate::hold(&roots.directory(), Point::BeforeReady).unwrap();
    let mut telemetry = TelemetryStore::start_unplaced(retention(30));
    telemetry
        .store
        .reload(retention(30), crate::Privacy::STORE_ALL);
    telemetry.writer.place(roots.asked(retention(30)));
    assert!(gate.reached(OUTER));
    let moved = roots.runtime.join("moved");
    std::fs::rename(roots.directory(), &moved).unwrap();
    std::fs::create_dir(roots.directory()).unwrap();
    std::fs::set_permissions(roots.directory(), std::fs::Permissions::from_mode(0o700)).unwrap();
    drop(gate);
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Failed
    );
    assert!(matches!(telemetry.store.off(), Some(Off::Moved { .. })));
    assert_eq!(telemetry.store.effective(), None);

    // An open that fails: a file at the name of the store that is no database.
    let roots = Roots::new();
    let _fake = roots.tmpfs();
    std::fs::create_dir(roots.directory()).unwrap();
    std::fs::set_permissions(roots.directory(), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(roots.directory().join(FILE), vec![7u8; 8192]).unwrap();
    let mut telemetry = TelemetryStore::start_unplaced(retention(30));
    telemetry
        .store
        .reload(retention(30), crate::Privacy::STORE_ALL);
    telemetry.writer.place(roots.asked(retention(30)));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Failed
    );
    assert!(
        matches!(telemetry.store.off(), Some(Off::Unopenable { .. })),
        "{:?}",
        telemetry.store.off()
    );
    assert_eq!(telemetry.store.effective(), None);

    // A record of the place that fails, where the identity of the directory changes.
    let roots = Roots::new();
    let _fake = roots.tmpfs();
    let from_file = || Asked {
        id: IdFrom::PlaceFile,
        ..roots.asked(retention(30))
    };
    let mut first = TelemetryStore::start_unplaced(retention(30));
    first.store.reload(retention(30), crate::Privacy::STORE_ALL);
    first.writer.place(from_file());
    assert_eq!(
        first.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    let directory = first
        .store
        .effective()
        .map(|effective| effective.directory().to_path_buf())
        .unwrap();
    drop(first);
    std::fs::rename(&directory, roots.runtime.join("aside")).unwrap();
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    place_file::hook::arm(
        &roots.state,
        place_file::Step::BeforeRename,
        place_file::hook::Outcome::Fail,
    );
    let mut telemetry = TelemetryStore::start_unplaced(retention(30));
    telemetry
        .store
        .reload(retention(30), crate::Privacy::STORE_ALL);
    telemetry.writer.place(from_file());
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Failed
    );
    assert!(
        matches!(telemetry.store.off(), Some(Off::PlaceUnrecorded { .. })),
        "{:?}",
        telemetry.store.off()
    );
    assert_eq!(telemetry.store.effective(), None);
}

/// In memory, a `telemetry.place` that does not read keeps the log off with `place_unread`, and
/// reports the place of an older copy as not known, as on the disk. The file and a store of the
/// runtime root stay byte for byte. Break: report the old copy on the disk alone.
#[test]
fn a_place_file_that_does_not_read_in_memory_reports_the_old_copy_as_not_known() {
    let roots = Roots::new();
    let _fake = roots.tmpfs();
    let place = roots.state.join(place_file::PLACE_FILE);
    std::fs::write(&place, b"version = 1\nroot = \"run").unwrap();
    let old = roots.runtime.join(ID.directory_name());
    std::fs::create_dir(&old).unwrap();
    std::fs::write(old.join(FILE), b"old rows").unwrap();
    let mut asked = roots.asked(retention(30));
    asked.id = IdFrom::PlaceFile;
    let mut telemetry = TelemetryStore::start_unplaced(retention(30));
    telemetry
        .store
        .reload(retention(30), crate::Privacy::STORE_ALL);
    telemetry.writer.place(asked);
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Failed
    );
    assert!(matches!(
        telemetry.store.off(),
        Some(Off::PlaceUnread { .. })
    ));
    assert!(matches!(
        telemetry.store.old_copy(),
        Some(OldCopy::Unknown { .. })
    ));
    assert_eq!(std::fs::read(&place).unwrap(), b"version = 1\nroot = \"run");
    assert_eq!(std::fs::read(old.join(FILE)).unwrap(), b"old rows");
}

/// The free pages of the file at `path`, read beside the store.
fn free_pages(path: &Path) -> i64 {
    Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap()
        .query_row("PRAGMA freelist_count", [], |row| row.get(0))
        .unwrap()
}

/// A redaction owes a scrub, and the pass after it turns the store off. The move runs no step of
/// the scrub and leaves it to the next start with its gauge at 0, with no reader and with a reader
/// that holds the log across the move. The free pages that the redaction left stay in the file, and
/// the next start gives them back. Break: run the scrub at the move, and the free pages go before
/// the restart.
#[test]
fn the_move_off_leaves_an_owed_scrub_to_the_next_start() {
    for held_open in [false, true] {
        let roots = Roots::new();
        let _fake = roots.tmpfs();
        // A room of 64 MiB, which holds the copy that a redaction measures.
        let mut telemetry = TelemetryStore::start_unplaced(retention(30));
        telemetry
            .store
            .reload(retention(30), crate::Privacy::STORE_ALL);
        telemetry.writer.place(Asked {
            room: Room::new(64).unwrap(),
            ..roots.asked(retention(30))
        });
        assert_eq!(
            telemetry.store.stage.wait_while_opening(OUTER),
            Lifecycle::Ready
        );
        let at = now_ms();
        // A path past what a page holds, so each row has pages of overflow, which the redaction
        // of `name` frees: no index holds the name for its entries to free pages.
        for n in 0..300 {
            telemetry.log.record(t::row(QueryFacts {
                name: Some(t::name(&format!("{n:06}-{}.example.", "x".repeat(180)))),
                path: Some("p".repeat(5_000)),
                ..t::facts(at, 1, 0, Source::Forwarded)
            }));
        }
        wait_for_count(&telemetry.store, 300);
        let path = roots.directory().join(FILE);
        // A reader that holds the log from before the move to after it.
        let reader = held_open.then(|| {
            let reader = telemetry.store.reader().unwrap();
            reader.connection.execute_batch("BEGIN").unwrap();
            let _: i64 = reader
                .connection
                .query_row("SELECT count(*) FROM queries", [], |row| row.get(0))
                .unwrap();
            reader
        });

        // The redaction goes into the pass after the held one, which reads bounds that do not fit.
        let fitting = held_at_the_bounds(&roots);
        telemetry
            .store
            .reload(retention(1826), crate::Privacy::STORE_ALL);
        let (redaction_done, redaction) = std::sync::mpsc::channel();
        telemetry
            .log
            .rows
            .send(Work::Redact {
                column: Column::Name,
                purge: false,
                who: String::from("test"),
                at: 1,
                live: Arc::clone(&telemetry.log.live),
                done: redaction_done,
            })
            .unwrap();
        drop(fitting);
        let redacted = answered(&redaction, "the redaction");
        assert!(redacted.is_ok(), "{held_open}: {redacted:?}");
        wait_for_off(&telemetry.store);
        assert_eq!(
            super::scrub::left_at_off::take(&path),
            Some(true),
            "the scrub was owed at the move, and left: {held_open}"
        );
        // The queue is answered at once after the move.
        assert!(matches!(telemetry.log.fold(), Err(StoreError::Off)));
        drop(reader);
        let left = free_pages(&path);
        assert!(left > 0, "the redaction left free pages: {held_open}");

        let (stopped, stop) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(telemetry);
            let _ = stopped.send(());
        });
        stop.recv_timeout(Duration::from_secs(30))
            .expect("the stop ends within 30 s");
        let mut again = TelemetryStore::start_unplaced(retention(30));
        again.store.reload(retention(30), crate::Privacy::STORE_ALL);
        again.writer.place(Asked {
            room: Room::new(64).unwrap(),
            ..roots.asked(retention(30))
        });
        assert_eq!(
            again.store.stage.wait_while_opening(OUTER),
            Lifecycle::Ready
        );
        let began = Instant::now();
        while free_pages(&path) > 0 {
            assert!(began.elapsed() < OUTER, "the next start never scrubbed");
            std::thread::sleep(Duration::from_millis(50));
        }
        drop(again);
    }
}

/// The reports of a store are one published value. The writer is held at the gate `move-off`,
/// inside the move with the lock of the stage held, after `Failed` and its reason are set and
/// before the stall is cleared and the value published: a read there gives `Ready`, no reason and
/// the stall, with no wait for the lock. Once the move ends, a read gives `Failed`, the reason and
/// no stall. A stall that changes from full to unmeasured gives one of the two. Breaks, each shown
/// to fail here: read the lifecycle and the reports live in place of the published value (the read
/// at the gate gives `Failed` and the reason beside the stall, or waits for the lock), or clear the
/// stall after the publication (the last read gives a log that is off and full).
#[test]
fn the_reports_of_a_store_are_one_read() {
    let roots = Roots::new();
    let _fake = roots.tmpfs();
    let telemetry = started(&roots, retention(30));
    let stage = &telemetry.store.stage;

    // The writer at the judgment of bounds that do not fit.
    let fitting = held_at_the_bounds(&roots);
    let unfit_read = Gate::hold(&roots.directory(), Point::AfterBounds).unwrap();
    telemetry
        .store
        .reload(retention(1826), crate::Privacy::STORE_ALL);
    drop(fitting);
    assert!(unfit_read.reached(OUTER));

    // A stall that changes: the value holds the last of the two.
    stage.stall(Some(admit::Stall::Full(Full::Sqlite)));
    stage.stall(Some(admit::Stall::Unmeasured(Unmeasured {
        call: "statvfs",
        problem: String::from("refused"),
    })));
    let reports = telemetry.store.reports();
    assert_eq!(reports.full, None, "{reports:?}");
    assert!(reports.unmeasured.is_some(), "{reports:?}");
    stage.stall(Some(admit::Stall::Full(Full::Sqlite)));

    // The move held inside the lock of the stage, between its reason and its publication.
    let boundary = Gate::hold(&roots.directory(), Point::MoveOff).unwrap();
    drop(unfit_read);
    assert!(boundary.reached(OUTER));
    let (done, read) = std::sync::mpsc::channel();
    let store = telemetry.store.clone();
    std::thread::spawn(move || {
        let _ = done.send(store.reports());
    });
    let reports = answered(&read, "the reports with the move held");
    assert_eq!(reports.lifecycle, Lifecycle::Ready, "{reports:?}");
    assert_eq!(reports.off, None, "{reports:?}");
    assert_eq!(reports.full, Some(Full::Sqlite), "{reports:?}");
    drop(boundary);

    wait_for_off(&telemetry.store);
    let reports = telemetry.store.reports();
    assert_eq!(reports.lifecycle, Lifecycle::Failed);
    assert_eq!(reports.off, Some(Off::Unfit(unfit(1826))));
    assert_eq!(reports.full, None, "a log that is off is not full");
    assert_eq!(reports.unmeasured, None);
    assert!(reports.effective.is_some());
}
