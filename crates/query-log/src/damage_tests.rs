//! A damaged file of the query log before an upgrade that copies a table: the check, its verdicts,
//! the move aside under the hold that keeps a backup out, what holds the move back, and that a
//! whole file is never moved. Each test builds its damage with `testing::damaged_at_nineteen`, and
//! waits with an outer limit that only a hung test meets.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::fd::OwnedFd;

use rustix::fs::{FlockOperation, Mode, OFlags};

use super::damage::{self, ReadFirst, SetAside, Verdict};
use super::gate::{self, Gate, Point};
use super::*;
use crate::testing::{self as t, DAMAGED_ROWS, Damage};

/// An outer limit that only a hung test meets.
const OUTER: Duration = Duration::from_secs(60);

/// The newest version, which a start migrates a whole file, or makes a new one, at.
const NEWEST: u32 = MIGRATIONS[MIGRATIONS.len() - 1].version;

/// Bounds that keep every row: the rows of these tests are from 1970.
const KEEP_ALL: Retention = Retention {
    max_age: Duration::from_secs(100 * 365 * 24 * 60 * 60),
    max_bytes: u64::MAX,
    stats_max_age: Duration::from_secs(100 * 365 * 24 * 60 * 60),
};

/// A lock of the tests in place of `prune.lock`: a `flock` on a file of the state root, exclusive
/// and with no wait. `fails` makes each try an error.
#[derive(Debug)]
struct TestLock {
    file: PathBuf,
    fails: bool,
}

impl TestLock {
    fn at(state_root: &Path) -> Self {
        Self {
            file: state_root.join("test.lock"),
            fails: false,
        }
    }

    fn opened(&self) -> OwnedFd {
        rustix::fs::open(
            &self.file,
            OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .unwrap()
    }

    /// The lock held shared, as a backup holds `prune.lock` while it copies.
    fn as_a_backup(&self) -> OwnedFd {
        let file = self.opened();
        rustix::fs::flock(&file, FlockOperation::LockShared).unwrap();
        file
    }

    /// Whether another taker finds the lock free now.
    fn free(&self) -> bool {
        rustix::fs::flock(self.opened(), FlockOperation::NonBlockingLockExclusive).is_ok()
    }
}

impl KeepBackupsOut for TestLock {
    fn try_hold(&self) -> Result<Option<Hold>, StoreError> {
        let refused = |problem: String| StoreError::Unopenable {
            path: self.file.clone(),
            problem,
        };
        if self.fails {
            return Err(refused(String::from("does not open, as a test makes it")));
        }
        let file = self.opened();
        match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(Some(Box::new(file))),
            Err(rustix::io::Errno::WOULDBLOCK) => Ok(None),
            Err(error) => Err(refused(error.to_string())),
        }
    }
}

/// A log started the way the server starts it, with `lock` as its hold.
fn placed(state_root: &Path, lock: TestLock) -> Telemetry {
    let mut telemetry = TelemetryStore::start_unplaced(KEEP_ALL);
    telemetry.store.reload(KEEP_ALL, crate::Privacy::STORE_ALL);
    telemetry
        .writer
        .place_keeping(Asked::disk(state_root, KEEP_ALL), Arc::new(lock));
    telemetry
}

/// The names of the kept files in `state_root`, without their side files, in order.
fn kept(state_root: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(state_root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("telemetry.sqlite.damaged-") && name.ends_with('Z'))
        .collect();
    names.sort();
    names
}

/// The bytes of the file at `path`, with the two counters of its header that every open of a store
/// moves, the change counter and the version that it is valid for, set to 0, and the user version,
/// which a test reader writes.
fn bytes_of(path: &Path) -> Vec<u8> {
    let mut bytes = std::fs::read(path).unwrap();
    for at in [24..28, 60..64, 92..96] {
        bytes[at].fill(0);
    }
    bytes
}

/// The verdict of the check on the file at `path`.
fn verdict_of(path: &Path) -> Verdict {
    match rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) {
        Ok(connection) => damage::quick_check(&connection),
        Err(error) => Verdict::NotKnown(error.to_string()),
    }
}

/// The rows that a fresh read finds, once the writer has had time to write `want` of them.
fn rows_once(store: &TelemetryStore, want: u64) -> u64 {
    let reader = store.reader().unwrap();
    let began = Instant::now();
    while reader.count().unwrap() < want && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(20));
    }
    reader.count().unwrap()
}

/// A row of now, which the writer of a log keeps.
fn row(at: i64) -> QueryRow {
    t::row(t::facts(at, 1, 0, Source::Forwarded))
}

/// The open of the writer, on this thread: the check before each step, the room check, and a
/// commit that `commit` runs.
fn open_checked(
    path: &Path,
    check: &damage::Check,
    commit: CommitStep<'_>,
) -> Result<Connection, StoreError> {
    crate::open::open_committing_with(
        path,
        Durability::Relaxed,
        Freed::ZeroedInPlace,
        MIGRATIONS,
        &Steps {
            prepare: &|connection, version| {
                check.before_step(connection, path, version, &|| false)?;
                room::prepare(connection, path, version, &|| false)
            },
            commit,
        },
    )
}

type CommitStep<'a> = crate::open::CommitStep<'a>;

/// The log of this thread at the info level and above, kept in memory, until the guard drops.
fn captured() -> (
    tracing::subscriber::DefaultGuard,
    Arc<std::sync::Mutex<Vec<u8>>>,
) {
    #[derive(Clone, Default)]
    struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Kept {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    // A second dispatcher for the whole binary, so a callsite that another thread met first still
    // reads as wanted here.
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let kept = Kept::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    (tracing::subscriber::set_default(subscriber), kept.0)
}

/// The helper builds the damage of the Pi: the check does not pass, and the copy of version 20
/// meets a row twice or a page that does not read. Break: write the child of cell 0 back over
/// itself, and the check passes.
#[test]
fn the_helper_builds_a_table_that_the_copy_reads_twice() {
    let dir = tempfile::tempdir().unwrap();
    t::damaged_at_nineteen(dir.path(), Damage::LeafTwice);
    let path = dir.path().join(FILE);
    assert!(matches!(verdict_of(&path), Verdict::Damaged(_)));
    let connection = rusqlite::Connection::open(&path).unwrap();
    let copied = connection.execute_batch(
        "CREATE TEMP TABLE copy (id INTEGER PRIMARY KEY);
         INSERT INTO copy SELECT id FROM queries ORDER BY id;",
    );
    let Err(rusqlite::Error::SqliteFailure(failure, _)) = copied else {
        panic!("the copy passed: {copied:?}");
    };
    assert!(
        matches!(
            failure.code,
            rusqlite::ErrorCode::ConstraintViolation | rusqlite::ErrorCode::DatabaseCorrupt
        ),
        "{failure:?}"
    );
}

/// A file whose table names one leaf twice is moved aside, and a new log at version 20 takes rows.
/// The kept file is the damaged one. Break: drop the call of the move, and the log is off.
#[test]
fn a_damaged_table_is_set_aside_and_a_new_log_takes_rows() {
    let dir = tempfile::tempdir().unwrap();
    t::damaged_at_nineteen(dir.path(), Damage::LeafTwice);
    let before = bytes_of(&dir.path().join(FILE));
    let telemetry = placed(dir.path(), TestLock::at(dir.path()));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready,
        "{:?}",
        telemetry.store.off()
    );
    let names = kept(dir.path());
    assert_eq!(names.len(), 1, "{names:?}");
    let kept_path = dir.path().join(&names[0]);
    assert_eq!(bytes_of(&kept_path), before);
    assert!(matches!(verdict_of(&kept_path), Verdict::Damaged(_)));
    assert_eq!(gate::version(dir.path()).unwrap(), NEWEST);
    assert_eq!(
        rows_once(&telemetry.store, 0),
        0,
        "the new log starts empty"
    );
    telemetry.log.record(row(1_000));
    assert_eq!(rows_once(&telemetry.store, 1), 1);
}

/// Two leaves in the wrong order and no row twice: the copy of today passes over such a file, and
/// the check moves it aside all the same. Break: move a file aside only on a failed copy.
#[test]
fn identifiers_out_of_order_are_set_aside_too() {
    let dir = tempfile::tempdir().unwrap();
    t::damaged_at_nineteen(dir.path(), Damage::LeavesSwapped);
    let telemetry = placed(dir.path(), TestLock::at(dir.path()));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    assert_eq!(kept(dir.path()).len(), 1);
}

/// The new log has the schema of a first start. Break: open the new file at version 19.
#[test]
fn the_new_log_has_the_schema_of_a_first_start() {
    let schema = |root: &Path| -> Vec<(String, Option<String>)> {
        let connection = rusqlite::Connection::open(root.join(FILE)).unwrap();
        let mut statement = connection
            .prepare("SELECT name, sql FROM sqlite_master ORDER BY name")
            .unwrap();
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let damaged = tempfile::tempdir().unwrap();
    t::damaged_at_nineteen(damaged.path(), Damage::LeafTwice);
    let telemetry = placed(damaged.path(), TestLock::at(damaged.path()));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    drop(telemetry);
    let first = tempfile::tempdir().unwrap();
    let telemetry = placed(first.path(), TestLock::at(first.path()));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    drop(telemetry);
    assert_eq!(schema(damaged.path()), schema(first.path()));
}

/// The line of the move names the damage, the kept file and the command that gets the rows back,
/// with the package that the command needs. Break: leave the kept file out of the line.
#[test]
fn the_line_names_the_damage_the_kept_file_and_the_command() {
    let dir = tempfile::tempdir().unwrap();
    t::damaged_at_nineteen(dir.path(), Damage::LeafTwice);
    let path = dir.path().join(FILE);
    let check = damage::Check::new(true);
    let refused = open_checked(&path, &check, &|commit| commit()).err();
    assert!(
        refused.as_ref().is_some_and(crate::found_damaged),
        "{refused:?}"
    );
    let damage = check.take_damaged().expect("the damage");
    let stage = Stage::new(Lifecycle::Opening);
    let (guard, lines) = captured();
    let lock = TestLock::at(dir.path());
    let moved = damage::set_aside(&stage, &path, &damage, Some(&lock));
    drop(guard);
    assert!(matches!(moved, SetAside::Moved(_)));
    let lines = String::from_utf8(lines.lock().unwrap().clone()).unwrap();
    let kept_path = dir.path().join(&kept(dir.path())[0]);
    let shown = kept_path.display().to_string();
    assert!(lines.contains("the query log was damaged"), "{lines}");
    assert!(lines.contains(&damage), "{lines}");
    assert!(lines.contains(&format!("kept={shown}")), "{lines}");
    assert!(
        lines.contains(&format!(
            "sqlite3 {shown} .recover | sqlite3 {shown}.recovered"
        )),
        "{lines}"
    );
    assert!(lines.contains("apt install sqlite3"), "{lines}");
}

/// A whole file at version 19 migrates to 20 with every row, and nothing is moved aside. Break:
/// make every verdict "damaged".
#[test]
fn a_whole_file_migrates_and_is_not_set_aside() {
    let dir = tempfile::tempdir().unwrap();
    t::whole_at_nineteen(dir.path());
    let telemetry = placed(dir.path(), TestLock::at(dir.path()));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    assert_eq!(gate::version(dir.path()).unwrap(), NEWEST);
    assert_eq!(
        rows_once(&telemetry.store, DAMAGED_ROWS.unsigned_abs()),
        DAMAGED_ROWS.unsigned_abs()
    );
    assert!(kept(dir.path()).is_empty());
}

/// A step that fails after a whole verdict, as on a full disk, leaves nothing to move. Break: keep
/// the damage of any failed open.
#[test]
fn a_failed_step_after_a_whole_verdict_moves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _) = t::whole_at_nineteen(dir.path());
    let check = damage::Check::new(true);
    let full = |_: &dyn Fn() -> rusqlite::Result<()>| {
        Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL),
            Some(String::from("database or disk is full")),
        ))
    };
    let refused = open_checked(&path, &check, &full).err();
    assert!(
        matches!(
            refused,
            Some(StoreError::MigrationFailed { version: 20, .. })
        ),
        "{refused:?}"
    );
    assert_eq!(check.take_damaged(), None);
    assert!(kept(dir.path()).is_empty());
}

/// Too little room for the copy refuses the step: the log is off, and the whole file stays at its
/// name. A later start with room migrates. Break: move a file aside on `NoRoom`.
#[test]
fn too_little_room_keeps_the_file_where_it_is() {
    let dir = tempfile::tempdir().unwrap();
    t::whole_at_nineteen(dir.path());
    {
        let _room = gate::Room::report(dir.path(), gate::Reported::Free(0)).unwrap();
        let telemetry = placed(dir.path(), TestLock::at(dir.path()));
        assert_eq!(
            telemetry.store.stage.wait_while_opening(OUTER),
            Lifecycle::Failed
        );
    }
    assert_eq!(gate::version(dir.path()).unwrap(), 19);
    assert!(kept(dir.path()).is_empty());
    let telemetry = placed(dir.path(), TestLock::at(dir.path()));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    assert_eq!(gate::version(dir.path()).unwrap(), NEWEST);
}

/// The problem of a log that is off, as the health gives it.
fn off_problem(telemetry: &Telemetry) -> String {
    match telemetry.store.off() {
        Some(Off::StoreFile { problem, .. }) => problem,
        other => panic!("not a refusal of the file: {other:?}"),
    }
}

/// Start the writer on the damaged file of `dir` while `reader` holds it open, and assert that the
/// log is off with `words`, and that nothing moved.
fn held_by(dir: &Path, words: &str) {
    let before = bytes_of(&dir.join(FILE));
    let telemetry = placed(dir, TestLock::at(dir));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Failed
    );
    let problem = off_problem(&telemetry);
    assert!(problem.contains(words), "{problem}");
    assert!(kept(dir).is_empty());
    assert_eq!(bytes_of(&dir.join(FILE)), before);
}

/// A reader that holds the damaged file stops the move, with a read open and with none, and a
/// checkpoint of the probe that fails is named. Once the reader is gone, a new start moves the file
/// aside. Break: move the file while a side file stands.
#[test]
fn a_reader_that_holds_the_file_stops_the_move() {
    let dir = tempfile::tempdir().unwrap();
    t::damaged_at_nineteen(dir.path(), Damage::LeafTwice);
    let path = dir.path().join(FILE);
    {
        // A frame in the log and a read open on it, so the checkpoint cannot cut the log.
        let reader = rusqlite::Connection::open(&path).unwrap();
        reader.execute_batch("PRAGMA user_version = 7").unwrap();
        reader
            .execute_batch("BEGIN; SELECT count(*) FROM sqlite_master;")
            .unwrap();
        held_by(dir.path(), "another process holds it open now");
    }
    {
        let reader = rusqlite::Connection::open(&path).unwrap();
        reader
            .query_row("SELECT count(*) FROM sqlite_master", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap();
        held_by(dir.path(), "another process holds it open now");
        damage::hooks::fail_checkpoint(&path);
        held_by(dir.path(), "its write-ahead log did not fold in");
    }
    let dir = tempfile::tempdir().unwrap();
    t::damaged_at_nineteen(dir.path(), Damage::LeafTwice);
    let telemetry = placed(dir.path(), TestLock::at(dir.path()));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    assert_eq!(kept(dir.path()).len(), 1);
}

/// A backup that holds the lock past the bound stops the move, a lock that a tick of the prune lets
/// go within the bound does not, and a lock that answers an error is named. Break: take the hold
/// once, with no second try.
#[test]
fn the_lock_that_keeps_a_backup_out_holds_the_move() {
    let dir = tempfile::tempdir().unwrap();
    t::damaged_at_nineteen(dir.path(), Damage::LeafTwice);
    let lock = TestLock::at(dir.path());
    damage::hooks::wait_for(&dir.path().join(FILE), Duration::from_millis(300));
    {
        let _backup = lock.as_a_backup();
        held_by(dir.path(), "a backup holds the state root now");
    }

    let backup = lock.as_a_backup();
    let tick = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        drop(backup);
    });
    damage::hooks::wait_for(&dir.path().join(FILE), Duration::from_secs(10));
    let telemetry = placed(dir.path(), TestLock::at(dir.path()));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    tick.join().unwrap();
    assert_eq!(kept(dir.path()).len(), 1);

    let dir = tempfile::tempdir().unwrap();
    t::damaged_at_nineteen(dir.path(), Damage::LeafTwice);
    let failing = TestLock {
        file: dir.path().join("test.lock"),
        fails: true,
    };
    let telemetry = placed(dir.path(), failing);
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Failed
    );
    let problem = off_problem(&telemetry);
    assert!(problem.contains("as a test makes it"), "{problem}");
    assert!(kept(dir.path()).is_empty());
}

/// The hold is held through the open of the new log, at the commit of its first step, and let go
/// once it is ready. Break: drop the hold before the open of the new log.
#[test]
fn the_hold_lasts_until_the_new_log_opened() {
    let dir = tempfile::tempdir().unwrap();
    t::damaged_at_nineteen(dir.path(), Damage::LeafTwice);
    // The open of the damaged file commits no step, so the first step that reaches the gate is
    // step 1 of the new log.
    let gate = Gate::hold(dir.path(), Point::InStep).unwrap();
    let telemetry = placed(dir.path(), TestLock::at(dir.path()));
    assert!(gate.reached(OUTER));
    assert_eq!(
        kept(dir.path()).len(),
        1,
        "the file moved before the new log opens"
    );
    assert!(!TestLock::at(dir.path()).free(), "the move holds the lock");
    gate.release();
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    assert!(TestLock::at(dir.path()).free(), "the open let it go");
}

/// A start with no hold leaves a damaged file where it is. Break: move the file with no hold.
#[test]
fn a_start_with_no_hold_moves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    t::damaged_at_nineteen(dir.path(), Damage::LeafTwice);
    let telemetry = TelemetryStore::start(dir.path(), KEEP_ALL);
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Failed
    );
    let problem = off_problem(&telemetry);
    assert!(
        problem.contains("no lock that keeps a backup out"),
        "{problem}"
    );
    assert!(kept(dir.path()).is_empty());
}

/// A stop that gives up during the move ends the open with no reason: no `telemetry.off`, so
/// neither line of an open that turned off, and nothing moved. Break: answer `GivenUp` with the
/// reason of a refused move.
#[test]
fn a_stop_during_the_move_leaves_no_reason() {
    let dir = tempfile::tempdir().unwrap();
    t::damaged_at_nineteen(dir.path(), Damage::LeafTwice);
    let gate = Gate::hold(dir.path(), Point::SetAside).unwrap();
    let Telemetry {
        store, mut writer, ..
    } = placed(dir.path(), TestLock::at(dir.path()));
    assert!(gate.reached(OUTER));
    writer.stop_within(Duration::from_millis(100));
    gate.release();
    assert_eq!(store.stage.wait_while_opening(OUTER), Lifecycle::Failed);
    drop(writer);
    let began = Instant::now();
    while Arc::strong_count(&store.stage) > 1 && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(store.off(), None);
    assert!(kept(dir.path()).is_empty());
    assert!(dir.path().join(FILE).exists());
}

/// A stop that gives up while the hold is busy ends the tries before their bound. Break: try the
/// hold to its bound whatever the stop.
#[test]
fn a_stop_ends_the_tries_of_a_busy_hold() {
    let dir = tempfile::tempdir().unwrap();
    t::damaged_at_nineteen(dir.path(), Damage::LeafTwice);
    let path = dir.path().join(FILE);
    let lock = TestLock::at(dir.path());
    let _backup = lock.as_a_backup();
    damage::hooks::wait_for(&path, Duration::from_secs(50));
    let stage = Arc::new(Stage::new(Lifecycle::Opening));
    let stopping = Arc::clone(&stage);
    let stop = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        stopping.cancelled.store(true, Ordering::Relaxed);
    });
    let began = Instant::now();
    let moved = damage::set_aside(&stage, &path, "a damage", Some(&lock));
    stop.join().unwrap();
    assert!(matches!(moved, SetAside::GivenUp));
    assert!(
        began.elapsed() < Duration::from_secs(40),
        "the tries ended at the stop"
    );
    assert!(kept(dir.path()).is_empty());
}

/// Side files that stand with no store move under a name of their own, and an older kept file gets
/// none of them. The new log holds no row of theirs. Break: let the new store open beside them.
#[test]
fn side_files_with_no_store_move_under_a_name_of_their_own() {
    let dir = tempfile::tempdir().unwrap();
    let older = dir.path().join("telemetry.sqlite.damaged-20200101T000000Z");
    std::fs::write(&older, b"an older kept file").unwrap();
    std::fs::write(
        dir.path().join(format!("{FILE}-wal")),
        b"a log of another file",
    )
    .unwrap();
    std::fs::write(dir.path().join(format!("{FILE}-shm")), b"its index").unwrap();
    let telemetry = placed(dir.path(), TestLock::at(dir.path()));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    let sides: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| {
            name.starts_with("telemetry.sqlite.damaged-")
                && name.contains('Z')
                && !name.ends_with('Z')
        })
        .collect();
    assert_eq!(sides.len(), 2, "{sides:?}");
    assert!(
        sides
            .iter()
            .all(|name| !name.starts_with("telemetry.sqlite.damaged-20200101"))
    );
    assert!(sides.iter().any(|name| name.ends_with("-wal")));
    assert_eq!(
        std::fs::read(
            dir.path()
                .join(sides.iter().find(|name| name.ends_with("-wal")).unwrap())
        )
        .unwrap(),
        b"a log of another file"
    );
    assert_eq!(rows_once(&telemetry.store, 0), 0);
}

/// A store in memory is not checked: its check passes over a damaged file, and keeps no damage.
/// Break: check every store.
#[test]
fn a_store_in_memory_is_not_checked() {
    let dir = tempfile::tempdir().unwrap();
    t::damaged_at_nineteen(dir.path(), Damage::LeafTwice);
    let path = dir.path().join(FILE);
    let connection = rusqlite::Connection::open(&path).unwrap();
    let check = damage::Check::new(false);
    check
        .before_step(&connection, &path, 20, &|| false)
        .unwrap();
    assert_eq!(check.take_damaged(), None);
}

/// A damaged store in memory at version 19 is neither checked nor moved: its open ends `Failed`
/// with the error of the copy of today, as before, and no kept name is made. Break: check the store
/// of the writer in memory too.
#[test]
#[cfg(target_os = "linux")]
fn a_damaged_store_in_memory_keeps_the_error_of_today() {
    use super::reset_tests as r;
    let roots = r::roots();
    let _fake = r::tmpfs(&roots);
    let held = r::directory(&roots);
    t::damaged_at_nineteen(&held, Damage::LeafTwice);
    let mut telemetry = TelemetryStore::start_unplaced(r::retention());
    telemetry.writer.place_keeping(
        r::asked(&roots, Storage::Memory),
        Arc::new(TestLock::at(&roots.state)),
    );
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Failed
    );
    let off = telemetry.store.off();
    assert!(
        matches!(&off, Some(Off::Unopenable { problem }) if problem.contains("migration to version 20 failed")),
        "{off:?}"
    );
    let names: Vec<String> = std::fs::read_dir(&held)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        !names.iter().any(|name| name.contains(".damaged-")),
        "{names:?}"
    );
    assert_eq!(damage::hooks::checks_run(&held.join(FILE)), 0);
}

/// A stop that gives up during the read before the check ends the read, the check does not run,
/// and the log ends `Failed` with no reason. Break: read the whole file whatever the stop.
#[test]
fn a_stop_during_the_read_first_runs_no_check() {
    let dir = tempfile::tempdir().unwrap();
    t::damaged_at_nineteen(dir.path(), Damage::LeafTwice);
    let gate = Gate::hold(dir.path(), Point::ReadFirst).unwrap();
    let Telemetry {
        store, mut writer, ..
    } = placed(dir.path(), TestLock::at(dir.path()));
    assert!(gate.reached(OUTER));
    writer.stop_within(Duration::from_millis(100));
    gate.release();
    assert_eq!(store.stage.wait_while_opening(OUTER), Lifecycle::Failed);
    drop(writer);
    let began = Instant::now();
    while Arc::strong_count(&store.stage) > 1 && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(damage::hooks::checks_run(&dir.path().join(FILE)), 0);
    assert_eq!(store.off(), None);
    assert!(kept(dir.path()).is_empty());
}

/// A `-journal` that stands after the open and the probe is no holder: it is named, with what to do,
/// and nothing moves. Break: take it for a holder.
#[test]
fn a_journal_that_stays_is_named() {
    let dir = tempfile::tempdir().unwrap();
    t::damaged_at_nineteen(dir.path(), Damage::LeafTwice);
    std::fs::write(dir.path().join(format!("{FILE}-journal")), b"").unwrap();
    let before = bytes_of(&dir.path().join(FILE));
    let telemetry = placed(dir.path(), TestLock::at(dir.path()));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Failed
    );
    let problem = off_problem(&telemetry);
    assert!(
        problem.contains("a telemetry.sqlite-journal stands beside it"),
        "{problem}"
    );
    assert!(
        problem.contains("Delete the telemetry.sqlite-journal with the server stopped"),
        "{problem}"
    );
    assert!(kept(dir.path()).is_empty());
    assert_eq!(bytes_of(&dir.path().join(FILE)), before);
}

/// A name that another file takes just before the rename is never replaced: the move takes the
/// next name of that second. Break: rename with no flag, and the planted file is lost.
#[test]
fn a_name_taken_before_the_rename_is_not_replaced() {
    let dir = tempfile::tempdir().unwrap();
    t::damaged_at_nineteen(dir.path(), Damage::LeafTwice);
    let path = dir.path().join(FILE);
    let before = bytes_of(&path);
    damage::hooks::take_name(&path, 1);
    let telemetry = placed(dir.path(), TestLock::at(dir.path()));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    let names = kept(dir.path());
    let all: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("telemetry.sqlite.damaged-"))
        .collect();
    assert_eq!(names.len(), 1, "the planted file and the kept one: {all:?}");
    let planted = names[0].clone();
    assert_eq!(std::fs::read(dir.path().join(&planted)).unwrap(), b"");
    let moved = all
        .iter()
        .find(|name| name.ends_with("Z.2"))
        .unwrap_or_else(|| panic!("{all:?}"));
    assert_eq!(bytes_of(&dir.path().join(moved)), before);
}

/// The names of the state root that start as a kept file does, in order.
fn damaged_names(state_root: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(state_root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("telemetry.sqlite.damaged-"))
        .collect();
    names.sort();
    names
}

/// A set of side files with no store keeps one name: where the name of the second file is taken
/// after the first one moved, the first one moves on to the next name with it. Break: move each
/// file under the first name that is free for it alone.
#[test]
fn side_files_with_no_store_keep_one_name() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    std::fs::write(
        dir.path().join(format!("{FILE}-wal")),
        b"a log of another file",
    )
    .unwrap();
    std::fs::write(dir.path().join(format!("{FILE}-shm")), b"its index").unwrap();
    damage::hooks::take_name(&path, 2);
    let telemetry = placed(dir.path(), TestLock::at(dir.path()));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready,
        "{:?}",
        telemetry.store.off()
    );
    let names = damaged_names(dir.path());
    let wal = names
        .iter()
        .find(|name| name.ends_with("-wal"))
        .unwrap_or_else(|| panic!("{names:?}"));
    let shm = names
        .iter()
        .filter(|name| name.ends_with("-shm"))
        .find(|name| std::fs::read(dir.path().join(name)).unwrap() == b"its index")
        .unwrap_or_else(|| panic!("{names:?}"));
    assert_eq!(
        wal.strip_suffix("-wal"),
        shm.strip_suffix("-shm"),
        "{names:?}"
    );
    assert!(wal.contains("Z.2-"), "{names:?}");
    assert_eq!(
        std::fs::read(dir.path().join(wal)).unwrap(),
        b"a log of another file"
    );
}

/// On a file system that refuses the flag of a rename that replaces nothing, as NFS does, the move
/// links the file to its kept name and removes the old one, and still never replaces a file: a name
/// taken first goes to the next one. Break: answer the refusal of the flag with a refusal of the
/// move.
#[test]
fn a_file_system_without_the_flag_moves_by_a_link() {
    let dir = tempfile::tempdir().unwrap();
    t::damaged_at_nineteen(dir.path(), Damage::LeafTwice);
    let path = dir.path().join(FILE);
    let before = bytes_of(&path);
    damage::hooks::refuse_rename_flag(&path);
    damage::hooks::take_name(&path, 1);
    let telemetry = placed(dir.path(), TestLock::at(dir.path()));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready,
        "{:?}",
        telemetry.store.off()
    );
    let names = damaged_names(dir.path());
    let planted = names
        .iter()
        .find(|name| name.ends_with('Z'))
        .unwrap_or_else(|| panic!("{names:?}"));
    assert_eq!(std::fs::read(dir.path().join(planted)).unwrap(), b"");
    let moved = names
        .iter()
        .find(|name| name.ends_with("Z.2"))
        .unwrap_or_else(|| panic!("{names:?}"));
    assert_eq!(bytes_of(&dir.path().join(moved)), before);
    assert_eq!(gate::version(dir.path()).unwrap(), NEWEST);
}

/// A closure is a hold too. Break: drop the impl for a closure, and this does not compile.
#[test]
fn a_closure_is_a_hold() {
    let dir = tempfile::tempdir().unwrap();
    t::damaged_at_nineteen(dir.path(), Damage::LeafTwice);
    let mut telemetry = TelemetryStore::start_unplaced(KEEP_ALL);
    let hold = || -> Result<Option<Hold>, StoreError> { Ok(Some(Box::new(()))) };
    telemetry
        .writer
        .place_keeping(Asked::disk(dir.path(), KEEP_ALL), Arc::new(hold));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    assert_eq!(kept(dir.path()).len(), 1);
}

/// A directory of the store that does not open is named as such by the sweep, and not as a side
/// file with no store. Break: give the words of a side file to every refusal of the sweep.
#[test]
fn a_sweep_whose_directory_does_not_open_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let refused = damage::sweep(&dir.path().join("gone").join(FILE)).err();
    let Some(Off::StoreFile { problem, .. }) = refused else {
        panic!("{refused:?}");
    };
    assert!(problem.contains("does not open"), "{problem}");
    assert!(!problem.contains("a side file with no store"), "{problem}");
    assert_eq!(damage::sweep(&dir.path().join(FILE)), Ok(()));
}

/// The verdicts of the rows of a check: a read error in any row is not known, and only rows of
/// damage make "damaged". Break: read `error code=266` as damage.
#[test]
fn the_rows_of_a_check_give_their_verdict() {
    let rows = |rows: &[&str]| rows.iter().map(|row| (*row).to_owned()).collect::<Vec<_>>();
    assert_eq!(damage::of_rows(&rows(&["ok"])), Verdict::Whole);
    for row in [
        "*** in database main ***\nunable to get the page. error code=266",
        "failed to get page 7",
        "Failed to read ptrmap key=5",
        "*** in database main ***\nOn tree page 3 cell 2: btreeInitPage() returns error code 10",
    ] {
        assert!(
            matches!(damage::of_rows(&rows(&[row])), Verdict::NotKnown(_)),
            "{row}"
        );
    }
    for row in [
        "*** in database main ***\nOn tree page 3 cell 2: btreeInitPage() returns error code 11",
        "*** in database main ***\nTree 3 page 3 right child: 2nd reference to page 6",
        "Tree 3 page 3 cell 1: Rowid 149 out of order",
        "wrong # of entries in index queries_by_name",
    ] {
        let Verdict::Damaged(text) = damage::of_rows(&rows(&[row])) else {
            panic!("{row}");
        };
        assert!(!text.contains("*** in database"), "{text}");
    }
    assert!(matches!(
        damage::of_rows(&rows(&[
            "*** in database main ***\nTree 3 page 3 right child: 2nd reference to page 6\nunable to get the page. error code=266"
        ])),
        Verdict::NotKnown(_)
    ));
    assert!(matches!(damage::of_rows(&[]), Verdict::NotKnown(_)));
}

/// The verdicts of a check that answered an error: only `SQLITE_CORRUPT` is damage. Break: read
/// NOTADB as damage.
#[test]
fn the_errors_of_a_check_give_their_verdict() {
    let error = |code: i32| {
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(code),
            Some(format!("code {code}")),
        )
    };
    for code in [
        rusqlite::ffi::SQLITE_IOERR,
        rusqlite::ffi::SQLITE_IOERR_READ,
        rusqlite::ffi::SQLITE_BUSY,
        rusqlite::ffi::SQLITE_LOCKED,
        rusqlite::ffi::SQLITE_NOMEM,
        rusqlite::ffi::SQLITE_INTERRUPT,
        rusqlite::ffi::SQLITE_FULL,
        rusqlite::ffi::SQLITE_CANTOPEN,
        rusqlite::ffi::SQLITE_NOTADB,
    ] {
        assert!(
            matches!(damage::of_error(&error(code)), Verdict::NotKnown(_)),
            "{code}"
        );
    }
    assert!(matches!(
        damage::of_error(&error(rusqlite::ffi::SQLITE_CORRUPT)),
        Verdict::Damaged(_)
    ));
}

/// The text of the check matches `found_damaged`, and the texts that SQLite gives a file that it
/// cannot open do not. Break: match every `NotADatabase`.
#[test]
fn only_the_damage_of_the_check_is_found_damaged() {
    let path = Path::new("/state/telemetry.sqlite");
    for code in [rusqlite::ffi::SQLITE_NOTADB, rusqlite::ffi::SQLITE_CORRUPT] {
        let error = rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(code), None);
        let opened = StoreError::unopenable(path, &error);
        assert!(
            matches!(opened, StoreError::NotADatabase { .. }),
            "{opened:?}"
        );
        assert!(!crate::found_damaged(&opened), "{opened:?}");
    }
    let found = StoreError::NotADatabase {
        path: path.to_path_buf(),
        problem: format!(
            "{}Tree 3 page 3: 2nd reference to page 6",
            crate::DAMAGED_BEFORE_COPY
        ),
    };
    assert!(crate::found_damaged(&found));
}

/// A read before the check that fails is "not known" at once, and a stop ends it at the next piece.
/// Break: go on to the check after a failed read.
#[test]
fn a_failed_or_stopped_read_first_ends_the_check() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _) = t::whole_at_nineteen(dir.path());
    let failed = damage::read_first(&path, &|| false, &mut |_, _| {
        Err(std::io::Error::other("an input error, as a test makes it"))
    });
    assert!(
        matches!(&failed, Err(ReadFirst::Failed(problem)) if problem.contains("as a test makes it")),
        "{failed:?}"
    );
    let stopped = damage::read_first(&path, &|| true, &mut |file, buffer| {
        std::io::Read::read(file, buffer)
    });
    assert_eq!(stopped, Err(ReadFirst::Stopped));
    let read = damage::read_first(&path, &|| false, &mut |file, buffer| {
        std::io::Read::read(file, buffer)
    });
    assert_eq!(read, Ok(()));
}

/// A read before the check that fails refuses the step at once as not known: no damage is kept,
/// and the check, which would find the damage of this file, does not run. Break: go on to the
/// check after a failed read.
#[test]
fn a_failed_read_first_refuses_the_step_and_keeps_no_damage() {
    let dir = tempfile::tempdir().unwrap();
    t::damaged_at_nineteen(dir.path(), Damage::LeafTwice);
    let path = dir.path().join(FILE);
    let connection = rusqlite::Connection::open(&path).unwrap();
    damage::hooks::fail_read(&path);
    let check = damage::Check::new(true);
    let refused = check.before_step(&connection, &path, 20, &|| false);
    assert!(
        matches!(
            &refused,
            Err(StoreError::MigrationFailed { schema: false, problem, .. })
                if problem.contains("the check of the file before the copy did not finish")
                    && problem.contains("as a test makes it")
        ),
        "{refused:?}"
    );
    assert_eq!(check.take_damaged(), None);
    assert_eq!(damage::hooks::checks_run(&path), 0);
}

/// The time of a kept name is in UTC, in the form of the update script.
#[test]
fn the_stamp_of_a_kept_name_is_utc() {
    assert_eq!(damage::stamp(0), "19700101T000000Z");
    assert_eq!(damage::stamp(1_795_515_330), "20261124T101530Z");
}

/// Each step that copies a table whole is in `WHOLE_COPIES`, and each listed step copies one: an
/// `INSERT INTO <t>_new ... SELECT ... FROM <t>`, or a `CREATE TABLE ... AS SELECT`. Break: append a
/// step that copies a table, and leave it out of the list.
#[test]
fn each_copy_of_a_table_is_listed() {
    let copies = |statements: &str| -> bool {
        let text: String = statements
            .lines()
            .map(|line| line.split_once("--").map_or(line, |(code, _)| code))
            .collect::<Vec<_>>()
            .join(" ");
        text.split(';').any(|statement| {
            let words: Vec<&str> = statement.split_whitespace().collect();
            let flat = words.join(" ");
            let created = (flat.starts_with("CREATE TABLE ")
                || flat.starts_with("CREATE TEMP TABLE "))
                && flat.contains(" AS SELECT ");
            let inserted = flat.strip_prefix("INSERT INTO ").is_some_and(|rest| {
                let table = rest.split([' ', '(']).next().unwrap_or("");
                table.strip_suffix("_new").is_some_and(|base| {
                    flat.contains(" SELECT ") && flat.contains(&format!(" FROM {base} "))
                        || flat.ends_with(&format!(" FROM {base}"))
                })
            });
            created || inserted
        })
    };
    let found: Vec<u32> = damage::steps()
        .filter(|(_, statements)| copies(statements))
        .map(|(version, _)| version)
        .collect();
    assert_eq!(found, room::WHOLE_COPIES.to_vec());
}

/// Bytes of the tree of `queries` changed at seeded places: each start ends, and no start panics. A
/// kept file is one that its own check does not pass. A start that is ready is at version 20, and a
/// start that is off kept the file at its name. Break: move a file aside on any failed open.
#[test]
fn a_start_over_changed_bytes_of_the_table_keeps_its_rules() {
    let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for round in 0..64 {
        let dir = tempfile::tempdir().unwrap();
        let (path, _) = t::whole_at_nineteen(dir.path());
        let pages: Vec<u64> = {
            let connection = rusqlite::Connection::open(&path).unwrap();
            let mut statement = connection
                .prepare("SELECT pageno FROM dbstat WHERE name = 'queries'")
                .unwrap();
            statement
                .query_map([], |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let mut bytes = std::fs::read(&path).unwrap();
        for _ in 0..4 {
            let page = pages[usize::try_from(next() % pages.len() as u64).unwrap()];
            let at = usize::try_from((page - 1) * 4096 + next() % 4096).unwrap();
            bytes[at] ^= u8::try_from(next() % 255 + 1).unwrap();
        }
        std::fs::write(&path, &bytes).unwrap();
        let before = bytes_of(&path);
        let telemetry = placed(dir.path(), TestLock::at(dir.path()));
        let ended = telemetry.store.stage.wait_while_opening(OUTER);
        for name in kept(dir.path()) {
            assert_ne!(
                verdict_of(&dir.path().join(&name)),
                Verdict::Whole,
                "round {round}"
            );
        }
        match ended {
            Lifecycle::Ready => {
                assert_eq!(gate::version(dir.path()).unwrap(), NEWEST, "round {round}")
            }
            Lifecycle::Failed => {
                assert!(kept(dir.path()).is_empty(), "round {round}");
                assert_eq!(bytes_of(&path), before, "round {round}");
            }
            Lifecycle::Opening => panic!("round {round}: the start did not end"),
        }
    }
}

/// The test binary runs itself as this child, which starts the log with a test lock under the state
/// root of the gate across processes, as the server does. Ignored, so it runs only when a parent asks
/// for it.
#[test]
#[cfg(debug_assertions)]
#[ignore = "the child of the crash tests of the move aside"]
fn child_opens_the_log_with_a_lock() {
    if let Some(root) = std::env::var_os(gate::ROOT) {
        let root = PathBuf::from(root);
        let telemetry = placed(&root, TestLock::at(&root));
        telemetry.store.stage.wait_while_opening(gate::LONGEST);
    }
}

/// Kill a child that opens the log under `state_root` while it waits at the gate `label`.
#[cfg(debug_assertions)]
fn killed_at(state_root: &Path, label: &str) {
    let place = tempfile::tempdir().unwrap();
    let file = place.path().join("gate");
    std::fs::write(&file, "").unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "damage_tests::child_opens_the_log_with_a_lock",
            "--ignored",
            "--test-threads=1",
        ])
        .env(gate::VARIABLE, format!("{label}:{}", file.display()))
        .env(gate::ROOT, state_root)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let marker = gate::reached_marker(&file);
    let began = Instant::now();
    while !marker.exists() && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(10));
    }
    let reached = marker.exists();
    let running = child.try_wait().unwrap().is_none();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(reached, "{label}: the child never reached the gate");
    assert!(running, "{label}: the child ended at the gate");
}

/// A process killed at each statement of the copy of a whole file leaves a file that the next start
/// migrates, and nothing is moved aside. Break: take a failed copy for damage.
#[test]
#[cfg(debug_assertions)]
fn a_crash_in_the_copy_of_a_whole_file_moves_nothing() {
    for label in [
        "copy-copied",
        "copy-dropped",
        "copy-renamed",
        "copy-indexed",
        "copy-sequenced",
        "in-step",
    ] {
        let dir = tempfile::tempdir().unwrap();
        t::whole_at_nineteen(dir.path());
        killed_at(dir.path(), label);
        assert_eq!(gate::version(dir.path()).unwrap(), 19, "{label}");
        let telemetry = placed(dir.path(), TestLock::at(dir.path()));
        assert_eq!(
            telemetry.store.stage.wait_while_opening(OUTER),
            Lifecycle::Ready,
            "{label}"
        );
        assert_eq!(
            rows_once(&telemetry.store, DAMAGED_ROWS.unsigned_abs()),
            DAMAGED_ROWS.unsigned_abs(),
            "{label}"
        );
        assert!(kept(dir.path()).is_empty(), "{label}");
    }
}

/// A process killed before the rename leaves the damaged file at its name, and the next start
/// moves it aside once. One killed after the rename leaves the kept file whole and no store, and
/// the next start opens a new log. Break: rename before the gate of the move.
#[test]
#[cfg(debug_assertions)]
fn a_crash_around_the_move_leaves_one_kept_file() {
    let dir = tempfile::tempdir().unwrap();
    t::damaged_at_nineteen(dir.path(), Damage::LeafTwice);
    let before = bytes_of(&dir.path().join(FILE));
    killed_at(dir.path(), "set-aside");
    assert!(kept(dir.path()).is_empty());
    assert_eq!(bytes_of(&dir.path().join(FILE)), before);
    let telemetry = placed(dir.path(), TestLock::at(dir.path()));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    assert_eq!(kept(dir.path()).len(), 1);
    drop(telemetry);

    let dir = tempfile::tempdir().unwrap();
    t::damaged_at_nineteen(dir.path(), Damage::LeafTwice);
    let before = bytes_of(&dir.path().join(FILE));
    killed_at(dir.path(), "after-set-aside");
    let names = kept(dir.path());
    assert_eq!(names.len(), 1);
    assert_eq!(bytes_of(&dir.path().join(&names[0])), before);
    assert!(!dir.path().join(FILE).exists());
    let telemetry = placed(dir.path(), TestLock::at(dir.path()));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    assert_eq!(kept(dir.path()), names);
    assert_eq!(rows_once(&telemetry.store, 0), 0);
}
