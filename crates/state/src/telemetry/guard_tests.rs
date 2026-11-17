//! The memory of a store in memory past its files (task 16c of
//! `11-console-parity/04-logs-and-stats.md`, review SR-P-007): the settings of its connections, the
//! guard of a statement, and the cap on its readers. The mount is a temporary directory with a fake
//! of its kind and figures. Each wait has an outer limit that only a hung test meets.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;

use super::guard::{Guard, READ_WAIT, READERS, limit_for_tests, resident_for_tests};
use super::mount::{Figures, fake};
use super::*;

const OUTER: Duration = Duration::from_secs(60);
const MIB: u64 = 1024 * 1024;
const TMPFS: u64 = 0x0102_1994;
const ID: StoreId = StoreId::from_bytes([5; 16]);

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

fn started(roots: &Roots, storage: Storage) -> (Telemetry, fake::Given) {
    let fake = fake::give(
        &roots.runtime,
        Some(TMPFS),
        Some(Figures {
            blocks: 1 << 20,
            free: 512 * MIB,
        }),
        mount::AfterMake::Nothing,
    );
    let mut telemetry = TelemetryStore::start_unplaced(retention());
    telemetry.store.reload(retention(), true, true);
    telemetry.writer.place(Asked {
        storage,
        room: Room::new(64).unwrap(),
        id: IdFrom::Given(ID),
        retention: retention(),
        state_root: roots.state.clone(),
        runtime_root: roots.runtime.clone(),
    });
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    (telemetry, fake)
}

fn temp_store(reader: &Reader) -> i64 {
    reader
        .connection
        .query_row("PRAGMA temp_store", [], |row| row.get(0))
        .unwrap()
}

/// In memory the writer's connection has `temp_store = MEMORY`, and `journal_size_limit` and
/// `wal_autocheckpoint` at an eighth of the room, and each reader has `temp_store = MEMORY`. The
/// disk keeps the defaults. Break each setting.
#[test]
fn a_store_in_memory_keeps_its_temporary_files_and_its_log_in_its_room() {
    let roots = roots();
    let (telemetry, _fake) = started(&roots, Storage::Memory);
    let path = roots.runtime.join(ID.directory_name()).join(FILE);
    let eighth = i64::try_from(64 * MIB / 8).unwrap();
    assert_eq!(memory_settings::of(&path), Some((2, eighth, eighth / 4096)));
    assert_eq!(temp_store(&telemetry.store.reader().unwrap()), 2);
    drop(telemetry);

    let roots = self::roots();
    let (telemetry, _fake) = started(&roots, Storage::Disk);
    assert_eq!(memory_settings::of(&roots.state.join(FILE)), None);
    assert_eq!(temp_store(&telemetry.store.reader().unwrap()), 0);
}

/// At most four readers at once in memory. A fifth waits, then is refused, and a reader that ends
/// gives its place to one that waits. The disk has no cap. Break: take no place.
#[test]
fn a_store_in_memory_takes_four_readers_at_once() {
    let roots = roots();
    let (telemetry, _fake) = started(&roots, Storage::Memory);
    let mut held: Vec<Reader> = (0..READERS)
        .map(|_| telemetry.store.reader().unwrap())
        .collect();
    let began = Instant::now();
    match telemetry.store.reader() {
        Err(StoreError::Failed { problem, .. }) => assert!(problem.contains("run already")),
        other => panic!("{:?}", other.map(|_| ())),
    }
    assert!(began.elapsed() >= READ_WAIT);

    // A reader that waits gets the place that one gives back at once, not at the end of its wait:
    // with no wake-up it would wait the whole of `READ_WAIT` (review SR-A-011).
    let store = telemetry.store.clone();
    let waiting = std::thread::spawn(move || {
        let reader = store.reader().map(|_| ());
        (reader, Instant::now())
    });
    std::thread::sleep(Duration::from_millis(200));
    let freed = Instant::now();
    held.pop();
    let (reader, took) = waiting.join().unwrap();
    assert!(reader.is_ok());
    assert!(
        took.saturating_duration_since(freed) < READ_WAIT / 2,
        "the reader waited {:?} after a place was freed",
        took.saturating_duration_since(freed)
    );
    drop(held);

    let roots = self::roots();
    let (telemetry, _fake) = started(&roots, Storage::Disk);
    let many: Vec<Reader> = (0..READERS * 2)
        .map(|_| telemetry.store.reader().unwrap())
        .collect();
    assert_eq!(many.len(), READERS * 2);
}

/// The name of the variable that tells the child process of the next test to run the sort.
const CHILD: &str = "TADORU_TEST_GUARD_CHILD";

/// A sort past its guard is stopped, and the store goes on: the writer writes and `record` takes
/// rows. The guard measures the whole process, so the test runs itself again in a child process,
/// alone. Break: no guard on a reader, and the sort of about 140 MB ends.
#[test]
fn a_sort_past_its_guard_is_stopped_and_the_store_goes_on() {
    if std::env::var_os(CHILD).is_none() {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "telemetry::guard_tests::a_sort_past_its_guard_is_stopped_and_the_store_goes_on",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let began = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if began.elapsed() > OUTER {
                let _ = child.kill();
                panic!("the child ran past {OUTER:?}");
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let mut out = String::new();
        let mut err = String::new();
        std::io::Read::read_to_string(&mut child.stdout.take().unwrap(), &mut out).unwrap();
        std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut err).unwrap();
        assert!(status.success() && out.contains("1 passed"), "{out}\n{err}");
        return;
    }
    limit_for_tests::set(16 * MIB);
    let roots = roots();
    let (telemetry, _fake) = started(&roots, Storage::Memory);
    let reader = telemetry.store.reader().unwrap();
    // The peak, not the size after the sort: SQLite frees its sorter when the statement ends.
    // Writing 5 to clear_refs sets the peak to the size now (review SR-A-010).
    std::fs::write("/proc/self/clear_refs", b"5").unwrap();
    let before = resident();
    let sorted = reader.connection.query_row(
        "SELECT count(*) FROM (
             WITH RECURSIVE s(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM s LIMIT 2000000)
             SELECT hex(randomblob(32)) || x AS v FROM s ORDER BY v)",
        [],
        |row| row.get::<_, i64>(0),
    );
    let grown = peak().saturating_sub(before);
    let error = sorted.expect_err("the sort ended past its guard");
    assert!(error.to_string().contains("interrupt"), "{error}");
    assert!(grown < 16 * MIB + 32 * MIB, "the peak grew {grown}");
    drop(reader);
    telemetry
        .log
        .record(QueryRow::new(1_000, 1, 0, Source::Forwarded));
    let reader = telemetry.store.reader().unwrap();
    let began = Instant::now();
    while reader.count().unwrap() < 1 && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(reader.count().unwrap(), 1);
}

fn resident() -> u64 {
    status_kib("VmRSS:") * 1024
}

fn peak() -> u64 {
    status_kib("VmHWM:") * 1024
}

fn status_kib(field: &str) -> u64 {
    let text = std::fs::read_to_string("/proc/self/status").unwrap();
    text.lines()
        .find_map(|line| line.strip_prefix(field))
        .and_then(|line| line.trim().strip_suffix("kB"))
        .and_then(|kib| kib.trim().parse().ok())
        .unwrap()
}

/// A baseline that does not read is taken at the first check, and a size that does not read stops
/// the statement (review SR-A-008). Break: take 0 as the baseline, and the first check stops a
/// statement that grew nothing.
#[test]
fn a_guard_whose_measure_fails_measures_again_or_stops_the_statement() {
    let guard = Guard::of(Room::new(16).unwrap());
    resident_for_tests::give([None]);
    let watch = guard.watch();
    let base = 400 * MIB;
    resident_for_tests::give([Some(base), Some(base + MIB), Some(base + 4 * MIB + 1), None]);
    assert!(!watch.passed(), "the first check takes the baseline");
    assert!(!watch.passed(), "1 MiB is within a quarter of 16 MiB");
    assert!(watch.passed(), "past a quarter of the room");
    assert!(
        watch.passed(),
        "a size that does not read stops the statement"
    );
}
