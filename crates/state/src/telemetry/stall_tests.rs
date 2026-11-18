//! The writer of the query log under a log that a reader holds, at its size limit (task 23 of
//! `11-console-parity/04-logs-and-stats.md`, ADR-364).
//!
//! The prune by size counted the write-ahead log on the disk. A reader holds the log, and each
//! delete chunk wrote more log than it freed, so the prune ran all its chunks pass after pass, and
//! the queue filled while it ran.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use super::folding_tests::prune_now;
use super::prune::Pruning;
use super::*;

const MIB: u64 = 1024 * 1024;

/// A hook of the tests after each delete chunk of the prune by size, on the writer thread, by the
/// file of the store.
pub(super) mod in_a_chunk {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, PoisonError};

    type Hook = Arc<dyn Fn() + Send + Sync>;

    static HOOKS: Mutex<Vec<(PathBuf, Hook)>> = Mutex::new(Vec::new());

    /// Run `hook` after each delete chunk of the prune by size of the store at `path`.
    pub(crate) fn set(path: &Path, hook: impl Fn() + Send + Sync + 'static) {
        HOOKS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((path.to_path_buf(), Arc::new(hook)));
    }

    pub(crate) fn clear(path: &Path) {
        HOOKS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(of, _)| of != path);
    }

    pub(in crate::telemetry) fn run(path: &Path) {
        let hooks: Vec<Hook> = HOOKS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(of, _)| of == path)
            .map(|(_, hook)| Arc::clone(hook))
            .collect();
        for hook in hooks {
            hook();
        }
    }
}

/// A row of a client and a name of fixed length, both from `n`, scattered by a fixed permutation, so
/// the indexes of the client and of the name touch most of their pages in each delete chunk.
fn scattered(at: i64, n: u32) -> QueryRow {
    // 7919 is prime to 65,536, so this visits every value once.
    let key = n.wrapping_mul(7919) % 65_536;
    QueryRow {
        client: Some(format!("10.0.{}.{}", key / 256, key % 256).parse().unwrap()),
        name: Some(format!("n{key:05}.example.")),
        answers: 1,
        elapsed_us: 1234,
        ..QueryRow::new(at, 1, 0, Source::Forwarded)
    }
}

/// Wait until the reader counts `count` rows, for 30 s at most.
fn wait_for_count(telemetry: &Telemetry, count: u64) {
    let reader = telemetry.store.reader().unwrap();
    let stop = Instant::now() + Duration::from_secs(30);
    loop {
        let now = reader.count().unwrap();
        if now == count {
            return;
        }
        assert!(Instant::now() < stop, "{now} rows, not {count}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Record `rows` rows from `first`, in parts the queue holds, each written before the next.
fn fill(telemetry: &Telemetry, first: u32, rows: u32, at: i64) {
    let had = telemetry.store.reader().unwrap().count().unwrap();
    for start in (first..first + rows).step_by(2000) {
        for n in start..(start + 2000).min(first + rows) {
            telemetry.log.record(scattered(at + i64::from(n), n));
        }
        let written = u64::from((start + 2000).min(first + rows) - first);
        wait_for_count(telemetry, had + written);
    }
}

/// A read of its own connection that holds the write-ahead log of the store under `state_root`.
fn held_read(state_root: &Path) -> Connection {
    let connection = Connection::open(state_root.join(FILE)).unwrap();
    connection
        .execute_batch("BEGIN; SELECT count(*) FROM queries;")
        .unwrap();
    connection
}

fn data_of(path: &Path) -> u64 {
    data_bytes(&Connection::open(path).unwrap())
}

/// The reproduction of task 23: a store of 30,000 rows one page over its size, a reader that holds
/// the write-ahead log, and 300 rows that arrive after each delete chunk of the prune by size, while
/// the writer takes none off the queue.
///
/// Today the prune counted the log. Each chunk grew it by more than it freed, so the first pass ran
/// 20 chunks, 6000 rows arrived into a queue of 4096, and rows dropped as `queue_full`. With the
/// measure of the pages in use, one chunk of 1000 rows brings the store under its size, and no row
/// drops. Three rounds of 200 rows each then go on with the reader still there. The losses are read
/// from the count that only goes up, so a loss that the writer already wrote down still counts.
/// Break: count `live_bytes` on the disk again, and the first pass runs 20 chunks with a loss.
#[test]
fn a_reader_that_holds_the_log_at_its_size_drops_no_row() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let roomy = Retention {
        max_bytes: u64::MAX,
        ..Retention::default()
    };
    let telemetry = TelemetryStore::open(dir.path(), roomy).unwrap();
    telemetry.store.reload(roomy, true, true);
    let at = now_millis() - 3_600_000;
    fill(&telemetry, 0, 30_000, at);
    // Folded first, so no publication of the fold grows the data in the passes below.
    telemetry.store.fold_now(&telemetry.log).unwrap();
    let data = data_of(&path);

    let reader = held_read(dir.path());
    let chunks = Arc::new(AtomicUsize::new(0));
    let arriving = Arc::new(std::sync::atomic::AtomicBool::new(true));
    {
        let (chunks, arriving, log) = (
            Arc::clone(&chunks),
            Arc::clone(&arriving),
            telemetry.log.clone(),
        );
        in_a_chunk::set(&path, move || {
            chunks.fetch_add(1, Ordering::Relaxed);
            if arriving.load(Ordering::Relaxed) {
                for n in 0..300 {
                    log.record(scattered(now_millis(), 40_000 + n));
                }
            }
        });
    }
    telemetry.store.reload(
        Retention {
            max_bytes: data - 4096,
            ..Retention::default()
        },
        true,
        true,
    );
    prune_now::ask(&path, 0)
        .recv_timeout(Duration::from_secs(30))
        .expect("the prune ran");
    arriving.store(false, Ordering::Relaxed);
    let first = chunks.load(Ordering::Relaxed);
    let lost = telemetry.log.dropped_ever();
    assert_eq!(
        (first, lost),
        (1, 0),
        "the first pass ran {first} chunks, and {lost} rows were lost"
    );
    wait_for_count(&telemetry, 30_000 - 1000 + 300);

    // The steady feed, with the reader still there.
    for round in 0..3_u32 {
        let before = telemetry.store.reader().unwrap().count().unwrap();
        for n in 0..200 {
            telemetry
                .log
                .record(scattered(now_millis(), 50_000 + round * 200 + n));
        }
        wait_for_count(&telemetry, before + 200);
        prune_now::ask(&path, 0)
            .recv_timeout(Duration::from_secs(30))
            .expect("the prune ran");
    }
    in_a_chunk::clear(&path);
    assert_eq!(
        telemetry.log.dropped_ever(),
        0,
        "rows were lost in the feed"
    );
    let chunks = chunks.load(Ordering::Relaxed);
    assert!(
        chunks <= 4,
        "{chunks} chunks for 600 rows over the size, past one a round"
    );
    drop(reader);
}

/// A log on a connection of the test's own, with no writer, and limits of 8 MiB, so an eighth is
/// 1 MiB.
fn log_of_8_mib() -> (tempfile::TempDir, Connection, PathBuf, Limits) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = open(&path, Durability::Relaxed, MIGRATIONS).unwrap();
    let limits = Limits::new(Retention::default());
    limits.set(Retention {
        max_bytes: 8 * MIB,
        ..Retention::default()
    });
    (dir, connection, path, limits)
}

/// Rows of 40 days ago, in commits of 50, until the log has grown past `bytes`.
fn grow_with_old_rows(connection: &Connection, path: &Path, bytes: u64) {
    let at = now_millis() - 40 * 86_400_000;
    let stop = Instant::now() + Duration::from_secs(30);
    let mut n = 0;
    while wal_bytes(path) < bytes {
        assert!(Instant::now() < stop, "the log did not grow");
        connection.execute_batch("BEGIN").unwrap();
        for _ in 0..50 {
            write_one(connection, &scattered(at, n));
            n += 1;
        }
        connection.execute_batch("COMMIT").unwrap();
    }
}

fn write_one(connection: &Connection, row: &QueryRow) {
    connection
        .execute(
            "INSERT INTO queries (at, client, name, qtype, rcode, answers, elapsed_us, source, kind)
             VALUES (?1, ?2, ?3, 1, 0, 1, 1, 'forwarded', 'query')",
            params![
                row.at,
                row.client.map(|client| client.to_string()),
                row.name
            ],
        )
        .unwrap();
}

fn rows_in(connection: &Connection) -> i64 {
    connection
        .query_row("SELECT COUNT(*) FROM queries", [], |row| row.get(0))
        .unwrap()
}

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

fn lines_with(log: &std::sync::Mutex<Vec<u8>>, words: &str) -> usize {
    String::from_utf8(log.lock().unwrap().clone())
        .unwrap()
        .lines()
        .filter(|line| line.contains(words))
        .count()
}

const HELD: &str = "another connection holds the query log's write-ahead log";
const UNFOLDED: &str = "could not fold the query log's write-ahead log into its file";
const BACK: &str = "the query log's write-ahead log is back to a size that needs no warning";

/// An outside reader holds the log while rows come and the prune by age deletes them: the data
/// stays within its size, no row goes by size, and the log grows. The warning comes once past an
/// eighth of the size, not again at the next pass, and again once the log doubles. After the reader
/// lets go, the next pass cuts the log and says it is back under (decision 733). Breaks: count the
/// log, and rows go by size; warn at each pass; no warning at the doubling.
#[test]
fn an_outside_reader_grows_the_log_and_the_log_says_so() {
    let (dir, connection, path, limits) = log_of_8_mib();
    // Kept rows of now, which no prune by age removes.
    connection.execute_batch("BEGIN").unwrap();
    for n in 0..2000 {
        write_one(&connection, &scattered(now_millis(), n));
    }
    connection.execute_batch("COMMIT").unwrap();
    let reader = held_read(dir.path());
    let mut pruning = Pruning::new();
    let (guard, log) = captured();

    grow_with_old_rows(&connection, &path, MIB + MIB / 4);
    pruning.run(&connection, &limits, &path);
    assert_eq!(rows_in(&connection), 2000, "the old rows did not go by age");
    assert!(data_bytes(&connection) <= 8 * MIB);
    assert_eq!(lines_with(&log, HELD), 1);

    grow_with_old_rows(&connection, &path, wal_bytes(&path) + MIB / 8);
    pruning.run(&connection, &limits, &path);
    assert_eq!(
        lines_with(&log, HELD),
        1,
        "it warned again before a doubling"
    );

    // Past the size itself, so a prune that counted the log removes the kept rows.
    let target = (2 * wal_bytes(&path) + MIB / 4).max(9 * MIB);
    grow_with_old_rows(&connection, &path, target);
    pruning.run(&connection, &limits, &path);
    assert_eq!(lines_with(&log, HELD), 2, "no warning at the doubling");
    assert_eq!(rows_in(&connection), 2000, "rows went by size for the log");

    reader.execute_batch("COMMIT").unwrap();
    pruning.run(&connection, &limits, &path);
    assert_eq!(wal_bytes(&path), 0, "the log was not cut");
    assert_eq!(lines_with(&log, BACK), 1);
    assert_eq!(lines_with(&log, UNFOLDED), 0);

    // The control: the same pruning removes rows by size once the data is over the size.
    limits.set(Retention {
        max_bytes: data_bytes(&connection) - 4096,
        ..Retention::default()
    });
    pruning.run(&connection, &limits, &path);
    drop(guard);
    assert!(rows_in(&connection) < 2000, "control: no row went by size");
}

/// A log that another connection holds gives the words of a held log. When the reader ends and
/// the checkpoint fails instead, with the log as large, the cause changed, so the words of a failed
/// checkpoint follow at once, below a doubling. Breaks: one set of words for both; no new line
/// when only the cause changes.
#[test]
fn a_failed_checkpoint_has_words_of_its_own() {
    let (dir, connection, path, limits) = log_of_8_mib();
    let mut pruning = Pruning::new();
    let (guard, log) = captured();
    let reader = held_read(dir.path());
    grow_with_old_rows(&connection, &path, MIB + MIB / 4);
    pruning.run(&connection, &limits, &path);
    assert_eq!((lines_with(&log, HELD), lines_with(&log, UNFOLDED)), (1, 0));
    room::failing::fail(dir.path());
    // The first checkpoint arms the failure, and turns off the automatic one.
    room::checkpoint_now(&connection, &path);
    drop(reader);
    pruning.run(&connection, &limits, &path);
    room::failing::clear(dir.path());
    drop(guard);
    assert_eq!((lines_with(&log, HELD), lines_with(&log, UNFOLDED)), (1, 1));
}

/// A log that a fold of the server holds gives no warning: the fold has its allowance and its
/// cancel (ADR-325), and is not another program to close. The same log held by another connection
/// warns. Break: no look at the fold, and the first pass warns of another connection.
#[test]
fn a_log_that_a_fold_holds_gives_no_warning() {
    let (dir, connection, path, limits) = log_of_8_mib();
    let reader = held_read(dir.path());
    let low = wal_bytes(&path);
    grow_with_old_rows(&connection, &path, MIB + MIB / 4);
    let mut pruning = Pruning::new();
    let (guard, log) = captured();
    let fold = prune::HeldLog {
        wal_low: low,
        allowance: 16 * MIB,
    };
    pruning.run_beside(&connection, &limits, &path, Some(fold));
    assert_eq!(lines_with(&log, HELD), 0, "a fold of the server was named");
    pruning.run(&connection, &limits, &path);
    drop(guard);
    assert_eq!(
        lines_with(&log, HELD),
        1,
        "control: another connection is named"
    );
    drop(reader);
}

/// A recount of the lists on its own thread holds the log while it reads, with no fold: its log
/// gives no warning that names another program (review LS-Y-001). The words of an outside reader
/// with the same log are the control of `an_outside_reader_grows_the_log_and_the_log_says_so`.
/// Break: no look at the recount, and the pass warns of another connection.
#[test]
fn a_log_that_a_recount_holds_gives_no_warning() {
    let (_dir, connection, path, limits) = log_of_8_mib();
    super::pages::forget(&connection).unwrap();
    let mut recount = super::recount::Recount::up_to(0);
    let held = recount.hold();
    let mut pruning = Pruning::with_recount(recount);
    pruning.run(&connection, &limits, &path);
    held.read.send(()).unwrap();
    held.taken
        .recv_timeout(Duration::from_secs(30))
        .expect("the recount took no snapshot");
    grow_with_old_rows(&connection, &path, MIB + MIB / 4);
    let (guard, log) = captured();
    pruning.run(&connection, &limits, &path);
    drop(guard);
    assert!(
        wal_bytes(&path) > MIB,
        "control: the recount holds a large log"
    );
    assert_eq!(
        lines_with(&log, HELD),
        0,
        "a recount of the server was named"
    );
    held.scan.send(()).unwrap();
    let stop = Instant::now() + Duration::from_secs(30);
    while !held.ended.load(Ordering::Acquire) {
        assert!(Instant::now() < stop, "the recount did not end");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The gauge of the write-ahead log is set at each prune, to the size of the log, as `/metrics`
/// serves it. Break: no gauge, and the series is missing.
#[test]
#[allow(clippy::cast_precision_loss)]
fn the_prune_sets_the_gauge_of_the_write_ahead_log() {
    let (dir, connection, path, _limits) = log_of_8_mib();
    let reader = held_read(dir.path());
    grow_with_old_rows(&connection, &path, MIB / 4);
    let size = wal_bytes(&path);
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    metrics::with_local_recorder(&recorder, || {
        prune_beside(
            &connection,
            Retention {
                max_bytes: u64::MAX,
                max_age: Duration::from_secs(365 * 86_400),
                ..Retention::default()
            },
            &path,
            None,
        );
    });
    let text = handle.render();
    let value: f64 = text
        .lines()
        .find_map(|line| line.strip_prefix("dns_querylog_wal_bytes ")?.parse().ok())
        .expect("the gauge of the log");
    assert!(
        value >= size as f64,
        "{value} is under the log of {size} bytes"
    );
    drop(reader);
}

/// The prune by size on the disk counts the pages in use: a log that a reader holds, larger than
/// the size, takes no row while the data is within it. The same store over its size by its data
/// gives way. Break: count the log on the disk.
#[test]
fn on_the_disk_the_prune_by_size_counts_the_pages_in_use() {
    let (dir, connection, path, _limits) = log_of_8_mib();
    connection.execute_batch("BEGIN").unwrap();
    for n in 0..3000 {
        write_one(&connection, &scattered(now_millis(), n));
    }
    connection.execute_batch("COMMIT").unwrap();
    room::checkpoint_now(&connection, &path);
    let data = data_bytes(&connection);
    let reader = held_read(dir.path());
    // Commits that change one row: the data stays, and the log grows past the data.
    let stop = Instant::now() + Duration::from_secs(30);
    while wal_bytes(&path) < data {
        assert!(Instant::now() < stop, "the log did not grow");
        connection
            .execute(
                "UPDATE queries SET elapsed_us = elapsed_us + 1
                  WHERE id = (SELECT MAX(id) FROM queries)",
                [],
            )
            .unwrap();
    }
    let at_its_size = Retention {
        max_bytes: data,
        ..Retention::default()
    };
    assert_eq!(
        prune_beside(&connection, at_its_size, &path, None).pruned,
        prune::Pruned::Under
    );
    assert_eq!(rows_in(&connection), 3000, "rows gave way to the log");

    let under_its_data = Retention {
        max_bytes: data - 4096,
        ..Retention::default()
    };
    prune_beside(&connection, under_its_data, &path, None);
    assert_eq!(rows_in(&connection), 2000, "one chunk did not go");
    drop(reader);
}

/// A store in memory on a fake tmpfs of 512 MiB free, of 2000 rows with names of 100 bytes, its
/// writer's connection with the held directory and the room of the writer on this thread, the
/// directory, and limits 32 KiB over its data. Its checkpoints fail from here, so its log grows with
/// no reader: in memory a reader stops every step of the prune (`admit::steps::may_run`).
struct InMemory {
    _roots: super::mount_tests::Roots,
    _fake: super::mount::fake::Given,
    placed: super::mount::Placed,
    connection: Connection,
    retention: Retention,
}

impl InMemory {
    fn at_its_size() -> Self {
        use super::mount_tests::{ID, directory, memory, roots, tmpfs};
        let roots = roots();
        let fake = tmpfs(&roots.runtime, 512 * MIB);
        let placed = super::mount::settle(&memory(&roots, 64, ID)).unwrap();
        let held = placed.file.held().unwrap();
        held.make_file().unwrap();
        let connection = open_committing_with(
            placed.file.path(),
            Durability::Relaxed,
            Freed::ZeroedInPlace,
            MIGRATIONS,
            &Steps {
                prepare: &|_, _| Ok(()),
                commit: &|commit| commit(),
            },
        )
        .unwrap();
        admit::steps::hold(placed.file.held_shared());
        admit::writer::set(held.room());
        connection.execute_batch("BEGIN").unwrap();
        for n in 0..2000 {
            let mut row = scattered(now_millis() - 10_000 + i64::from(n), n);
            row.name = Some(format!("{}.n{n}.example.", "x".repeat(100)));
            write_one(&connection, &row);
        }
        connection.execute_batch("COMMIT").unwrap();
        room::checkpoint_now(&connection, placed.file.path());
        let retention = Retention {
            max_bytes: live_bytes(&connection, placed.file.path()) + 32 * 1024,
            ..Retention::default()
        };
        room::failing::fail(&directory(&roots, ID));
        // The first checkpoint arms the failure, and turns off the automatic one.
        room::checkpoint_now(&connection, placed.file.path());
        Self {
            _roots: roots,
            _fake: fake,
            placed,
            connection,
            retention,
        }
    }

    fn path(&self) -> &Path {
        self.placed.file.path()
    }

    /// Commits that change one row, until the log grew by `bytes`: the data stays as it was.
    fn grow_the_log(&self, bytes: u64) {
        let start = wal_bytes(self.path());
        let stop = Instant::now() + Duration::from_secs(30);
        while wal_bytes(self.path()) - start < bytes {
            assert!(Instant::now() < stop, "the log did not grow");
            self.connection
                .execute(
                    "UPDATE queries SET elapsed_us = elapsed_us + 1
                      WHERE id = (SELECT MAX(id) FROM queries)",
                    [],
                )
                .unwrap();
        }
    }

    fn prune(&self, held: prune::HeldLog) {
        prune_beside(&self.connection, self.retention, self.path(), Some(held));
    }

    fn rows(&self) -> i64 {
        rows_in(&self.connection)
    }
}

impl Drop for InMemory {
    fn drop(&mut self) {
        room::failing::clear(self.path().parent().unwrap());
        admit::steps::hold(None);
    }
}

/// In memory the log counts against the size, and the growth of the log that a fold holds, up to
/// its allowance, does not (ADR-325 point 9, which ADR-364 keeps in memory). A log grown by 512 KiB
/// under an allowance of 1 MiB takes no row. The same growth with no fold gives way. Break: no
/// discount of the held log, and rows give way under the fold.
#[test]
fn in_memory_the_allowance_keeps_every_row_under_it() {
    let store = InMemory::at_its_size();
    let held = prune::HeldLog {
        wal_low: wal_bytes(store.path()),
        allowance: MIB,
    };
    store.grow_the_log(512 * 1024);
    store.prune(held);
    assert_eq!(store.rows(), 2000, "rows gave way to the log of the fold");
    prune_beside(&store.connection, store.retention, store.path(), None);
    assert!(store.rows() < 2000, "control: the log of no fold counts");
}

/// In memory, past the allowance, the rows give way for the excess that the prune found at its start,
/// and never for the log of its own deletes, which a held log keeps growing (review A-FS-002). A
/// prune beside a cancelled pass counts none of the log. Breaks: count the log of the prune's own
/// deletes, and every row goes; the allowance beside a cancelled pass, and its prune removes rows.
#[test]
fn in_memory_the_allowance_counts_the_excess_at_the_start_alone() {
    let store = InMemory::at_its_size();
    let low = wal_bytes(store.path());
    store.grow_the_log(MIB + 128 * 1024);
    store.prune(prune::HeldLog {
        wal_low: low,
        allowance: MIB,
    });
    let kept = store.rows();
    assert!(kept < 2000, "no row gave way past the allowance");
    assert!(
        kept > 1000,
        "the prune removed {} rows for its own log",
        2000 - kept
    );

    store.grow_the_log(256 * 1024);
    store.prune(prune::HeldLog {
        wal_low: low,
        allowance: u64::MAX,
    });
    assert_eq!(store.rows(), kept, "rows gave way beside a cancelled pass");
}
