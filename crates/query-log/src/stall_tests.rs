//! The writer of the query log under a log that a reader holds, at its size limit.
//!
//! The prune by size counted the write-ahead log on the disk. A reader holds the log, and each
//! delete chunk wrote more log than it freed, so the prune ran all its chunks pass after pass, and
//! the queue filled while it ran.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use rusqlite::params;

use super::folding_tests::prune_now;
use super::prune::Pruning;
use super::*;
use crate::QueryFacts;
use crate::prune::rows::{prune_beside, prune_within};
use crate::testing as t;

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

    pub(crate) fn run(path: &Path) {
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
/// The columns of a row that the writes by SQL of these tests set.
struct Scattered {
    at: i64,
    client: std::net::IpAddr,
    name: String,
}

fn scattered(at: i64, n: u32) -> Scattered {
    // 7919 is prime to 65,536, so this visits every value once.
    let key = n.wrapping_mul(7919) % 65_536;
    Scattered {
        at,
        client: format!("10.0.{}.{}", key / 256, key % 256).parse().unwrap(),
        name: format!("n{key:05}.example."),
    }
}

impl Scattered {
    /// The row that the writer writes for it.
    fn row(&self) -> QueryRow {
        t::row(QueryFacts {
            client: Some(self.client),
            name: Some(t::name(&self.name)),
            answers: 1,
            elapsed: Duration::from_micros(1234),
            ..t::facts(self.at, 1, 0, Source::Forwarded)
        })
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
            telemetry.log.record(scattered(at + i64::from(n), n).row());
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

/// The reproduction of the stall: a store of 30,000 rows one page over its size, a reader that
/// holds the write-ahead log, and 300 rows that arrive after each delete chunk of the prune by
/// size, while the writer takes none off the queue.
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
    telemetry.store.reload(roomy, crate::Privacy::STORE_ALL);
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
                    log.record(scattered(now_millis(), 40_000 + n).row());
                }
            }
        });
    }
    telemetry.store.reload(
        Retention {
            max_bytes: data - 4096,
            ..Retention::default()
        },
        crate::Privacy::STORE_ALL,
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
                .record(scattered(now_millis(), 50_000 + round * 200 + n).row());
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

fn write_one(connection: &Connection, row: &Scattered) {
    connection
        .execute(
            "INSERT INTO queries (at, client, name, qtype, rcode, answers, elapsed_us, source, kind)
             VALUES (?1, ?2, ?3, 1, 0, 1, 1, 'forwarded', 'query')",
            params![
                row.at,
                address::Packed::of(row.client),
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
/// lets go, the next pass cuts the log and says it is back under. Breaks: count the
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
/// cancel, and is not another program to close. The same log held by another connection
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
/// gives no warning that names another program. The words of an outside reader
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
        Self::at_its_size_with(true)
    }

    /// [`Self::at_its_size`], with checkpoints that fail where `failing`.
    fn at_its_size_with(failing: bool) -> Self {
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
            row.name = format!("{}.n{n}.example.", "x".repeat(100));
            write_one(&connection, &row);
        }
        connection.execute_batch("COMMIT").unwrap();
        room::checkpoint_now(&connection, placed.file.path());
        let retention = Retention {
            max_bytes: live_bytes(&connection, placed.file.path()) + 32 * 1024,
            ..Retention::default()
        };
        if failing {
            room::failing::fail(&directory(&roots, ID));
            // The first checkpoint arms the failure, and turns off the automatic one.
            room::checkpoint_now(&connection, placed.file.path());
        }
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
/// its allowance, does not. A log grown by 512 KiB under an allowance of 1 MiB takes no row. The
/// same growth with no fold gives way. Break: no discount of the held log, and rows give way under
/// the fold.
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

/// In memory, past the allowance, the rows give way for the excess that the prune found at its
/// start, and never for the log of its own deletes, which a held log keeps growing. A prune beside
/// a cancelled pass counts none of the log. Breaks: count the log of the prune's own deletes, and
/// every row goes; the allowance beside a cancelled pass, and its prune removes rows.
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

use super::upkeep::{Step, clock};

/// `count` rows by SQL from `first`, at `at`, with names of `long` octets, in one commit.
fn rows_by_sql(connection: &Connection, first: u32, count: u32, at: i64, long: usize) {
    connection.execute_batch("BEGIN").unwrap();
    for n in first..first + count {
        let mut row = scattered(at + i64::from(n), n);
        if long > 0 {
            row.name = format!("{}.n{n}.example.", "x".repeat(long));
        }
        write_one(connection, &row);
    }
    connection.execute_batch("COMMIT").unwrap();
}

/// A store of 3000 recent rows, then 3000 more, over a size that the first 3000 fill, and `old`
/// rows of 40 days ago. The limits are that size, with 30 days.
fn over_its_size(old: u32) -> (tempfile::TempDir, Connection, PathBuf, Limits) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = open(&path, Durability::Relaxed, MIGRATIONS).unwrap();
    let now = now_millis() - 60_000;
    rows_by_sql(&connection, 0, 3000, now - 3000, 0);
    let size = data_bytes(&connection);
    rows_by_sql(&connection, 3000, 3000, now - 3000, 0);
    rows_by_sql(&connection, 10_000, old, now_millis() - 40 * 86_400_000, 0);
    room::checkpoint_now(&connection, &path);
    let limits = Limits::new(Retention::default());
    limits.set(Retention {
        max_bytes: size,
        ..Retention::default()
    });
    (dir, connection, path, limits)
}

fn size_of(limits: &Limits) -> u64 {
    limits.get().max_bytes
}

/// With the budget spent from the start of each pass, a pass runs its first step alone: a chunk by
/// age while old rows wait, and then a chunk by size. While the data is over its size, rows of a
/// large name come between the passes, and each pass deletes past its budget until the data is no
/// more than the last pass ended with. Once they stop, the passes bring the store under its size.
/// Breaks: read the budget before the first step, and a pass runs nothing; give each kind its own
/// first step, and a pass runs a chunk by age and one by size; no catch-up, and the data grows.
#[test]
fn a_spent_budget_runs_one_step_a_pass_and_the_data_never_grows() {
    let (dir, connection, path, limits) = over_its_size(3500);
    let controlled = clock::control(dir.path());
    controlled.budget(Duration::ZERO);
    let mut pruning = Pruning::new();

    let mut passes = Vec::new();
    for _ in 0..5 {
        pruning.run(&connection, &limits, &path);
        passes.push(controlled.steps());
    }
    use Step::{AgeChunk, SizeChunk};
    assert_eq!(
        passes,
        [
            vec![AgeChunk],
            vec![AgeChunk],
            vec![AgeChunk],
            vec![AgeChunk],
            vec![SizeChunk]
        ]
    );

    let size = size_of(&limits);
    let mut ended = data_bytes(&connection);
    assert!(ended > size, "control: the store is still over its size");
    let mut past_the_budget = 0;
    for round in 0..4 {
        rows_by_sql(&connection, 20_000 + round * 100, 100, now_millis(), 1500);
        assert!(data_bytes(&connection) > ended, "control: the data grew");
        pruning.run(&connection, &limits, &path);
        let chunks = controlled.steps().len();
        let now = data_bytes(&connection);
        assert!(
            now <= ended || now <= size,
            "round {round}: the data grew from {ended} to {now} in {chunks} chunks"
        );
        past_the_budget += chunks.saturating_sub(1);
        ended = now;
    }
    assert!(past_the_budget > 0, "control: no pass went past its budget");
    for _ in 0..100 {
        if data_bytes(&connection) <= size {
            break;
        }
        pruning.run(&connection, &limits, &path);
    }
    assert!(
        data_bytes(&connection) <= size,
        "the store did not come under"
    );
}

/// The budget ends the prune by size between its chunks: at 40 ms a chunk and 100 ms a pass, each
/// pass runs three (from 0, 40 and 80 ms), and the passes bring the store under in as many chunks
/// as one pass with no cost. Breaks: no budget, and the first pass runs every chunk; read the
/// budget after the chunk, and a pass runs four.
#[test]
fn the_budget_ends_the_prune_by_size_between_chunks() {
    let (free_dir, free, free_path, free_limits) = over_its_size(0);
    let unbound = clock::control(free_dir.path());
    unbound.budget(Duration::from_secs(3600));
    Pruning::new().run(&free, &free_limits, &free_path);
    let all = unbound.steps();
    assert!(all.len() > 3, "{} chunks is short of the case", all.len());
    assert!(data_bytes(&free) <= size_of(&free_limits));

    let (dir, connection, path, limits) = over_its_size(0);
    let controlled = clock::control(dir.path());
    controlled.cost(Step::SizeChunk, Duration::from_millis(40));
    let mut pruning = Pruning::new();
    let mut total = 0;
    for pass in 0..20 {
        if data_bytes(&connection) <= size_of(&limits) {
            break;
        }
        pruning.run(&connection, &limits, &path);
        let steps = controlled.steps();
        if pass == 0 {
            assert_eq!(steps, [Step::SizeChunk; 3]);
        }
        assert!(steps.len() <= 3, "pass {pass} ran {} chunks", steps.len());
        total += steps.len();
    }
    assert_eq!(total, all.len(), "the passes took another count of chunks");
}

/// The prune by age on the disk goes in chunks of 1000 rows, within the budget: 3500 old rows at
/// 40 ms a chunk take three chunks in the first pass. Old rows are left, so the next pass is due at
/// once, not a minute later, and it takes the last 500. Breaks: one delete of 20,000 rows, and the
/// first pass takes all of them in one step; no flag of the rows left, and the next pass waits its
/// minute.
#[test]
fn the_prune_by_age_goes_in_chunks_within_the_budget() {
    let (dir, connection, path, limits) = over_its_size(3500);
    limits.set(Retention {
        max_bytes: u64::MAX,
        ..Retention::default()
    });
    let controlled = clock::control(dir.path());
    controlled.cost(Step::AgeChunk, Duration::from_millis(40));
    let mut pruning = Pruning::new();
    pruning.run(&connection, &limits, &path);
    assert_eq!(controlled.steps(), [Step::AgeChunk; 3]);
    assert_eq!(rows_in(&connection), 6000 + 500);
    assert!(pruning.due(), "old rows are left, and the next pass waits");
    pruning.run(&connection, &limits, &path);
    assert_eq!(controlled.steps(), [Step::AgeChunk]);
    assert_eq!(rows_in(&connection), 6000);
    assert!(!pruning.due(), "no old row is left, and the passes go on");
}

/// The gap records by age get their chunk in every pass, outside the budget: with the budget spent
/// from the start and old rows by age that fill each pass, 2500 old gap records go in three passes,
/// beside a chunk of old rows each time. Break: the gap records under the budget after the rows,
/// and no pass reaches them while old rows are left.
#[test]
fn the_gap_records_by_age_get_their_turn_beside_old_rows() {
    let (dir, connection, path, limits) = over_its_size(3500);
    limits.set(Retention {
        max_bytes: u64::MAX,
        ..Retention::default()
    });
    let old = now_millis() - 40 * 86_400_000;
    connection.execute_batch("BEGIN").unwrap();
    for n in 0..2500 {
        connection
            .execute(
                "INSERT INTO drops (first_at, last_at, lost) VALUES (?1, ?1, 1)",
                [old + n],
            )
            .unwrap();
    }
    connection.execute_batch("COMMIT").unwrap();
    let gaps = || -> i64 {
        connection
            .query_row("SELECT COUNT(*) FROM drops", [], |row| row.get(0))
            .unwrap()
    };
    let controlled = clock::control(dir.path());
    controlled.budget(Duration::ZERO);
    let mut pruning = Pruning::new();
    let mut left = Vec::new();
    for _ in 0..3 {
        assert!(
            pruning.due() || left.is_empty(),
            "a pass with work left waited"
        );
        pruning.run(&connection, &limits, &path);
        assert_eq!(controlled.steps(), [Step::DropsByAge, Step::AgeChunk]);
        left.push(gaps());
    }
    assert_eq!(left, [1500, 500, 0]);
}

/// The catch-up passes the cap of 20,000 rows a pass, and keeps its reference through a pass that
/// fails. 60,000 small rows are over their size; a pass with its budget spent ends over it, and
/// keeps its data. Rows with names of 10,000 bytes come, and the next pass fails under a lock of
/// another writer. More such rows come, and the pass after the lock deletes past its budget and
/// past the cap until the data is back to the reference. Breaks: the cap ends the catch-up, and
/// the data grows; the reference goes at the failed pass, and the data grows.
#[test]
fn the_catch_up_passes_the_cap_and_outlives_a_failed_pass() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = open(&path, Durability::Relaxed, MIGRATIONS).unwrap();
    rows_by_sql(&connection, 0, 60_000, now_millis() - 3_600_000, 0);
    let limits = Limits::new(Retention::default());
    limits.set(Retention {
        max_bytes: data_bytes(&connection) - MIB,
        ..Retention::default()
    });
    let controlled = clock::control(dir.path());
    controlled.budget(Duration::ZERO);
    let mut pruning = Pruning::new();
    pruning.run(&connection, &limits, &path);
    let reference = data_bytes(&connection);
    assert!(
        reference > size_of(&limits),
        "control: the pass ended over its size"
    );

    rows_by_sql(&connection, 100_000, 300, now_millis(), 10_000);
    let other = Connection::open(&path).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    pruning.run(&connection, &limits, &path);
    other.execute_batch("ROLLBACK").unwrap();
    assert!(
        data_bytes(&connection) > reference,
        "control: the failed pass deleted rows"
    );

    rows_by_sql(&connection, 200_000, 300, now_millis(), 10_000);
    let before = rows_in(&connection);
    pruning.run(&connection, &limits, &path);
    let removed = before - rows_in(&connection);
    assert!(
        removed > 20_000,
        "control: {removed} rows is short of the cap"
    );
    let data = data_bytes(&connection);
    assert!(
        data <= reference,
        "the data grew from {reference} to {data} past the catch-up"
    );
}

/// In memory a reader that begins in the middle of a catch-up ends it after the chunk that it
/// follows: the log takes room there, and a delete grows a log that a reader holds. With the budget
/// spent and a reference that keeps the catch-up going, one chunk runs. Break: no look for a
/// reader between the chunks, and the catch-up runs on under the reader.
#[test]
fn in_memory_a_reader_ends_the_catch_up_after_its_chunk() {
    let store = InMemory::at_its_size_with(false);
    let controlled = clock::control(store.path().parent().unwrap());
    controlled.budget(Duration::ZERO);
    let reader: Arc<std::sync::Mutex<Option<Connection>>> = Arc::default();
    let chunks = Arc::new(AtomicUsize::new(0));
    {
        let (reader, chunks, file) = (
            Arc::clone(&reader),
            Arc::clone(&chunks),
            store.path().to_path_buf(),
        );
        in_a_chunk::set(store.path(), move || {
            chunks.fetch_add(1, Ordering::Relaxed);
            let mut slot = reader.lock().unwrap();
            if slot.is_none() {
                let connection = Connection::open(&file).unwrap();
                connection
                    .execute_batch("BEGIN; SELECT count(*) FROM queries;")
                    .unwrap();
                *slot = Some(connection);
            }
        });
    }
    let over = Retention {
        max_bytes: store.retention.max_bytes - 96 * 1024,
        ..store.retention
    };
    let deadline = super::upkeep::Deadline::after(super::upkeep::UPKEEP_BUDGET, store.path());
    prune_within(
        &store.connection,
        over,
        store.path(),
        None,
        &mut prune::Upkeep {
            deadline: &deadline,
            catch_up: Some(0),
            ease_to: None,
            give_backs: &mut prune::GiveBacks::default(),
        },
    );
    in_a_chunk::clear(store.path());
    assert_eq!(
        chunks.load(Ordering::Relaxed),
        1,
        "the catch-up ran on under the reader"
    );
}

/// Another writer holds the lock of the file: the upkeep runs with no busy wait, so its deletes
/// fail at once. A hook inside the pass reads the wait of the connection there: 0. After the pass
/// the wait is what it was, and the next pass after the lock goes deletes the rows. Break: keep
/// the wait for the upkeep, and the hook reads 5000.
#[test]
fn the_upkeep_waits_for_no_lock_of_another_writer() {
    let (dir, connection, path, limits) = over_its_size(3500);
    let connection = std::rc::Rc::new(connection);
    let wait = |connection: &Connection| -> i64 {
        connection
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .unwrap()
    };
    let before = wait(&connection);
    assert!(
        before >= 5000,
        "a busy wait of {before} ms is short of the case"
    );
    let inside = std::rc::Rc::new(std::cell::Cell::new(None));
    {
        let (connection, inside) = (std::rc::Rc::clone(&connection), std::rc::Rc::clone(&inside));
        prune::in_a_pass::set(move || inside.set(Some(wait(&connection))));
    }
    let other = Connection::open(dir.path().join(FILE)).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    let mut pruning = Pruning::new();
    pruning.run(&connection, &limits, &path);
    prune::in_a_pass::clear();
    assert_eq!(inside.get(), Some(0), "the upkeep kept its busy wait");
    assert_eq!(rows_in(&connection), 9500, "a row went under the lock");
    assert_eq!(wait(&connection), before);

    other.execute_batch("ROLLBACK").unwrap();
    pruning.run(&connection, &limits, &path);
    assert!(rows_in(&connection) < 9500, "no row went after the lock");
}

/// The real clock with the real budget, as the writer runs: a store over its size by its data, a
/// reader that holds the log, and passes that bring it under. No count of steps is asserted, only
/// that the passes end and that the reader does not keep the store over.
#[test]
fn on_the_real_clock_the_passes_bring_the_store_under() {
    let (dir, connection, path, limits) = over_its_size(3500);
    let controlled = clock::control(dir.path());
    controlled.real();
    let reader = held_read(dir.path());
    let mut pruning = Pruning::new();
    for _ in 0..200 {
        if data_bytes(&connection) <= size_of(&limits) && rows_in(&connection) <= 6000 {
            break;
        }
        pruning.run(&connection, &limits, &path);
    }
    assert!(data_bytes(&connection) <= size_of(&limits));
    assert!(rows_in(&connection) <= 6000, "the old rows stayed");
    drop(reader);
}

/// A store of about 4000 pages, 1500 of them free, with a file of incremental vacuum, and limits
/// that keep every row.
fn mostly_free() -> (tempfile::TempDir, Connection, PathBuf, Limits) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = open(&path, Durability::Relaxed, MIGRATIONS).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE keep (b BLOB); INSERT INTO keep VALUES (zeroblob(2500 * 4092));
             CREATE TABLE ballast (b BLOB); INSERT INTO ballast VALUES (zeroblob(1500 * 4092));
             DROP TABLE ballast;",
        )
        .unwrap();
    room::checkpoint_now(&connection, &path);
    let free = pragma_number(&connection, "freelist_count");
    let total = pragma_number(&connection, "page_count");
    assert!(
        (1500..1520).contains(&free) && total < 4200,
        "{free} of {total} pages free is not the case"
    );
    let limits = Limits::new(Retention::default());
    limits.set(Retention {
        max_bytes: u64::MAX,
        ..Retention::default()
    });
    (dir, connection, path, limits)
}

fn free_pages(connection: &Connection) -> u64 {
    pragma_number(connection, "freelist_count")
}

const GAVE_BACK: &str = "gave back free space of the query log";

/// A give-back starts where the file is mostly free, and goes on while a page is free: at 15 ms a
/// chunk of 128 pages, the first pass gives back 7 chunks and pauses, under the share of free pages
/// that starts one. The next pass is due at once and goes on to the end, and its line counts every
/// page since the start. A new pruning, as after a restart, starts nothing below the share. Breaks:
/// check the share on a give-back that goes on, and the second pass gives nothing back; no debt of
/// the pause, and the next pass waits its minute.
#[test]
fn a_give_back_goes_on_under_the_share_that_started_it() {
    let (dir, connection, path, limits) = mostly_free();
    let began = free_pages(&connection);
    let pages = pragma_number(&connection, "page_count");
    let controlled = clock::control(dir.path());
    controlled.cost(Step::GiveBackChunk, Duration::from_millis(15));
    let mut pruning = Pruning::new();
    let (guard, log) = captured();
    pruning.run(&connection, &limits, &path);
    assert_eq!(controlled.steps(), [Step::GiveBackChunk; 7]);
    let left = free_pages(&connection);
    // Seven chunks of 128 pages.
    assert_eq!(left, began - 896);
    assert!(!mostly_free_now(&connection), "control: under the share");
    assert!(pruning.due(), "the paused give-back waits for the minute");

    // A restart loses the debt: below the share nothing starts.
    let mut restarted = Pruning::new();
    restarted.run(&connection, &limits, &path);
    assert_eq!(controlled.steps(), []);
    assert_eq!(free_pages(&connection), left);

    pruning.run(&connection, &limits, &path);
    drop(guard);
    assert_eq!(controlled.steps().len(), 5);
    assert_eq!(free_pages(&connection), 0);
    assert!(!pruning.due(), "a give-back that ended is still owed");
    let text = String::from_utf8(log.lock().unwrap().clone()).unwrap();
    let line = text
        .lines()
        .find(|line| line.contains(GAVE_BACK))
        .expect("the line of the give-back");
    let gone = pages - pragma_number(&connection, "page_count");
    assert!(
        line.contains(&format!("bytes={}", gone * 4096)),
        "the line counts this pass alone: {line}"
    );
}

/// The line of a give-back counts the pages that left the file, not the free pages where it began:
/// new rows take 100 of them between two passes, and the line counts the drop of the page count.
/// Break: count from the free pages where it began, and the line claims the 100 pages too.
#[test]
fn the_line_of_a_give_back_counts_the_pages_that_left_the_file() {
    let (dir, connection, path, limits) = mostly_free();
    let pages = pragma_number(&connection, "page_count");
    let controlled = clock::control(dir.path());
    controlled.cost(Step::GiveBackChunk, Duration::from_millis(15));
    let mut pruning = Pruning::new();
    let (guard, log) = captured();
    pruning.run(&connection, &limits, &path);
    connection
        .execute_batch("INSERT INTO keep VALUES (zeroblob(100 * 4092));")
        .unwrap();
    pruning.run(&connection, &limits, &path);
    drop(guard);
    assert_eq!(free_pages(&connection), 0);
    let gone = pages - pragma_number(&connection, "page_count");
    let text = String::from_utf8(log.lock().unwrap().clone()).unwrap();
    let line = text
        .lines()
        .find(|line| line.contains(GAVE_BACK))
        .expect("the line of the give-back");
    assert!(
        line.contains(&format!("bytes={}", gone * 4096)),
        "{gone} pages left the file: {line}"
    );
}

fn mostly_free_now(connection: &Connection) -> bool {
    super::mostly_free(connection)
}

const HELD_PAGES: &str =
    "a reader holds the query log's write-ahead log, so part of its free space";

/// A reader holds the log, so the give-back moves no page. It waits a minute of its own, whatever
/// makes the passes due: five passes try once, and after the minute the next tries again. Once the
/// reader ends, the give-back runs. Break: no wait of its own, and each pass tries, with a
/// checkpoint each time.
#[test]
fn a_held_give_back_waits_a_minute_of_its_own() {
    let (dir, connection, path, limits) = mostly_free();
    let controlled = clock::control(dir.path());
    let reader = held_read(dir.path());
    let mut pruning = Pruning::new();
    let (guard, log) = captured();
    for _ in 0..5 {
        pruning.run(&connection, &limits, &path);
    }
    assert_eq!(lines_with(&log, HELD_PAGES), 1);
    controlled.advance(PRUNE_EVERY);
    pruning.run(&connection, &limits, &path);
    assert_eq!(lines_with(&log, HELD_PAGES), 2);
    drop(reader);
    controlled.advance(PRUNE_EVERY);
    pruning.run(&connection, &limits, &path);
    drop(guard);
    assert_eq!(free_pages(&connection), 0);
}

/// A checkpoint that fails after a chunk ends the give-back `Unfolded`: it waits its minute, and then
/// goes on under the share of free pages, to the end. Break: forget the give-back after the
/// failure, and nothing starts under the share.
#[test]
fn a_give_back_after_a_failed_checkpoint_goes_on_after_its_minute() {
    let (dir, connection, path, limits) = mostly_free();
    let controlled = clock::control(dir.path());
    let mut pruning = Pruning::new();
    room::failing::fail(dir.path());
    pruning.run(&connection, &limits, &path);
    assert_eq!(controlled.steps(), [Step::GiveBackChunk]);
    room::failing::clear(dir.path());
    pruning.run(&connection, &limits, &path);
    assert_eq!(controlled.steps(), [], "it did not wait its minute");
    // Under the share by now, as a pass that the failure cut can leave it.
    connection
        .execute_batch("INSERT INTO keep VALUES (zeroblob(1200 * 4092));")
        .unwrap();
    assert!(!mostly_free_now(&connection), "control: under the share");
    controlled.advance(PRUNE_EVERY);
    pruning.run(&connection, &limits, &path);
    assert!(!controlled.steps().is_empty(), "it did not go on");
    assert_eq!(free_pages(&connection), 0);
}

/// The give-back of the open has the budget of a pass: the log reaches its last check before it is
/// ready after 7 chunks, with free pages left under the share, and the first pass of the writer goes
/// on with the rest, before the scrub of the start. The open of the command line has no budget,
/// and gives every page back. Breaks: no budget at the open, and it gives every page back before it
/// is ready; no debt from the open, and the first pass gives nothing back, which leaves the rest to
/// the scrub.
#[test]
fn the_give_back_of_the_open_has_the_budget_of_a_pass() {
    let (dir, connection, path, limits) = mostly_free();
    drop(connection);
    let controlled = clock::control(dir.path());
    controlled.cost(Step::GiveBackChunk, Duration::from_millis(15));
    let ready = gate::Gate::hold(dir.path(), gate::Point::BeforeReady).unwrap();
    let telemetry = TelemetryStore::start(dir.path(), Retention::default());
    telemetry
        .store
        .reload(limits.get(), crate::Privacy::STORE_ALL);
    assert!(
        ready.reached(Duration::from_secs(30)),
        "the open did not end"
    );
    assert_eq!(controlled.steps(), [Step::GiveBackChunk; 7]);
    let reader = Connection::open(&path).unwrap();
    assert!(free_pages(&reader) > 0, "control: pages are left");
    assert!(!mostly_free_now(&reader), "control: under the share");
    // The first prune that the test asks for comes after the first turn, so after the chunks that it
    // gives back.
    let pruned = prune_now::ask(&path, 0);
    ready.release();
    pruned
        .recv_timeout(Duration::from_secs(30))
        .expect("the writer did not prune");
    assert_eq!(controlled.steps(), [Step::GiveBackChunk; 5]);
    assert_eq!(free_pages(&reader), 0);
    drop(reader);
    drop(telemetry);

    let (dir, connection, _path, _limits) = mostly_free();
    drop(connection);
    let controlled = clock::control(dir.path());
    controlled.cost(Step::GiveBackChunk, Duration::from_millis(15));
    let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    assert_eq!(
        free_pages(&Connection::open(dir.path().join(FILE)).unwrap()),
        0
    );
    drop(telemetry);
}

use super::upkeep::{Part, Removed, SlowTurns, Timing, said};

/// A turn of the writer that takes more than a second past its wait for rows says so, with each
/// part of 10 ms or more, and WARN where it lost rows. Its wait for rows does not count. Within a
/// minute a second slow turn says nothing, and the next line after the minute counts both. A turn
/// of 0.9 s says nothing. Breaks: count the wait, and the turn of 0.9 s says it is slow; no rate,
/// and the second turn says it too; INFO for a turn that lost rows.
#[test]
fn a_slow_turn_names_its_parts_and_says_so_once_a_minute() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let controlled = clock::control(dir.path());
    controlled.cost_part(Part::Waited, Duration::from_secs(5));
    controlled.cost_part(Part::Fold, Duration::from_millis(1500));
    controlled.cost_part(Part::Write, Duration::from_millis(20));
    controlled.cost_part(Part::Drops, Duration::from_millis(5));
    let turn = |lost_before: u64, with_fold: bool| {
        let mut timing = Timing::begin(&path, lost_before);
        timing.lap(Part::Waited);
        if with_fold {
            timing.lap(Part::Fold);
        }
        timing.lap(Part::Write);
        timing.lap(Part::Drops);
        timing
    };
    let mut slow = SlowTurns::default();
    let (guard, log) = captured();

    let line = slow
        .end(&turn(10, true), 13, Removed::default(), &path)
        .expect("a turn of 1.5 s is slow");
    assert_eq!(line.took, Duration::from_millis(1525));
    assert_eq!(
        line.parts,
        [
            (Part::Fold, Duration::from_millis(1500)),
            (Part::Write, Duration::from_millis(20))
        ]
    );
    assert_eq!((line.lost, line.slow_turns), (3, 1));
    assert_eq!(
        slow.end(&turn(13, true), 13, Removed::default(), &path),
        None
    );
    controlled.advance(Duration::from_secs(60));
    let line = slow
        .end(&turn(13, true), 13, Removed::default(), &path)
        .expect("a line after the minute");
    assert_eq!((line.lost, line.slow_turns), (0, 2));
    controlled.cost_part(Part::Write, Duration::from_millis(900));
    controlled.advance(Duration::from_secs(60));
    assert_eq!(
        slow.end(&turn(13, false), 13, Removed::default(), &path),
        None,
        "a turn of 0.9 s past its wait is not slow"
    );
    drop(guard);
    let text = String::from_utf8(log.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("a turn of the query log writer took"))
        .collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines[0].contains("WARN") && lines[0].contains("took 1525 ms"));
    assert!(
        lines[0].contains("fold 1500 ms, write 20 ms"),
        "{}",
        lines[0]
    );
    assert!(lines[1].contains("INFO") && lines[1].contains("slow_turns=2"));
}

/// The minute between two lines holds back slow turns, and not their losses: three slow turns in a
/// minute, which a full queue made lose 0, 50 and 0 rows, give one line for the first, INFO with no
/// loss. The turn after the minute gives a WARN line that counts the three turns since and the 50
/// rows. Break: count only the turn of the line, and it says INFO with `lost=0`.
#[test]
fn the_turns_that_the_minute_holds_back_keep_their_losses() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let controlled = clock::control(dir.path());
    controlled.cost_part(Part::Write, Duration::from_millis(1500));
    let turn = |lost_before: u64| {
        let mut timing = Timing::begin(&path, lost_before);
        timing.lap(Part::Write);
        timing
    };
    let mut slow = SlowTurns::default();
    let (guard, log) = captured();
    let first = slow.end(&turn(0), 0, Removed::default(), &path).unwrap();
    assert_eq!((first.lost, first.slow_turns), (0, 1));
    assert_eq!(slow.end(&turn(0), 50, Removed::default(), &path), None);
    assert_eq!(slow.end(&turn(50), 50, Removed::default(), &path), None);
    controlled.advance(Duration::from_secs(60));
    let line = slow.end(&turn(50), 50, Removed::default(), &path).unwrap();
    drop(guard);
    assert_eq!((line.lost, line.slow_turns), (50, 3));
    let text = String::from_utf8(log.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("a turn of the query log writer took"))
        .collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines[0].contains("INFO") && lines[0].contains("lost=0"));
    assert!(
        lines[1].contains("WARN")
            && lines[1].contains("lost=50")
            && lines[1].contains("slow_turns=3"),
        "{}",
        lines[1]
    );
}

/// A fold that the queue asks for runs inside the wait for rows, and the line of the slow turn
/// names it: at a cost of 1.5 s, the line holds the fold. Break: time the fold as part of the
/// wait, and no line comes.
#[test]
fn a_queued_fold_that_takes_long_is_named_in_the_line() {
    let dir = tempfile::tempdir().unwrap();
    let controlled = clock::control(dir.path());
    controlled.cost_part(Part::Fold, Duration::from_millis(1500));
    let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    telemetry
        .store
        .reload(Retention::default(), crate::Privacy::STORE_ALL);
    telemetry.store.fold_now(&telemetry.log).unwrap();
    let stop = Instant::now() + Duration::from_secs(30);
    let line = loop {
        if let Some(line) = said::take(dir.path()).pop() {
            break line;
        }
        assert!(Instant::now() < stop, "no line of a slow turn");
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(
        line.parts
            .iter()
            .any(|(part, took)| *part == Part::Fold && *took >= Duration::from_millis(1500)),
        "{line:?}"
    );
}

/// The line after the open counts the rows lost while the log opened: a gate holds the open, 5000
/// rows come into a queue of 4096, and the line says 904. Break: read the count where the writer
/// begins, before the rows came, and it says 0.
#[test]
fn the_ready_line_counts_the_rows_lost_while_the_log_opened() {
    let dir = tempfile::tempdir().unwrap();
    let ready = gate::Gate::hold(dir.path(), gate::Point::BeforeReady).unwrap();
    let telemetry = TelemetryStore::start(dir.path(), Retention::default());
    assert!(
        ready.reached(Duration::from_secs(30)),
        "the open did not end"
    );
    for n in 0..5000 {
        telemetry.log.record(scattered(now_millis(), n).row());
    }
    ready.release();
    let stop = Instant::now() + Duration::from_secs(30);
    let dropped = loop {
        if let Some(dropped) = said::ready_in(dir.path()) {
            break dropped;
        }
        assert!(Instant::now() < stop, "no line of a ready log");
        std::thread::sleep(Duration::from_millis(10));
    };
    // 5000 rows into a queue of 4096.
    assert_eq!(dropped, 904);
}
