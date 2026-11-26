//! The rate that the writer of the query log keeps up with, built as the server builds it.
//!
//! A test of the crate runs the writer with the constants of the tests, which give an upkeep with
//! no budget and a smaller floor of the write-ahead log of a fold. This bench links the library as
//! a dependency, so each constant is the one of production. It runs one measure per process:
//!
//! ```text
//! cargo bench -p query-log --bench writer
//! ```
//!
//! What it does, in order:
//!
//! 1. It installs a recorder for the whole process before any thread starts, so the counts of the
//!    writer thread and of the feeder reach it.
//! 2. It preloads a store with rows whose times spread over the 24 hours before the start, until
//!    the file holds about 90 percent of the size of the log, so each prune of a trial deletes
//!    rows. A store that a directory already holds keeps its rows, and the preload adds rows only
//!    up to that size. Then it asks the writer for folds until the watermark of the folds reaches
//!    the newest row, so the first fold of a trial counts the rows of the trial, and not a day of
//!    the preload. The preload and its folds are not measured.
//! 3. Each trial offers rows at a set rate through `QueryLog::record`, for longer than one fold
//!    and six prunes. A watch thread polls the newest committed row every 10 ms. Each name of a
//!    trial carries its sequence number, so the watch gives the time from the record of each row
//!    to the first poll that sees it. The watch also keeps the largest write-ahead log it saw.
//! 4. After a trial the feeder stops and the bench drains for at most 30 seconds. Then the offered
//!    rows must equal the rows written plus the rows dropped. A trial counts only where a fold
//!    and a prune ran in it: the watermark of the folds moved, and the oldest row went.
//! 5. A search over the offered rate finds the highest rate with no drop: up by the step from a
//!    clean first rate, or down by halves to 100 rows a second from one that is not clean, then
//!    three halvings of the gap. A control run then holds a write lock on the file for 200 ms of
//!    each second at that rate, and the result must get worse. If it does not, the bench does not
//!    measure the writer, and it exits with a failure.
//!
//! The lines that the writer logs go to the standard error, so a slow turn says which part of it
//! took the time: the write, the prune or the fold.
//!
//! The settings, by environment variable:
//!
//! - `TADORU_BENCH_DIR`: the directory of the store, on the file system to measure. A temporary
//!   directory by default.
//! - `TADORU_BENCH_RATE`: the first rate of the search, in rows a second. 2000 by default.
//! - `TADORU_BENCH_STEP`: the step of the search before the first drop. 1000 by default.
//! - `TADORU_BENCH_TRIAL`: the length of a trial, in seconds. 390 by default, and 20 in a quick
//!   run.
//! - `TADORU_BENCH_MIB`: the size of the log, as `retention_mib` gives it. The default size by
//!   default.
//! - `TADORU_BENCH_LOG`: the filter of the lines of the writer, as `RUST_LOG` takes it.
//!   `state::telemetry=info` by default.
//! - `TADORU_BENCH_ONE_IN`: keep one question in this many as a row, as `keep_one_row_in` does,
//!   and hand every other one to the writer as a count. 1 by default, every question a row. The
//!   rate is then of questions, and a trial is clean where every kept row is written.
//! - `TADORU_BENCH_QUICK=1`: a check of the bench itself. A small preload whose folds must catch
//!   up, one trial at the first rate with no need of a prune, then the same trial with the
//!   control, which must come out worse. A trial longer than the interval of the folds must
//!   hold a fold, so such a trial runs at a rate that the folds keep up with, such as 500.

#![allow(clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dns_proto::{Name, Rcode, RecordType};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use query_log::{
    AGGREGATE_EVERY, FILE, OneIn, Privacy, QueryCount, QueryFacts, QueryRow, Retention, Source,
    Telemetry, TelemetryStore, telemetry,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension as _};
use tadoru_core::UnixMillis;
use tracing_subscriber::EnvFilter;

/// How long the bench waits for the queue to empty after a trial.
const DRAIN: Duration = Duration::from_secs(30);

/// How often the watch looks at the newest committed row.
const WATCH_EVERY: Duration = Duration::from_millis(10);

/// The rows of the mix: names from this many, and clients from this many.
const NAMES: u64 = 10_000;
const CLIENTS: u64 = 1_000;

/// The lowest rate that the search tries, in rows a second.
const LOWEST_RATE: u64 = 100;

/// How many folds the bench asks for at most after the preload. One fold counts a day of hours,
/// and the preload spans less than a day.
const CATCH_UP_FOLDS: usize = 8;

/// What one run measures.
struct Settings {
    dir: PathBuf,
    _temporary: Option<tempfile::TempDir>,
    retention: Retention,
    preload_bytes: u64,
    trial: Duration,
    rate: u64,
    step: u64,
    quick: bool,
    one_in: OneIn,
}

fn settings() -> Settings {
    let number = |name: &str, default: u64| {
        std::env::var(name)
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(default)
    };
    let quick = std::env::var_os("TADORU_BENCH_QUICK").is_some();
    let (dir, temporary) = match std::env::var_os("TADORU_BENCH_DIR") {
        Some(dir) => (PathBuf::from(dir), None),
        None => {
            let temporary = tempfile::tempdir().expect("a temporary directory");
            (temporary.path().to_path_buf(), Some(temporary))
        }
    };
    let mut retention = Retention::default();
    retention.max_bytes =
        number("TADORU_BENCH_MIB", retention.max_bytes / (1024 * 1024)) * 1024 * 1024;
    Settings {
        dir,
        _temporary: temporary,
        retention,
        preload_bytes: if quick {
            4 * 1024 * 1024
        } else {
            retention.max_bytes / 10 * 9
        },
        // One fold of five minutes and six prunes of a minute, with a margin.
        trial: Duration::from_secs(number("TADORU_BENCH_TRIAL", if quick { 20 } else { 390 })),
        rate: number("TADORU_BENCH_RATE", 2000),
        step: number("TADORU_BENCH_STEP", 1000).max(1),
        quick,
        one_in: OneIn::of(u32::try_from(number("TADORU_BENCH_ONE_IN", 1)).unwrap_or(u32::MAX)),
    }
}

/// The value of the counter `name` in the text that `/metrics` serves, summed over its labels.
fn counter(text: &str, name: &str) -> u64 {
    text.lines()
        .filter(|line| {
            line.strip_prefix(name)
                .is_some_and(|rest| rest.starts_with('{') || rest.starts_with(' '))
        })
        .filter_map(|line| line.rsplit(' ').next()?.parse::<f64>().ok())
        .map(|value| value as u64)
        .sum()
}

/// The rows written and the rows dropped, as the recorder counts them now.
fn counts(handle: &PrometheusHandle) -> (u64, u64) {
    let text = handle.render();
    (
        counter(&text, telemetry::ROWS),
        counter(&text, telemetry::DROPPED),
    )
}

/// One row of the fixed mix: a name of 20 to 40 bytes, an IPv4 or IPv6 client, and a source in the
/// shares of a home network. `seq` goes into the name, so the watch can read it back. The host comes
/// first, so the names sort by host as the names of real queries do: the index by name takes each
/// new row at the end of the rows of its host, among `NAMES` places, and not at its end alone.
fn row(seq: u64, at: i64) -> QueryRow {
    QueryRow::new(facts(seq, at), Privacy::STORE_ALL)
}

/// The facts of the row of `seq`, which a sampled trial counts where it keeps no row.
fn facts(seq: u64, at: i64) -> QueryFacts<'static> {
    let source = match seq % 10 {
        0..=4 => Source::Cache,
        5..=7 => Source::Forwarded,
        _ => Source::Blocked,
    };
    let client = match seq % CLIENTS {
        host if host % 4 == 0 => IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, host as u16)),
        host => IpAddr::V4(Ipv4Addr::new(
            192,
            168,
            (host / 250) as u8,
            (host % 250) as u8 + 1,
        )),
    };
    let name = format!("host{:05}.r{seq:09}.bench.example.", seq % NAMES);
    QueryFacts {
        client: Some(client),
        name: Some(Name::from_text(&name).expect("a name")),
        answers: 1,
        elapsed: Duration::from_micros(300 + seq % 5000),
        ..QueryFacts::new(
            UnixMillis::new(at),
            Some(RecordType::new(1 + (seq % 3) as u16 * 27)),
            Rcode::NOERROR,
            source,
        )
    }
}

fn now_ms() -> i64 {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock after 1970");
    i64::try_from(since.as_millis()).expect("milliseconds that fit")
}

/// The bytes of the store and of its write-ahead log.
fn store_bytes(dir: &Path) -> u64 {
    ["", "-wal"]
        .iter()
        .filter_map(|side| std::fs::metadata(dir.join(format!("{FILE}{side}"))).ok())
        .map(|metadata| metadata.len())
        .sum()
}

/// A connection that reads the store, for the watch and the checks.
fn reader(dir: &Path) -> Connection {
    let connection = Connection::open_with_flags(dir.join(FILE), OpenFlags::SQLITE_OPEN_READ_ONLY)
        .expect("the store opens to read");
    connection
        .busy_timeout(Duration::from_secs(5))
        .expect("a busy timeout");
    connection
}

/// The sequence number that the bench wrote into `name`.
fn seq_of(name: &str) -> Option<u64> {
    name.split_once(".r")?.1.get(..9)?.parse().ok()
}

/// The newest row: its identifier, and its sequence number.
fn newest(connection: &Connection) -> Option<(i64, Option<u64>)> {
    connection
        .query_row(
            "SELECT id, name FROM queries ORDER BY id DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get::<_, Option<String>>(1)?)),
        )
        .optional()
        .ok()
        .flatten()
        .map(|(id, name)| (id, name.as_deref().and_then(seq_of)))
}

/// The watermark of the folds, and the oldest row: a fold moves the first, a prune the second.
fn marks(dir: &Path) -> (i64, i64) {
    let connection = reader(dir);
    let folded: Option<i64> = connection
        .query_row(
            "SELECT folded_rowid FROM stats_watermark WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .expect("the watermark reads");
    let oldest: Option<i64> = connection
        .query_row("SELECT min(id) FROM queries", [], |row| row.get(0))
        .expect("the oldest row reads");
    (folded.unwrap_or(0), oldest.unwrap_or(0))
}

/// Fill the store with rows of the 24 hours before now, from the sequence number `first`, until it
/// holds `bytes`, and give the sequence number after the last row. The rows go in batches smaller
/// than the queue, and each batch waits until the writer took it, so the preload drops nothing.
fn preload(
    telemetry: &Telemetry,
    handle: &PrometheusHandle,
    dir: &Path,
    bytes: u64,
    first: u64,
) -> u64 {
    let day_ms: i64 = 24 * 60 * 60 * 1000;
    let start = now_ms() - day_ms;
    let (written_before, dropped_before) = counts(handle);
    let mut seq = first;
    while store_bytes(dir) < bytes {
        for _ in 0..2_000 {
            let at = start + i64::try_from(seq * 37 % 86_400_000).expect("a small number");
            telemetry.log.record(row(seq, at));
            seq += 1;
        }
        loop {
            let (written, dropped) = counts(handle);
            if written - written_before + dropped - dropped_before >= seq - first {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    seq
}

/// Ask the writer for folds until the watermark of the folds reaches the newest row, and say how
/// long it took. Panics where it does not get there.
fn catch_up(telemetry: &Telemetry, dir: &Path) -> Duration {
    let began = Instant::now();
    let last = newest(&reader(dir)).map_or(0, |(id, _)| id);
    for _ in 0..CATCH_UP_FOLDS {
        let folded = telemetry.log.fold().expect("a fold of the preload");
        if !folded.more && folded.folded_to >= last {
            break;
        }
    }
    let (folded, _) = marks(dir);
    assert!(
        folded >= last,
        "the folds reached row {folded} of {last} after the preload"
    );
    began.elapsed()
}

/// What one trial found.
struct Trial {
    rate: u64,
    offered: u64,
    /// The questions kept as rows: every one offered at one in 1.
    kept: u64,
    written: u64,
    dropped: u64,
    pending: u64,
    latencies_ms: Vec<u64>,
    wal_max: u64,
    folded: bool,
    pruned: bool,
}

impl Trial {
    fn percentile(&self, share: usize) -> u64 {
        let mut sorted = self.latencies_ms.clone();
        sorted.sort_unstable();
        match sorted.len() {
            0 => 0,
            len => sorted[(len * share / 100).min(len - 1)],
        }
    }

    fn clean(&self, quick: bool) -> bool {
        self.dropped == 0 && self.pending == 0 && (quick || (self.folded && self.pruned))
    }

    fn line(&self) -> String {
        format!(
            "rate {:>7}/s  offered {:>9}  kept {:>9}  written {:>9}  dropped {:>7}  pending {:>5}  \
             commit p50 {:>5} ms  p99 {:>5} ms  max {:>5} ms  wal max {:>4} MiB  fold {}  \
             prune {}",
            self.rate,
            self.offered,
            self.kept,
            self.written,
            self.dropped,
            self.pending,
            self.percentile(50),
            self.percentile(99),
            self.percentile(100),
            self.wal_max / (1024 * 1024),
            self.folded,
            self.pruned,
        )
    }
}

/// A thread that holds a write lock on the store for 200 ms of each second, until `stop`.
fn control(dir: &Path, stop: Arc<AtomicBool>) -> JoinHandle<()> {
    let path = dir.join(FILE);
    std::thread::spawn(move || {
        let connection = Connection::open(&path).expect("the store opens to write");
        connection
            .busy_timeout(Duration::from_secs(5))
            .expect("a busy timeout");
        while !stop.load(Ordering::Relaxed) {
            if connection.execute_batch("BEGIN IMMEDIATE").is_ok() {
                std::thread::sleep(Duration::from_millis(200));
                let _ = connection.execute_batch("COMMIT");
            }
            std::thread::sleep(Duration::from_millis(800));
        }
    })
}

/// Offer questions at `rate` for the length of a trial, from the sequence number `first`, keeping
/// one in the N of `settings` as rows, and measure.
fn trial(
    telemetry: &Telemetry,
    handle: &PrometheusHandle,
    settings: &Settings,
    first: u64,
    rate: u64,
    held: bool,
) -> Trial {
    let (dir, length, one_in) = (settings.dir.as_path(), settings.trial, settings.one_in);
    let (folded_before, oldest_before) = marks(dir);
    let (written_before, dropped_before) = counts(handle);
    let stop = Arc::new(AtomicBool::new(false));
    let watch = {
        let stop = Arc::clone(&stop);
        let connection = reader(dir);
        let wal = dir.join(format!("{FILE}-wal"));
        std::thread::spawn(move || {
            let mut seen = Vec::new();
            let mut wal_max = 0;
            while !stop.load(Ordering::Relaxed) {
                if let Some((_, Some(seq))) = newest(&connection) {
                    seen.push((seq, Instant::now()));
                }
                let wal = std::fs::metadata(&wal).map_or(0, |metadata| metadata.len());
                wal_max = wal_max.max(wal);
                std::thread::sleep(WATCH_EVERY);
            }
            (seen, wal_max)
        })
    };
    let locker = held.then(|| control(dir, Arc::clone(&stop)));

    let began = Instant::now();
    let mut recorded = Vec::new();
    let mut seq = first;
    while began.elapsed() < length {
        let due =
            u64::try_from(began.elapsed().as_micros()).expect("a short trial") * rate / 1_000_000;
        while seq - first < due {
            if telemetry.log.keeps(one_in) {
                recorded.push((seq, Instant::now()));
                telemetry.log.record(row(seq, now_ms()).kept_one_in(one_in));
            } else {
                let facts = facts(seq, now_ms());
                telemetry
                    .log
                    .count(QueryCount::new(&facts, Privacy::STORE_ALL));
            }
            seq += 1;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let offered = seq - first;
    let kept = recorded.len() as u64;

    let drained = Instant::now();
    let (mut written, mut dropped) = (0, 0);
    while drained.elapsed() < DRAIN {
        let (all_written, all_dropped) = counts(handle);
        written = all_written - written_before;
        dropped = all_dropped - dropped_before;
        // The dropped counter counts the questions of lost counts too, so only the rows written
        // end the wait early: a trial with a drop waits out the drain and is not clean.
        if written >= kept {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // One more look, so the watch sees the last commit.
    std::thread::sleep(WATCH_EVERY * 5);
    stop.store(true, Ordering::Relaxed);
    let (seen, wal_max) = watch.join().expect("the watch ends");
    if let Some(locker) = locker {
        locker.join().expect("the control ends");
    }

    // Each row's latency: the first look that saw a sequence number at or past its own.
    let mut latencies_ms = Vec::with_capacity(recorded.len());
    let mut looks = seen.iter().peekable();
    for (row_seq, at) in &recorded {
        while looks.peek().is_some_and(|(seen_seq, _)| seen_seq < row_seq) {
            looks.next();
        }
        if let Some((_, seen_at)) = looks.peek() {
            let waited = seen_at.saturating_duration_since(*at);
            latencies_ms.push(u64::try_from(waited.as_millis()).expect("a short wait"));
        }
    }
    let (folded_after, oldest_after) = marks(dir);
    Trial {
        rate,
        offered,
        kept,
        written,
        dropped,
        pending: kept.saturating_sub(written + dropped),
        latencies_ms,
        wal_max,
        folded: folded_after > folded_before,
        pruned: oldest_after > oldest_before,
    }
}

fn main() {
    let handle = PrometheusBuilder::new()
        .install_recorder()
        .expect("the recorder of the process installs");
    let filter = EnvFilter::try_from_env("TADORU_BENCH_LOG")
        .unwrap_or_else(|_| EnvFilter::new("state::telemetry=info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .init();
    let settings = settings();
    std::fs::create_dir_all(&settings.dir).expect("the directory of the store");
    let telemetry =
        TelemetryStore::open(&settings.dir, settings.retention).expect("the store opens");
    telemetry
        .store
        .reload(settings.retention, query_log::Privacy::STORE_ALL);

    let began = Instant::now();
    // A store from an earlier run goes on after its newest row.
    let kept = newest(&reader(&settings.dir))
        .and_then(|(_, seq)| seq)
        .map_or(0, |seq| seq + 1);
    let mut next = preload(
        &telemetry,
        &handle,
        &settings.dir,
        settings.preload_bytes,
        kept,
    );
    println!(
        "preload: {} rows, {} MiB, in {:.0} s",
        next - kept,
        store_bytes(&settings.dir) / (1024 * 1024),
        began.elapsed().as_secs_f64()
    );
    let took = catch_up(&telemetry, &settings.dir);
    println!(
        "folds: caught up to the newest row in {:.0} s",
        took.as_secs_f64()
    );

    let mut run = |rate: u64, held: bool| {
        let found = trial(&telemetry, &handle, &settings, next, rate, held);
        next += found.offered;
        println!("{}{}", if held { "control: " } else { "" }, found.line());
        found
    };

    if settings.quick {
        let found = run(settings.rate, false);
        assert_eq!(found.pending, 0, "rows still pending after the drain");
        assert!(found.written > 0, "the recorder saw no row written");
        // The folds caught up after the preload, so the first timed fold of a trial that is long
        // enough to hold one ends within it.
        if settings.trial > AGGREGATE_EVERY + DRAIN {
            assert!(found.folded, "a trial after the preload had no fold");
        }
        let held = run(settings.rate, true);
        assert!(
            held.dropped > 0 || held.percentile(99) > found.percentile(99),
            "the control did not slow the writer"
        );
        return;
    }

    let opening = run(settings.rate, false);
    let (mut good, mut bad) = if opening.clean(false) {
        (Some(opening), None)
    } else {
        (None, Some(opening))
    };
    // Up by the step from a clean first rate, until the first trial that is not clean.
    while let (Some(clean), None) = (&good, &bad) {
        let found = run(clean.rate + settings.step, false);
        if found.clean(false) {
            good = Some(found);
        } else {
            bad = Some(found);
        }
    }
    // Down by halves from a first rate that is not clean, until a clean trial or the lowest rate.
    while let (None, Some(failed)) = (&good, &bad) {
        let rate = (failed.rate / 2).max(LOWEST_RATE);
        if rate >= failed.rate {
            break;
        }
        let found = run(rate, false);
        if found.clean(false) {
            good = Some(found);
        } else {
            bad = Some(found);
        }
    }
    let Some(mut good) = good else {
        println!(
            "no rate from {} down to {LOWEST_RATE} rows a second was clean",
            settings.rate
        );
        std::process::exit(1);
    };
    // Then halve the gap to the lowest rate that was not clean, three times.
    let mut high = bad.map_or(good.rate, |bad| bad.rate);
    for _ in 0..3 {
        let middle = (good.rate + high) / 2;
        if middle == good.rate {
            break;
        }
        let found = run(middle, false);
        if found.clean(false) {
            good = found;
        } else {
            high = middle;
        }
    }
    println!("highest clean rate: {} rows a second", good.rate);
    println!("{}", good.line());

    let held = run(good.rate, true);
    let worse = held.dropped > 0 || held.percentile(99) > good.percentile(99);
    if !worse {
        println!("the control did not slow the writer, so the bench does not measure the writer");
        std::process::exit(1);
    }
}
