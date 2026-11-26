//! The measures of the hourly statistics: the live read on a store of the size of the default, 512
//! MiB, the fold of the busiest hour, the size of an hour of counts, and the measure of the lists
//! by `dbstat`, also at the top of `retention_mib`. Also the fold of the busiest hour alone, for
//! the percentiles of one band. Ignored, because they measure: run each by hand in release mode.
//! They write scratch databases of the size they are given.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Instant;

use super::live_tests::{HOUR, NOW, log};
use super::recount::Recount;
use super::share::{hold_lists, lists_bytes, measures};
use super::*;
use crate::QueryFacts;
use crate::testing as t;

const MIB: u64 = 1024 * 1024;

fn number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// The bytes of the data pages of the file, without the free pages.
fn used_bytes(connection: &Connection) -> u64 {
    let pragma = |name: &str| -> u64 {
        connection
            .query_row(&format!("PRAGMA {name}"), [], |row| row.get::<_, i64>(0))
            .map(|value| u64::try_from(value).unwrap_or(0))
            .unwrap()
    };
    pragma("page_size") * (pragma("page_count") - pragma("freelist_count"))
}

/// The bytes of the pages of the trees of `tables`, by `dbstat`, and the part of them that holds
/// data: a tree of a few pages is mostly its last page's free space.
fn tree_bytes(connection: &Connection, tables: &[&str]) -> (u64, u64) {
    let mut total = (0u64, 0u64);
    for table in tables {
        let trees: Vec<String> = connection
            .prepare(
                "SELECT name FROM sqlite_schema WHERE type IN ('table', 'index') AND tbl_name = ?1",
            )
            .unwrap()
            .query_map([table], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for tree in trees {
            let (pages, used): (i64, i64) = connection
                .query_row(
                    "SELECT COALESCE(SUM(pgsize), 0), COALESCE(SUM(pgsize - unused), 0)
                       FROM dbstat WHERE name = ?1 AND aggregate = 1",
                    [tree],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            total.0 += u64::try_from(pages).unwrap();
            total.1 += u64::try_from(used).unwrap();
        }
    }
    total
}

/// `rows` rows from `first`, spread over `hours` clock hours, with `names` names, each under
/// `hosts` host labels, and `clients` clients, a fifth of them blocked. So `names * hosts` names
/// at most, and `min(rows, ...)` of them in an hour. The rows of an hour go in the order of their time, as a log writes them.
fn insert_rows(
    connection: &Connection,
    first: i64,
    hours: i64,
    rows: i64,
    names: i64,
    hosts: i64,
    clients: i64,
) {
    connection
        .execute(
            "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < ?2 - 1)
             INSERT INTO queries (at, client, name, qtype, rcode, answers, elapsed_us, source,
                                  kind, transport)
             SELECT ?1 + (i / (?2 / ?5)) * 3600000 + (i % (?2 / ?5)) * 3600000 / (?2 / ?5),
                    unhex(printf('0a00%02x%02x', (i % ?4) / 250, (i % ?4) % 250)),
                    'n' || (i * 7919 % ?3) || '.host' || (i % ?6) || '.example.',
                    1 + i % 3, 0, 1, i % 5000,
                    CASE WHEN i % 5 = 0 THEN 'blocked' ELSE 'forwarded' END, 'query', 'udp'
             FROM n",
            params![first, rows, names, clients, hours, hosts],
        )
        .unwrap();
}

/// A store of `TADORU_QUERIES_MIB` MiB of rows, 512 by default, in hours of `TADORU_HOUR_ROWS`
/// rows each, folded. Then, in this order: the fold of the busiest hour, `TADORU_BUSY_ROWS` rows
/// (1,000,000 by default) over 100,000 names; the live read of the two clock hours, each with
/// `LIVE_ROWS` rows, over 2000 names or, with `TADORU_LIVE_HOSTS=97`, up to 194,000 (30,000 in an
/// hour); and the size of an hour of counts and of the lists. The old hours hold 1000 clients.
/// `cargo test --release -p query-log --lib -- --ignored the_live_read_at_the_size_of_the_log --nocapture`
#[test]
#[ignore = "a measure, run by hand in release mode"]
fn the_live_read_at_the_size_of_the_log() {
    let target = number("TADORU_QUERIES_MIB", 512) * MIB;
    let per_hour = i64::try_from(number("TADORU_HOUR_ROWS", 20_000)).unwrap();
    let busy_rows = i64::try_from(number("TADORU_BUSY_ROWS", 1_000_000)).unwrap();
    let live_rows = i64::try_from(LIVE_ROWS).unwrap();
    let live_hosts = i64::try_from(number("TADORU_LIVE_HOSTS", 1)).unwrap();
    let log = log();
    let connection = &log.writer;

    // The rows of the old hours, a chunk of 10 hours at a time, until the file is the size.
    let chunk_hours = 10;
    let mut hours = 0i64;
    while used_bytes(connection) < target {
        hours += chunk_hours;
        let first = HOUR - (3 + hours) * HOUR_MS;
        insert_rows(
            connection,
            first,
            chunk_hours,
            chunk_hours * per_hour,
            2000,
            97,
            1000,
        );
    }
    let rows: i64 = connection
        .query_row("SELECT COUNT(*) FROM queries", [], |row| row.get(0))
        .unwrap();
    println!(
        "the rows: {rows} in {hours} hours, {} MiB of data pages",
        used_bytes(connection) / MIB
    );

    let started = Instant::now();
    let mut passes = 0;
    loop {
        passes += 1;
        if !aggregate(connection, &log.privacy).unwrap().more {
            break;
        }
    }
    println!(
        "the fold of {hours} hours of {per_hour} rows: {:?} in {passes} passes",
        started.elapsed()
    );
    println!(
        "the file after the fold: {} MiB",
        used_bytes(connection) / MIB
    );

    // The busiest hour, two hours before the live ones.
    insert_rows(
        connection,
        HOUR - 2 * HOUR_MS,
        1,
        busy_rows,
        100_000,
        1,
        1000,
    );
    let started = Instant::now();
    let folded = aggregate(connection, &log.privacy).unwrap();
    println!(
        "the fold of the busiest hour, {busy_rows} rows: {:?} ({} hours)",
        started.elapsed(),
        folded.hours
    );

    // The live read: the two clock hours, each at the bound.
    for hour in [HOUR - HOUR_MS, HOUR] {
        insert_rows(connection, hour, 1, live_rows, 2000, live_hosts, 50);
    }
    let started = Instant::now();
    let top = log
        .reader
        .top_at(Top::Domains, HOUR - HOUR_MS, HOUR, 10, NOW)
        .unwrap();
    println!(
        "the live read of top, two hours of {live_rows} rows: {:?} ({} ranked)",
        started.elapsed(),
        top.ranked.len()
    );
    assert_eq!(log.live.counts(), 1, "top counted both hours once");
    if live_hosts == 1 {
        let first = top
            .ranked
            .iter()
            .find(|ranked| ranked.key == "n0.host0.example.");
        assert_eq!(
            first.map(|ranked| ranked.queries),
            Some(2 * u64::try_from((live_rows + 1999) / 2000).unwrap()),
            "control: both hours were counted"
        );
    }
    // The count of `top` would answer this read too, so void it: this is a count of its own.
    log.live.void();
    let started = Instant::now();
    let live = log.reader.hourly_at(HOUR - HOUR_MS, HOUR, NOW).unwrap();
    println!(
        "the live read of hourly, same hours: {:?} ({} buckets)",
        started.elapsed(),
        live.len()
    );
    assert_eq!(log.live.counts(), 2, "hourly counted again");

    // The size of an hour.
    let buckets: i64 = connection
        .query_row("SELECT COUNT(*) FROM stats_hourly", [], |row| row.get(0))
        .unwrap();
    let counts = tree_bytes(
        connection,
        &["stats_hourly", "stats_kept", "stats_qtypes", "stats_rcodes"],
    );
    let lists = tree_bytes(
        connection,
        &["stats_domains", "stats_clients", "stats_blocked"],
    );
    let buckets = u64::try_from(buckets).unwrap();
    println!(
        "{buckets} buckets: counts {} bytes in pages, {} bytes of data ({} bytes an hour); \
         lists {} bytes in pages ({} bytes an hour)",
        counts.0,
        counts.1,
        counts.1 / buckets,
        lists.0,
        lists.0 / buckets
    );
    let started = Instant::now();
    let measured = lists_bytes(connection).unwrap();
    println!(
        "the measure of those lists: {:?} ({measured} bytes)",
        started.elapsed()
    );
}

/// Hours of lists of `target` bytes in a log of migration 16, written straight into their tables as
/// the fold writes them: 1000 names, 1000 clients and 1000 blocked names and their `other` rows an
/// hour. Then the log opens at the newest version, as after an upgrade, with a count that is not
/// known.
fn lists_of_migration_16(target: u64) -> super::live_tests::Log {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = open(&path, Durability::Relaxed, &MIGRATIONS[..16]).unwrap();
    let started = Instant::now();
    let chunk = 200i64;
    let mut hours = 0i64;
    let base = used_bytes(&connection);
    while used_bytes(&connection) - base < target {
        for (table, key, counts) in [
            (
                "stats_domains",
                "'name-' || printf('%04d', (i % 1001) * 7919 % 1000) || '-'
                     || printf('%06x', (i / 1001 + ?3) * 40503 % 16777216)
                     || '.subdomain-of-a-network.example.'",
                "(i % 1000) + 1, (i % 3)",
            ),
            (
                "stats_clients",
                "'10.' || ((i / 1001 + ?3) % 250) || '.' || ((i % 1001) / 250) || '.' || ((i % 1001) % 250)",
                "(i % 1000) + 1, (i % 3)",
            ),
            (
                "stats_blocked",
                "'ads-' || printf('%04d', (i % 1001) * 7919 % 1000) || '-'
                     || printf('%06x', (i / 1001 + ?3) * 40503 % 16777216)
                     || '.tracker-network.example.'",
                "(i % 1000) + 1",
            ),
        ] {
            let sql = format!(
                "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < ?2 * 1001 - 1)
                 INSERT INTO {table}
                 SELECT ?1 + (i / 1001) * 3600000,
                        CASE WHEN i % 1001 = 1000 THEN 'other' ELSE {key} END,
                        {counts}
                 FROM n"
            );
            connection
                .execute(&sql, params![HOUR + hours * HOUR_MS, chunk, hours])
                .unwrap();
        }
        hours += chunk;
    }
    println!(
        "built {hours} hours, {} MiB, in {:?}",
        (used_bytes(&connection) - base) / MIB,
        started.elapsed()
    );
    drop(connection);
    let started = Instant::now();
    let log = super::live_tests::log_in(dir, super::live::Live::default());
    println!("opened at the newest version in {:?}", started.elapsed());
    log
}

/// Ask the system to drop the pages of the file from its cache, so the next read is from the disk,
/// and say how much of it was cached before and after.
fn cold(path: &std::path::Path) {
    let cached = || {
        std::process::Command::new("fincore")
            .arg(path)
            .output()
            .map(|out| {
                String::from_utf8_lossy(&out.stdout)
                    .trim()
                    .replace('\n', " | ")
            })
            .unwrap_or_default()
    };
    println!("cached before: {}", cached());
    let dropped = std::process::Command::new("dd")
        .arg(format!("if={}", path.display()))
        .args(["iflag=nocache", "count=0", "status=none"])
        .status()
        .unwrap();
    assert!(dropped.success());
    println!("cached after: {}", cached());
}

/// The first measure of the lists after the upgrade, on a snapshot of its own, warm and cold, and
/// what the writer does meanwhile: a fold of an hour of 20,000 rows, timed while the thread reads.
fn time_a_recount(log: &super::live_tests::Log, how: &str) {
    let connection = &log.writer;
    let mut recount = Recount::up_to(0);
    let roomy = Retention {
        max_bytes: u64::MAX / 2,
        ..Retention::default()
    };
    let started = Instant::now();
    let step = hold_lists(connection, roomy, &log.path, &mut recount).unwrap();
    assert_eq!(step, super::share::Lists::Counting);
    let rows: Vec<QueryRow> = (0..20_000)
        .map(|at| {
            t::row(QueryFacts {
                name: Some(t::name(&format!("busy-{}.example.", at % 2000))),
                ..super::live_tests::asked(HOUR - 3 * HOUR_MS + at, 1, 1, 0, Source::Forwarded)
            })
        })
        .collect();
    let mut folds = Vec::new();
    while !recount.ended() {
        if folds.len() < 5 {
            log.write(&rows);
            let fold = Instant::now();
            aggregate(connection, &log.privacy).unwrap();
            folds.push(fold.elapsed());
        } else {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
    let took = started.elapsed();
    let step = hold_lists(connection, roomy, &log.path, &mut recount).unwrap();
    println!(
        "{how} recount on a snapshot: {took:?} ({step:?}); folds of 20,000 rows meanwhile: {folds:?}"
    );
}

/// The measure of the lists up to the top of `retention_mib`: the first measure after
/// the upgrade from migration 16, on a snapshot of its own, warm and cold, with the folds of the
/// writer meanwhile; the step of a pass with a known count; and one pass of the cut. `dbstat` on
/// the writer, as the pass did before, once for comparison.
#[test]
#[ignore = "a measure, run by hand in release mode"]
fn the_measure_of_the_lists() {
    let target = number("TADORU_LISTS_MIB", 512) * MIB;
    let log = lists_of_migration_16(target);
    let connection = &log.writer;
    measures::uncheck();

    time_a_recount(&log, "warm");
    pages::forget(connection).unwrap();
    cold(&log.path);
    time_a_recount(&log, "cold");

    let started = Instant::now();
    let bytes = lists_bytes(connection).unwrap();
    println!(
        "dbstat on the writer, as before: {:?} ({} MiB)",
        started.elapsed(),
        bytes / MIB
    );

    let roomy = Retention {
        max_bytes: u64::MAX / 2,
        ..Retention::default()
    };
    let mut recount = Recount::new();
    for run in 1..=3 {
        let started = Instant::now();
        let step = hold_lists(connection, roomy, &log.path, &mut recount).unwrap();
        println!(
            "run {run}: the step with a known count: {:?} ({step:?})",
            started.elapsed()
        );
    }
    let retention = Retention {
        max_bytes: bytes / 10 * 9 * 4,
        ..Retention::default()
    };
    let started = Instant::now();
    let step = hold_lists(connection, retention, &log.path, &mut recount).unwrap();
    println!(
        "hold_lists, one pass of the cut: {:?} ({step:?})",
        started.elapsed()
    );
    let count = pages::Count::read(connection).unwrap();
    let page_size = u64::try_from(
        connection
            .query_row("PRAGMA page_size", [], |row| row.get::<_, i64>(0))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        count.pages(),
        Some(lists_bytes(connection).unwrap() / page_size),
        "the count after the run is not what dbstat reads"
    );
}

/// What the rows of a phase of [`the_fold_on_a_snapshot_under_ingestion`] showed.
#[derive(Debug, Default)]
struct Ingested {
    rows: u64,
    /// The longest time with no new row committed, while rows came.
    longest_gap: std::time::Duration,
    /// The longest time from the record of a row to its commit, as the monitor saw it.
    longest_wait_us: u64,
    waits_us: Vec<u64>,
    wal_peak: u64,
}

impl Ingested {
    fn say(&mut self, phase: &str) {
        self.waits_us.sort_unstable();
        let p99 = self
            .waits_us
            .get(self.waits_us.len().saturating_mul(99) / 100)
            .copied()
            .unwrap_or(0);
        println!(
            "{phase}: {} rows committed, the longest gap {:?}, the longest wait of a row {} ms, \
             p99 {} ms, the write-ahead log at most {} MiB",
            self.rows,
            self.longest_gap,
            self.longest_wait_us / 1000,
            p99 / 1000,
            self.wal_peak / MIB
        );
    }
}

/// Watch the commits of the rows that `record` sends, every 10 ms, until `done`.
fn watch_rows(
    reader: &Connection,
    path: &std::path::Path,
    base: Instant,
    last_id: &mut i64,
    done: &dyn Fn() -> bool,
) -> Ingested {
    let mut seen = Ingested::default();
    let mut last_new = Instant::now();
    while !done() {
        std::thread::sleep(std::time::Duration::from_millis(10));
        let now_us = u64::try_from(base.elapsed().as_micros()).unwrap();
        let rows: Vec<(i64, i64)> = reader
            .prepare_cached("SELECT id, elapsed_us FROM queries WHERE id > ?1 ORDER BY id")
            .unwrap()
            .query_map([*last_id], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        if let Some(&(id, _)) = rows.last() {
            seen.longest_gap = seen.longest_gap.max(last_new.elapsed());
            last_new = Instant::now();
            *last_id = id;
        }
        for (_, sent_us) in rows {
            let wait = now_us.saturating_sub(u64::try_from(sent_us).unwrap());
            seen.longest_wait_us = seen.longest_wait_us.max(wait);
            seen.waits_us.push(wait);
            seen.rows += 1;
        }
        seen.wal_peak = seen.wal_peak.max(wal_bytes(path));
    }
    seen
}

/// The fold of a busy hour on its own snapshot while rows come at `TADORU_RATE` a second (2000 by
/// default): `TADORU_BUSY_ROWS` rows (1,000,000) in the current hour, 100,000 names, and the
/// writer loop of a store. It says the longest gap of the commits, the longest wait of a row, the
/// drops and the peak of the write-ahead log, while the thread reads and the writer publishes.
/// Then the control: `fold_now` folds the same hour again on the writer, under the same rows.
/// `cargo test --release -p query-log --lib -- --ignored the_fold_on_a_snapshot_under_ingestion
/// --nocapture`
#[test]
#[ignore = "a measure, run by hand in release mode"]
fn the_fold_on_a_snapshot_under_ingestion() {
    let busy_rows = i64::try_from(number("TADORU_BUSY_ROWS", 1_000_000)).unwrap();
    let rate = number("TADORU_RATE", 2000);
    let dir = tempfile::tempdir().unwrap();
    drop(TelemetryStore::open(dir.path(), Retention::default()).unwrap());
    let path = dir.path().join(FILE);
    let hour = now_millis() / HOUR_MS * HOUR_MS;
    {
        let connection = Connection::open(&path).unwrap();
        insert_rows(&connection, hour, 1, busy_rows, 100_000, 1, 1000);
        checkpoint(&connection);
    }
    let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    let reader =
        Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let watermark = || -> i64 {
        reader
            .query_row(
                "SELECT COALESCE(MAX(folded_rowid), 0) FROM stats_watermark",
                [],
                |row| row.get(0),
            )
            .unwrap()
    };

    let base = Instant::now();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let producer = {
        let log = telemetry.log.clone();
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut sent = 0u64;
            while !stop.load(Ordering::Relaxed) {
                let due = u64::try_from(base.elapsed().as_millis()).unwrap() * rate / 1000;
                while sent < due {
                    log.record(t::row(QueryFacts {
                        name: Some(t::name(&format!("r{sent}.example."))),
                        elapsed: std::time::Duration::from_micros(
                            u64::try_from(base.elapsed().as_micros()).unwrap(),
                        ),
                        ..t::facts(now_millis(), 1, 0, Source::Forwarded)
                    }));
                    sent += 1;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            sent
        })
    };
    // The rows come for a second before the switches are known, so the first pass starts under
    // them. The rows of that second are not watched: they committed before the watch.
    std::thread::sleep(std::time::Duration::from_secs(1));
    let mut last_id: i64 = reader
        .query_row("SELECT MAX(id) FROM queries", [], |row| row.get(0))
        .unwrap();
    let started = Instant::now();
    telemetry
        .store
        .reload(Retention::default(), crate::Privacy::STORE_ALL);
    let mut snapshot = watch_rows(&reader, &path, base, &mut last_id, &|| {
        watermark() >= busy_rows && started.elapsed().as_secs() >= 2
    });
    println!(
        "the fold of the busy hour on its snapshot: {:?} to the watermark {}",
        started.elapsed(),
        watermark()
    );
    snapshot.say("while the thread read and the writer published");
    let lost = || -> i64 {
        reader
            .query_row("SELECT COALESCE(SUM(lost), 0) FROM drops", [], |row| {
                row.get(0)
            })
            .unwrap()
    };
    println!("{} rows recorded as dropped so far", lost());

    let folding = {
        let store = telemetry.store.clone();
        let log = telemetry.log.clone();
        std::thread::spawn(move || {
            let started = Instant::now();
            store.fold_now(&log).unwrap();
            started.elapsed()
        })
    };
    let mut control = watch_rows(&reader, &path, base, &mut last_id, &|| {
        folding.is_finished()
    });
    println!(
        "the control, fold_now of the same hour on the writer: {:?}",
        folding.join().unwrap()
    );
    control.say("while the writer folded");

    stop.store(true, Ordering::Relaxed);
    let sent = producer.join().unwrap();
    let pending = telemetry.log.dropped();
    drop(telemetry);
    let (written, lost): (i64, i64) = reader
        .query_row(
            "SELECT (SELECT COUNT(*) FROM queries WHERE id > ?1),
                    (SELECT COALESCE(SUM(lost), 0) FROM drops)",
            [busy_rows],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    println!(
        "{sent} rows sent at {rate} a second: {written} written, {lost} recorded as dropped, \
         {pending} dropped and not yet recorded at the stop"
    );
}

/// The publication of a pass of 24 hours of full lists, and of one hour, and the peak of the
/// memory of the process while the thread reads the 24 hours. Each hour holds 1001 names, 1001
/// blocked names and 1001 clients, each name of 253 bytes, the longest that DNS allows, so each
/// list holds 1000 keys and `other`. Linux only: it reads `/proc/self/status`.
/// `cargo test --release -p query-log --lib -- --ignored the_publication_of_a_full_pass
/// --nocapture`
#[test]
#[ignore = "a measure, run by hand in release mode"]
fn the_publication_of_a_full_pass() {
    let long = |kind: char, hour: i64, at: i64| -> String {
        let label = format!("{kind}{hour}-{at}.");
        format!("{label}{}", "x".repeat(253 - label.len() - 9) + ".example.")
    };
    let hour_rows = |hour: i64| -> Vec<QueryRow> {
        let start = HOUR + hour * HOUR_MS;
        (0..1001)
            .flat_map(|at| {
                let client = std::net::IpAddr::from([10, 0, u8::try_from(at / 250).unwrap(), {
                    u8::try_from(at % 250).unwrap()
                }]);
                [
                    t::row(QueryFacts {
                        client: Some(client),
                        name: Some(t::name(&long('f', hour, at))),
                        ..t::facts(start + at, 1, 0, Source::Forwarded)
                    }),
                    t::row(QueryFacts {
                        client: Some(client),
                        name: Some(t::name(&long('b', hour, at))),
                        ..t::facts(start + 2000 + at, 1, 0, Source::Blocked)
                    }),
                ]
            })
            .collect()
    };
    let log = log();
    for hour in 0..24 {
        log.write(&hour_rows(hour));
    }
    checkpoint(&log.writer);
    let status = |field: &str| -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix(field))
            .and_then(|rest| rest.trim().trim_end_matches(" kB").parse::<u64>().ok())
            .unwrap()
            * 1024
    };
    // 5 sets the peak of the resident memory back to what is resident now.
    std::fs::write("/proc/self/clear_refs", "5").unwrap();
    let before = status("VmRSS:");

    let publish = |folding: &mut super::folding::Folding| -> std::time::Duration {
        loop {
            let started = Instant::now();
            folding.turn(&log.writer, &log.privacy);
            if let Some(outcome) = folding.take_outcome() {
                assert_eq!(outcome, "written");
                return started.elapsed();
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    };
    let mut folding =
        super::folding::Folding::new(&log.path, Arc::new(Limits::new(Retention::default())));
    let took = publish(&mut folding);
    let peak = status("VmHWM:");
    let lists: i64 = log
        .writer
        .query_row(
            "SELECT (SELECT COUNT(*) FROM stats_domains) + (SELECT COUNT(*) FROM stats_clients)
                  + (SELECT COUNT(*) FROM stats_blocked)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    println!(
        "the publication of 24 hours, {lists} rows of lists: {took:?}; the peak of the memory \
         {} MiB over the {} MiB before the pass",
        peak.saturating_sub(before) / MIB,
        before / MIB
    );

    log.write(&hour_rows(0)[..1]);
    folding.due_now();
    let took = publish(&mut folding);
    println!("the publication of one hour of full lists: {took:?}");
}

/// The fold of the busiest hour alone, and the count of it by `bucket_of`, which holds the exact
/// percentiles: `TADORU_BUSY_ROWS` rows in one hour (1,000,000 by default), and no other row. Two
/// shapes of the time that an answer took: the fixture of `the_live_read_at_the_size_of_the_log`,
/// spread evenly from 0 to 5 ms, and a network that the cache answers, with 70 % of the answers
/// under 100 µs and the rest from 10 to 100 ms. Each shape folds the hour `TADORU_RUNS` times (3 by
/// default) from the watermark of 0, after one fold that warms the cache, then times `bucket_of`
/// alone as many times, and prints the median of each. Five of each:
/// `TADORU_RUNS=5 cargo test --release -p query-log --lib -- --ignored the_fold_of_the_busiest_hour --nocapture`
#[test]
#[ignore = "a measure, run by hand in release mode"]
fn the_fold_of_the_busiest_hour() {
    let busy_rows = i64::try_from(number("TADORU_BUSY_ROWS", 1_000_000)).unwrap();
    let runs = number("TADORU_RUNS", 3);
    let hour = HOUR - 2 * HOUR_MS;
    let median = |mut times: Vec<std::time::Duration>| {
        times.sort_unstable();
        times[times.len() / 2]
    };
    for (shape, elapsed) in [
        ("even, 0 to 5 ms", None),
        (
            "70 % under 100 µs",
            Some("CASE WHEN id % 10 < 7 THEN id % 100 ELSE 10000 + (id * 7919) % 90000 END"),
        ),
    ] {
        let log = log();
        let connection = &log.writer;
        insert_rows(connection, hour, 1, busy_rows, 100_000, 1, 1000);
        if let Some(elapsed) = elapsed {
            connection
                .execute(&format!("UPDATE queries SET elapsed_us = {elapsed}"), [])
                .unwrap();
        }
        let refold = || {
            connection
                .execute("UPDATE stats_watermark SET folded_rowid = 0", [])
                .unwrap();
            let started = Instant::now();
            let folded = aggregate(connection, &log.privacy).unwrap();
            assert_eq!(folded.hours, 1, "control: the pass folded the hour");
            started.elapsed()
        };
        refold();
        let folds: Vec<_> = (0..runs).map(|_| refold()).collect();
        let reading = Privacy {
            store_names: true,
            store_clients: true,
        };
        let counts: Vec<_> = (0..runs)
            .map(|_| {
                let started = Instant::now();
                let bucket = bucket_of(&log.reader.connection, hour, reading).unwrap();
                assert_eq!(bucket.queries, busy_rows, "control: every row counted");
                started.elapsed()
            })
            .collect();
        let bucket = bucket_of(&log.reader.connection, hour, reading).unwrap();
        println!(
            "{shape}: the fold of {busy_rows} rows {:?}, bucket_of {:?} (p50 {}, p95 {}, p99 {} µs)",
            median(folds),
            median(counts),
            bucket.p50_us,
            bucket.p95_us,
            bucket.p99_us,
        );
    }
}

/// `hours` buckets back from [`HOUR`], each with `names` names in its list, and the state `one_in`
/// stored in each, NULL for a bucket of a build before the mark. Written by hand, as a fold of so
/// many hours would take the probe its whole time.
fn buckets_with_lists(hours: i64, names: i64, one_in: Option<i64>) -> super::live_tests::Log {
    let log = log();
    log.writer.execute_batch("BEGIN").unwrap();
    for back in 0..hours {
        let hour = HOUR - back * HOUR_MS;
        log.writer
            .execute(
                "INSERT INTO stats_hourly
                     (hour, queries, blocked, cached, failed, p50_us, p95_us, p99_us, one_in)
                 VALUES (?1, ?2, 0, 0, 0, 10, 20, 30, ?3)",
                params![hour, names * 10, one_in],
            )
            .unwrap();
        for name in 0..names {
            log.writer
                .execute(
                    "INSERT INTO stats_domains (hour, name, queries, blocked) VALUES (?1, ?2, 10, 0)",
                    params![hour, format!("host{name}.example.")],
                )
                .unwrap();
        }
    }
    log.writer.execute_batch("COMMIT").unwrap();
    log
}

/// The time of a top read and of an hourly read with the state of the range, over 744 hours and
/// over five years of hours, on stored states and on buckets of a build before the mark, all NULL.
/// Beside them, the totals statement before the mark and with it, alone, which is all that the
/// state changes in the read. The best of five runs of each. `TADORU_LIST_NAMES` names an hour,
/// 20 by default.
#[test]
#[ignore = "a measure, run by hand in release mode"]
fn the_reads_with_the_state_of_the_range() {
    let names = i64::try_from(number("TADORU_LIST_NAMES", 20)).unwrap();
    let best = |run: &mut dyn FnMut()| -> Duration {
        (0..5)
            .map(|_| {
                let began = Instant::now();
                run();
                began.elapsed()
            })
            .min()
            .unwrap()
    };
    let before = "SELECT COALESCE(SUM(queries), 0), COALESCE(SUM(blocked), 0)
                  FROM stats_hourly WHERE hour >= ?1 AND hour <= ?2
                    AND hour NOT IN (SELECT value FROM json_each('[]'))";
    let with = "SELECT COALESCE(SUM(queries), 0), COALESCE(SUM(blocked), 0),
                       MIN(n) FILTER (WHERE n BETWEEN 1 AND 1000),
                       MAX(n) FILTER (WHERE n BETWEEN 1 AND 1000),
                       COALESCE(MAX(n = -1 OR n NOT BETWEEN -2 AND 1000), 0),
                       COALESCE(MAX(n = 0), 0)
                FROM (SELECT queries, blocked,
                             COALESCE(one_in, CASE WHEN s.hour IS NULL THEN 1 ELSE -1 END) AS n
                        FROM stats_hourly AS h LEFT JOIN stats_sampled AS s USING (hour)
                       WHERE h.hour >= ?1 AND h.hour <= ?2
                         AND h.hour NOT IN (SELECT value FROM json_each('[]')))";
    let later = HOUR + 4 * HOUR_MS;
    for hours in [744, 43_800] {
        for (label, one_in) in [("stored 10", Some(10)), ("NULL", None)] {
            let log = buckets_with_lists(hours, names, one_in);
            let from = HOUR - (hours - 1) * HOUR_MS;
            let reader = &log.reader;
            let top = best(&mut || {
                reader.top_at(Top::Domains, from, HOUR, 100, later).unwrap();
            });
            let hourly = best(&mut || {
                let to = (from + 743 * HOUR_MS).min(HOUR);
                reader.hourly_at(from, to, later).unwrap();
            });
            let statement = |sql: &str| {
                best(&mut || {
                    reader
                        .connection
                        .query_row(sql, params![from, HOUR], |_| Ok(()))
                        .unwrap();
                })
            };
            let (old, new) = (statement(before), statement(with));
            println!(
                "{hours} hours of {names} names, {label}: top {top:?}, hourly of 744 {hourly:?}, \
                 totals {old:?} before the mark and {new:?} with it"
            );
        }
    }
}

/// The step of version 22 on five years of buckets, 43,800, each with its bands of time, on a file
/// whose pages the cache of the system dropped (on Linux) and then warm. The step reads each bucket
/// to check the column, and writes only the schema.
#[test]
#[ignore = "a measure, run by hand in release mode"]
fn the_step_of_version_22_on_five_years_of_buckets() {
    let mut counts = [1_000_u64; bands::BANDS];
    counts[0] = 1 << 28;
    let blob = bands::Bands::new(counts).unwrap().encode();
    let step = MIGRATIONS
        .iter()
        .find(|migration| migration.version == 22)
        .unwrap();
    for pass in ["cold", "warm"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        let connection = open(&path, Durability::Relaxed, &MIGRATIONS[..21]).unwrap();
        connection.execute_batch("BEGIN").unwrap();
        for back in 0..43_800_i64 {
            connection
                .execute(
                    "INSERT INTO stats_hourly
                         (hour, queries, blocked, cached, failed, p50_us, p95_us, p99_us, devices,
                          authoritative, forwarded, recursed, local, stale, synthesized, failures,
                          udp, tcp, tls, https, quic, h3, bands)
                     VALUES (?1, 1000000, 1000, 1000, 1000, 100, 1000, 10000, 100,
                             1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, ?2)",
                    params![HOUR - back * HOUR_MS, blob],
                )
                .unwrap();
        }
        connection.execute_batch("COMMIT").unwrap();
        drop(connection);
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
            .unwrap();
        if pass == "cold" {
            let file = std::fs::File::open(&path).unwrap();
            file.sync_all().unwrap();
            #[cfg(any(target_os = "linux", target_os = "android"))]
            rustix::fs::fadvise(&file, 0, None, rustix::fs::Advice::DontNeed).unwrap();
        } else {
            connection
                .query_row("SELECT COUNT(bands) FROM stats_hourly", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap();
        }
        let began = Instant::now();
        connection.execute_batch("BEGIN").unwrap();
        connection.execute_batch(step.statements).unwrap();
        connection.execute_batch("COMMIT").unwrap();
        println!(
            "{pass}: the step of version 22 took {:?} on 43,800 buckets, {} bytes",
            began.elapsed(),
            std::fs::metadata(&path).unwrap().len()
        );
    }
}
