//! The hours that a read counts from the rows that the folding has not reached
//! (`10-web-console/07-hourly-stats.md`, "The current hour"). No writer thread runs here: the
//! rows go in and the folds run on a connection of the test, so no pass of the writer folds an
//! hour that a test means to read from its rows.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

/// The start of the hour of the tests, in milliseconds since the Unix epoch.
const HOUR: i64 = 400 * 24 * HOUR_MS;

/// A moment half way through [`HOUR`].
const NOW: i64 = HOUR + HOUR_MS / 2;

/// A query log with no writer thread: a connection that writes and folds as the writer does, and a
/// reader on its own connection that shares the switches.
struct Log {
    _dir: tempfile::TempDir,
    path: PathBuf,
    writer: Connection,
    privacy: Arc<Privacy>,
    reader: Reader,
}

fn log() -> Log {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    let path = telemetry.store.path().to_path_buf();
    drop(telemetry);
    let privacy = Arc::new(Privacy::default());
    privacy.set(true, true);
    let reader = Reader {
        connection: Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap(),
        privacy: Arc::clone(&privacy),
    };
    Log {
        _dir: dir,
        writer: Connection::open(&path).unwrap(),
        path,
        privacy,
        reader,
    }
}

impl Log {
    fn write(&self, rows: &[QueryRow]) {
        write_batch(&self.writer, rows, &self.privacy).unwrap();
    }

    fn fold(&self) {
        aggregate(&self.writer, &self.privacy).unwrap();
    }

    fn watermark(&self) -> Option<i64> {
        self.writer
            .query_row(
                "SELECT folded_rowid FROM stats_watermark WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .unwrap()
    }

    fn buckets(&self) -> i64 {
        self.writer
            .query_row("SELECT COUNT(*) FROM stats_hourly", [], |row| row.get(0))
            .unwrap()
    }
}

/// A question at `at` from `client`, of `qtype`, answered by `source` with `rcode` over UDP.
fn asked(at: i64, client: u8, qtype: u16, rcode: u16, source: Source) -> QueryRow {
    QueryRow {
        client: Some(IpAddr::from([192, 0, 2, client])),
        name: Some(format!("host{client}.example.")),
        transport: Some(Transport::Udp),
        authoritative: Some(false),
        elapsed_us: u64::from(client) * 100,
        ..QueryRow::new(at, qtype, rcode, source)
    }
}

/// Rows of the current hour that no fold has reached are in the answer, marked `counting`, and the
/// read writes nothing: no bucket, and the watermark stays. A fold then gives the same hour from
/// its bucket, field for field, and the hour stays `counting` while it holds now. Read from a
/// moment two hours on, the bucket is no longer `counting`. Break: answer no live hour, and the
/// first read is empty. A second: mark only the hours counted from the rows, and the read after
/// the fold is not `counting`.
#[test]
fn the_current_hour_is_counted_from_the_rows() {
    let log = log();
    log.write(&[
        asked(HOUR + 1, 1, 1, 0, Source::Forwarded),
        asked(HOUR + 2, 2, 28, 0, Source::Cache),
        asked(HOUR + 3, 2, 1, 2, Source::Recursed),
        asked(HOUR + 4, 3, 65, 3, Source::Blocked),
        asked(HOUR + 5, 3, 1, 0, Source::Stale),
    ]);
    let watermark = log.watermark();

    let live = log.reader.hourly_at(HOUR, HOUR, NOW).unwrap();
    assert_eq!(live.len(), 1, "{live:?}");
    let hour = &live[0];
    assert!(hour.counting);
    assert_eq!(
        (hour.queries, hour.blocked, hour.cached, hour.failed),
        (5, 1, 1, 1)
    );
    assert_eq!(hour.devices, Some(3));
    assert_eq!(hour.breakdown.map(|parts| parts.transports.udp), Some(5));
    assert_eq!(log.buckets(), 0, "a read wrote a bucket");
    assert_eq!(log.watermark(), watermark, "a read moved the watermark");

    log.fold();
    let folded = log.reader.hourly_at(HOUR, HOUR, NOW).unwrap();
    assert_eq!(folded, live);
    let later = log
        .reader
        .hourly_at(HOUR, HOUR, HOUR + 2 * HOUR_MS)
        .unwrap();
    assert_eq!(later.len(), 1);
    assert!(!later[0].counting);
}

/// Only the two clock hours are counted from the rows. In the minutes after an hour ends, its rows
/// past the watermark still count. An older hour with rows and no bucket is absent, and an older
/// hour with a bucket answers that bucket, though a row past the watermark waits in it. Break: take
/// the two newest hours past the watermark whatever the clock says, and the hour of three hours ago
/// is in the answer. A second: `LIVE_HOURS` of 1, and the hour before now is absent.
#[test]
fn only_the_two_clock_hours_are_counted_from_the_rows() {
    let log = log();
    let ago = |hours: i64| HOUR - hours * HOUR_MS;
    log.write(&[asked(ago(3) + 1, 1, 1, 0, Source::Forwarded)]);
    log.fold();
    // The row of two hours ago is written last, late into its hour, so the walk from the first
    // row of the two clock hours meets it.
    log.write(&[
        asked(ago(3) + 2, 1, 1, 0, Source::Forwarded),
        asked(ago(1) + 1, 1, 1, 0, Source::Forwarded),
        asked(ago(1) + 2, 2, 1, 0, Source::Forwarded),
        asked(ago(2) + 1, 1, 1, 0, Source::Forwarded),
    ]);

    // Two minutes into the hour, which holds no row yet.
    let hours = log
        .reader
        .hourly_at(ago(3), HOUR, HOUR + 2 * 60 * 1000)
        .unwrap();
    let seen: Vec<(i64, u64, bool)> = hours
        .iter()
        .map(|hour| (hour.hour, hour.queries, hour.counting))
        .collect();
    assert_eq!(seen, [(ago(3), 1, false), (ago(1), 2, true)]);
}

/// The buckets, the watermark and the rows come from one snapshot. A fold that commits after the
/// buckets are read, and before the rows are, leaves the answer as it was at the start of the read.
/// Break: end the snapshot before the live hours are read, and the read sees the new watermark and
/// the old buckets, so the hour is absent.
#[test]
fn a_fold_during_the_read_does_not_reach_it() {
    let log = log();
    log.write(&[
        asked(HOUR + 1, 1, 1, 0, Source::Forwarded),
        asked(HOUR + 2, 2, 1, 0, Source::Forwarded),
    ]);
    let writer = Connection::open(&log.path).unwrap();
    let privacy = Arc::clone(&log.privacy);
    between_reads::set(move || {
        aggregate(&writer, &privacy).unwrap();
    });
    let during = log.reader.hourly_at(HOUR, HOUR, NOW);
    between_reads::clear();
    let during = during.unwrap();
    assert_eq!(log.buckets(), 1, "control: the fold of the hook committed");
    assert_eq!(during.len(), 1, "{during:?}");
    assert_eq!(during[0].queries, 2);
    assert_eq!(during, log.reader.hourly_at(HOUR, HOUR, NOW).unwrap());
}

/// A live hour follows `store_clients` as the fold does. With the switch off, the hour keeps the
/// count of devices that its bucket holds, and an hour with no bucket has none. Its other counts
/// come from the rows. Break: take `devices` of the rows whatever the switch, and the hour with a
/// bucket answers no count.
#[test]
fn a_live_hour_keeps_its_devices_with_the_clients_switch_off() {
    let log = log();
    log.write(&[
        asked(HOUR + 1, 1, 1, 0, Source::Forwarded),
        asked(HOUR + 2, 2, 1, 0, Source::Forwarded),
    ]);
    log.fold();
    log.privacy.set(true, false);
    log.write(&[
        asked(HOUR - HOUR_MS + 1, 4, 1, 0, Source::Forwarded),
        asked(HOUR + 3, 3, 1, 0, Source::Forwarded),
    ]);

    let hours = log.reader.hourly_at(HOUR - HOUR_MS, HOUR, NOW).unwrap();
    let seen: Vec<(u64, Option<u64>, bool)> = hours
        .iter()
        .map(|hour| (hour.queries, hour.devices, hour.counting))
        .collect();
    assert_eq!(seen, [(1, None, true), (3, Some(2), true)]);
}

/// A live hour of updates alone is absent, and a bucket that is there for it is too, as the next
/// fold deletes it. Break: keep the bucket of such an hour, and the answer holds it.
#[test]
fn a_live_hour_of_updates_alone_is_absent() {
    let log = log();
    log.writer
        .execute(
            "INSERT INTO stats_hourly (hour, queries, blocked, cached, failed, p50_us, p95_us, p99_us)
             VALUES (?1, 1, 0, 0, 0, 3, 3, 3)",
            params![HOUR],
        )
        .unwrap();
    log.write(&[QueryRow {
        kind: Kind::Update,
        ..QueryRow::new(HOUR + 1, 6, 0, Source::Local)
    }]);
    assert_eq!(log.reader.hourly_at(HOUR, HOUR, NOW).unwrap(), []);
    log.fold();
    assert_eq!(log.buckets(), 0, "control: the fold deletes the bucket");
}

/// The read of the live hours walks the rows past the watermark by the primary key, and not every
/// row of the two hours by the time index. The time index gives only the start of the walk, in a
/// subquery. Break: leave out the `+` of `+at`, and the walk reads the time index.
#[test]
fn the_live_hours_are_a_range_of_the_primary_key() {
    let log = log();
    let plan: Vec<String> = log
        .reader
        .connection
        .prepare(&format!("EXPLAIN QUERY PLAN {HOURS_PAST_THE_WATERMARK}"))
        .unwrap()
        .query_map(params![HOUR_MS, 0, HOUR, HOUR + HOUR_MS, 2], |row| {
            row.get::<_, String>(3)
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let reads: Vec<&str> = plan
        .iter()
        .map(String::as_str)
        .filter(|step| step.contains(" queries "))
        .collect();
    assert_eq!(
        reads,
        [
            "SEARCH queries USING INTEGER PRIMARY KEY (rowid>?)",
            "SEARCH queries USING COVERING INDEX queries_by_time (at>? AND at<?)",
        ],
        "{plan:?}"
    );
}

/// A watermark far behind does not walk the whole log: the walk starts at the first row of the two
/// clock hours. Twenty thousand older rows wait past a watermark of 0, as after a restore or a
/// run of folds that fail, and the read takes about as many steps as with none. Break: drop the
/// lower bound from the time index, and the walk steps over every older row.
#[test]
fn a_watermark_far_behind_does_not_walk_the_whole_log() {
    let log = log();
    log.writer
        .execute(
            "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 19999)
             INSERT INTO queries (at, qtype, rcode, answers, elapsed_us, source)
             SELECT ?1 + i, 1, 0, 0, 0, 'forwarded' FROM n",
            params![HOUR - 5 * HOUR_MS],
        )
        .unwrap();
    log.write(&[
        asked(HOUR - HOUR_MS + 1, 1, 1, 0, Source::Forwarded),
        asked(HOUR + 1, 1, 1, 0, Source::Forwarded),
    ]);
    assert_eq!(log.watermark(), None, "control: nothing is folded");
    let mut statement = log
        .reader
        .connection
        .prepare(HOURS_PAST_THE_WATERMARK)
        .unwrap();
    let hours: Vec<i64> = statement
        .query_map(
            params![HOUR_MS, 0, HOUR - HOUR_MS, HOUR + HOUR_MS, 2],
            |row| row.get(0),
        )
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(hours, [HOUR, HOUR - HOUR_MS]);
    let steps = statement.get_status(rusqlite::StatementStatus::VmStep);
    assert!(steps < 1000, "the walk took {steps} steps");
}

/// A row written late into an hour that a fold has reached makes the hour live again: the read
/// counts it from the rows, and marks it `counting`. So `false` means that the answer read the
/// bucket, not that the hour cannot change. Break: count only the hour of now, and the late row is
/// not in the answer.
#[test]
fn a_late_row_makes_a_folded_hour_live_again() {
    let log = log();
    let before = HOUR - HOUR_MS;
    log.write(&[asked(before + 1, 1, 1, 0, Source::Forwarded)]);
    log.fold();
    let seen = |log: &Log| -> Vec<(u64, bool)> {
        log.reader
            .hourly_at(before, before, NOW)
            .unwrap()
            .iter()
            .map(|hour| (hour.queries, hour.counting))
            .collect()
    };
    assert_eq!(seen(&log), [(1, false)]);
    log.write(&[asked(before + 2, 2, 1, 0, Source::Forwarded)]);
    assert_eq!(seen(&log), [(2, true)]);
}
