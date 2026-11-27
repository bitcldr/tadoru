//! The hours that a read counts from the rows that the folding has not reached.
//! No writer thread runs here: the
//! rows go in and the folds run on a connection of the test, so no pass of the writer folds an
//! hour that a test means to read from its rows.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rusqlite::{OptionalExtension, params};

use super::live::Known;
use super::*;
use crate::QueryFacts;
use crate::fold::aggregate;
use crate::reader::between_reads;
use crate::testing as t;
use crate::writer::write_batch;

/// The start of the hour of the tests, in milliseconds since the Unix epoch.
pub(super) const HOUR: i64 = 400 * 24 * HOUR_MS;

/// A moment half way through [`HOUR`].
pub(super) const NOW: i64 = HOUR + HOUR_MS / 2;

/// [`LIVE_EVERY`] in milliseconds.
pub(super) const EVERY: i64 = 10_000;

/// A query log with no writer thread: a connection that writes and folds as the writer does, and a
/// reader on its own connection that shares the switches and the live state of the store.
pub(super) struct Log {
    _dir: tempfile::TempDir,
    pub(super) path: PathBuf,
    pub(super) writer: Connection,
    pub(super) privacy: Arc<Switches>,
    pub(super) live: Arc<Live>,
    pub(super) reader: Reader,
}

pub(super) fn log() -> Log {
    log_with(Live::default())
}

pub(super) fn log_with(live: Live) -> Log {
    log_in(tempfile::tempdir().unwrap(), live)
}

/// [`log_with`] in `dir`, where a test can make the file first, of its own page size.
pub(super) fn log_in(dir: tempfile::TempDir, live: Live) -> Log {
    let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    let path = telemetry.store.path().unwrap().to_path_buf();
    drop(telemetry);
    let privacy = Arc::new(Switches::default());
    privacy.set(crate::Privacy::STORE_ALL);
    let live = Arc::new(live);
    let reader = Reader {
        connection: Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap()
            .into(),
        privacy: Arc::clone(&privacy),
        live: Arc::clone(&live),
    };
    Log {
        _dir: dir,
        writer: Connection::open(&path).unwrap(),
        path,
        privacy,
        live,
        reader,
    }
}

impl Log {
    pub(super) fn write(&self, rows: &[QueryRow]) {
        self.try_write(rows).unwrap();
    }

    pub(super) fn try_write(&self, rows: &[QueryRow]) -> Result<(), StoreError> {
        write_batch(&self.writer, rows, &self.privacy, &self.live)
    }

    pub(super) fn fold(&self) {
        aggregate(&self.writer, &self.privacy).unwrap();
    }

    pub(super) fn watermark(&self) -> Option<i64> {
        self.writer
            .query_row(
                "SELECT folded_rowid FROM stats_watermark WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .unwrap()
    }

    pub(super) fn buckets(&self) -> i64 {
        self.writer
            .query_row("SELECT COUNT(*) FROM stats_hourly", [], |row| row.get(0))
            .unwrap()
    }

    /// Another reader of the same file, with the same switches and the same live state, for a
    /// read on another thread.
    pub(super) fn second_reader(&self) -> Reader {
        Reader {
            connection: Connection::open_with_flags(
                &self.path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap()
            .into(),
            privacy: Arc::clone(&self.privacy),
            live: Arc::clone(&self.live),
        }
    }
}

/// A question at `at` from `client`, of `qtype`, answered by `source` with `rcode` over UDP.
pub(super) fn asked(
    at: i64,
    client: u8,
    qtype: u16,
    rcode: u16,
    source: Source,
) -> QueryFacts<'static> {
    QueryFacts {
        client: Some(IpAddr::from([192, 0, 2, client])),
        name: Some(t::name(&format!("host{client}.example."))),
        transport: Some(Transport::Udp),
        authoritative: Some(false),
        elapsed: std::time::Duration::from_micros(u64::from(client) * 100),
        ..t::facts(at, qtype, rcode, source)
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
        t::row(asked(HOUR + 1, 1, 1, 0, Source::Forwarded)),
        t::row(asked(HOUR + 2, 2, 28, 0, Source::Cache)),
        t::row(asked(HOUR + 3, 2, 1, 2, Source::Recursed)),
        t::row(asked(HOUR + 4, 3, 65, 3, Source::Blocked)),
        t::row(asked(HOUR + 5, 3, 1, 0, Source::Stale)),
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
    log.write(&[t::row(asked(ago(3) + 1, 1, 1, 0, Source::Forwarded))]);
    log.fold();
    // The row of two hours ago is written last, late into its hour, so the walk from the first
    // row of the two clock hours meets it.
    log.write(&[
        t::row(asked(ago(3) + 2, 1, 1, 0, Source::Forwarded)),
        t::row(asked(ago(1) + 1, 1, 1, 0, Source::Forwarded)),
        t::row(asked(ago(1) + 2, 2, 1, 0, Source::Forwarded)),
        t::row(asked(ago(2) + 1, 1, 1, 0, Source::Forwarded)),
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
        t::row(asked(HOUR + 1, 1, 1, 0, Source::Forwarded)),
        t::row(asked(HOUR + 2, 2, 1, 0, Source::Forwarded)),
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
        t::row(asked(HOUR + 1, 1, 1, 0, Source::Forwarded)),
        t::row(asked(HOUR + 2, 2, 1, 0, Source::Forwarded)),
    ]);
    log.fold();
    log.privacy.set(crate::Privacy {
        store_names: true,
        store_clients: false,
    });
    log.write(&[
        t::row(asked(HOUR - HOUR_MS + 1, 4, 1, 0, Source::Forwarded)),
        t::row(asked(HOUR + 3, 3, 1, 0, Source::Forwarded)),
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
    log.write(&[t::row(QueryFacts {
        kind: Kind::Update,
        ..t::facts(HOUR + 1, 6, 0, Source::Local)
    })]);
    assert_eq!(log.reader.hourly_at(HOUR, HOUR, NOW).unwrap(), []);
    log.fold();
    assert_eq!(log.buckets(), 0, "control: the fold deletes the bucket");
}

/// A row written late into an hour that a fold has reached makes the hour live again: the read
/// counts it from the rows, and marks it `counting`. So `false` means that the answer read the
/// bucket, not that the hour cannot change. The second read comes [`LIVE_EVERY`] after the first,
/// so it does not reuse the count of the first. Break: count only the hour of now, and the late row
/// is not in the answer.
#[test]
fn a_late_row_makes_a_folded_hour_live_again() {
    let log = log();
    let before = HOUR - HOUR_MS;
    log.write(&[t::row(asked(before + 1, 1, 1, 0, Source::Forwarded))]);
    log.fold();
    let seen = |log: &Log, now: i64| -> Vec<(u64, bool)> {
        log.reader
            .hourly_at(before, before, now)
            .unwrap()
            .iter()
            .map(|hour| (hour.queries, hour.counting))
            .collect()
    };
    assert_eq!(seen(&log, NOW), [(1, false)]);
    log.write(&[t::row(asked(before + 2, 2, 1, 0, Source::Forwarded))]);
    assert_eq!(seen(&log, NOW + EVERY), [(2, true)]);
}

/// The hour, the questions and `counting` of each hour of a read.
pub(super) fn seen(reader: &Reader, from: i64, to: i64, now: i64) -> Vec<(i64, u64, bool)> {
    reader
        .hourly_at(from, to, now)
        .unwrap()
        .iter()
        .map(|hour| (hour.hour, hour.queries, hour.counting))
        .collect()
}

/// `n` questions in [`HOUR`], one millisecond apart from `start`.
pub(super) fn questions(log: &Log, start: i64, n: usize) {
    let rows: Vec<QueryRow> = (0..n)
        .map(|at| {
            asked(
                HOUR + start + i64::try_from(at).unwrap(),
                1,
                1,
                0,
                Source::Forwarded,
            )
        })
        .map(t::row)
        .collect();
    log.write(&rows);
}

/// The rows of an hour are counted up to [`LIVE_ROWS`] and no further: at the bound less one and at
/// the bound the hour comes from its rows, and past it from its bucket of three folded rows,
/// marked `counting`. Break: `>=` for `>` in the check, and the hour at the bound answers 3.
#[test]
fn the_bound_holds_at_its_edge() {
    for (rows, answered) in [(9, 9), (10, 10), (11, 3)] {
        let log = log_with(Live::bounded(10));
        questions(&log, 1, 3);
        log.fold();
        questions(&log, 10, rows - 3);
        assert_eq!(
            seen(&log.reader, HOUR, HOUR, NOW),
            [(HOUR, answered, true)],
            "{rows} rows"
        );
    }
}

/// The steps of SQLite that one read takes, through the progress handler. The schema is read
/// first, so its steps, which grow with each table of a migration, are not the read's.
fn steps(log: &mut Log, now: i64) -> (Vec<(i64, u64, bool)>, usize) {
    log.reader
        .connection
        .query_row("SELECT COUNT(*) FROM sqlite_schema", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap();
    let steps = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = Arc::clone(&steps);
    crate::guard::put_handler(&mut log.reader.connection, 1, move || {
        counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        false
    })
    .unwrap();
    let answer = seen(&log.reader, HOUR - HOUR_MS, HOUR, now);
    log.reader
        .connection
        .progress_handler(1, None::<fn() -> bool>)
        .unwrap();
    (answer, steps.load(std::sync::atomic::Ordering::Relaxed))
}

/// The work of a read does not grow with the rows of a live hour past the bound, folded or not,
/// nor with older rows past a watermark of 0. 5000 rows in the hour of now and a bound of 100: a
/// read that walked them would take tens of thousands of steps. The rows go in past the writer, so
/// the store knows none of them, as after a restart. Break: drop the `LIMIT` of the probe, and
/// every case takes more. A second: drop the bound of the walk of the key, and the case of the
/// watermark at 0 does.
#[test]
fn the_work_of_a_read_has_a_bound() {
    let many = |log: &Log, first: i64, n: i64| {
        log.writer
            .execute(
                "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < ?2 - 1)
                 INSERT INTO queries (at, qtype, rcode, answers, elapsed_us, source)
                 SELECT ?1 + i, 1, 0, 0, 0, 'forwarded' FROM n",
                params![first, n],
            )
            .unwrap();
    };
    let bound = 2_000;

    // Past the watermark at 0: 20 000 older rows, then 5000 in the hour of now.
    let mut log = log_with(Live::bounded(100));
    many(&log, HOUR - 5 * HOUR_MS, 20_000);
    many(&log, HOUR + 1, 5_000);
    let (answer, taken) = steps(&mut log, NOW);
    assert_eq!(answer, [], "control: no bucket, and too many rows to count");
    assert!(taken < bound, "a watermark at 0 took {taken} steps");

    // Folded to the last row, and folded with one row waiting.
    log.fold();
    let (answer, taken) = steps(&mut log, NOW);
    assert_eq!(answer, [(HOUR, 5_000, true)]);
    assert!(taken < bound, "a folded log took {taken} steps");
    log.write(&[t::row(asked(HOUR + 9_000, 1, 1, 0, Source::Forwarded))]);
    let (answer, taken) = steps(&mut log, NOW);
    assert_eq!(
        answer,
        [(HOUR, 5_000, true)],
        "the bucket, short of its row"
    );
    assert!(taken < bound, "an hour past the bound took {taken} steps");
}

/// An hour past the bound that the folding has reached reads as folded, though more rows wait in
/// another hour than one walk of the bound reads. The hour before the hour of now holds 11 folded
/// rows with a bound of 10, and 11 rows wait in an older hour: the writer wrote down that none of
/// them is in the hour. A store that starts again knows none of it, and the hour answers as one
/// that may wait, which is the control. Break: answer `None` from what the writer wrote down, and
/// the hour reads `counting`.
#[test]
fn an_hour_past_the_bound_that_is_folded_reads_as_folded() {
    let before = HOUR - HOUR_MS;
    let rows = |start: i64| -> Vec<QueryRow> {
        (0..11)
            .map(|at| asked(start + at, 1, 1, 0, Source::Blocked))
            .map(t::row)
            .collect()
    };
    let log = log_with(Live::bounded(10));
    log.write(&rows(before + 1));
    log.fold();
    log.write(&rows(HOUR - 5 * HOUR_MS));
    assert_eq!(
        seen(&log.reader, before, before, NOW),
        [(before, 11, false)]
    );

    let again = Reader {
        connection: Connection::open_with_flags(
            &log.path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap()
        .into(),
        privacy: Arc::clone(&log.privacy),
        live: Arc::new(Live::bounded(10)),
    };
    assert_eq!(
        seen(&again, before, before, NOW),
        [(before, 11, true)],
        "control: after a restart"
    );
}

/// What the writer writes down: the runs of ids of each hour, for the rows of this process alone,
/// for its latest eight hours and for the latest 64 runs of an hour. Before any row, for a row
/// before the first of this process, for an hour let go and for a run let go, nothing is known.
/// Break: keep a ninth hour, and the oldest is known. A second: forget the first row, and a
/// watermark before it is known. A third: keep a 65th run, and the first run is known.
#[test]
fn the_writer_writes_down_the_runs_of_each_hour() {
    let live = Live::default();
    let second = HOUR + HOUR_MS;
    let third = HOUR + 2 * HOUR_MS;
    assert_eq!(live.waits(HOUR, 0), Known::Unknown, "nothing written yet");
    for hour in 0..9 {
        live.wrote(HOUR + hour * HOUR_MS, 100 + hour);
    }
    live.wrote(second, 120);
    live.wrote(second, 121);
    assert_eq!(
        live.waits(HOUR, 99),
        Known::Unknown,
        "the oldest hour was let go"
    );
    assert_eq!(
        live.waits(second, 100),
        Known::Runs(vec![(101, 101), (120, 121)])
    );
    assert_eq!(live.waits(second, 120), Known::Runs(vec![(121, 121)]));
    assert_eq!(live.waits(second, 121), Known::Nothing);
    assert_eq!(
        live.waits(HOUR + 20 * HOUR_MS, 99),
        Known::Nothing,
        "an hour with no row"
    );
    assert_eq!(
        live.waits(second, 98),
        Known::Unknown,
        "a row of an earlier process waits"
    );

    // 64 more runs of the third hour, each apart from the one before: its first run goes.
    for run in 0..64 {
        live.wrote(third, 200 + 2 * run);
    }
    assert_eq!(live.waits(third, 101), Known::Unknown, "a run was let go");
    assert!(matches!(live.waits(third, 102), Known::Runs(runs) if runs.len() == 64));
}

/// The previous clock hour with 11 folded rows and a bound of 10. One row of an older hour waits,
/// so the probe runs, and each case is something that the writer wrote down of the hour that the
/// snapshot does not hold. The hour reads as folded each time. Writes go through `write_batch`.
fn a_folded_hour_with(case: impl FnOnce(&Log, i64)) -> Vec<(i64, u64, bool)> {
    let before = HOUR - HOUR_MS;
    let log = log_with(Live::bounded(10));
    let rows: Vec<QueryRow> = (0..11)
        .map(|at| asked(before + 1 + at, 1, 1, 0, Source::Blocked))
        .map(t::row)
        .collect();
    log.write(&rows);
    log.fold();
    case(&log, before);
    seen(&log.reader, before, before, NOW)
}

/// A row of an older hour that waits.
fn older(at: i64) -> QueryRow {
    t::row(asked(HOUR - 5 * HOUR_MS + at, 2, 1, 0, Source::Forwarded))
}

/// A row of the hour that the writer wrote down before its commit, which the snapshot does not hold
/// yet. Break: take a run that the writer wrote down past the watermark as a row that waits, with
/// no look at the snapshot, and the hour reads `counting`.
#[test]
fn a_row_written_down_before_its_commit_is_not_in_the_snapshot() {
    let read = a_folded_hour_with(|log, before| {
        log.write(&[older(1)]);
        log.live.wrote(before, 13);
    });
    assert_eq!(read, [(HOUR - HOUR_MS, 11, false)]);
}

/// A batch of rows of the hour that does not commit puts back what the writer wrote down: the next
/// batch takes its ids again for rows of another hour, and a fold passes the first of them. Break:
/// keep what the failed batch wrote down, and the row of the older hour reads as one of the hour.
#[test]
fn a_batch_that_does_not_commit_puts_back_what_it_wrote_down() {
    let read = a_folded_hour_with(|log, before| {
        log.writer
            .execute_batch(
                "CREATE TEMP TRIGGER refused BEFORE INSERT ON queries WHEN NEW.at = 7
                 BEGIN SELECT RAISE(ABORT, 'refused'); END",
            )
            .unwrap();
        let rows: Vec<QueryRow> = (0..3)
            .map(|at| asked(before + 100 + at, 1, 1, 0, Source::Blocked))
            .chain([asked(7, 1, 1, 0, Source::Blocked)])
            .map(t::row)
            .collect();
        assert!(log.try_write(&rows).is_err(), "control: the batch failed");
        log.writer.execute_batch("DROP TRIGGER refused").unwrap();
        log.write(&[older(1)]);
        log.fold();
        assert_eq!(log.watermark(), Some(12), "control: the ids came again");
        log.write(&[older(2)]);
    });
    assert_eq!(read, [(HOUR - HOUR_MS, 11, false)]);
}

/// A row of the hour that waits, which a prune removed before the fold reached it. Break: take a
/// run that the writer wrote down past the watermark as a row that waits, and the hour reads
/// `counting`.
#[test]
fn a_pruned_row_that_the_writer_wrote_down_does_not_wait() {
    let read = a_folded_hour_with(|log, before| {
        log.write(&[t::row(asked(before + 100, 1, 1, 0, Source::Blocked))]);
        log.writer
            .execute("DELETE FROM queries WHERE id = 12", [])
            .unwrap();
        log.write(&[older(1)]);
    });
    assert_eq!(read, [(HOUR - HOUR_MS, 11, false)]);
}

/// A read writes nothing, though it counts: the bytes of the file and of its log, the watermark
/// and the buckets are the same after three reads. The reader opens the file for
/// writing here, so a write would not fail. Break: write and commit in the count, and the bytes
/// move.
#[test]
fn a_live_read_writes_nothing() {
    let log = log();
    questions(&log, 1, 3);
    log.fold();
    questions(&log, 10, 2);
    let reader = Reader {
        connection: Connection::open(&log.path).unwrap().into(),
        privacy: Arc::clone(&log.privacy),
        live: Arc::clone(&log.live),
    };
    let files = || -> Vec<Vec<u8>> {
        let mut wal = log.path.clone().into_os_string();
        wal.push("-wal");
        [log.path.clone().into_os_string(), wal]
            .iter()
            .map(|file| std::fs::read(file).unwrap_or_default())
            .collect()
    };
    let before = (files(), log.watermark(), log.buckets());
    for later in [0, 1, 2] {
        assert_eq!(seen(&reader, HOUR, HOUR, NOW + later), [(HOUR, 5, true)]);
    }
    assert_eq!((files(), log.watermark(), log.buckets()), before);
}

/// What `second` answers on another reader while `first`, on the reader of `log`, counts the clock
/// hours and holds that count until `second` answered past the deadline of its wait. The count
/// that runs wakes the waiter again and again, so one deadline must hold across the wakeups. The
/// log waits a short time, from [`Live::waiting`]. Answers the first read, then the second.
pub(super) fn past_the_wait<T: Send + 'static>(
    log: &Log,
    first: impl FnOnce(&Reader) -> T,
    second: impl FnOnce(&Reader) -> T + Send + 'static,
) -> (T, T) {
    let shared = Arc::clone(&log.live);
    let answered = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (answer_tx, answer_rx) = std::sync::mpsc::channel();
    let thread = std::sync::Mutex::new(Some((
        log.second_reader(),
        second,
        answer_tx,
        Arc::clone(&answered),
    )));
    super::live::while_counting::set(move || {
        let Some((reader, second, answer_tx, answered)) = thread.lock().unwrap().take() else {
            return;
        };
        let done = Arc::clone(&answered);
        std::thread::spawn(move || {
            answer_tx.send(second(&reader)).unwrap();
            done.store(true, Ordering::SeqCst);
        });
        let began = Instant::now();
        while shared.waiters() != 1 {
            assert!(began.elapsed() < Duration::from_secs(5), "no read waited");
            std::thread::sleep(Duration::from_millis(1));
        }
        while !answered.load(Ordering::SeqCst) {
            assert!(
                began.elapsed() < Duration::from_secs(10),
                "the wait never ended"
            );
            shared.wake();
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    let first = first(&log.reader);
    super::live::while_counting::clear();
    let second = answer_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    (first, second)
}

/// The hour, the questions, `counting` and `behind` of each hour of a read.
fn flags(reader: &Reader, from: i64, to: i64, now: i64) -> Vec<(i64, u64, bool, bool)> {
    reader
        .hourly_at(from, to, now)
        .unwrap()
        .iter()
        .map(|hour| (hour.hour, hour.queries, hour.counting, hour.behind))
        .collect()
}

/// `behind` tells a clock hour that answers its bucket, though rows of it wait, from one counted
/// from its rows. Both are `counting`. An hour counted from its rows is not behind, nor is the
/// hour that holds now once the folding reached all of it, nor a closed hour. Break: mark the
/// counted hours `behind` too, and the first answer reads `true`. A second: leave `behind` out of
/// the hours that the read did not count, and the hour past the bound reads `false`.
#[test]
fn behind_marks_a_clock_hour_that_answers_its_bucket() {
    let older = HOUR - 3 * HOUR_MS;
    let before = HOUR - HOUR_MS;
    let log = log_with(Live::bounded(2));
    log.write(&[
        t::row(asked(older + 1, 1, 1, 0, Source::Forwarded)),
        t::row(asked(before + 1, 1, 1, 0, Source::Forwarded)),
    ]);
    log.fold();
    // Three more rows of the hour before, past the bound of two, and one of the hour of now.
    log.write(&[
        t::row(asked(before + 2, 1, 1, 0, Source::Forwarded)),
        t::row(asked(before + 3, 1, 1, 0, Source::Forwarded)),
        t::row(asked(before + 4, 1, 1, 0, Source::Forwarded)),
        t::row(asked(HOUR + 1, 1, 1, 0, Source::Forwarded)),
    ]);
    assert_eq!(
        flags(&log.reader, older, HOUR, NOW),
        [
            (older, 1, false, false),
            (before, 1, true, true),
            (HOUR, 1, true, false),
        ]
    );

    // After a fold every row is in the buckets: the hour of now is still counting, and no hour is
    // behind. The hour before, read two hours on, is closed.
    log.fold();
    assert_eq!(
        flags(&log.reader, older, HOUR, NOW + EVERY),
        [
            (older, 1, false, false),
            (before, 4, false, false),
            (HOUR, 1, true, false),
        ]
    );
    assert_eq!(
        flags(&log.reader, before, before, HOUR + 2 * HOUR_MS),
        [(before, 4, false, false)]
    );
}

/// A read that waits past `LIVE_WAIT` answers the bucket of the hour, `behind`, where the read
/// that counts answers the hour from its rows, not `behind`. Break: give the hours of a read that
/// answers the buckets `behind: false`, and the second answer reads `false`.
#[test]
fn a_read_past_the_wait_is_behind() {
    let log = log_with(Live::default().waiting(Duration::from_millis(100)));
    questions(&log, 1, 1);
    log.fold();
    questions(&log, 2, 1);
    let (first, second) = past_the_wait(
        &log,
        |reader| flags(reader, HOUR, HOUR, NOW),
        |reader| flags(reader, HOUR, HOUR, NOW + 1),
    );
    assert_eq!(first, [(HOUR, 2, true, false)]);
    assert_eq!(second, [(HOUR, 1, true, true)]);
}

/// After a restart, `Live` knows no row of the log until the fold passes the first row of the new
/// process. A folded clock hour past the bound then reads `counting` and `behind`, where more rows
/// wait past the watermark than one walk of the key reads: the read cannot tell that the folding
/// reached all of the hour. The rows go in through another `Live`, as before a restart. After a
/// fold of every row the hour reads folded. Break: answer `Known::Nothing` for a process that
/// wrote no row, and the first read is neither `counting` nor `behind`.
#[test]
fn a_folded_hour_past_the_bound_can_read_behind_after_a_restart() {
    let before = HOUR - HOUR_MS;
    let older = HOUR - 3 * HOUR_MS;
    let log = log_with(Live::bounded(2));
    let earlier = Live::default();
    let write = |rows: &[QueryRow]| write_batch(&log.writer, rows, &log.privacy, &earlier).unwrap();
    write(&[
        t::row(asked(before + 1, 1, 1, 0, Source::Forwarded)),
        t::row(asked(before + 2, 1, 1, 0, Source::Forwarded)),
        t::row(asked(before + 3, 1, 1, 0, Source::Forwarded)),
    ]);
    log.fold();
    // Three rows of an older hour past the watermark: more than the walk of two reads.
    write(&[
        t::row(asked(older + 1, 1, 1, 0, Source::Forwarded)),
        t::row(asked(older + 2, 1, 1, 0, Source::Forwarded)),
        t::row(asked(older + 3, 1, 1, 0, Source::Forwarded)),
    ]);
    assert_eq!(
        flags(&log.reader, before, before, NOW),
        [(before, 3, true, true)]
    );
    log.fold();
    assert_eq!(
        flags(&log.reader, before, before, NOW + EVERY),
        [(before, 3, false, false)]
    );
}
