//! The fold of the hours on a snapshot of its own (`telemetry/folding.rs`, ADR-325): the thread
//! reads, the writer goes on writing rows, and a publication writes only what is still true.
//!
//! The tests turn a [`Folding`] by hand on the connection of a [`Log`], as the writer loop does,
//! and hold its thread at the points of [`held::Stop`]. One test runs the writer loop itself.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use super::folding::Folding;
use super::live_tests::{HOUR, Log, asked, log};
use super::*;
use held::Stop;

/// The second hour of the tests.
const NEXT: i64 = HOUR + HOUR_MS;

/// Turn the writer until a pass answers, ten seconds at most, and say what its answer did.
fn answered(folding: &mut Folding, log: &Log) -> &'static str {
    for _ in 0..2000 {
        folding.turn(&log.writer, &log.privacy);
        if let Some(outcome) = folding.take_outcome() {
            return outcome;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("no pass answered in ten seconds");
}

/// The bucket of `hour`: its questions and its three percentiles.
fn bucket(connection: &Connection, hour: i64) -> Option<[i64; 4]> {
    connection
        .query_row(
            "SELECT queries, p50_us, p95_us, p99_us FROM stats_hourly WHERE hour = ?1",
            [hour],
            |row| Ok([row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?]),
        )
        .optional()
        .unwrap()
}

/// The keys of a list of `hour`, in order.
fn keys(connection: &Connection, table: &str, hour: i64) -> Vec<String> {
    let column = if table == "stats_clients" {
        "client"
    } else {
        "name"
    };
    connection
        .prepare(&format!(
            "SELECT {column} FROM {table} WHERE hour = ?1 ORDER BY {column}"
        ))
        .unwrap()
        .query_map([hour], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// Questions of `hour` from the clients `from..=to`, each of a name of its own.
fn questions(hour: i64, from: u8, to: u8) -> Vec<QueryRow> {
    (from..=to)
        .map(|client| asked(hour + i64::from(client), client, 1, 0, Source::Forwarded))
        .collect()
}

/// A redaction of the names, with or without the purge of the lists, as the writer runs it.
fn redact_names(log: &Log, folding: &mut Folding, purge: bool) -> Result<usize, StoreError> {
    let (done, answer) = std::sync::mpsc::channel();
    let work = Work::Redact {
        column: Column::Name,
        purge,
        who: String::from("test"),
        at: 1,
        live: Arc::clone(&log.live),
        done,
    };
    let mut scrub = scrub::Scrub::owed_at_start();
    do_work(
        &log.writer,
        work,
        &log.privacy,
        &mut scrub,
        folding,
        &log.path,
    );
    answer.recv().unwrap()
}

/// The writer commits the rows that come while a thread reads a pass, here held after its
/// `pending` on a backlog. Break: run `pending` on the writer, with its hold, and no row that
/// comes meanwhile commits.
#[test]
fn the_writer_commits_rows_while_a_pass_reads() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    // No pass takes the stops before the switches are known. Made after the store, so a failure
    // drops it first and lets a held writer go.
    let held = held::at(&dir.path().join(FILE), &[Stop::Pending]);
    telemetry.store.reload(Retention::default(), true, true);
    for hour in 0..3 {
        for row in questions(HOUR + hour * HOUR_MS, 1, 200) {
            telemetry.log.record(row);
        }
    }
    held.reached(Stop::Pending);

    for row in questions(HOUR + 3 * HOUR_MS, 1, 100) {
        telemetry.log.record(row);
    }
    let reader = telemetry.store.reader().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while reader.count().unwrap() < 700 {
        assert!(
            Instant::now() < deadline,
            "the rows did not commit while the pass read"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    held.go();
    telemetry.store.fold_now(&telemetry.log).unwrap();
    let writer = Connection::open(telemetry.store.path()).unwrap();
    assert_eq!(bucket(&writer, HOUR + 3 * HOUR_MS).unwrap()[0], 100);
}

/// Every pass with rows goes to the thread, a large one too: 25 hours of one row, and 60,000
/// more rows in the first, are 24 ids past the watermark. The writer writes nothing until the
/// thread answers, and then the 24 hours with all their rows, to the 24th row. Break: fold on the
/// writer where fewer than 50,000 ids wait, as the first plan did, and the bucket is there before
/// the thread answers.
#[test]
fn every_pass_with_rows_goes_to_the_thread() {
    let log = log();
    let rows: Vec<QueryRow> = (0..25)
        .map(|hour| asked(HOUR + hour * HOUR_MS, 1, 1, 0, Source::Forwarded))
        .collect();
    log.write(&rows);
    let busy: Vec<QueryRow> = (0..60_000)
        .map(|at| asked(HOUR + 100 + at, 2, 1, 0, Source::Forwarded))
        .collect();
    log.write(&busy);
    let held = held::at(&log.path, &[Stop::Opened]);
    let mut folding = Folding::new(&log.path);

    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::Opened);
    assert!(folding.reading());
    assert_eq!(log.buckets(), 0, "the writer folded");
    held.go();
    assert_eq!(answered(&mut folding, &log), "written");
    assert!(held.ended(), "the read of the thread failed");
    assert_eq!(log.buckets(), 24);
    assert_eq!(bucket(&log.writer, HOUR).unwrap()[0], 60_001);
    assert_eq!(log.watermark(), Some(24));
}

/// A pass reads one snapshot. Rows that come while it is held inside its first hour reach
/// neither the list of that hour nor the bucket of the next, which keeps its two questions of
/// 100 and 200 µs. The watermark moves to the last row of the snapshot, the 6th, so the next pass
/// folds the rows that came. Breaks: read with no read transaction, and the late name is in the
/// list; publish the largest id of the file, and the next pass folds nothing.
#[test]
fn a_pass_reads_one_snapshot_and_publishes_its_last_row() {
    let log = log();
    log.write(&questions(HOUR, 1, 4));
    log.write(&questions(NEXT, 1, 2));
    let held = held::at(&log.path, &[Stop::InHour]);
    let mut folding = Folding::new(&log.path);

    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::InHour);
    log.write(&[
        QueryRow {
            name: Some(String::from("late.example.")),
            ..asked(HOUR + 50, 9, 1, 0, Source::Forwarded)
        },
        asked(NEXT + 50, 90, 1, 0, Source::Forwarded),
    ]);
    held.go();
    assert_eq!(answered(&mut folding, &log), "written");

    assert_eq!(
        keys(&log.writer, "stats_domains", HOUR),
        [
            "host1.example.",
            "host2.example.",
            "host3.example.",
            "host4.example."
        ]
    );
    assert_eq!(bucket(&log.writer, NEXT), Some([2, 100, 200, 200]));
    assert_eq!(log.watermark(), Some(6));

    folding.due_now();
    assert_eq!(answered(&mut folding, &log), "written");
    assert!(keys(&log.writer, "stats_domains", HOUR).contains(&String::from("late.example.")));
    assert_eq!(bucket(&log.writer, NEXT), Some([3, 200, 9000, 9000]));
    assert_eq!(log.watermark(), Some(8));
}

/// A reader at the point between the write of a bucket and the write of its lists sees the old
/// bucket, the old lists and the old watermark: the publication is one transaction. Break: commit
/// at that point, and the reader sees the new bucket.
#[test]
fn a_reader_sees_a_publication_whole() {
    let log = log();
    log.write(&questions(HOUR, 1, 4));
    log.fold();
    log.write(&questions(HOUR, 5, 6));
    let path = log.path.clone();
    let looked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw = Arc::clone(&looked);
    between_writes::set(move || {
        let reader =
            Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        assert_eq!(bucket(&reader, HOUR).unwrap()[0], 4);
        assert_eq!(keys(&reader, "stats_domains", HOUR).len(), 4);
        let watermark: i64 = reader
            .query_row("SELECT folded_rowid FROM stats_watermark", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(watermark, 4);
        saw.store(true, Ordering::SeqCst);
    });
    let mut folding = Folding::new(&log.path);
    let outcome = answered(&mut folding, &log);
    between_writes::clear();

    assert_eq!(outcome, "written");
    assert!(looked.load(Ordering::SeqCst), "the reader did not look");
    assert_eq!(bucket(&log.writer, HOUR).unwrap()[0], 6);
    assert_eq!(keys(&log.writer, "stats_domains", HOUR).len(), 6);
}

/// A pass that a thread read before a redaction with the purge of the lists is dropped, so no
/// name that the redaction cleared comes back in a list. The next pass starts at once, and reads
/// the rows as the redaction left them. Break: no check of the generation, and the lists hold the
/// names of the snapshot again.
#[test]
fn a_pass_read_before_a_purge_is_dropped() {
    let log = log();
    log.write(&questions(HOUR, 1, 4));
    let held = held::at(&log.path, &[Stop::Pending]);
    let mut folding = Folding::new(&log.path);
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::Pending);
    assert_eq!(redact_names(&log, &mut folding, true).unwrap(), 4);
    held.go();

    assert_eq!(
        answered(&mut folding, &log),
        "a redaction or a fold came after the read"
    );
    assert_eq!(log.watermark(), None);
    assert_eq!(answered(&mut folding, &log), "written");
    assert_eq!(bucket(&log.writer, HOUR).unwrap()[0], 4);
    assert_eq!(keys(&log.writer, "stats_domains", HOUR), ["other"]);
    assert_eq!(
        keys(&log.writer, "stats_blocked", HOUR),
        Vec::<String>::new()
    );
}

/// A redaction that fails, here at its clear of the rows, drops the pass that a thread read
/// before it, as one that commits does.
/// Break: move the generation for a redaction that commits alone, and the pass is written.
#[test]
fn a_pass_read_before_a_failed_purge_is_dropped() {
    let log = log();
    log.write(&questions(HOUR, 1, 4));
    log.writer
        .execute_batch(
            "CREATE TRIGGER fail_redaction BEFORE UPDATE ON queries
             BEGIN SELECT RAISE(ABORT, 'a test fails the redaction'); END;",
        )
        .unwrap();
    let held = held::at(&log.path, &[Stop::Pending]);
    let mut folding = Folding::new(&log.path);
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::Pending);
    redact_names(&log, &mut folding, true).unwrap_err();
    held.go();

    assert_eq!(
        answered(&mut folding, &log),
        "a redaction or a fold came after the read"
    );
    assert_eq!(log.watermark(), None);
}

/// A pass that a thread read with `store_names` on is dropped where the switch is off at the
/// publication, so no list of names is built after the switch went off. The next pass folds the
/// bucket with no list of names. Break: no check of the switches, and the list is written.
#[test]
fn a_pass_read_with_other_switches_is_dropped() {
    let log = log();
    log.write(&questions(HOUR, 1, 4));
    let held = held::at(&log.path, &[Stop::Pending]);
    let mut folding = Folding::new(&log.path);
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::Pending);
    log.privacy.set(false, true);
    held.go();

    assert_eq!(
        answered(&mut folding, &log),
        "the privacy switches changed after the read"
    );
    assert_eq!(answered(&mut folding, &log), "written");
    assert_eq!(bucket(&log.writer, HOUR).unwrap()[0], 4);
    assert_eq!(
        keys(&log.writer, "stats_domains", HOUR),
        Vec::<String>::new()
    );
    assert_eq!(keys(&log.writer, "stats_clients", HOUR).len(), 4);
}

/// A pass whose watermark moved after its snapshot is dropped, so the watermark never goes back
/// to the one of the snapshot. Here a fold that the generation does not see moves it. Break: no
/// check of the watermark, and the publication sets it back from 6 to 4.
#[test]
fn a_pass_whose_watermark_moved_is_dropped() {
    let log = log();
    log.write(&questions(HOUR, 1, 4));
    let held = held::at(&log.path, &[Stop::Pending]);
    let mut folding = Folding::new(&log.path);
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::Pending);
    log.write(&questions(HOUR, 5, 6));
    log.fold();
    held.go();

    assert_eq!(
        answered(&mut folding, &log),
        "the watermark moved after the read"
    );
    assert_eq!(log.watermark(), Some(6));
    assert_eq!(bucket(&log.writer, HOUR).unwrap()[0], 6);
}

/// Set the count of the pages of the lists from a measure on the writer, as a small file does.
fn settle_on_the_writer(log: &Log) {
    let at = pages::Count::read(&log.writer).unwrap();
    let measured =
        share::lists_bytes(&log.writer).unwrap() / pages::number(&log.writer, "page_size").unwrap();
    assert!(pages::settle(&log.writer, at, measured).unwrap());
}

/// The pages of the lists of the file, by `dbstat`.
fn dbstat_pages(connection: &Connection) -> i64 {
    connection
        .query_row(
            "SELECT COALESCE(SUM(pgsize), 0) / (SELECT page_size FROM pragma_page_size())
               FROM dbstat WHERE name IN
                 (SELECT name FROM sqlite_schema
                   WHERE tbl_name IN ('stats_domains', 'stats_clients', 'stats_blocked'))",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// A publication counts the pages of its lists in the layout of the writer's file at that
/// moment. With the count known, the count is the pages that `dbstat` finds after it. After a
/// forget and a `VACUUM` while the thread read, the count stays unknown, and the measure that
/// sets it again finds the pages of `dbstat` too. Break: write a list of a publication outside
/// the measure, and the count is short.
#[test]
fn a_publication_counts_the_pages_of_the_lists() {
    let log = log();
    let named = |hour: i64, many: i64| -> Vec<QueryRow> {
        (0..many)
            .map(|at| QueryRow {
                name: Some(format!("n{at}.{}.example.", "x".repeat(80))),
                ..asked(hour + at, 1, 1, 0, Source::Forwarded)
            })
            .collect()
    };
    log.write(&named(HOUR, 300));
    log.fold();
    settle_on_the_writer(&log);

    log.write(&named(NEXT, 300));
    let mut folding = Folding::new(&log.path);
    assert_eq!(answered(&mut folding, &log), "written");
    let count = pages::Count::read(&log.writer).unwrap();
    assert!(count.known);
    assert_eq!(count.pages, dbstat_pages(&log.writer));

    log.write(&named(NEXT + HOUR_MS, 300));
    let held = held::at(&log.path, &[Stop::Pending]);
    folding.due_now();
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::Pending);
    pages::forget(&log.writer).unwrap();
    log.writer.execute_batch("VACUUM").unwrap();
    pages::forget(&log.writer).unwrap();
    held.go();
    assert_eq!(answered(&mut folding, &log), "written");
    assert!(!pages::Count::read(&log.writer).unwrap().known);
    settle_on_the_writer(&log);
    let count = pages::Count::read(&log.writer).unwrap();
    assert_eq!(count.pages, dbstat_pages(&log.writer));
}

/// A publication keeps the rules of retention as the fold of the writer does. A bucket that the
/// prune removed while the thread read comes back with its late row, and the next prune removes
/// it again. A list that a cut removed comes back where its hour was folded, and stays cut where
/// it was not. Break: skip an hour whose bucket the prune removed after the read, and the late
/// row is in no bucket.
#[test]
fn a_publication_after_a_prune_keeps_the_retention() {
    let log = log();
    log.write(&questions(HOUR, 1, 2));
    log.write(&questions(NEXT, 1, 2));
    log.fold();
    log.write(&questions(HOUR, 3, 3));
    let held = held::at(&log.path, &[Stop::Pending]);
    let mut folding = Folding::new(&log.path);
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::Pending);
    prune_buckets_before(&log.writer, HOUR + 1).unwrap();
    assert_eq!(bucket(&log.writer, HOUR), None);
    log.writer
        .execute("DELETE FROM stats_domains WHERE hour = ?1", [NEXT])
        .unwrap();
    pages::forget(&log.writer).unwrap();
    held.go();

    assert_eq!(answered(&mut folding, &log), "written");
    assert_eq!(bucket(&log.writer, HOUR).unwrap()[0], 3);
    assert_eq!(keys(&log.writer, "stats_domains", HOUR).len(), 3);
    assert_eq!(
        keys(&log.writer, "stats_domains", NEXT),
        Vec::<String>::new()
    );
    prune_buckets_before(&log.writer, HOUR + 1).unwrap();
    assert_eq!(bucket(&log.writer, HOUR), None);
}

/// A publication that fails writes nothing: a reopen finds no bucket and the old watermark. The
/// next pass writes. Break: leave the transaction open where the write fails, and the next
/// publication cannot begin.
#[test]
fn a_failed_publication_writes_nothing_and_the_next_pass_writes() {
    let log = log();
    log.write(&questions(HOUR, 1, 4));
    log.writer
        .execute_batch(
            "CREATE TRIGGER fail_bucket BEFORE INSERT ON stats_hourly
             BEGIN SELECT RAISE(ABORT, 'a test fails the publication'); END;",
        )
        .unwrap();
    let mut folding = Folding::new(&log.path);
    assert_eq!(answered(&mut folding, &log), "failed");
    let reopened = Connection::open(&log.path).unwrap();
    assert_eq!(bucket(&reopened, HOUR), None);
    let watermark: Option<i64> = reopened
        .query_row("SELECT folded_rowid FROM stats_watermark", [], |row| {
            row.get(0)
        })
        .optional()
        .unwrap();
    assert_eq!(watermark, None);

    reopened.execute_batch("DROP TRIGGER fail_bucket").unwrap();
    folding.due_now();
    assert_eq!(answered(&mut folding, &log), "written");
    assert_eq!(bucket(&reopened, HOUR).unwrap()[0], 4);
}

/// A thread that cannot start leaves the pass to the next one: the writer folds nothing itself.
/// The next pass folds. Break: fold on the writer where the thread cannot start, and the bucket
/// is there at once.
#[test]
fn a_thread_that_cannot_start_folds_at_the_next_pass() {
    let log = log();
    log.write(&questions(HOUR, 1, 4));
    let mut folding = Folding::new(&log.path);
    held::fail_next_start();
    folding.turn(&log.writer, &log.privacy);
    assert!(!folding.reading());
    assert_eq!(log.buckets(), 0);
    assert_eq!(folding.take_outcome(), None);

    folding.due_now();
    assert_eq!(answered(&mut folding, &log), "written");
    assert_eq!(bucket(&log.writer, HOUR).unwrap()[0], 4);
}

/// A hook of the tests between the write of a bucket and the write of its lists, on this thread.
pub(super) mod between_writes {
    use std::cell::RefCell;

    thread_local! {
        static HOOK: RefCell<Option<Box<dyn Fn()>>> = RefCell::new(None);
    }

    pub(crate) fn set(hook: impl Fn() + 'static) {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    pub(crate) fn clear() {
        HOOK.with(|slot| *slot.borrow_mut() = None);
    }

    pub(in crate::telemetry) fn run() {
        HOOK.with(|slot| {
            if let Some(hook) = slot.borrow().as_ref() {
                hook();
            }
        });
    }
}

/// The points where a test holds the thread of a pass. A test asks for the stops of the next
/// thread of a file; the thread takes them at its start, and stops once at each.
pub(super) mod held {
    use std::cell::{Cell, RefCell};
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::time::Duration;

    /// Where the thread stops.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Stop {
        /// After the open of its connection, before its read transaction.
        Opened,
        /// After `pending`, inside the read transaction.
        Pending,
        /// Inside the read of the first hour with questions, between its bucket and its lists.
        InHour,
        /// After the close of its connection, before the answer.
        Answer,
    }

    /// The side of the test.
    pub(crate) struct Held {
        reached: Receiver<Stop>,
        go: Sender<()>,
        ended: Receiver<bool>,
    }

    impl Held {
        /// Wait, ten seconds at most, for the thread to reach `stop`.
        pub(crate) fn reached(&self, stop: Stop) {
            let at = self
                .reached
                .recv_timeout(Duration::from_secs(10))
                .expect("the thread did not reach its stop");
            assert_eq!(at, stop);
        }

        /// Let the thread go on from its stop.
        pub(crate) fn go(&self) {
            let _ = self.go.send(());
        }

        /// Wait, ten seconds at most, for the end of the thread, and say whether its read
        /// worked.
        pub(crate) fn ended(&self) -> bool {
            self.ended
                .recv_timeout(Duration::from_secs(10))
                .expect("the thread did not end")
        }
    }

    /// The side of the thread.
    #[derive(Debug)]
    pub(crate) struct Points {
        stops: Vec<Stop>,
        reached: Sender<Stop>,
        go: Receiver<()>,
        ended: Sender<bool>,
    }

    static WAITING: Mutex<Vec<(PathBuf, Points)>> = Mutex::new(Vec::new());

    thread_local! {
        static CURRENT: RefCell<Option<Points>> = const { RefCell::new(None) };
        static FAIL_START: Cell<bool> = const { Cell::new(false) };
    }

    /// Hold the next thread of the file at `path` at each of `stops`.
    pub(crate) fn at(path: &Path, stops: &[Stop]) -> Held {
        let (reached_point, reached) = channel();
        let (go, go_point) = channel();
        let (ended_point, ended) = channel();
        let points = Points {
            stops: stops.to_vec(),
            reached: reached_point,
            go: go_point,
            ended: ended_point,
        };
        WAITING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((path.to_path_buf(), points));
        Held { reached, go, ended }
    }

    pub(in crate::telemetry) fn take(path: &Path) -> Option<Points> {
        let mut waiting = WAITING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let at = waiting.iter().position(|(of, _)| of == path)?;
        Some(waiting.swap_remove(at).1)
    }

    /// Make the stops of `points` the stops of this thread.
    pub(in crate::telemetry) fn install(points: Option<Points>) {
        CURRENT.with(|current| *current.borrow_mut() = points);
    }

    /// Stop here where this thread was asked to, once.
    pub(in crate::telemetry) fn stop(stop: Stop) {
        CURRENT.with(|current| {
            let mut current = current.borrow_mut();
            let Some(points) = current.as_mut() else {
                return;
            };
            let Some(at) = points.stops.iter().position(|&of| of == stop) else {
                return;
            };
            points.stops.remove(at);
            let _ = points.reached.send(stop);
            let _ = points.go.recv();
        });
    }

    /// Say that the thread ends, and whether its read worked.
    pub(in crate::telemetry) fn finish(worked: bool) {
        if let Some(points) = CURRENT.with(|current| current.borrow_mut().take()) {
            let _ = points.ended.send(worked);
        }
    }

    /// Fail the next start of a thread on this thread.
    pub(crate) fn fail_next_start() {
        FAIL_START.with(|fail| fail.set(true));
    }

    pub(in crate::telemetry) fn fail_a_start() -> Option<std::io::Error> {
        FAIL_START
            .with(|fail| fail.replace(false))
            .then(|| std::io::Error::other("a test fails the start of the thread"))
    }
}
