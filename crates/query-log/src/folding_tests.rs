//! The fold of the hours on a snapshot of its own (`folding.rs`): the thread reads, the
//! writer goes on writing rows, and a publication writes only what is still true.
//!
//! The tests turn a [`Folding`] by hand on the connection of a [`Log`], as the writer loop does,
//! and hold its thread at the points of [`held::Stop`]. One test runs the writer loop itself.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use rusqlite::OptionalExtension;

use super::folding::Folding;
use super::live_tests::{HOUR, Log, asked, log};
use super::*;
use crate::QueryFacts;
use crate::prune::buckets::prune_buckets_before;
use crate::prune::rows::prune_beside;
use crate::testing as t;
use crate::writer::{Work, do_work};
use held::Stop;

/// The second hour of the tests.
const NEXT: i64 = HOUR + HOUR_MS;

/// The limits of a log whose write-ahead log can grow by 32 MiB under a pass.
fn roomy() -> Arc<Limits> {
    Arc::new(Limits::new(Retention::default()))
}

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

/// The bands of time of the bucket of `hour`, where it has a bucket with bands.
fn bands_of(connection: &Connection, hour: i64) -> Option<bands::Bands> {
    let blob: Option<Vec<u8>> = connection
        .query_row(
            "SELECT bands FROM stats_hourly WHERE hour = ?1",
            [hour],
            |row| row.get(0),
        )
        .optional()
        .unwrap()
        .flatten();
    blob.map(|blob| bands::Bands::decode(&blob).unwrap())
}

/// The bands of the times `times`, in microseconds.
fn bands_from(times: &[i64]) -> bands::Bands {
    let mut counts = [0; bands::BANDS];
    for elapsed in times {
        counts[bands::band_of(*elapsed)] += 1;
    }
    bands::Bands::new(counts).unwrap()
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
        .map(t::row)
        .collect()
}

/// A redaction of the names, with or without the purge of the lists, as the writer runs it.
fn redact_names(log: &mut Log, folding: &mut Folding, purge: bool) -> Result<usize, StoreError> {
    redact_names_owing(log, folding, purge, &mut scrub::Scrub::owed_at_start())
}

/// [`redact_names`], which owes its scrub to `scrub`.
fn redact_names_owing(
    log: &mut Log,
    folding: &mut Folding,
    purge: bool,
    scrub: &mut scrub::Scrub,
) -> Result<usize, StoreError> {
    let (done, answer) = std::sync::mpsc::channel();
    let work = Work::Redact {
        column: Column::Name,
        purge,
        who: String::from("test"),
        at: 1,
        live: Arc::clone(&log.live),
        done,
    };
    do_work(
        &mut log.writer,
        work,
        &log.privacy,
        scrub,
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
    telemetry
        .store
        .reload(Retention::default(), crate::Privacy::STORE_ALL);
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
    let writer = Connection::open(telemetry.store.path().unwrap()).unwrap();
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
        .map(t::row)
        .collect();
    log.write(&rows);
    let busy: Vec<QueryRow> = (0..60_000)
        .map(|at| asked(HOUR + 100 + at, 2, 1, 0, Source::Forwarded))
        .map(t::row)
        .collect();
    log.write(&busy);
    let held = held::at(&log.path, &[Stop::Opened]);
    let mut folding = Folding::new(&log.path, roomy());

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
/// 100 and 200 µs, in its counts and in its bands: the late answer of 9000 µs, in a band of its
/// own, is in neither. The watermark moves to the last row of the snapshot, the 6th, so the next
/// pass folds the rows that came, and counts the late answer in its band once. Breaks: read with no
/// read transaction, and the late name is in the list; publish the largest id of the file, and the
/// next pass folds nothing.
#[test]
fn a_pass_reads_one_snapshot_and_publishes_its_last_row() {
    let log = log();
    log.write(&questions(HOUR, 1, 4));
    log.write(&questions(NEXT, 1, 2));
    let held = held::at(&log.path, &[Stop::InHour]);
    let mut folding = Folding::new(&log.path, roomy());

    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::InHour);
    log.write(&[
        t::row(QueryFacts {
            name: Some(t::name("late.example.")),
            ..asked(HOUR + 50, 9, 1, 0, Source::Forwarded)
        }),
        t::row(asked(NEXT + 50, 90, 1, 0, Source::Forwarded)),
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
    assert_eq!(bands_of(&log.writer, NEXT), Some(bands_from(&[100, 200])));
    assert_eq!(
        bands_of(&log.writer, HOUR),
        Some(bands_from(&[100, 200, 300, 400]))
    );
    assert_eq!(log.watermark(), Some(6));

    folding.due_now();
    assert_eq!(answered(&mut folding, &log), "written");
    assert!(keys(&log.writer, "stats_domains", HOUR).contains(&String::from("late.example.")));
    assert_eq!(bucket(&log.writer, NEXT), Some([3, 200, 9000, 9000]));
    assert_eq!(
        bands_of(&log.writer, NEXT),
        Some(bands_from(&[100, 200, 9000]))
    );
    assert_eq!(
        bands_of(&log.writer, HOUR),
        Some(bands_from(&[100, 200, 300, 400, 900]))
    );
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
        assert_eq!(bands_of(&reader, HOUR).unwrap().total(), 4);
        assert_eq!(keys(&reader, "stats_domains", HOUR).len(), 4);
        let watermark: i64 = reader
            .query_row("SELECT folded_rowid FROM stats_watermark", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(watermark, 4);
        saw.store(true, Ordering::SeqCst);
    });
    let mut folding = Folding::new(&log.path, roomy());
    let outcome = answered(&mut folding, &log);
    between_writes::clear();

    assert_eq!(outcome, "written");
    assert!(looked.load(Ordering::SeqCst), "the reader did not look");
    assert_eq!(bucket(&log.writer, HOUR).unwrap()[0], 6);
    assert_eq!(bands_of(&log.writer, HOUR).unwrap().total(), 6);
    assert_eq!(keys(&log.writer, "stats_domains", HOUR).len(), 6);
}

/// A pass that a thread read before a redaction with the purge of the lists is dropped, so no
/// name that the redaction cleared comes back in a list, and neither its bands nor its watermark
/// are written. The redaction cancels no pass here, so the check alone drops it. The redaction
/// clears no time, so the next pass writes the same bands. The next pass starts at once, and reads
/// the rows as the redaction left them. Break: no check of the generation, and the lists hold the
/// names of the snapshot again.
#[test]
fn a_pass_read_before_a_purge_is_dropped() {
    let mut log = log();
    log.write(&questions(HOUR, 1, 4));
    let held = held::at(&log.path, &[Stop::Pending]);
    let mut folding = Folding::new(&log.path, roomy());
    folding.keep_reading();
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::Pending);
    assert_eq!(redact_names(&mut log, &mut folding, true).unwrap(), 4);
    held.go();

    assert_eq!(
        answered(&mut folding, &log),
        "a redaction or a fold came after the read"
    );
    assert_eq!(log.watermark(), None);
    assert_eq!(bands_of(&log.writer, HOUR), None);
    assert_eq!(answered(&mut folding, &log), "written");
    assert_eq!(bucket(&log.writer, HOUR).unwrap()[0], 4);
    assert_eq!(
        bands_of(&log.writer, HOUR),
        Some(bands_from(&[100, 200, 300, 400]))
    );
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
    let mut log = log();
    log.write(&questions(HOUR, 1, 4));
    log.writer
        .execute_batch(
            "CREATE TRIGGER fail_redaction BEFORE UPDATE ON queries
             BEGIN SELECT RAISE(ABORT, 'a test fails the redaction'); END;",
        )
        .unwrap();
    let held = held::at(&log.path, &[Stop::Pending]);
    let mut folding = Folding::new(&log.path, roomy());
    folding.keep_reading();
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::Pending);
    redact_names(&mut log, &mut folding, true).unwrap_err();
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
    let mut folding = Folding::new(&log.path, roomy());
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::Pending);
    log.privacy.set(crate::Privacy {
        store_names: false,
        store_clients: true,
    });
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
    let mut folding = Folding::new(&log.path, roomy());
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
            .map(|at| {
                t::row(QueryFacts {
                    name: Some(t::name(&format!("n{at}.{}.example.", "x".repeat(80)))),
                    ..asked(hour + at, 1, 1, 0, Source::Forwarded)
                })
            })
            .collect()
    };
    log.write(&named(HOUR, 300));
    log.fold();
    settle_on_the_writer(&log);

    log.write(&named(NEXT, 300));
    let mut folding = Folding::new(&log.path, roomy());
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
    let mut folding = Folding::new(&log.path, roomy());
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
    let mut folding = Folding::new(&log.path, roomy());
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
    let mut folding = Folding::new(&log.path, roomy());
    held::fail_next_start();
    folding.turn(&log.writer, &log.privacy);
    assert!(!folding.reading());
    assert_eq!(log.buckets(), 0);
    assert_eq!(folding.take_outcome(), None);

    folding.due_now();
    assert_eq!(answered(&mut folding, &log), "written");
    assert_eq!(bucket(&log.writer, HOUR).unwrap()[0], 4);
}

/// Turn the writer until the cancelled pass has ended, ten seconds at most.
fn released(folding: &mut Folding, log: &Log) {
    for _ in 0..2000 {
        folding.turn(&log.writer, &log.privacy);
        if !folding.cancelling() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("the cancelled pass did not end in ten seconds");
}

/// A cancel that comes between two statements of the thread ends the next statement: the
/// progress handler reads it there, where an interrupt with no statement running is lost. Here
/// the thread is held between the bucket and the lists of an hour of 20,000 names. Break: no
/// progress handler, and the read of the hour ends well.
#[test]
fn a_cancel_between_two_statements_ends_the_next_one() {
    let mut log = log();
    let rows: Vec<QueryRow> = (0..20_000)
        .map(|at| {
            t::row(QueryFacts {
                name: Some(t::name(&format!("n{at}.example."))),
                ..asked(HOUR + at, 1, 1, 0, Source::Forwarded)
            })
        })
        .collect();
    log.write(&rows);
    let held = held::at(&log.path, &[Stop::InHour]);
    let mut folding = Folding::new(&log.path, roomy());
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::InHour);
    redact_names(&mut log, &mut folding, false).unwrap();
    assert!(folding.cancelling());
    held.go();

    assert!(!held.ended(), "the read went on past the cancel");
    released(&mut folding, &log);
    assert_eq!(log.buckets(), 0);
}

/// A cancel that comes while the thread opens its connection ends the thread before its read
/// transaction. Break: no check after the open, and the thread reads `pending`, where it stops.
#[test]
fn a_cancel_during_the_open_takes_no_snapshot() {
    let mut log = log();
    log.write(&questions(HOUR, 1, 4));
    let held = held::at(&log.path, &[Stop::Opened, Stop::Pending]);
    let mut folding = Folding::new(&log.path, roomy());
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::Opened);
    redact_names(&mut log, &mut folding, false).unwrap();
    held.go();

    assert!(!held.ended(), "the thread read past the cancel");
}

/// No second pass starts while a cancelled one has not ended, so one snapshot at most holds the
/// log. After a redaction, the next pass starts as soon as the cancelled one ended. Break: go
/// back to no pass at once at the cancel, and a second thread starts while the first is held.
#[test]
fn no_second_pass_starts_while_a_cancelled_one_ends() {
    let mut log = log();
    log.write(&questions(HOUR, 1, 4));
    let held = held::at(&log.path, &[Stop::InHour]);
    let mut folding = Folding::new(&log.path, roomy());
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::InHour);
    redact_names(&mut log, &mut folding, false).unwrap();
    folding.due_now();
    folding.turn(&log.writer, &log.privacy);
    assert!(folding.cancelling());
    assert!(!folding.reading());

    held.go();
    released(&mut folding, &log);
    assert!(folding.reading(), "no pass after the redaction");
    assert_eq!(answered(&mut folding, &log), "written");
}

/// A writer that stops cancels the pass that reads and waits for its thread to end, so no
/// thread of the writer outlives it. The thread here sees the cancel 300 ms late. Break: no wait
/// at the stop, and the thread runs on after the writer returned.
#[test]
fn a_writer_that_stops_waits_for_its_pass() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    let held = held::cancellable(
        &dir.path().join(FILE),
        &[Stop::Pending],
        Duration::from_millis(300),
    );
    telemetry
        .store
        .reload(Retention::default(), crate::Privacy::STORE_ALL);
    held.reached(Stop::Pending);
    drop(telemetry);

    assert!(
        held.ended_now(),
        "the thread of the pass outlived the writer"
    );
}

/// A store 32 KiB under its size, of 2000 rows of the last seconds, held by a pass with an
/// allowance of 1 MiB, and the limits of that store. The thread is held after its `pending`.
fn held_at_its_size(log: &Log) -> (Folding, Retention, held::Held) {
    let now = now_millis();
    let rows: Vec<QueryRow> = (0..2000)
        .map(|at| {
            t::row(QueryFacts {
                name: Some(t::name(&format!("n{at}.{}.example.", "x".repeat(100)))),
                ..asked(now - 10_000 + at, 1, 1, 0, Source::Forwarded)
            })
        })
        .collect();
    log.write(&rows);
    checkpoint(&log.writer);
    let retention = Retention {
        max_bytes: live_bytes(&log.writer, &log.path) + 32 * 1024,
        ..Retention::default()
    };
    let held = held::at(&log.path, &[Stop::Pending]);
    let mut folding = Folding::new(&log.path, Arc::new(Limits::new(retention))).with_bounds(
        1024 * 1024,
        Duration::from_secs(3600),
        Duration::from_secs(3600),
    );
    assert_eq!(folding.allowance(), 1024 * 1024);
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::Pending);
    (folding, retention, held)
}

/// Grow the write-ahead log that the snapshot holds past `bytes` since its start, with commits
/// that change one row: the data stays the size it was.
fn grow_the_log(log: &Log, bytes: u64) {
    let start = wal_bytes(&log.path);
    let deadline = Instant::now() + Duration::from_secs(10);
    while wal_bytes(&log.path) - start < bytes {
        assert!(Instant::now() < deadline, "the log did not grow");
        // The newest row, which no prune of these tests removes.
        let changed = log
            .writer
            .execute(
                "UPDATE queries SET elapsed_us = elapsed_us + 1
                  WHERE id = (SELECT MAX(id) FROM queries)",
                [],
            )
            .unwrap();
        assert_eq!(changed, 1);
    }
}

fn rows_of(log: &Log) -> i64 {
    log.writer
        .query_row("SELECT COUNT(*) FROM queries", [], |row| row.get(0))
        .unwrap()
}

/// While a pass holds its snapshot, no row gives way to the growth of its log: the file is over its
/// size by that growth, and every row stays. Once the pass is written, the log is cut. On the disk
/// the prune counts the pages in use alone, so this holds whatever held log it gets: the
/// rule of the allowance in memory has its own tests in `stall_tests`. Breaks: count the whole log on
/// the disk, with no discount of the held log, and rows give way to the log of the pass; no cut after
/// the answer, and the log keeps its frames.
#[test]
fn a_prune_under_a_fold_snapshot_keeps_every_row() {
    let log = log();
    let (mut folding, retention, held) = held_at_its_size(&log);
    grow_the_log(&log, 512 * 1024);
    assert!(
        live_bytes(&log.writer, &log.path) > retention.max_bytes,
        "control: the file is over its size"
    );
    prune_beside(&log.writer, retention, &log.path, folding.held_log());
    folding.turn(&log.writer, &log.privacy);
    assert_eq!(rows_of(&log), 2000);
    assert!(!folding.cancelling());

    held.go();
    assert_eq!(answered(&mut folding, &log), "written");
    assert_eq!(wal_bytes(&log.path), 0, "the log was not cut");
}

/// On the disk no row gives way to the log that a fold holds, past its allowance too: the prune
/// counts the pages in use alone. The allowance still bounds the hold: the writer cancels
/// the pass, and once its thread ends the log is cut, and the next pass waits its interval. Breaks:
/// count the log on the disk, and rows give way past the allowance; no check of the growth, and the
/// pass is not cancelled; no cut at the end of the cancel, and the log keeps its frames.
#[test]
fn on_the_disk_no_row_gives_way_to_the_log_of_a_fold() {
    let log = log();
    let (mut folding, retention, held) = held_at_its_size(&log);
    grow_the_log(&log, 1024 * 1024 + 128 * 1024);
    prune_beside(&log.writer, retention, &log.path, folding.held_log());
    assert_eq!(rows_of(&log), 2000, "rows gave way to the log of the pass");
    folding.bound(&log.writer);
    assert!(folding.cancelling(), "the pass was not cancelled");
    grow_the_log(&log, 256 * 1024);
    prune_beside(&log.writer, retention, &log.path, folding.held_log());
    assert_eq!(
        rows_of(&log),
        2000,
        "rows gave way to the log of a cancelled pass"
    );

    held.go();
    released(&mut folding, &log);
    assert_eq!(wal_bytes(&log.path), 0, "the log was not cut");
    assert!(!folding.reading(), "the next pass did not wait");
    assert_eq!(log.watermark(), None);
}

/// A pass whose snapshot passes its time is cancelled, and the next pass waits its interval.
/// Break: no check of the time, and the pass reads on.
#[test]
fn a_snapshot_past_its_time_is_cancelled() {
    let log = log();
    log.write(&questions(HOUR, 1, 4));
    let held = held::at(&log.path, &[Stop::Pending]);
    let mut folding = Folding::new(&log.path, roomy()).with_bounds(
        u64::MAX,
        Duration::ZERO,
        Duration::from_secs(3600),
    );
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::Pending);
    folding.turn(&log.writer, &log.privacy);
    assert!(folding.cancelling());
    held.go();
    released(&mut folding, &log);
    assert!(!folding.reading());
    assert_eq!(log.watermark(), None);
}

/// The log warns once where rows wait and no pass is written for its time, counted from the first
/// cancel, here as passes are cancelled every few milliseconds, and a pass written ends the
/// warning. Break: start the time again at each cancel, and no turn warns, as no pass waits the
/// time after the cancel before it.
#[test]
fn the_log_warns_when_no_pass_is_written() {
    let log = log();
    log.write(&questions(HOUR, 1, 4));
    let quiet = Duration::from_millis(500);
    let mut folding = Folding::new(&log.path, roomy()).with_bounds(u64::MAX, Duration::ZERO, quiet);
    let mut first: Option<Instant> = None;
    // Each pass is held until its cancel, so none answers before the turn that cancels it.
    let mut holds = Vec::new();
    loop {
        if !folding.reading() && !folding.cancelling() {
            holds.push(held::cancellable(
                &log.path,
                &[Stop::Pending],
                Duration::ZERO,
            ));
        }
        folding.due_now();
        folding.turn(&log.writer, &log.privacy);
        if folding.told_quiet() {
            break;
        }
        if folding.cancelling() {
            first.get_or_insert_with(Instant::now);
        }
        // Each turn reads the time, so the turn after the time warns.
        assert!(
            first.is_none_or(|first| first.elapsed() < quiet + Duration::from_millis(300)),
            "no warning"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(log.watermark(), None);
    // The holds end, so the pass that reads answers.
    drop(holds);

    let mut folding = folding.with_bounds(
        u64::MAX,
        Duration::from_secs(3600),
        Duration::from_millis(100),
    );
    released(&mut folding, &log);
    folding.due_now();
    assert_eq!(answered(&mut folding, &log), "written");
    assert!(!folding.told_quiet());
}

/// The log warns once where the passes of one watermark are cancelled for the log or the time
/// three times in a row, and not after two. Break: count each cancel as the first,
/// and the warning never comes.
#[test]
fn the_log_warns_when_the_passes_of_one_watermark_keep_being_cancelled() {
    let log = log();
    log.write(&questions(HOUR, 1, 4));
    let mut folding = Folding::new(&log.path, roomy()).with_bounds(
        u64::MAX,
        Duration::ZERO,
        Duration::from_secs(3600),
    );
    for times in 1..=3 {
        assert!(
            !folding.told_cancelled(),
            "warned after {} cancels",
            times - 1
        );
        // Held until its cancel, so the pass does not answer before the turn that cancels it.
        let held = held::cancellable(&log.path, &[Stop::Pending], Duration::ZERO);
        folding.due_now();
        folding.turn(&log.writer, &log.privacy);
        assert!(folding.reading());
        held.reached(Stop::Pending);
        folding.turn(&log.writer, &log.privacy);
        assert!(folding.cancelling());
        released(&mut folding, &log);
    }
    assert!(folding.told_cancelled());
    assert_eq!(log.watermark(), None);
}

/// A second cancel keeps the thread of the first, so the writer still waits for it to end. Break:
/// drop what is not a pass that reads at a cancel, and the second redaction leaves no pass that
/// ends.
#[test]
fn a_second_cancel_keeps_the_thread_of_the_first() {
    let mut log = log();
    log.write(&questions(HOUR, 1, 4));
    let held = held::at(&log.path, &[Stop::InHour]);
    let mut folding = Folding::new(&log.path, roomy());
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::InHour);
    redact_names(&mut log, &mut folding, false).unwrap();
    redact_names(&mut log, &mut folding, false).unwrap();
    assert!(folding.cancelling(), "the second cancel lost the thread");
    assert!(
        folding.held_log().is_some(),
        "the prune lost the log of the pass"
    );
    held.go();
    released(&mut folding, &log);
}

/// A stop after a cancel waits for the thread of the cancelled pass, here 300 ms late to see the
/// cancel. Break: the same drop at the cancel of the stop, and the stop returns while the thread
/// runs.
#[test]
fn a_stop_after_a_cancel_waits_for_its_thread() {
    let mut log = log();
    log.write(&questions(HOUR, 1, 4));
    let held = held::cancellable(&log.path, &[Stop::InHour], Duration::from_millis(300));
    let mut folding = Folding::new(&log.path, roomy());
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::InHour);
    redact_names(&mut log, &mut folding, false).unwrap();
    folding.stop();
    assert!(held.ended_now(), "the stop did not wait for the thread");
}

/// A thread that ends after the wait of the stop outlives it: the stop returns after its wait, 1 s
/// in the tests, and the thread ends later. Break: wait for the thread with no bound, and the stop
/// takes the 2 s of the thread.
#[test]
fn a_thread_that_ends_after_the_wait_of_the_stop_outlives_it() {
    let log = log();
    log.write(&questions(HOUR, 1, 4));
    let held = held::cancellable(&log.path, &[Stop::Pending], Duration::from_secs(2));
    let mut folding = Folding::new(&log.path, roomy());
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::Pending);
    let started = Instant::now();
    folding.stop();
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(900),
        "the stop did not wait: {took:?}"
    );
    assert!(
        took < Duration::from_millis(1800),
        "the stop waited past its bound: {took:?}"
    );
    assert!(!held.ended_now(), "control: the thread still runs");
    held.ended();
}

/// No pass starts while a redaction's scrub is owed, so the scrub ends before a new snapshot holds
/// the log; then the next pass starts. Break: start a pass whatever the scrub, and a pass reads as
/// soon as the cancelled one ended.
#[test]
fn no_pass_starts_while_a_scrub_is_owed() {
    let mut log = log();
    log.write(&questions(HOUR, 1, 4));
    let held = held::at(&log.path, &[Stop::InHour]);
    let mut folding = Folding::new(&log.path, roomy());
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::InHour);
    let mut scrub = scrub::Scrub::owed_at_start();
    redact_names_owing(&mut log, &mut folding, false, &mut scrub).unwrap();
    held.go();
    for _ in 0..2000 {
        folding.turn_if(&log.writer, &log.privacy, !scrub.holds_the_fold());
        if !folding.cancelling() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!folding.cancelling());
    assert!(
        !folding.reading(),
        "a pass started while the scrub was owed"
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    while scrub.owed() {
        assert!(Instant::now() < deadline, "the scrub did not end");
        scrub.run(&log.writer, &log.path);
    }
    folding.turn_if(&log.writer, &log.privacy, !scrub.holds_the_fold());
    assert!(folding.reading(), "no pass after the scrub");
}

/// The scrub of a start ends before the first pass takes its snapshot, on a file with free pages
/// and rows that wait, through the writer loop. Break: start the pass whatever the scrub, and the
/// snapshot holds the log of the scrub, which does not end while the pass reads.
#[test]
fn the_scrub_of_a_start_ends_before_the_first_pass() {
    let dir = tempfile::tempdir().unwrap();
    drop(TelemetryStore::open(dir.path(), Retention::default()).unwrap());
    {
        let connection = Connection::open(dir.path().join(FILE)).unwrap();
        connection
            .execute(
                "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 19999)
                 INSERT INTO queries (at, client, name, qtype, rcode, answers, elapsed_us,
                                      source, kind, transport)
                 SELECT ?1 + i, unhex('c0000201'), 'n' || i || '.example.', 1, 0, 1, 100, 'forwarded',
                        'query', 'udp'
                 FROM n",
                [now_millis() - 60_000],
            )
            .unwrap();
        // About a sixth of the rows, so the open gives none of the pages back: the scrub does.
        connection
            .execute("DELETE FROM queries WHERE id <= 3500", [])
            .unwrap();
        checkpoint(&connection);
        assert!(scrub::pragma(&connection, "freelist_count").unwrap() > 32);
    }
    let scrubbed = gate::Gate::hold(dir.path(), gate::Point::Scrubbed).unwrap();
    let held = held::at(&dir.path().join(FILE), &[Stop::Pending]);
    let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    telemetry
        .store
        .reload(Retention::default(), crate::Privacy::STORE_ALL);

    assert!(
        scrubbed.reached(Duration::from_secs(10)),
        "the scrub did not end before the pass"
    );
    drop(scrubbed);
    held.reached(Stop::Pending);
    held.go();
    drop(telemetry);
}

/// A pass whose thread has answered is not cancelled for its log: its answer is taken and written,
/// though the log grew past the allowance after the thread closed its snapshot. Break: no check
/// that the thread ended, and the answer is thrown away.
#[test]
fn a_pass_that_answered_is_not_cancelled() {
    let log = log();
    log.write(&questions(HOUR, 1, 4));
    let held = held::at(&log.path, &[Stop::Answer]);
    let small = Retention {
        max_bytes: 1024 * 1024,
        ..Retention::default()
    };
    let mut folding = Folding::new(&log.path, Arc::new(Limits::new(small))).with_bounds(
        64 * 1024,
        Duration::from_secs(3600),
        Duration::from_secs(3600),
    );
    assert_eq!(folding.allowance(), 64 * 1024);
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::Answer);
    grow_the_log(&log, 256 * 1024);
    held.go();
    assert!(held.ended());
    std::thread::sleep(Duration::from_millis(50));
    folding.bound(&log.writer);
    assert_eq!(answered(&mut folding, &log), "written");
}

/// A cut of the lists moves no page while a pass holds its snapshot, as the prune of the rows does
/// not: a moved page is a frame that the snapshot keeps. The free pages of the cut stay free, and
/// the count of the lists is what `dbstat` reads. Break: give the pages back whatever the reader,
/// and the free list is empty after the cut.
#[test]
fn a_cut_of_the_lists_moves_no_page_under_a_fold_snapshot() {
    let log = log();
    for hour in 0..4 {
        let rows: Vec<QueryRow> = (0..300)
            .map(|at| {
                t::row(QueryFacts {
                    name: Some(t::name(&format!(
                        "h{hour}n{at}.{}.example.",
                        "x".repeat(80)
                    ))),
                    ..asked(HOUR + hour * HOUR_MS + at, 1, 1, 0, Source::Forwarded)
                })
            })
            .collect();
        log.write(&rows);
        log.fold();
    }
    settle_on_the_writer(&log);
    log.write(&questions(HOUR + 4 * HOUR_MS, 1, 1));
    checkpoint(&log.writer);
    let held = held::at(&log.path, &[Stop::Pending]);
    let mut folding = Folding::new(&log.path, roomy());
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::Pending);

    let small = Retention {
        max_bytes: 64 * 1024,
        ..Retention::default()
    };
    let cut = share::hold_lists(&log.writer, small, &log.path, &mut recount::Recount::new());
    assert_eq!(cut.unwrap(), share::Lists::Cut);
    assert!(
        scrub::pragma(&log.writer, "freelist_count").unwrap() > 0,
        "the cut moved pages under the snapshot"
    );
    assert_eq!(
        pages::Count::read(&log.writer).unwrap().pages,
        dbstat_pages(&log.writer)
    );
    held.go();
    assert_eq!(answered(&mut folding, &log), "written");
    assert_eq!(
        pages::Count::read(&log.writer).unwrap().pages,
        dbstat_pages(&log.writer)
    );
}

/// The writer prunes beside the log that its pass holds: a store whose data is under its size and
/// whose log of the pass takes it over keeps every row, at a prune of the writer loop itself. On
/// the disk the log does not count at all. Break: count the whole log on the disk, with no discount
/// of the held log, and rows give way.
#[test]
fn the_writer_prunes_beside_the_log_of_its_pass() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    drop(TelemetryStore::open(dir.path(), Retention::default()).unwrap());
    let data = {
        let connection = Connection::open(&path).unwrap();
        connection
            .execute(
                "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 1999)
                 INSERT INTO queries (at, client, name, qtype, rcode, answers, elapsed_us,
                                      source, kind, transport)
                 SELECT ?1 + i, unhex('c0000201'), 'n' || i || '.example.', 1, 0, 1, 100, 'forwarded',
                        'query', 'udp'
                 FROM n",
                [now_millis() - 60_000],
            )
            .unwrap();
        checkpoint(&connection);
        live_bytes(&connection, &path)
    };
    let retention = Retention {
        max_bytes: data + 16 * 1024,
        ..Retention::default()
    };
    let telemetry = TelemetryStore::open(dir.path(), retention).unwrap();
    let held = held::at(&path, &[Stop::Pending]);
    telemetry.store.reload(retention, crate::Privacy::STORE_ALL);
    held.reached(Stop::Pending);

    // Batches of a few rows, each its own commit: the log grows by pages, the data by rows.
    let reader = telemetry.store.reader().unwrap();
    for round in 0..6 {
        for at in 0..5 {
            telemetry.log.record(t::row(asked(
                now_millis(),
                1 + round * 5 + at,
                1,
                0,
                Source::Forwarded,
            )));
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while reader.count().unwrap() < 2000 + 5 * (u64::from(round) + 1) {
            assert!(Instant::now() < deadline, "the rows did not commit");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    let looking =
        Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert!(
        live_bytes(&looking, &path) > retention.max_bytes,
        "control: the log takes the file over its size"
    );
    assert!(
        live_bytes(&looking, &path) - wal_bytes(&path) <= retention.max_bytes,
        "control: the data alone is under it"
    );
    prune_now::ask(&path, 0)
        .recv_timeout(Duration::from_secs(10))
        .expect("the writer did not prune");
    assert_eq!(
        reader.count().unwrap(),
        2030,
        "rows gave way to the log of the pass"
    );
    held.go();
    drop(telemetry);
}

/// A fold of the writer counts as the pass that is due: no pass starts after it until its
/// interval. Break: leave the schedule of the passes as it was, and a pass starts at once.
#[test]
fn a_fold_of_the_writer_counts_as_the_pass_that_is_due() {
    let mut log = log();
    log.write(&questions(HOUR, 1, 4));
    let mut folding = Folding::new(&log.path, roomy());
    let (done, answer) = std::sync::mpsc::channel();
    let mut scrub = scrub::Scrub::owed_at_start();
    do_work(
        &mut log.writer,
        Work::Fold { done },
        &log.privacy,
        &mut scrub,
        &mut folding,
        &log.path,
    );
    assert_eq!(answer.recv().unwrap().unwrap().hours, 1);
    folding.turn(&log.writer, &log.privacy);
    assert!(
        !folding.reading(),
        "a pass started after the fold of the writer"
    );
}

/// The latest word on when the next pass is due stands. A pass cancelled by a redaction, then a
/// fold of the writer that folded all that waited: no pass at the end of the cancel. A pass
/// cancelled for its time, then a fold of the writer that left rows past its bound: the next pass
/// at once. Break: let the end of a cancel set the schedule after a fold of the writer, and both go
/// the other way.
#[test]
fn a_fold_of_the_writer_after_a_cancel_sets_when_the_next_pass_is_due() {
    let fold = |log: &mut Log, folding: &mut Folding| -> Folded {
        let (done, answer) = std::sync::mpsc::channel();
        do_work(
            &mut log.writer,
            Work::Fold { done },
            &log.privacy,
            &mut scrub::Scrub::owed_at_start(),
            folding,
            &log.path,
        );
        answer.recv().unwrap().unwrap()
    };

    let mut log = log();
    log.write(&questions(HOUR, 1, 4));
    let held = held::at(&log.path, &[Stop::InHour]);
    let mut folding = Folding::new(&log.path, roomy());
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::InHour);
    redact_names(&mut log, &mut folding, false).unwrap();
    assert!(!fold(&mut log, &mut folding).more);
    held.go();
    released(&mut folding, &log);
    assert!(
        !folding.reading(),
        "a pass started after a fold that left nothing"
    );

    let mut log = super::live_tests::log();
    let rows: Vec<QueryRow> = (0..26)
        .map(|hour| asked(HOUR + hour * HOUR_MS, 1, 1, 0, Source::Forwarded))
        .map(t::row)
        .collect();
    log.write(&rows);
    let held = held::at(&log.path, &[Stop::Pending]);
    let mut folding = Folding::new(&log.path, roomy()).with_bounds(
        u64::MAX,
        Duration::ZERO,
        Duration::from_secs(3600),
    );
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::Pending);
    folding.bound(&log.writer);
    assert!(folding.cancelling());
    assert!(fold(&mut log, &mut folding).more);
    held.go();
    released(&mut folding, &log);
    assert!(
        folding.reading(),
        "the rows past the bound of the fold waited"
    );
}

/// An answer that the thread has sent before it ended is written: the check of the bounds keeps it
/// and does not cancel the pass, though the log grew past the allowance. Break: no look at the
/// answer in the check of the bounds, and the pass is cancelled.
#[test]
fn an_answer_sent_before_its_thread_ended_is_written() {
    let log = log();
    log.write(&questions(HOUR, 1, 4));
    let held = held::at(&log.path, &[Stop::Sent]);
    let small = Retention {
        max_bytes: 1024 * 1024,
        ..Retention::default()
    };
    let mut folding = Folding::new(&log.path, Arc::new(Limits::new(small)));
    assert_eq!(folding.allowance(), 64 * 1024);
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::Sent);
    grow_the_log(&log, 256 * 1024);
    folding.bound(&log.writer);
    assert!(
        !folding.cancelling(),
        "the pass that answered was cancelled"
    );
    held.go();
    assert_eq!(answered(&mut folding, &log), "written");
}

/// The writer cancels a pass past its allowance before its prune: a batch that takes the log of the
/// pass past the allowance, and the store over its size, while the data stays under it, loses no
/// row at the prune of that turn. On the disk the log does not count at all, so the order of the
/// bound and the prune matters in memory alone. Break: count the whole log on the disk, with no
/// discount of the held log, and the prune removes rows for the log.
#[test]
fn the_writer_cancels_a_pass_past_its_allowance_before_its_prune() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    drop(TelemetryStore::open(dir.path(), Retention::default()).unwrap());
    let data = {
        let connection = Connection::open(&path).unwrap();
        connection
            .execute(
                "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 49999)
                 INSERT INTO queries (at, client, name, qtype, rcode, answers, elapsed_us,
                                      source, kind, transport)
                 SELECT ?1 + i, unhex(printf('0a%02x%02x01', i * 7 % 250, i * 13 % 250)),
                        'n' || (i * 7919 % 50000) || '.example.', 1, 0, 1, i * 104729 % 100000,
                        'forwarded', 'query', 'udp'
                 FROM n",
                [now_millis() - 600_000],
            )
            .unwrap();
        checkpoint(&connection);
        live_bytes(&connection, &path)
    };
    let retention = Retention {
        max_bytes: data + 128 * 1024,
        ..Retention::default()
    };
    let telemetry = TelemetryStore::open(dir.path(), retention).unwrap();
    let held = held::at(&path, &[Stop::Pending]);
    telemetry.store.reload(retention, crate::Privacy::STORE_ALL);
    held.reached(Stop::Pending);

    // Rows of names, clients and times spread over the indexes, so one batch writes a page of
    // each index for most of its rows: much log, little data. Two batches at least, and the prune
    // at the first full one.
    let ran = prune_now::ask(&path, BATCH);
    let now = now_millis();
    for at in 0..512 {
        telemetry.log.record(t::row(QueryFacts {
            client: Some(IpAddr::from([
                10,
                1,
                (at * 37 % 250) as u8,
                (at % 250) as u8,
            ])),
            name: Some(t::name(&format!("r{}.example.", at * 7919 % 100_000))),
            elapsed: std::time::Duration::from_micros((at * 104_729 % 100_000) as u64),
            ..t::facts(now, 1, 0, Source::Forwarded)
        }));
    }
    ran.recv_timeout(Duration::from_secs(10))
        .expect("the writer did not prune");
    let reader = telemetry.store.reader().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while reader.count().unwrap() < 50_512 {
        assert!(
            Instant::now() < deadline,
            "rows gave way to the log of the pass"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(reader.count().unwrap(), 50_512);
    let looking =
        Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert!(
        live_bytes(&looking, &path) - wal_bytes(&path) <= retention.max_bytes,
        "control: the data alone is under the size"
    );
    held.go();
    drop(telemetry);
}

/// A hook of the tests that makes a prune of the writer of a file due at once, at the first turn
/// that writes at least a number of rows, and says when it ran.
pub(super) mod prune_now {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use std::sync::mpsc::{Receiver, Sender, channel};

    static ASKED: Mutex<Vec<(PathBuf, usize, Sender<()>)>> = Mutex::new(Vec::new());

    /// Ask the writer of the file at `path` to prune at its first turn that writes `rows` rows.
    pub(crate) fn ask(path: &Path, rows: usize) -> Receiver<()> {
        let (done, ran) = channel();
        ASKED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((path.to_path_buf(), rows, done));
        ran
    }

    /// Keep the ask of the file at `path` for its next turn.
    pub(crate) fn put_back(path: &Path, done: Sender<()>) {
        ASKED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((path.to_path_buf(), 0, done));
    }

    /// The ask of the file at `path`, where the turn wrote enough rows.
    pub(crate) fn take(path: &Path, wrote: usize) -> Option<Sender<()>> {
        let mut asked = ASKED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let at = asked
            .iter()
            .position(|(of, rows, _)| of == path && wrote >= *rows)?;
        Some(asked.swap_remove(at).2)
    }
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

    pub(crate) fn run() {
        HOOK.with(|slot| {
            if let Some(hook) = slot.borrow().as_ref() {
                hook();
            }
        });
    }
}

/// Counts flushed while a pass holds its snapshot are folded by the next pass: the flush deletes the
/// row of the value and writes it again with a new id, past what the snapshot read, and the
/// publication moves the watermark of the counts only to what its snapshot read. Break: move the
/// watermark of the counts to the newest counted row at the publication, and the next fold keeps 5.
#[test]
fn counts_flushed_during_a_pass_are_folded_by_the_next() {
    let log = log();
    let cached = |count: usize| {
        let mut map = counted::Counts::default();
        for at in 0..count {
            let facts = QueryFacts {
                elapsed: Duration::from_micros(10),
                ..t::facts(HOUR + at as i64, 1, 0, Source::Cache)
            };
            map.add(
                &QueryCount::new(&facts, Privacy::STORE_ALL),
                Privacy::STORE_ALL,
            );
        }
        counted::flush(&log.writer, &map.take(), Privacy::STORE_ALL).unwrap();
    };
    cached(5);
    let held = held::at(&log.path, &[Stop::Answer]);
    let mut folding = Folding::new(&log.path, roomy());
    folding.keep_reading();
    folding.turn(&log.writer, &log.privacy);
    held.reached(Stop::Answer);
    cached(3);
    held.go();
    assert_eq!(answered(&mut folding, &log), "written");
    assert_eq!(bucket(&log.writer, HOUR).unwrap()[0], 5);
    // The next fold, here the writer's own, finds the new id past the watermark.
    log.fold();
    assert_eq!(bucket(&log.writer, HOUR).unwrap()[0], 8);
}

/// The points where a test holds the thread of a pass. A test asks for the stops of the next
/// thread of a file; the thread takes them at its start, and stops once at each.
pub(super) mod held {
    use std::cell::{Cell, RefCell};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
    use std::sync::{Arc, Mutex};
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
        /// After the answer was sent, before the thread ends.
        Sent,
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

        /// Whether the thread has ended, with no wait.
        pub(crate) fn ended_now(&self) -> bool {
            self.ended.try_recv().is_ok()
        }
    }

    /// The side of the thread.
    #[derive(Debug)]
    pub(crate) struct Points {
        stops: Vec<Stop>,
        reached: Sender<Stop>,
        go: Receiver<()>,
        ended: Sender<bool>,
        /// Where set, a stop also ends this long after a cancel, as a statement that sees the
        /// cancel late.
        lag: Option<Duration>,
        cancel: Option<Arc<AtomicBool>>,
    }

    static WAITING: Mutex<Vec<(PathBuf, Points)>> = Mutex::new(Vec::new());

    thread_local! {
        static CURRENT: RefCell<Option<Points>> = const { RefCell::new(None) };
        static FAIL_START: Cell<bool> = const { Cell::new(false) };
    }

    /// Hold the next thread of the file at `path` at each of `stops`.
    pub(crate) fn at(path: &Path, stops: &[Stop]) -> Held {
        with_lag(path, stops, None)
    }

    /// [`at`], where a cancel also ends a stop, `lag` after it.
    pub(crate) fn cancellable(path: &Path, stops: &[Stop], lag: Duration) -> Held {
        with_lag(path, stops, Some(lag))
    }

    fn with_lag(path: &Path, stops: &[Stop], lag: Option<Duration>) -> Held {
        let (reached_point, reached) = channel();
        let (go, go_point) = channel();
        let (ended_point, ended) = channel();
        let points = Points {
            stops: stops.to_vec(),
            reached: reached_point,
            go: go_point,
            ended: ended_point,
            lag,
            cancel: None,
        };
        WAITING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((path.to_path_buf(), points));
        Held { reached, go, ended }
    }

    pub(crate) fn take(path: &Path) -> Option<Points> {
        let mut waiting = WAITING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let at = waiting.iter().position(|(of, _)| of == path)?;
        Some(waiting.swap_remove(at).1)
    }

    /// Make the stops of `points` the stops of this thread, which `cancel` cancels.
    pub(crate) fn install(points: Option<Points>, cancel: Arc<AtomicBool>) {
        let points = points.map(|points| Points {
            cancel: Some(cancel),
            ..points
        });
        CURRENT.with(|current| *current.borrow_mut() = points);
    }

    /// Stop here where this thread was asked to, once.
    pub(crate) fn stop(stop: Stop) {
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
            let (Some(lag), Some(cancel)) = (points.lag, points.cancel.as_ref()) else {
                let _ = points.go.recv();
                return;
            };
            loop {
                match points.go.recv_timeout(Duration::from_millis(5)) {
                    Err(RecvTimeoutError::Timeout) if cancel.load(Ordering::Acquire) => {
                        std::thread::sleep(lag);
                        return;
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    _ => return,
                }
            }
        });
    }

    /// Say that the thread ends, and whether its read worked.
    pub(crate) fn finish(worked: bool) {
        if let Some(points) = CURRENT.with(|current| current.borrow_mut().take()) {
            let _ = points.ended.send(worked);
        }
    }

    /// Fail the next start of a thread on this thread.
    pub(crate) fn fail_next_start() {
        FAIL_START.with(|fail| fail.set(true));
    }

    pub(crate) fn fail_a_start() -> Option<std::io::Error> {
        FAIL_START
            .with(|fail| fail.replace(false))
            .then(|| std::io::Error::other("a test fails the start of the thread"))
    }
}
