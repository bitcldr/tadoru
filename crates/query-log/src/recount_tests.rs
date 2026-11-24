//! The measure of the lists off the writer (`recount.rs`): on a snapshot of its own,
//! while the writer goes on writing, and the rows wait for it as for any measure.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::Ordering;
use std::time::Duration;

use super::live::Live;
use super::live_tests::{HOUR, Log, asked, log, log_in};
use super::pages::{self, Count};
use super::prune::Pruning;
use super::recount::Recount;
use super::share::{Lists, hold_lists, lists_bytes_until, measures};
use super::*;
use crate::QueryFacts;
use crate::testing as t;
use held::Held;

/// The pages of the three lists and their keys, read by the test itself.
fn dbstat_pages(connection: &Connection) -> i64 {
    let bytes: i64 = connection
        .query_row(
            "SELECT COALESCE(SUM(pgsize), 0) FROM dbstat WHERE name IN
                 (SELECT name FROM sqlite_schema
                   WHERE tbl_name IN ('stats_domains', 'stats_clients', 'stats_blocked'))",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let page_size: i64 = connection
        .query_row("PRAGMA page_size", [], |row| row.get(0))
        .unwrap();
    bytes / page_size
}

fn roomy() -> Retention {
    Retention {
        max_bytes: u64::MAX / 2,
        ..Retention::default()
    }
}

/// An hour of `many` questions for names of their own, folded.
fn folded_hour(log: &Log, back: i64, tag: &str, many: i64) {
    let hour = HOUR - back * HOUR_MS;
    let rows: Vec<QueryRow> = (0..many)
        .map(|at| {
            t::row(QueryFacts {
                name: Some(t::name(&format!("{tag}{at}.{}.example.", "x".repeat(60)))),
                ..asked(hour + 1 + at, 1, 1, 0, Source::Blocked)
            })
        })
        .collect();
    log.write(&rows);
    log.fold();
}

fn wait_for(what: &str, done: impl Fn() -> bool) {
    for _ in 0..2000 {
        if done() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("waited ten seconds for {what}");
}

/// Let the held thread take its snapshot, and wait until it has.
fn take_the_snapshot(held: &Held) {
    held.read.send(()).unwrap();
    held.taken
        .recv_timeout(Duration::from_secs(10))
        .expect("the thread took no snapshot");
}

/// A recount on a snapshot adds the difference that it found to the count, so the pages that the
/// writer folded after the snapshot are in the count too. A small file is measured on the writer,
/// with no thread (the control). Break: set the count to the pages of the snapshot, and the hours
/// folded after it are missing from it.
#[test]
fn a_recount_counts_the_writes_made_while_it_runs() {
    let small = log();
    folded_hour(&small, 3, "a", 200);
    let mut on_the_writer = Recount::new();
    assert_eq!(
        hold_lists(&small.writer, roomy(), &small.path, &mut on_the_writer).unwrap(),
        Lists::Within
    );
    assert!(!on_the_writer.running(), "control: a small file");

    let log = log();
    folded_hour(&log, 3, "a", 200);
    let mut recount = Recount::up_to(0);
    let held = recount.hold();
    let before = measures::taken();
    assert_eq!(
        hold_lists(&log.writer, roomy(), &log.path, &mut recount).unwrap(),
        Lists::Counting
    );
    take_the_snapshot(&held);
    // The writer goes on while the thread holds its snapshot.
    let at_the_snapshot = Count::read(&log.writer).unwrap().pages;
    folded_hour(&log, 2, "b", 200);
    folded_hour(&log, 1, "c", 200);
    assert_ne!(
        Count::read(&log.writer).unwrap().pages,
        at_the_snapshot,
        "control: the folds after the snapshot took pages"
    );
    held.scan.send(()).unwrap();
    wait_for("the recount", || recount.ended());

    assert_eq!(
        hold_lists(&log.writer, roomy(), &log.path, &mut recount).unwrap(),
        Lists::Within
    );
    let count = Count::read(&log.writer).unwrap();
    assert!(count.known);
    assert_eq!(count.pages, dbstat_pages(&log.writer));
    assert_eq!(measures::taken(), before, "the writer measured by dbstat");
}

/// A count forgotten after the snapshot of a recount, as before a `VACUUM`, is not set from that
/// recount: the pages changed by what the count does not follow, so the recount starts again.
/// Break: settle without the epoch, and the count keeps the pages that the unfollowed delete gave
/// back.
#[test]
fn a_recount_of_an_older_epoch_starts_again() {
    let log = log();
    for back in 1..=4 {
        folded_hour(&log, back, &format!("h{back}-"), 200);
    }
    let mut recount = Recount::up_to(0);
    let held = recount.hold();
    assert_eq!(
        hold_lists(&log.writer, roomy(), &log.path, &mut recount).unwrap(),
        Lists::Counting
    );
    take_the_snapshot(&held);
    pages::forget(&log.writer).unwrap();
    log.writer
        .execute("DELETE FROM stats_domains WHERE rowid % 2 = 0", [])
        .unwrap();
    held.scan.send(()).unwrap();
    wait_for("the first recount", || recount.ended());

    assert_eq!(
        hold_lists(&log.writer, roomy(), &log.path, &mut recount).unwrap(),
        Lists::Counting,
        "the recount of the old epoch was taken"
    );
    wait_for("the second recount", || recount.ended());
    assert_eq!(
        hold_lists(&log.writer, roomy(), &log.path, &mut recount).unwrap(),
        Lists::Within
    );
    assert_eq!(
        Count::read(&log.writer).unwrap().pages,
        dbstat_pages(&log.writer)
    );
}

/// A snapshot taken between the forget before a `VACUUM` and its end measures the lists as they
/// were before it, so the pass gives that measure up when the `VACUUM` returns, and the next pass
/// starts another and sets the count to what `dbstat` reads. With the forget after the `VACUUM`,
/// and also where that forget fails, so the epoch did not move.
fn a_measure_during_a_vacuum(fail_the_forget_after_it: bool) {
    let dir = tempfile::tempdir().unwrap();
    let made = Connection::open(dir.path().join(FILE)).unwrap();
    made.execute_batch("PRAGMA auto_vacuum = NONE; CREATE TABLE made (a); DROP TABLE made;")
        .unwrap();
    drop(made);
    let log = log_in(dir, Live::default());
    for back in 0..10 {
        folded_hour(&log, back, &format!("h{back}-"), 1000);
    }
    // Half empty pages, which the `VACUUM` repacks.
    for table in ["stats_domains", "stats_blocked"] {
        log.writer
            .execute(&format!("DELETE FROM {table} WHERE rowid % 2 = 0"), [])
            .unwrap();
    }
    log.writer.execute("DELETE FROM queries", []).unwrap();
    assert!(mostly_free(&log.writer), "control: the prune vacuums");
    let before = dbstat_pages(&log.writer);
    let limits = limits_of(u64::MAX / 2, 0);

    let mut recount = Recount::up_to(0);
    let Held {
        read, taken, scan, ..
    } = recount.hold();
    let mut pruning = Pruning::with_recount(recount);
    let path = log.path.clone();
    before_a_vacuum::set(move || {
        read.send(()).unwrap();
        taken
            .recv_timeout(Duration::from_secs(10))
            .expect("the thread took no snapshot");
        if fail_the_forget_after_it {
            // From here every write of the count fails, the forget after the `VACUUM` too.
            Connection::open(&path)
                .unwrap()
                .execute_batch(
                    "CREATE TRIGGER fail BEFORE UPDATE ON stats_lists_pages
                     BEGIN SELECT RAISE(ABORT, 'injected'); END;",
                )
                .unwrap();
        }
    });
    let epoch = || -> i64 {
        log.writer
            .query_row("SELECT epoch FROM stats_lists_pages", [], |row| row.get(0))
            .unwrap()
    };
    let first = epoch();
    // The pass starts the measure, and its prune vacuums the file with the measure held in it.
    pruning.run(&log.writer, &limits, &log.path);
    before_a_vacuum::clear();
    assert!(
        dbstat_pages(&log.writer) < before,
        "control: the VACUUM repacked the lists"
    );
    if fail_the_forget_after_it {
        assert_eq!(epoch(), first + 1, "control: the forget after it failed");
        log.writer.execute_batch("DROP TRIGGER fail").unwrap();
    } else {
        assert_eq!(epoch(), first + 2, "control: forgotten before and after it");
    }
    let _ = scan.send(());

    pruning.run(&log.writer, &limits, &log.path);
    wait_for("the measure after the VACUUM", || pruning.due());
    pruning.run(&log.writer, &limits, &log.path);
    let count = Count::read(&log.writer).unwrap();
    assert!(count.known, "no measure was taken");
    assert_eq!(count.pages, dbstat_pages(&log.writer));
}

/// Break: forget before the `VACUUM` alone, and the measure from before it is taken.
#[test]
fn a_measure_taken_during_a_vacuum_is_not_taken() {
    a_measure_during_a_vacuum(false);
}

/// Break: give the measure up only through the epoch, and the measure from before the `VACUUM` is
/// taken.
#[test]
fn a_measure_taken_during_a_vacuum_is_not_taken_where_the_forget_after_it_fails() {
    a_measure_during_a_vacuum(true);
}

/// A writer that stops cancels its recount, and the thread ends at its first check, before it reads
/// a page, though no statement ran when it was cancelled, so an interrupt alone was lost. Break:
/// interrupt without the flag, and the thread reads every tree.
#[test]
fn a_cancelled_recount_reads_no_page() {
    let log = log();
    for back in 1..=3 {
        folded_hour(&log, back, &format!("h{back}-"), 200);
    }
    let mut recount = Recount::up_to(0);
    let held = recount.hold();
    assert_eq!(
        hold_lists(&log.writer, roomy(), &log.path, &mut recount).unwrap(),
        Lists::Counting
    );
    take_the_snapshot(&held);
    drop(recount);
    held.scan.send(()).unwrap();
    wait_for("the cancelled thread", || {
        held.ended.load(Ordering::Acquire)
    });
    assert_eq!(held.checks.load(Ordering::Relaxed), 1);
}

/// The measure asks whether to stop before each tree and each 1024 pages, so it stops within a
/// tree of thousands of pages. Over the six trees of a file with one large list, a measure that
/// never stops asks more than six times; one that stops at the second question ends with an
/// error. Break: the sum of `aggregate = 1`, asked once a tree, and the measure asks six times.
#[test]
fn a_measure_stops_within_a_tree() {
    let log = log();
    log.writer
        .execute(
            "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 99999)
             INSERT INTO stats_domains (hour, name, queries, blocked)
             SELECT ?1 + (i / 1000) * 3600000, 'name-' || i || '.a-network.example.', 1, 0 FROM n",
            [HOUR],
        )
        .unwrap();
    let asked = std::cell::Cell::new(0u64);
    let bytes = lists_bytes_until(&log.writer, &|| {
        asked.set(asked.get() + 1);
        false
    })
    .unwrap();
    assert_eq!(
        i64::try_from(bytes / 4096).unwrap(),
        dbstat_pages(&log.writer)
    );
    assert!(asked.get() > 6, "asked {} times", asked.get());

    let asked = std::cell::Cell::new(0u64);
    lists_bytes_until(&log.writer, &|| {
        asked.set(asked.get() + 1);
        asked.get() == 2
    })
    .unwrap_err();
}

/// A store over its size, with lists that fit their share, and a count that is not known.
fn over_its_size() -> (Log, Limits) {
    let log = log();
    for back in 1..=3 {
        folded_hour(&log, back, &format!("h{back}-"), 200);
    }
    let rows: Vec<QueryRow> = (0..20_000)
        .map(|at| asked(HOUR - 20 * HOUR_MS + at, 2, 1, 0, Source::Forwarded))
        .map(t::row)
        .collect();
    log.write(&rows);
    log.writer
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .unwrap();
    let data = live_bytes(&log.writer, &log.path);
    let lists = u64::try_from(dbstat_pages(&log.writer)).unwrap() * 4096;
    (log, limits_of(data * 3 / 4, lists))
}

/// Bounds of `max_bytes`, which keep the rows and the lists of 1971 that the fixtures write by age.
fn limits_of(max_bytes: u64, lists: u64) -> Limits {
    let century = Duration::from_secs(100 * 365 * 24 * 60 * 60);
    let bounds = Retention {
        max_age: century,
        max_bytes,
        stats_max_age: century,
    };
    assert!(lists <= bounds.share(), "control: the lists fit");
    let limits = Limits::new(Retention::default());
    limits.set(bounds);
    limits
}

fn rows_of(log: &Log) -> i64 {
    log.writer
        .query_row("SELECT COUNT(*) FROM queries", [], |row| row.get(0))
        .unwrap()
}

/// While a recount runs, the rows wait to give way by size, and the pass does not run again at
/// once: it comes when the recount ends, and then the rows give way. Breaks: answer
/// `Pruned::Lists` while counting, and the pass is due at once on every turn of the writer; let
/// the rows go while counting, and they go before any measure.
#[test]
fn the_rows_wait_for_a_recount_and_go_when_it_ends() {
    let (log, limits) = over_its_size();
    let mut recount = Recount::up_to(0);
    let held = recount.hold();
    let mut pruning = Pruning::with_recount(recount);
    let before = rows_of(&log);

    pruning.run(&log.writer, &limits, &log.path);
    assert_eq!(rows_of(&log), before, "a row gave way before the measure");
    assert!(!pruning.due(), "the pass runs again at once while counting");

    take_the_snapshot(&held);
    held.scan.send(()).unwrap();
    wait_for("the end of the recount to make a pass due", || {
        pruning.due()
    });
    pruning.run(&log.writer, &limits, &log.path);
    assert!(rows_of(&log) < before, "the rows did not give way after it");
}

/// A recount that fails is a failed measure: the rows give way by size, and the
/// next try waits its minute. Break: take the failure for a recount that still runs, and the rows
/// wait for ever.
#[test]
fn a_recount_that_fails_lets_the_rows_give_way() {
    let (log, limits) = over_its_size();
    let mut recount = Recount::up_to(0);
    let held = recount.hold();
    let mut pruning = Pruning::with_recount(recount);
    let before = rows_of(&log);

    pruning.run(&log.writer, &limits, &log.path);
    assert_eq!(
        rows_of(&log),
        before,
        "control: the rows wait for the recount"
    );
    drop(held);
    wait_for("the failed recount", || pruning.due());
    pruning.run(&log.writer, &limits, &log.path);
    assert!(rows_of(&log) < before, "the rows waited after a failure");
    assert!(
        !Count::read(&log.writer).unwrap().known,
        "control: the failure set no count"
    );
}

/// A recount that ends while a failed step of the lists waits its minute does not make a pass due:
/// the pass would not take its answer, and would run on every turn of the writer. At the end of the
/// minute it is due, and the pass takes the answer. Break: a pass due at the end of a recount
/// whatever the minute, and it is due at once.
#[test]
fn a_recount_that_ends_in_the_minute_of_a_failure_waits_for_it() {
    let log = log();
    for back in 1..=3 {
        folded_hour(&log, back, &format!("h{back}-"), 200);
    }
    let lists = u64::try_from(dbstat_pages(&log.writer)).unwrap() * 4096;
    let limits = limits_of(u64::MAX / 2, lists);
    let mut recount = Recount::up_to(0);
    let held = recount.hold();
    let mut pruning = Pruning::with_recount(recount);
    pruning.run(&log.writer, &limits, &log.path);
    take_the_snapshot(&held);

    // The step of the lists fails while the recount runs: its count cannot be read.
    log.writer
        .execute_batch("ALTER TABLE stats_lists_pages RENAME TO moved")
        .unwrap();
    pruning.run(&log.writer, &limits, &log.path);
    log.writer
        .execute_batch("ALTER TABLE moved RENAME TO stats_lists_pages")
        .unwrap();
    held.scan.send(()).unwrap();
    wait_for("the recount", || held.ended.load(Ordering::Acquire));
    assert!(!pruning.due(), "a pass is due in the minute of the failure");

    pruning.end_the_wait_of_the_lists();
    assert!(pruning.due(), "control: due at the end of the minute");
    pruning.run(&log.writer, &limits, &log.path);
    assert_eq!(
        Count::read(&log.writer).unwrap().pages(),
        Some(u64::try_from(dbstat_pages(&log.writer)).unwrap())
    );
}

/// The points where a test holds the thread of a recount: before its first read, and after the
/// read of the count, where its snapshot is taken.
pub(super) mod held {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use std::sync::mpsc::{Receiver, Sender, channel};

    use super::super::StoreError;

    /// The side of the test.
    pub(crate) struct Held {
        /// Lets the thread take its snapshot.
        pub(crate) read: Sender<()>,
        /// Says that the thread read the count, so its snapshot is taken.
        pub(crate) taken: Receiver<()>,
        /// Lets the thread read the pages.
        pub(crate) scan: Sender<()>,
        /// The checks of the thread while it read the pages: one before each tree, and one each
        /// 1024 pages.
        pub(crate) checks: Arc<AtomicU64>,
        /// Set where the thread ended.
        pub(crate) ended: Arc<AtomicBool>,
    }

    /// The side of the thread. Its drop, at the end of the measure, marks the thread ended.
    #[derive(Debug)]
    pub(crate) struct Points {
        read: Receiver<()>,
        taken: Sender<()>,
        scan: Receiver<()>,
        checks: Arc<AtomicU64>,
        ended: Arc<AtomicBool>,
    }

    impl Drop for Points {
        fn drop(&mut self) {
            self.ended.store(true, std::sync::atomic::Ordering::Release);
        }
    }

    pub(crate) fn pair() -> (Held, Points) {
        let (read, read_point) = channel();
        let (taken_point, taken) = channel();
        let (scan, scan_point) = channel();
        let checks = Arc::new(AtomicU64::new(0));
        let ended = Arc::new(AtomicBool::new(false));
        (
            Held {
                read,
                taken,
                scan,
                checks: Arc::clone(&checks),
                ended: Arc::clone(&ended),
            },
            Points {
                read: read_point,
                taken: taken_point,
                scan: scan_point,
                checks,
                ended,
            },
        )
    }

    fn stopped() -> StoreError {
        StoreError::failed(
            "measuring the hourly lists on a snapshot",
            &"stopped by a test",
        )
    }

    pub(crate) fn before_the_read(points: Option<&Points>) -> Result<(), StoreError> {
        match points {
            Some(points) => points.read.recv().map_err(|_| stopped()),
            None => Ok(()),
        }
    }

    /// Say that the snapshot is taken, and wait to read the pages.
    pub(crate) fn after_the_read(points: Option<&Points>) -> Result<(), StoreError> {
        match points {
            Some(points) => {
                let _ = points.taken.send(());
                points.scan.recv().map_err(|_| stopped())
            }
            None => Ok(()),
        }
    }

    pub(crate) fn checked(points: Option<&Points>) {
        if let Some(points) = points {
            points
                .checks
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// A hook of the tests between the first forget of the count of the lists and the `VACUUM` in
/// `prune`, so a test can take a snapshot there.
pub(crate) mod before_a_vacuum {
    use std::cell::RefCell;

    thread_local! {
        static HOOK: RefCell<Option<Box<dyn Fn()>>> = RefCell::new(None);
    }

    /// Run `hook` at the point, on this thread, until [`clear`].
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
