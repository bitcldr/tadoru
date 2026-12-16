//! The one count of the live hours that the reads share: its reuse, its turn, and the epoch that
//! a redaction moves.
//! The harness of `live_tests.rs`: no writer thread, folds on a connection of the test.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::mpsc;

use tadoru_core::UnixMillis;

use super::live::while_counting;
use super::live_tests::{EVERY, HOUR, NOW, asked, log, log_with, questions, seen};
use super::*;
use crate::fold::aggregate;
use crate::testing as t;
use crate::writer::{Work, before_answer, do_work};

/// A redaction of `name` on `connection`, as the writer thread runs it, with its answer.
fn redact_names(connection: &mut Connection, log_live: &Arc<Live>, privacy: &Switches) {
    let (done, answer) = mpsc::channel();
    let path = PathBuf::from(connection.path().unwrap_or_default());
    do_work(
        connection,
        Work::Redact {
            column: Column::Name,
            purge: true,
            who: "alice".into(),
            at: NOW,
            live: Arc::clone(log_live),
            done,
        },
        privacy,
        &mut scrub::Scrub::owed_at_start(),
        &mut super::folding::Folding::new(
            Path::new(""),
            Arc::new(Limits::new(Retention::default())),
        ),
        &path,
    );
    answer.recv().unwrap().unwrap();
}

/// Wait until `done` holds, five seconds at most, so a test that holds a count for another read
/// never hangs.
fn until(done: impl Fn() -> bool) {
    let stop = Instant::now() + Duration::from_secs(5);
    while !done() && Instant::now() < stop {
        std::thread::yield_now();
    }
}

/// A count answers every read for [`LIVE_EVERY`], new rows or not, and the first read past it
/// counts again. Break: drop the reuse, and the second read has the new row. A second: drop the
/// check of the age, and the third read has not.
#[test]
fn a_count_answers_for_live_every() {
    let log = log();
    questions(&log, 1, 1);
    assert_eq!(seen(&log.reader, HOUR, HOUR, NOW), [(HOUR, 1, true)]);
    questions(&log, 2, 1);
    assert_eq!(
        seen(&log.reader, HOUR, HOUR, NOW + EVERY - 1),
        [(HOUR, 1, true)]
    );
    assert_eq!(log.live.counts(), 1);
    assert_eq!(
        seen(&log.reader, HOUR, HOUR, NOW + EVERY),
        [(HOUR, 2, true)]
    );
    assert_eq!(log.live.counts(), 2);
}

/// The first read of a new clock hour counts again, though the count of the hour before is two
/// seconds old. Break: leave the clock hour out of the key, and the row of the new hour is absent.
#[test]
fn a_new_clock_hour_counts_again() {
    let log = log();
    let next = HOUR + HOUR_MS;
    questions(&log, 1, 1);
    assert_eq!(
        seen(&log.reader, HOUR, next, next - 1000),
        [(HOUR, 1, true)]
    );
    log.write(&[t::row(asked(next + 1, 1, 1, 0, Source::Forwarded))]);
    assert_eq!(
        seen(&log.reader, HOUR, next, next + 1000),
        [(HOUR, 1, true), (next, 1, true)]
    );
}

/// A fold that moves the watermark makes the next read count again. The pass of the fold folds 24
/// hours and stops before the 25th, so its watermark is short of the newest row of the count,
/// while the bucket of the hour holds a row that the count did not see. Break: reuse a count of
/// another watermark, and the read answers 1.
#[test]
fn a_fold_that_stops_short_still_ends_the_count() {
    let log = log();
    log.write(&[t::row(asked(HOUR + 1, 1, 1, 0, Source::Forwarded))]);
    // 23 other hours, then a 25th, all days before the clock hours.
    let rows: Vec<QueryRow> = (3..=26)
        .map(|back| asked(HOUR - back * HOUR_MS, 1, 1, 0, Source::Forwarded))
        .map(t::row)
        .collect();
    log.write(&rows);
    assert_eq!(seen(&log.reader, HOUR, HOUR, NOW), [(HOUR, 1, true)]);
    log.write(&[t::row(asked(HOUR + 2, 1, 1, 0, Source::Forwarded))]);
    let folded = aggregate(&log.writer, &log.privacy).unwrap();
    assert!(folded.more, "control: the pass stopped at its bound");
    assert_eq!(
        log.watermark(),
        Some(24),
        "control: short of the rows 25 and 26"
    );

    assert_eq!(seen(&log.reader, HOUR, HOUR, NOW + 1), [(HOUR, 2, true)]);
    assert_eq!(log.live.counts(), 2);
}

/// Two reads at once count once, and both answer the live hour: the second waits for the first.
/// The hook holds the first inside its count until the second waits on it. The second takes its
/// moment a millisecond before the first, as a read that started first and waited can. Break:
/// answer the buckets where a count runs, and the second read is empty. A second: take a count
/// from a moment after the read as stale, and the second read counts again.
#[test]
fn two_reads_at_once_count_once() {
    let log = log();
    questions(&log, 1, 2);
    let second = log.second_reader();
    let (answer_tx, answer_rx) = mpsc::channel();
    let live = Arc::clone(&log.live);
    let thread = std::sync::Mutex::new(Some((second, answer_tx)));
    while_counting::set(move || {
        assert!(live.busy(), "control: the first read holds the turn");
        let Some((second, answer_tx)) = thread.lock().unwrap().take() else {
            return;
        };
        std::thread::spawn(move || {
            answer_tx.send(seen(&second, HOUR, HOUR, NOW - 1)).unwrap();
        });
        until(|| live.waiters() == 1);
        assert_eq!(live.waiters(), 1, "control: the second read waits");
    });
    let first = seen(&log.reader, HOUR, HOUR, NOW);
    while_counting::clear();
    let second = answer_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(first, [(HOUR, 2, true)]);
    assert_eq!(second, first);
    assert_eq!(log.live.counts(), 1);
}

/// A read that waits past its deadline answers the buckets, and marks the hour `counting`, though
/// the count that runs wakes it again and again until it answers. One deadline holds across the
/// wakeups. Break: answer the buckets at once whatever the wait, and the read ends before the
/// wait does. A second: wait with no deadline, or with a new one at each wakeup, and the read
/// waits for the count and answers it.
#[test]
fn a_read_that_waits_too_long_answers_the_buckets() {
    let log = log_with(Live::default().waiting(Duration::from_millis(100)));
    questions(&log, 1, 1);
    log.fold();
    questions(&log, 2, 1);
    let second = log.second_reader();
    let live = Arc::clone(&log.live);
    let answered = Arc::new(AtomicBool::new(false));
    let (answer_tx, answer_rx) = mpsc::channel();
    let thread = std::sync::Mutex::new(Some((second, answer_tx, Arc::clone(&answered))));
    while_counting::set(move || {
        let Some((second, answer_tx, answered)) = thread.lock().unwrap().take() else {
            return;
        };
        let done = Arc::clone(&answered);
        std::thread::spawn(move || {
            let started = Instant::now();
            let answer = seen(&second, HOUR, HOUR, NOW + 1);
            answer_tx.send((answer, started.elapsed())).unwrap();
            done.store(true, Ordering::SeqCst);
        });
        until(|| live.waiters() == 1);
        // Wake the waiter while the count runs, until it answered.
        until(|| {
            live.wake();
            std::thread::sleep(Duration::from_millis(5));
            answered.load(Ordering::SeqCst)
        });
    });
    let first = seen(&log.reader, HOUR, HOUR, NOW);
    while_counting::clear();
    let (second, waited) = answer_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(first, [(HOUR, 2, true)]);
    assert_eq!(second, [(HOUR, 1, true)], "the bucket, counting");
    assert!(waited >= Duration::from_millis(100), "it waited {waited:?}");
}

/// A count that fails frees the turn: the next read counts, and answers the live hour. The column
/// that the percentiles read is renamed for the first read. Break: keep the turn after a failure,
/// and the next read waits, then answers no hour.
#[test]
fn a_count_that_fails_frees_the_turn() {
    let log = log_with(Live::default().waiting(Duration::from_millis(100)));
    questions(&log, 1, 1);
    log.writer
        .execute_batch("ALTER TABLE queries RENAME COLUMN elapsed_us TO elapsed")
        .unwrap();
    assert!(log.reader.hourly_at(HOUR, HOUR, NOW).is_err());
    log.writer
        .execute_batch("ALTER TABLE queries RENAME COLUMN elapsed TO elapsed_us")
        .unwrap();
    assert!(!log.live.busy());
    assert_eq!(seen(&log.reader, HOUR, HOUR, NOW + 1), [(HOUR, 1, true)]);
    assert_eq!(log.live.counts(), 2);
}

/// A count whose snapshot began before a redaction never takes the slot: a redaction commits and
/// voids inside the count, after the snapshot began, and the slot is empty after the read. The
/// control without the redaction keeps the count. Break: compare the epoch of the key with itself
/// in `finish`, or take the epoch of the key after the snapshot, and the slot holds the count.
#[test]
fn a_count_that_a_redaction_overtakes_is_not_kept() {
    let control = log();
    questions(&control, 1, 1);
    seen(&control.reader, HOUR, HOUR, NOW);
    assert!(control.live.held().is_some(), "control: a count is kept");

    let log = log();
    questions(&log, 1, 1);
    // The hook is a `Fn`, and the redaction borrows the connection mutably.
    let writer = std::cell::RefCell::new(Connection::open(&log.path).unwrap());
    let privacy = Arc::clone(&log.privacy);
    let live = Arc::clone(&log.live);
    while_counting::set(move || redact_names(&mut writer.borrow_mut(), &live, &privacy));
    seen(&log.reader, HOUR, HOUR, NOW);
    while_counting::clear();
    assert_eq!(log.live.epoch(), 1, "control: the redaction voided");
    assert!(
        log.live.held().is_none(),
        "a count of an older epoch is kept"
    );
}

/// `void` lets go of the count: nothing keeps it in memory after. Break: move the epoch and leave
/// the slot, and the count is still there.
#[test]
fn void_lets_go_of_the_count() {
    let log = log();
    questions(&log, 1, 1);
    seen(&log.reader, HOUR, HOUR, NOW);
    let kept = log.live.held().unwrap();
    assert!(kept.upgrade().is_some(), "control: the slot holds it");
    log.live.void();
    assert!(kept.upgrade().is_none(), "the count outlived the void");
}

/// The writer voids before it answers: a hook just before the answer reads the epoch, and it has
/// moved. Break: void after the answer, and the hook reads 0.
#[test]
fn the_writer_voids_before_it_answers() {
    let log = log();
    let (done, answer) = mpsc::channel();
    let path = log.path.clone();
    let privacy = Arc::clone(&log.privacy);
    let live = Arc::clone(&log.live);
    let seen_epoch = Arc::new(AtomicU64::new(u64::MAX));
    let read = Arc::clone(&seen_epoch);
    let writer = std::thread::spawn(move || {
        let mut connection = Connection::open(path).unwrap();
        before_answer::set(move |live| read.store(live.epoch(), Ordering::SeqCst));
        let work = Work::Redact {
            column: Column::Client,
            purge: false,
            who: "alice".into(),
            at: NOW,
            live,
            done,
        };
        let path = PathBuf::from(connection.path().unwrap_or_default());
        do_work(
            &mut connection,
            work,
            &privacy,
            &mut scrub::Scrub::owed_at_start(),
            &mut super::folding::Folding::new(
                Path::new(""),
                Arc::new(Limits::new(Retention::default())),
            ),
            &path,
        );
    });
    answer
        .recv_timeout(Duration::from_secs(5))
        .unwrap()
        .unwrap();
    writer.join().unwrap();
    assert_eq!(seen_epoch.load(Ordering::SeqCst), 1);
}

/// A redaction whose writer ends with no answer still voids: it may have committed first. Break:
/// return the error before the void, and the epoch is 0.
#[test]
fn a_redaction_with_no_answer_still_voids() {
    let (rows, waiting) = mpsc::sync_channel(1);
    let log = QueryLog {
        rows,
        dropped: Arc::default(),
        stage: Arc::new(Stage::new(Lifecycle::Ready)),
        live: Arc::default(),
        seen: Arc::default(),
        feed: None,
    };
    // A writer that takes the redaction and ends without answering.
    let writer = std::thread::spawn(move || drop(waiting.recv().unwrap()));
    assert!(
        log.redact(Column::Name, false, "alice", UnixMillis::new(NOW))
            .is_err()
    );
    writer.join().unwrap();
    assert_eq!(log.live.epoch(), 1);
}
