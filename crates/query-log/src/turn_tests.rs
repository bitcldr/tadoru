//! A turn of the writer of the query log takes the rows that wait behind it.
//!
//! A turn waits for [`BATCH`] rows at most, then takes the rows that are already on the queue, with
//! no wait, up to [`BATCH_MOST`], in one transaction. So a turn that took long writes the rows that
//! came meanwhile at once, and a fixed cost of a turn does not cap the writer at [`BATCH`] rows.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use tadoru_core::UnixMillis;

use super::gate::{Gate, Point};
#[cfg(target_os = "linux")]
use super::place_start_tests::{ID, MIB, directory, memory, roots, settled, tmpfs, unplaced};
use super::*;
use crate::QueryFacts;
use crate::testing as t;
use crate::writer::{Work, written_batches};

/// How long a test waits for the writer at most.
const OUTER: Duration = Duration::from_secs(60);

/// A store whose writer has run its start: its scrub ended, and a fold of the writer counts as the
/// pass that is due, so no fold on a snapshot runs in the test.
fn started(state_root: &Path) -> Telemetry {
    let scrubbed = Gate::hold(state_root, Point::Scrubbed).unwrap();
    let telemetry = TelemetryStore::open(state_root, Retention::default()).unwrap();
    telemetry
        .store
        .reload(Retention::default(), crate::Privacy::STORE_ALL);
    assert!(scrubbed.reached(OUTER), "the start's scrub never ended");
    drop(scrubbed);
    telemetry.store.fold_now(&telemetry.log).unwrap();
    telemetry
}

/// A row with a name of its own, at `n` milliseconds.
fn named(n: usize) -> QueryRow {
    t::row(QueryFacts {
        name: Some(t::name(&format!("row-{n}.example."))),
        ..t::facts(1_000 + i64::try_from(n).unwrap(), 1, 0, Source::Forwarded)
    })
}

/// A redaction of the names on a thread of its own, and where its answer comes.
fn redact_aside(log: &QueryLog) -> std::sync::mpsc::Receiver<Result<usize, StoreError>> {
    let (done, answer) = std::sync::mpsc::channel();
    let log = log.clone();
    std::thread::spawn(move || {
        let _ = done.send(log.redact(Column::Name, false, "alice", UnixMillis::new(now_millis())));
    });
    answer
}

/// Wait until the store holds `rows` rows.
fn wait_for_rows(telemetry: &Telemetry, rows: u64) {
    let reader = telemetry.store.reader().unwrap();
    let stop = Instant::now() + OUTER;
    while reader.count().unwrap() < rows {
        assert!(Instant::now() < stop, "the writer did not write the rows");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The rows of the store in the order of their ids, with their names.
fn names(telemetry: &Telemetry, rows: usize) -> Vec<Option<String>> {
    let written = telemetry
        .store
        .reader()
        .unwrap()
        .between(0, i64::MAX, None, rows * 2)
        .unwrap();
    let mut rows: Vec<_> = written
        .rows
        .into_iter()
        .map(|row| (row.at, row.name))
        .collect();
    rows.sort_by_key(|(at, _)| *at);
    rows.into_iter().map(|(_, name)| name).collect()
}

/// 3,000 rows that wait while the writer is busy go in two transactions, of `BATCH_MOST` rows and
/// of the rest, and not in turns of `BATCH`. The writer is held inside a redaction, at its gate,
/// while the rows go on the queue. Break: wait only for `BATCH` rows a turn, and the batches are
/// twelve.
#[test]
fn a_turn_takes_the_rows_that_wait() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = started(dir.path());
    let file = telemetry.store.path().unwrap().to_path_buf();

    let redacted = Gate::hold(dir.path(), Point::Redacted).unwrap();
    let answer = redact_aside(&telemetry.log);
    assert!(redacted.reached(OUTER), "the redaction never committed");
    let before = written_batches::of(&file).len();
    let rows = 3_000;
    for n in 0..rows {
        telemetry.log.record(named(n));
    }
    redacted.release();
    answer.recv_timeout(OUTER).unwrap().unwrap();
    wait_for_rows(&telemetry, u64::try_from(rows).unwrap());

    let batches = written_batches::of(&file).split_off(before);
    assert_eq!(batches, vec![BATCH_MOST, rows - BATCH_MOST]);
    assert_eq!(telemetry.log.dropped(), 0);
}

/// A redaction on the queue still ends the batch before it, when the turn takes the rows that
/// wait: the rows ahead of it lose their names, and the rows behind it keep theirs, in two
/// transactions. Break: do the redaction before the write of the rows ahead of it, and those rows
/// keep their names. Break: wait only for `BATCH` rows a turn, and the batches are four.
#[test]
fn a_redaction_on_the_queue_ends_the_batch_before_it() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = started(dir.path());
    let file = telemetry.store.path().unwrap().to_path_buf();

    let redacted = Gate::hold(dir.path(), Point::Redacted).unwrap();
    let first = redact_aside(&telemetry.log);
    assert!(
        redacted.reached(OUTER),
        "the first redaction never committed"
    );
    let before = written_batches::of(&file).len();
    // More than `BATCH` rows ahead of the second redaction, so the turn takes some of them with no
    // wait, and then meets the redaction.
    let ahead = BATCH + 44;
    for n in 0..ahead {
        telemetry.log.record(named(n));
    }
    // The second redaction goes on the queue from this thread, so it is behind those rows and
    // ahead of the next ones.
    let (done, second) = std::sync::mpsc::channel();
    telemetry
        .log
        .rows
        .send(Work::Redact {
            column: Column::Name,
            purge: false,
            who: "alice".to_string(),
            at: now_millis(),
            live: Arc::clone(&telemetry.log.live),
            done,
        })
        .unwrap();
    let behind = 300;
    for n in ahead..ahead + behind {
        telemetry.log.record(named(n));
    }
    redacted.release();
    first.recv_timeout(OUTER).unwrap().unwrap();
    second.recv_timeout(OUTER).unwrap().unwrap();
    wait_for_rows(&telemetry, u64::try_from(ahead + behind).unwrap());

    let names = names(&telemetry, ahead + behind);
    assert!(
        names[..ahead].iter().all(Option::is_none),
        "a row ahead of the redaction kept its name"
    );
    assert!(
        names[ahead..].iter().all(Option::is_some),
        "a row behind the redaction lost its name"
    );
    let batches = written_batches::of(&file).split_off(before);
    assert_eq!(batches, vec![ahead, behind]);
}

/// A stop writes everything on the queue, past a turn of the most rows: the turn takes up to
/// `BATCH_MOST`, and the drain of the stop writes the rest in passes of `BATCH`. The writer is held
/// inside a redaction while more than `BATCH_MOST + BATCH` rows queue, and the stop is asked
/// before it goes on. Break: a drain of one pass, and the stop loses rows.
#[test]
fn stopping_writes_the_whole_queue() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = started(dir.path());
    let file = telemetry.store.path().unwrap().to_path_buf();

    let redacted = Gate::hold(dir.path(), Point::Redacted).unwrap();
    let answer = redact_aside(&telemetry.log);
    assert!(redacted.reached(OUTER), "the redaction never committed");
    let before = written_batches::of(&file).len();
    let rows = BATCH_MOST + 3 * BATCH;
    for n in 0..rows {
        telemetry.log.record(named(n));
    }
    telemetry.writer.stopping.store(true, Ordering::Relaxed);
    redacted.release();
    answer.recv_timeout(OUTER).unwrap().unwrap();
    let Telemetry { store, writer, .. } = telemetry;
    drop(writer);

    let batches = written_batches::of(&file).split_off(before);
    assert_eq!(
        batches.iter().sum::<usize>(),
        rows,
        "the stop lost rows: {batches:?}"
    );
    assert!(
        batches.iter().filter(|rows| **rows <= BATCH).count() >= 2,
        "the drain wrote fewer than two passes: {batches:?}"
    );
    let written = store
        .reader()
        .unwrap()
        .between(0, i64::MAX, None, rows * 2)
        .unwrap();
    assert_eq!(written.rows.len(), rows);
    assert_eq!(written.dropped_in_range, 0);
}

/// In memory a turn takes `BATCH` rows at most, whatever waits: its checks of the room run at each
/// turn. The writer is held inside a redaction while 1,000 rows queue. Its pieces fit the reserve
/// in any case, so the test counts the rows of each turn. Break: take up to `BATCH_MOST` in memory
/// too, and one turn takes 1,000 rows.
#[test]
#[cfg(target_os = "linux")]
fn in_memory_a_turn_takes_no_more_than_a_batch() {
    let roots = roots();
    let _fake = tmpfs(&roots, 64 * MIB);
    let mut telemetry = unplaced();
    telemetry.writer.place(memory(&roots, ID));
    assert_eq!(settled(&telemetry.store), Lifecycle::Ready);
    let file = telemetry.store.path().unwrap().to_path_buf();

    let redacted = Gate::hold(&directory(&roots, ID), Point::Redacted).unwrap();
    let answer = redact_aside(&telemetry.log);
    assert!(redacted.reached(OUTER), "the redaction never committed");
    let before = written_batches::turns_of(&file).len();
    let rows = 1_000;
    for n in 0..rows {
        telemetry.log.record(named(n));
    }
    redacted.release();
    answer.recv_timeout(OUTER).unwrap().unwrap();
    wait_for_rows(&telemetry, u64::try_from(rows).unwrap());

    let turns = written_batches::turns_of(&file).split_off(before);
    assert_eq!(turns.iter().sum::<usize>(), rows);
    assert!(turns.iter().all(|rows| *rows <= BATCH), "{turns:?}");
}
