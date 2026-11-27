//! The open of the query log in its writer thread:
//! what each call answers while the database opens and after it did not, the rows and the drops
//! of the start, and the stop while it opens. Each test holds the open with a gate of
//! [`super::gate`], and waits on a signal with an outer limit that only a hung test meets.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use tadoru_core::UnixMillis;

use super::gate::{self, Gate, Point};
use super::*;
use crate::QueryFacts;
use crate::testing as t;

/// How long a test waits for a signal.
const OUTER: Duration = Duration::from_secs(60);

/// A log started the way the server starts it, that may write everything once it is open.
fn started(state_root: &Path) -> Telemetry {
    let telemetry = TelemetryStore::start(state_root, Retention::default());
    telemetry
        .store
        .reload(Retention::default(), crate::Privacy::STORE_ALL);
    telemetry
}

fn named(at: i64) -> QueryRow {
    t::row(QueryFacts {
        name: Some(t::name("www.example.com.")),
        client: Some(IpAddr::from([192, 0, 2, 7])),
        ..t::facts(at, 1, 0, Source::Forwarded)
    })
}

/// Run `work` on a thread of its own, and give back where its answer comes.
fn aside<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> std::sync::mpsc::Receiver<T> {
    let (done, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(work());
    });
    answer
}

/// The rows a fresh read finds, once the writer has had time to write `want` of them.
fn rows_once(store: &TelemetryStore, want: u64) -> u64 {
    let reader = store.reader().unwrap();
    let began = Instant::now();
    while reader.count().unwrap() < want && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(20));
    }
    reader.count().unwrap()
}

/// Bytes that are not a database, where the query log's file goes.
fn broken(state_root: &Path) {
    std::fs::write(state_root.join(FILE), b"not a database, not at all").unwrap();
}

/// A row recorded while the database opens waits in the queue, and is written once it is open.
/// Break: the thread empties the queue when it reaches `Ready`, and no row is written.
#[test]
fn a_row_recorded_while_the_log_opens_is_written_once_it_is_ready() {
    let dir = tempfile::tempdir().unwrap();
    let gate = Gate::hold(dir.path(), Point::BeforeOpen).unwrap();
    let telemetry = started(dir.path());
    assert!(gate.reached(OUTER));
    for at in [1_000, 2_000, 3_000] {
        telemetry.log.record(named(at));
    }
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Opening);

    gate.release();
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    assert_eq!(rows_once(&telemetry.store, 3), 3);
}

/// While the database opens, a read, a count and a folding pass answer `Starting`, and do not
/// wait for the open. Break: no check in `reader`, which then opens the half-made file.
#[test]
fn nothing_is_read_while_the_log_opens() {
    let dir = tempfile::tempdir().unwrap();
    let gate = Gate::hold(dir.path(), Point::InStep).unwrap();
    let telemetry = started(dir.path());
    assert!(gate.reached(OUTER));

    assert!(matches!(
        telemetry.store.reader(),
        Err(StoreError::Starting)
    ));
    assert!(matches!(
        telemetry.store.carrying(Column::Name),
        Err(StoreError::Starting)
    ));
    let log = telemetry.log.clone();
    // An answer that waited for the open could not come while the gate holds it.
    assert!(matches!(
        aside(move || log.fold()).recv_timeout(OUTER).unwrap(),
        Err(StoreError::Starting)
    ));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Opening);

    gate.release();
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    assert!(telemetry.store.reader().is_ok());
}

/// A redaction asked while the database opens answers `Starting`, and sends nothing: the names
/// of the rows of the start are still there after the open. Break: no check in `redact`, which
/// then waits for the open, and clears the names once the gate goes.
#[test]
fn a_redaction_while_the_log_opens_sends_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let gate = Gate::hold(dir.path(), Point::BeforeOpen).unwrap();
    let telemetry = started(dir.path());
    assert!(gate.reached(OUTER));
    telemetry.log.record(named(1_000));
    telemetry.log.record(named(2_000));

    let log = telemetry.log.clone();
    let answer = aside(move || log.redact(Column::Name, false, "tester", UnixMillis::new(5_000)));
    assert!(matches!(
        answer.recv_timeout(OUTER).unwrap(),
        Err(StoreError::Starting)
    ));

    gate.release();
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    assert_eq!(rows_once(&telemetry.store, 2), 2);
    assert_eq!(telemetry.store.carrying(Column::Name).unwrap(), 2);
}

/// The rows the start could not queue are recorded as a drop once the database is open, so a
/// range over the start says it is incomplete. Break: a writer given a `Dropped` of its own, and
/// the range reports none.
#[test]
fn the_drops_of_the_start_are_recorded_once_the_log_is_ready() {
    let dir = tempfile::tempdir().unwrap();
    let gate = Gate::hold(dir.path(), Point::BeforeOpen).unwrap();
    let Telemetry { log, store, writer } = started(dir.path());
    assert!(gate.reached(OUTER));
    for at in 0..QUEUE_DEPTH as i64 + 10 {
        log.record(t::row(t::facts(1_000 + at, 1, 0, Source::Forwarded)));
    }

    gate.release();
    assert_eq!(store.stage.wait_while_opening(OUTER), Lifecycle::Ready);
    // The stop writes the queue, and the pass before it the drops.
    drop(writer);
    let reader = store.reader().unwrap();
    assert_eq!(reader.count().unwrap(), QUEUE_DEPTH as u64);
    let answered = reader.between(0, i64::MAX, None, 1).unwrap();
    assert_eq!(answered.dropped_in_range, 10);
}

/// A database that does not open leaves the log off: every call that reads answers `Off`, and
/// a row is counted as lost. The control is the same calls on a log that opened. Break: `Failed`
/// answered as `Starting`.
#[test]
fn a_log_that_does_not_open_is_off() {
    let dir = tempfile::tempdir().unwrap();
    broken(dir.path());
    let Telemetry { log, store, writer } = started(dir.path());
    assert_eq!(store.stage.wait_while_opening(OUTER), Lifecycle::Failed);

    assert!(matches!(store.reader(), Err(StoreError::Off)));
    assert!(matches!(store.carrying(Column::Name), Err(StoreError::Off)));
    assert!(matches!(log.fold(), Err(StoreError::Off)));
    assert!(matches!(
        log.redact(Column::Name, false, "tester", UnixMillis::new(1)),
        Err(StoreError::Off)
    ));
    log.record(named(1_000));
    drop(writer);
    assert_eq!(log.dropped(), 1);

    let good = tempfile::tempdir().unwrap();
    let opened = started(good.path());
    assert_eq!(
        opened.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    assert!(opened.store.reader().is_ok());
    assert!(opened.store.carrying(Column::Name).is_ok());
    assert!(opened.log.fold().is_ok());
    assert!(
        opened
            .log
            .redact(Column::Name, false, "tester", UnixMillis::new(1))
            .is_ok()
    );
}

/// Every row sent to a log whose database does not open is counted, while senders still send as the
/// open fails. Break: a writer that empties the queue and drops it when the open fails, which frees
/// a row sent between the two with no count.
#[test]
fn every_row_sent_to_a_log_that_is_off_is_counted() {
    const SENDERS: usize = 4;
    for _ in 0..20 {
        let dir = tempfile::tempdir().unwrap();
        broken(dir.path());
        let gate = Gate::hold(dir.path(), Point::BeforeOpen).unwrap();
        let Telemetry { log, store, writer } = started(dir.path());
        assert!(gate.reached(OUTER));

        // The senders send until well past the failure of the open, so they send across it.
        let enough = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let senders: Vec<_> = (0..SENDERS)
            .map(|_| {
                let log = log.clone();
                let enough = Arc::clone(&enough);
                std::thread::spawn(move || {
                    let mut sent = 0_u64;
                    while !enough.load(Ordering::Relaxed) {
                        sent += 1;
                        log.record(t::row(t::facts(1, 1, 0, Source::Forwarded)));
                        // Slower than the writer, so the queue runs empty while they send: the
                        // moment a writer that closes its queue would lose a row in.
                        for _ in 0..200 {
                            std::hint::spin_loop();
                        }
                    }
                    sent
                })
            })
            .collect();
        gate.release();
        assert_eq!(store.stage.wait_while_opening(OUTER), Lifecycle::Failed);
        std::thread::sleep(Duration::from_millis(20));
        enough.store(true, Ordering::Relaxed);
        let sent: u64 = senders
            .into_iter()
            .map(|sender| sender.join().unwrap())
            .sum();
        drop(writer);
        assert_eq!(log.dropped(), sent);
    }
}

/// The limit of a stop in these tests, short so that a stop that gives up does it at once.
const SHORT: Duration = Duration::from_millis(300);

/// A stop while the database opens waits its limit, then gives up and leaves the thread, rather
/// than waiting for the open. Breaks: a stop that does not wait, which answers before its limit;
/// a stop that always joins, which does not answer while the gate holds.
#[test]
fn a_stop_while_the_log_opens_waits_its_limit_and_leaves_the_thread() {
    let dir = tempfile::tempdir().unwrap();
    let gate = Gate::hold(dir.path(), Point::BeforeOpen).unwrap();
    let Telemetry {
        store, mut writer, ..
    } = started(dir.path());
    assert!(gate.reached(OUTER));

    let stopped = aside(move || {
        let began = Instant::now();
        writer.stop_within(SHORT);
        began.elapsed()
    });
    // An answer while the gate still holds is a stop that did not wait for the open.
    let waited = stopped.recv_timeout(OUTER).unwrap();
    assert!(waited >= SHORT, "the stop gave up after {waited:?}");
    assert_eq!(store.lifecycle(), Lifecycle::Opening);
    gate.release();
    assert_eq!(store.stage.wait_while_opening(OUTER), Lifecycle::Failed);
}

/// A stop that meets an open about to end waits for it, and then writes the queue. Break: a stop
/// that gives up at once, and no row is written.
#[test]
fn a_stop_just_before_the_open_ends_writes_the_queue() {
    let dir = tempfile::tempdir().unwrap();
    let gate = Gate::hold(dir.path(), Point::InStep).unwrap();
    let Telemetry {
        log, mut writer, ..
    } = started(dir.path());
    assert!(gate.reached(OUTER));
    for at in [1_000, 2_000, 3_000] {
        log.record(t::row(t::facts(at, 1, 0, Source::Forwarded)));
    }

    let stopped = aside(move || writer.stop_within(OUTER));
    gate.release();
    stopped.recv_timeout(OUTER).unwrap();

    let reopened = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    assert_eq!(reopened.store.reader().unwrap().count().unwrap(), 3);
}

/// A stop that gives up while a step of the migration is held leaves that step uncommitted and
/// writes no row, once the gate goes: the rows of the start are counted as lost, and a later start
/// opens the log. Break: no check of the flag before the `COMMIT` of a step, and the version moves.
#[test]
fn a_stop_that_gives_up_commits_nothing_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let gate = Gate::hold(dir.path(), Point::InStep).unwrap();
    let Telemetry {
        log,
        store,
        mut writer,
    } = started(dir.path());
    assert!(gate.reached(OUTER));
    for at in [1_000, 2_000, 3_000] {
        log.record(t::row(t::facts(at, 1, 0, Source::Forwarded)));
    }

    writer.stop_within(SHORT);
    gate.release();
    assert_eq!(store.stage.wait_while_opening(OUTER), Lifecycle::Failed);
    let began = Instant::now();
    while log.dropped() < 3 && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(log.dropped(), 3, "the rows of the start were not counted");
    assert_eq!(
        gate::version(dir.path()).unwrap(),
        0,
        "a step committed after the stop"
    );

    let later = started(dir.path());
    assert_eq!(
        later.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    assert_eq!(later.store.reader().unwrap().count().unwrap(), 0);
}

/// The version of the query log, or 0 where it has no file yet.
fn version_of(state_root: &Path) -> u32 {
    match state_root.join(FILE).exists() {
        true => gate::version(state_root).unwrap(),
        false => 0,
    }
}

/// A stop that gives up while a step commits finds the step committed before it answers, never
/// after. The gate holds the first step inside its commit, past the check of the flag. The stop
/// then waits for that commit rather than giving up beside it. Break: the check of the flag and the
/// `COMMIT` without the lock of the stage, and the stop answers first, with the step committed
/// after.
#[test]
fn a_step_commits_before_the_stop_gives_up_or_not_at_all() {
    let dir = tempfile::tempdir().unwrap();
    let gate = Gate::hold(dir.path(), Point::Commit).unwrap();
    let Telemetry {
        store, mut writer, ..
    } = started(dir.path());
    assert!(gate.reached(OUTER));

    let stopped = aside(move || writer.stop_within(SHORT));
    // Long past the limit, so a stop that does not wait for the commit has given up by now. A
    // stop that waits is held for as long as the gate is, so this costs it nothing.
    std::thread::sleep(SHORT * 4);
    gate.release();
    stopped.recv_timeout(OUTER).unwrap();
    let answered = version_of(dir.path());
    assert!(
        answered >= 1,
        "the commit in flight did not land before the stop answered"
    );

    // The writer has ended: it finished its steps within the limit of the stop and was joined,
    // or a later step met the flag and rolled back. Its thread holds the stage until it ends, so
    // the store's own handle is the last one then.
    assert_ne!(store.stage.wait_while_opening(OUTER), Lifecycle::Opening);
    let began = Instant::now();
    while Arc::strong_count(&store.stage) > 1 && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        version_of(dir.path()),
        answered,
        "a step committed after the stop answered"
    );
}

/// A writer whose stop came before its open leaves the log off and makes no file. Break: no
/// check of the stop before the open, and the file is made.
#[test]
fn a_writer_that_ends_before_its_open_leaves_the_log_off() {
    let dir = tempfile::tempdir().unwrap();
    let gate = Gate::hold(dir.path(), Point::BeforeOpen).unwrap();
    let Telemetry {
        store, mut writer, ..
    } = started(dir.path());
    assert!(gate.reached(OUTER));
    writer.stop_within(SHORT);

    gate.release();
    assert_eq!(store.stage.wait_while_opening(OUTER), Lifecycle::Failed);
    assert!(!dir.path().join(FILE).exists());
}

/// `open` still opens before it returns, and answers with the error of the file. Break: `open`
/// as `start` and a wait, which answers `Off`.
#[test]
fn open_answers_with_the_error_of_the_file() {
    let dir = tempfile::tempdir().unwrap();
    broken(dir.path());
    match TelemetryStore::open(dir.path(), Retention::default()) {
        Err(StoreError::NotADatabase { .. }) => {}
        Err(other) => panic!("another refusal: {other}"),
        Ok(_) => panic!("a file that is not a database opened"),
    }
}

/// A report reads the state while a step of a migration commits, and does not wait for the commit:
/// the gate holds the first step inside its commit, which holds the lock of the stage. Break:
/// `lifecycle_without_waiting` taking the lock, and the read hangs until the gate goes.
#[test]
fn the_state_for_a_report_does_not_wait_for_a_commit() {
    let dir = tempfile::tempdir().unwrap();
    let gate = Gate::hold(dir.path(), Point::Commit).unwrap();
    let telemetry = started(dir.path());
    assert!(gate.reached(OUTER));

    let store = telemetry.store.clone();
    let read = aside(move || store.lifecycle_without_waiting());
    assert_eq!(read.recv_timeout(OUTER).unwrap(), Lifecycle::Opening);

    gate.release();
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    assert_eq!(
        telemetry.store.lifecycle_without_waiting(),
        Lifecycle::Ready
    );
}
