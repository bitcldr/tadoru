//! The tests of the write queue: the events that the queue notes, the hooks of the busy handler, a
//! state file of three parts, and the tests of the deadline. The order of the queue and the duty
//! cycle are in `order`, and the helper of maintenance in `maintenance`.
//!
//! No test waits for a race to end by a sleep. A thread waits for an event of another under a
//! deadline of [`HANG`], which only a hang meets. A sleep inside the body of a write is the hold of
//! a long write, a load, and every assert on the time reads the instants that the queue noted.

mod maintenance;
mod order;

use std::cell::RefCell;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread::ThreadId;

use super::*;
use crate::open::Migration;
use crate::part::{self, Busy};

/// The longest wait of a test for an event of another thread: only a hang meets it.
pub(super) const HANG: Duration = Duration::from_secs(20);

/// One step of a write, by its thread, at its instant.
#[derive(Debug, Clone, Copy)]
pub(super) struct Event {
    pub(super) step: Step,
    pub(super) thread: ThreadId,
    pub(super) at: Instant,
}

/// The steps that a queue noted, for its tests.
#[derive(Debug)]
pub(super) struct Events {
    log: Mutex<Vec<Event>>,
    noted: Condvar,
}

impl Events {
    pub(super) const fn new() -> Self {
        Self {
            log: Mutex::new(Vec::new()),
            noted: Condvar::new(),
        }
    }

    pub(super) fn note(&self, step: Step, at: Instant) {
        lock(&self.log).push(Event {
            step,
            thread: std::thread::current().id(),
            at,
        });
        self.noted.notify_all();
    }

    /// Every event so far, in the order of the notes.
    pub(super) fn all(&self) -> Vec<Event> {
        lock(&self.log).clone()
    }

    /// Wait until `seen` holds of the events, for at most [`HANG`].
    ///
    /// # Panics
    ///
    /// Where [`HANG`] passes first.
    pub(super) fn wait_for(&self, what: &str, seen: impl Fn(&[Event]) -> bool) {
        let deadline = Deadline::after(HANG);
        let mut log = lock(&self.log);
        while !seen(&log) {
            assert!(!deadline.passed(), "no {what} within {HANG:?}");
            log = self
                .noted
                .wait_timeout(log, deadline.left())
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

/// Whether `events` hold `step` of `thread`.
pub(super) fn has(events: &[Event], thread: ThreadId, step: Step) -> bool {
    events
        .iter()
        .any(|event| event.thread == thread && event.step == step)
}

/// The instants of `step` of `thread`, in their order.
pub(super) fn instants(events: &[Event], thread: ThreadId, step: Step) -> Vec<Instant> {
    events
        .iter()
        .filter(|event| event.thread == thread && event.step == step)
        .map(|event| event.at)
        .collect()
}

thread_local! {
    /// The deadline of each call of a busy handler of a deadline on this thread.
    static HANDLED: RefCell<Vec<Deadline>> = const { RefCell::new(Vec::new()) };
    /// What runs once in the next call of a busy handler on this thread, after its check of the
    /// clock and before its sleep.
    static AFTER_CHECK: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    /// What runs once in the next checkpoint of the helper on this thread, inside the queue.
    static IN_CHECKPOINT: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    /// What runs once on this thread after its next wait in the queue ends, with the line let go,
    /// before its next check of the clock.
    static WOKE: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

/// The hook of [`WriteQueue::enter`] after each wait.
pub(super) fn woke() {
    if let Some(hook) = WOKE.with(|hook| hook.borrow_mut().take()) {
        hook();
    }
}

/// Run `hook` once on this thread after its next wait in the queue ends.
pub(super) fn after_wake(hook: impl FnOnce() + 'static) {
    WOKE.with(|woke| *woke.borrow_mut() = Some(Box::new(hook)));
}

/// The hook of [`Ask::checkpoint`] inside the queue.
pub(super) fn in_checkpoint() {
    if let Some(hook) = IN_CHECKPOINT.with(|hook| hook.borrow_mut().take()) {
        hook();
    }
}

/// Run `hook` once in the next checkpoint of the helper on this thread, inside the queue.
pub(super) fn checkpoint_runs(hook: impl FnOnce() + 'static) {
    IN_CHECKPOINT.with(|run| *run.borrow_mut() = Some(Box::new(hook)));
}

/// The hook of [`wait_once`] at each call.
pub(super) fn handled(deadline: Deadline) {
    HANDLED.with(|handled| handled.borrow_mut().push(deadline));
}

/// The hook of [`wait_once`] after its check of the clock.
pub(super) fn after_the_check() {
    if let Some(hook) = AFTER_CHECK.with(|hook| hook.borrow_mut().take()) {
        hook();
    }
}

/// The deadlines of the calls of a busy handler on this thread so far.
pub(super) fn calls() -> Vec<Deadline> {
    HANDLED.with(|handled| handled.borrow().clone())
}

/// Run `hook` once in the next call of a busy handler on this thread, after its check of the
/// clock.
pub(super) fn after_check(hook: impl FnOnce() + 'static) {
    AFTER_CHECK.with(|after| *after.borrow_mut() = Some(Box::new(hook)));
}

/// The table of each part of the state file of the tests.
pub(super) fn table(part: Part) -> &'static str {
    match part {
        Part::Auth => "accounts",
        Part::Control => "commands",
        Part::RecordTimes => "points",
        Part::Serials => "store",
        Part::QueryLog => "query_log_store",
    }
}

fn steps(part: Part) -> Vec<Migration> {
    let statements = match part {
        Part::Auth => "CREATE TABLE accounts (id INTEGER PRIMARY KEY, value BLOB);",
        Part::Control => "CREATE TABLE commands (id INTEGER PRIMARY KEY, value BLOB);",
        Part::RecordTimes => "CREATE TABLE points (id INTEGER PRIMARY KEY, value BLOB);",
        Part::Serials => "CREATE TABLE store (id INTEGER PRIMARY KEY, value BLOB);",
        Part::QueryLog => "CREATE TABLE query_log_store (id INTEGER PRIMARY KEY, value BLOB);",
    };
    vec![Migration {
        version: 1,
        statements,
    }]
}

/// A state root whose state file holds the parts `auth`, `control` and `record_times`, each with
/// one table of a key and a value.
pub(super) fn state_root() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join(part::FILE);
    let connection = part::make(&path).expect("a new state file");
    for part in [Part::Auth, Part::Control, Part::RecordTimes] {
        part::migrate_part(&connection, &path, part, &steps(part)).expect("the steps of a part");
    }
    drop(connection);
    dir
}

/// The connection of `part` of the state file of `root`, as the server opens it: with no busy
/// timeout and no busy handler.
pub(super) fn open(root: &Path, part: Part) -> Connection {
    part::open_part(root, part, &steps(part), Busy::Handled).expect("the open of a part")
}

/// A connection with no authorizer and no queue, as another process holds one.
pub(super) fn other_process(root: &Path) -> Connection {
    Connection::open(root.join(part::FILE)).expect("an open of the file")
}

/// Insert one row into the table of `part` in `transaction`.
pub(super) fn insert(transaction: &Transaction<'_>, part: Part) -> Result<(), StoreError> {
    transaction
        .execute(
            &format!("INSERT INTO {} (value) VALUES (x'00')", table(part)),
            [],
        )
        .map(drop)
        .map_err(|error| StoreError::failed("a write of the test", &error))
}

/// The rows of the table of `part`, read as an administrator.
pub(super) fn rows(root: &Path, part: Part) -> i64 {
    other_process(root)
        .query_row(
            &format!("SELECT COUNT(*) FROM {}", table(part)),
            [],
            |row| row.get(0),
        )
        .expect("a count")
}

/// A queue whose writes wait at most `wait`, for the tests of the deadline.
fn queue_of(wait: Duration) -> WriteQueue {
    WriteQueue::waiting(wait)
}

/// The margin of a test over the wait of a deadline, for the scheduler of a loaded machine. A wait
/// that ignores the deadline runs to the hold of its holder, [`HANG`], far past it.
const MARGIN: Duration = Duration::from_secs(3);

/// Whether `error` is the error of a write whose deadline passed `at` a wait.
fn is_late(error: &StoreError, at: &str) -> bool {
    matches!(error, StoreError::Failed { operation: "waiting to write", problem } if problem.contains(at))
}

/// Whether `error` is the busy error of SQLite at the begin of a write.
fn is_busy(error: &StoreError) -> bool {
    matches!(error, StoreError::Unwritten { operation: "beginning a write", problem } if problem.contains("locked"))
}

#[test]
fn the_wait_of_a_write_of_the_server_is_five_seconds() {
    assert_eq!(WRITE_WAIT, Duration::from_secs(5));
    assert_eq!(WriteQueue::new().wait, WRITE_WAIT);
    assert_eq!(WriteQueue::of_the_process().wait, WRITE_WAIT);
}

/// Two threads write two parts of one file at the same time, a thousand times each, and every
/// write commits. Each body reads and then writes. Each thread has a queue of its own, as two
/// processes do, so the two meet at the lock of SQLite itself and not in one queue, which would
/// order them. A deferred begin takes no lock at its read, and its write then fails at once where
/// the other thread committed in between.
#[test]
fn two_writers_of_two_parts_both_commit_a_thousand_times() {
    let dir = state_root();
    let root = dir.path();
    // Each open sets up its connection under the write lock, so both come before any write.
    let connections = [Part::Auth, Part::Control].map(|part| (part, open(root, part)));
    std::thread::scope(|scope| {
        let writers = connections.map(|(part, mut connection)| {
            scope.spawn(move || {
                // The wait of a hang, so a loaded machine fails no write of the thousand.
                let queue = queue_of(HANG);
                for _ in 0..1000 {
                    queue
                        .ask()
                        .write(&mut connection, |transaction| {
                            // The write lock is held before the first statement, whatever the
                            // order of the threads in this run.
                            assert_eq!(
                                transaction.transaction_state(None::<&str>).ok(),
                                Some(rusqlite::TransactionState::Write)
                            );
                            let held: i64 = transaction
                                .query_row(
                                    &format!("SELECT COUNT(*) FROM {}", table(part)),
                                    [],
                                    |row| row.get(0),
                                )
                                .map_err(|error| {
                                    StoreError::failed("a read of the test", &error)
                                })?;
                            transaction
                                .execute(
                                    &format!("INSERT INTO {} (value) VALUES (?1)", table(part)),
                                    [held],
                                )
                                .map(drop)
                                .map_err(|error| StoreError::failed("a write of the test", &error))
                        })
                        .expect("each write commits");
                }
            })
        });
        for writer in writers {
            writer.join().expect("a writer");
        }
    });
    assert_eq!(rows(root, Part::Auth), 1000);
    assert_eq!(rows(root, Part::Control), 1000);
}

/// A write whose deadline passes in the queue, behind a writer that holds its place, returns
/// within its wait, and its body never runs. After the holder ends, its row is not there, and the
/// next write passes: a writer that gives up leaves the line.
#[test]
fn a_deadline_that_passes_in_the_queue_writes_nothing() {
    let dir = state_root();
    let root = dir.path();
    let wait = Duration::from_millis(300);
    let queue = queue_of(wait);
    let (held, holding) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let queue = &queue;
    // Each open sets up its connection under the write lock, so both come before any write.
    let mut holding_connection = open(root, Part::Auth);
    let mut connection = open(root, Part::Control);
    std::thread::scope(|scope| {
        let holder = scope.spawn(move || {
            queue
                .ask()
                .write(&mut holding_connection, |transaction| {
                    insert(transaction, Part::Auth)?;
                    held.send(()).expect("the test waits");
                    released
                        .recv_timeout(HANG)
                        .expect("the test releases the holder");
                    Ok(())
                })
                .expect("the holder commits");
        });
        holding
            .recv_timeout(HANG)
            .expect("the holder holds its place");
        let ran = AtomicBool::new(false);
        let asked = Instant::now();
        let error = queue
            .ask()
            .write(&mut connection, |transaction| {
                ran.store(true, Ordering::SeqCst);
                insert(transaction, Part::Control)
            })
            .expect_err("the deadline passes in the queue");
        let took = asked.elapsed();
        assert!(is_late(&error, "in the write queue"), "{error}");
        assert!(
            took >= wait && took < wait + MARGIN,
            "it gave up after {took:?}"
        );
        assert!(
            !ran.load(Ordering::SeqCst),
            "the body of a late write never runs"
        );
        release.send(()).expect("the holder waits");
        holder.join().expect("the holder");
        assert_eq!(
            rows(root, Part::Control),
            0,
            "the late write wrote nothing later"
        );
        queue
            .ask()
            .write(&mut connection, |transaction| {
                insert(transaction, Part::Control)
            })
            .expect("the next write passes");
        assert_eq!(rows(root, Part::Control), 1);
    });
}

/// A write whose deadline passed before its ask reached the queue gets no place, even in a free
/// queue: its body never runs, it writes nothing, and it leaves the line. A checkpoint of the
/// helper with such a deadline never starts.
#[test]
fn a_deadline_that_passed_at_the_entry_gets_no_place() {
    let dir = state_root();
    let root = dir.path();
    let queue = queue_of(Duration::ZERO);
    let mut connection = open(root, Part::Auth);
    let ran = AtomicBool::new(false);
    let error = queue
        .ask()
        .write(&mut connection, |transaction| {
            ran.store(true, Ordering::SeqCst);
            insert(transaction, Part::Auth)
        })
        .expect_err("an expired write gets no place");
    assert!(is_late(&error, "in the write queue"), "{error}");
    assert!(
        !ran.load(Ordering::SeqCst),
        "the body of a late write never runs"
    );
    checkpoint_runs(|| panic!("an expired checkpoint ran"));
    let error = queue
        .ask()
        .checkpoint(&connection)
        .expect_err("an expired checkpoint gets no place");
    assert!(is_late(&error, "in the write queue"), "{error}");
    IN_CHECKPOINT.with(|hook| hook.borrow_mut().take());
    assert!(
        lock(&queue.line).waiting.is_empty(),
        "the late asks left the line"
    );
    assert_eq!(rows(root, Part::Auth), 0);
}

/// A writer whose deadline passes after its wait in the queue ends and before its grant, at the
/// front of a free line, gets no place. The holder lets its place go once the writer waits, and
/// the hook of the writer holds it after its wake until the holder left and the deadline passed.
#[test]
fn a_deadline_that_passes_before_the_grant_gets_no_place() {
    let dir = state_root();
    let root = dir.path();
    let queue = queue_of(Duration::from_millis(300));
    let queue = &queue;
    let mut holding_connection = open(root, Part::Auth);
    let mut connection = open(root, Part::Control);
    let me = std::thread::current().id();
    let (left, has_left) = mpsc::channel();
    std::thread::scope(|scope| {
        let (held, holding) = mpsc::channel();
        let holder = scope.spawn(move || {
            queue
                .ask()
                .write(&mut holding_connection, |transaction| {
                    insert(transaction, Part::Auth)?;
                    held.send(()).expect("the test waits");
                    queue.events.wait_for("the writer in the line", |events| {
                        has(events, me, Step::Entered)
                    });
                    Ok(())
                })
                .expect("the holder commits");
            left.send(()).expect("the writer waits");
        });
        holding
            .recv_timeout(HANG)
            .expect("the holder holds its place");
        let ask = queue.ask();
        let deadline = ask.deadline();
        after_wake(move || {
            has_left
                .recv_timeout(HANG)
                .expect("the holder lets its place go");
            std::thread::sleep(deadline.left() + Duration::from_millis(1));
        });
        let ran = AtomicBool::new(false);
        let error = ask
            .write(&mut connection, |transaction| {
                ran.store(true, Ordering::SeqCst);
                insert(transaction, Part::Control)
            })
            .expect_err("the deadline passed before the grant");
        assert!(is_late(&error, "in the write queue"), "{error}");
        assert!(
            !ran.load(Ordering::SeqCst),
            "the body of a late write never runs"
        );
        holder.join().expect("the holder");
    });
    assert!(
        lock(&queue.line).waiting.is_empty(),
        "the late writer left the line"
    );
    assert_eq!(rows(root, Part::Control), 0);
}

/// A checkpoint whose deadline passes after it got its place does not start: the log keeps its
/// frames.
#[test]
fn a_checkpoint_past_its_deadline_does_not_start() {
    let dir = state_root();
    let root = dir.path();
    let queue = queue_of(Duration::from_millis(300));
    let mut connection = open(root, Part::Auth);
    WriteQueue::new()
        .ask()
        .write(&mut connection, |transaction| {
            insert(transaction, Part::Auth)
        })
        .expect("a write leaves frames in the log");
    let log = || {
        std::fs::metadata(root.join(format!("{}-wal", part::FILE)))
            .expect("the log")
            .len()
    };
    let before = log();
    assert!(before > 0);
    let ask = queue.ask();
    let deadline = ask.deadline();
    checkpoint_runs(move || std::thread::sleep(deadline.left() + Duration::from_millis(1)));
    let error = ask
        .checkpoint(&connection)
        .expect_err("the checkpoint passed its deadline");
    assert!(is_late(&error, "before its checkpoint"), "{error}");
    assert_eq!(log(), before, "the checkpoint did not start");
}

/// The helper refuses a connection that holds a busy timeout, which waits, such as the connection
/// of a command of a person beside the server.
#[test]
fn the_checkpoint_refuses_a_connection_with_a_busy_timeout() {
    let dir = state_root();
    let root = dir.path();
    let connection = part::open_part(
        root,
        Part::Auth,
        &steps(Part::Auth),
        Busy::Timeout(WRITE_WAIT),
    )
    .expect("the open of a part");
    let error = WriteQueue::new()
        .ask()
        .checkpoint(&connection)
        .expect_err("a connection that waits runs no checkpoint of the helper");
    assert!(
        matches!(&error, StoreError::Failed { operation: "cutting the write-ahead log", problem } if problem.contains("never waits")),
        "{error}"
    );
}

/// A write whose deadline passes in the busy handler, while another process holds the write lock,
/// returns within its wait. Its handler held its own deadline, its body never ran, and once the
/// other process lets the lock go its row is not there.
#[test]
fn a_deadline_that_passes_in_the_busy_handler_writes_nothing() {
    let dir = state_root();
    let root = dir.path();
    let wait = Duration::from_millis(300);
    let queue = queue_of(wait);
    // The open sets up its connection under the write lock, so it comes first.
    let mut connection = open(root, Part::Control);
    // The other process lets the lock go once the test is done with it, or after a hang, so a
    // handler that waits past its deadline fails the test and does not hang it.
    let (held, holding) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let other = std::thread::spawn({
        let root = root.to_path_buf();
        move || {
            let other = other_process(&root);
            other
                .execute_batch("BEGIN IMMEDIATE")
                .expect("the other process takes the write lock");
            held.send(()).expect("the test waits");
            let _ = released.recv_timeout(HANG);
            other
                .execute_batch("ROLLBACK")
                .expect("the other process lets go");
        }
    });
    holding
        .recv_timeout(HANG)
        .expect("the other process holds the lock");
    let before = calls().len();
    let ran = AtomicBool::new(false);
    let ask = queue.ask();
    let deadline = ask.deadline();
    let asked = Instant::now();
    let error = ask
        .write(&mut connection, |transaction| {
            ran.store(true, Ordering::SeqCst);
            insert(transaction, Part::Control)
        })
        .expect_err("the deadline passes in the busy handler");
    let took = asked.elapsed();
    assert!(is_busy(&error), "{error}");
    assert!(
        took >= wait && took < wait + MARGIN,
        "it gave up after {took:?}"
    );
    assert!(
        !ran.load(Ordering::SeqCst),
        "the body of a late write never runs"
    );
    let handled = &calls()[before..];
    assert!(handled.len() > 1, "the handler of the deadline waited");
    assert!(handled.iter().all(|held| *held == deadline), "{handled:?}");
    release.send(()).expect("the other process waits");
    other.join().expect("the other process");
    assert_eq!(
        rows(root, Part::Control),
        0,
        "the late write wrote nothing later"
    );
}

/// A writer that the hook of its busy handler delays past its deadline, while the other process
/// lets the lock go, gets its `BEGIN IMMEDIATE`, and rolls back right after it: its body never
/// runs, and it writes nothing.
#[test]
fn a_write_that_begins_past_its_deadline_rolls_back_before_its_first_statement() {
    let dir = state_root();
    let root = dir.path();
    let queue = queue_of(Duration::from_millis(300));
    // The open sets up its connection under the write lock, so it comes first.
    let mut connection = open(root, Part::Control);
    let other = other_process(root);
    other
        .execute_batch("BEGIN IMMEDIATE")
        .expect("the other process takes the write lock");
    let ask = queue.ask();
    let deadline = ask.deadline();
    after_check(move || {
        other
            .execute_batch("ROLLBACK")
            .expect("the other process lets go");
        drop(other);
        std::thread::sleep(deadline.left() + Duration::from_millis(1));
    });
    let ran = AtomicBool::new(false);
    let error = ask
        .write(&mut connection, |transaction| {
            ran.store(true, Ordering::SeqCst);
            insert(transaction, Part::Control)
        })
        .expect_err("the deadline passed before the first statement");
    assert!(is_late(&error, "before its first statement"), "{error}");
    assert!(
        !ran.load(Ordering::SeqCst),
        "the body of a late write never runs"
    );
    let locked = instants(
        &queue.events.all(),
        std::thread::current().id(),
        Step::Locked,
    );
    assert_eq!(locked.len(), 1, "the begin returned");
    assert_eq!(rows(root, Part::Control), 0);
    assert_eq!(
        connection
            .transaction_state(None::<&str>)
            .expect("the state of the connection"),
        rusqlite::TransactionState::None,
        "the late write rolled back"
    );
}

/// A write whose body fails or panics rolls back, and lets the queue go: the next write passes.
#[test]
fn a_body_that_fails_or_panics_rolls_back_and_lets_the_queue_go() {
    let dir = state_root();
    let root = dir.path();
    let queue = WriteQueue::new();
    let mut connection = open(root, Part::Control);
    let error = queue
        .ask()
        .write(&mut connection, |transaction| {
            insert(transaction, Part::Control)?;
            Err::<(), _>(StoreError::failed("the body of the test", &"it fails"))
        })
        .expect_err("the body fails");
    assert!(matches!(
        error,
        StoreError::Failed {
            operation: "the body of the test",
            ..
        }
    ));
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = queue
            .ask()
            .write(&mut connection, |transaction| -> Result<(), _> {
                insert(transaction, Part::Control)?;
                panic!("the body of the test panics");
            });
    }));
    assert!(panicked.is_err());
    assert_eq!(rows(root, Part::Control), 0, "both rolled back");
    let other = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let mut connection = open(root, Part::Auth);
                queue.ask().write(&mut connection, |transaction| {
                    insert(transaction, Part::Auth)
                })
            })
            .join()
            .expect("a writer")
    });
    other.expect("the queue is free");
    assert_eq!(rows(root, Part::Auth), 1);
}

/// The message of a panic.
#[cfg(debug_assertions)]
fn message(panic: &(dyn std::any::Any + Send)) -> String {
    panic
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| panic.downcast_ref::<&str>().map(|text| String::from(*text)))
        .unwrap_or_default()
}

/// The take of a mutex on a thread that holds the mark of a part panics before any wait for it:
/// the mutex of another part, the same mutex again, and another copy of the same part with no way
/// in that names the copy. A copy through that way in passes. The mark goes with its guard, in a
/// panic too.
#[cfg(debug_assertions)]
#[test]
fn the_mark_of_a_part_refuses_each_nested_take_but_a_named_copy() {
    let held = mark(Part::Serials, 1, Take::Alone);
    assert_eq!(marked(), Some(Part::Serials));
    let copy = mark(Part::Serials, 2, Take::BesideACopy);
    drop(copy);
    let refusals = [
        (
            Part::Control,
            3,
            Take::BesideACopy,
            "holds the mutex of serials",
        ),
        (
            Part::Serials,
            1,
            Take::BesideACopy,
            "a second take of the mutex of serials",
        ),
        (
            Part::Serials,
            1,
            Take::Alone,
            "a second take of the mutex of serials",
        ),
        (Part::Serials, 4, Take::Alone, "another copy of serials"),
    ];
    for (part, lock, take, words) in refusals {
        let panic = std::panic::catch_unwind(|| taking(part, lock, take))
            .expect_err("the nested take panics");
        let message = message(panic.as_ref());
        assert!(message.contains(words), "{part} {lock} {take:?}: {message}");
    }
    drop(held);
    assert_eq!(marked(), None);
    taking(Part::Control, 3, Take::Alone);

    let unwound = std::panic::catch_unwind(|| {
        let _held = mark(Part::Auth, 5, Take::Alone);
        panic!("a panic while the mutex is held");
    });
    assert!(unwound.is_err());
    assert_eq!(marked(), None, "a panic takes the mark off");
}

/// A long write asks for the slot before the mutex of its part: an ask on a thread that holds one
/// panics.
#[cfg(debug_assertions)]
#[test]
fn a_long_write_asks_for_the_slot_before_the_mutex_of_its_part() {
    let queue = WriteQueue::new();
    let asked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _held = mark(Part::RecordTimes, 1, Take::Alone);
        let _ask = queue.ask_long();
    }));
    assert!(asked.is_err(), "the ask under a mutex panics");
    let _ask = queue.ask_long();
}
