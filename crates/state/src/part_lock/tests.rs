//! The take of the mutex of a part: the mark of the thread, and the deadline of a take.

#[cfg(debug_assertions)]
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[cfg(debug_assertions)]
use rusqlite::TransactionBehavior;

use super::*;
#[cfg(debug_assertions)]
use crate::{ControlStore, SerialWitness};

/// The longest wait of a test for another thread: only a hang meets it.
const HANG: Duration = Duration::from_secs(20);

thread_local! {
    /// What runs once on this thread after its next timed wait for a part ends, with the lock let
    /// go, before its next check of the clock.
    static WOKE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// The hook of [`PartLock::take_by`] after each wait.
pub(super) fn woke() {
    if let Some(hook) = WOKE.with(|hook| hook.borrow_mut().take()) {
        hook();
    }
}

fn lock_of(part: Part) -> PartLock {
    let connection = Connection::open_in_memory().unwrap();
    connection
        .execute_batch("CREATE TABLE rows (value INTEGER NOT NULL)")
        .unwrap();
    PartLock::new(part, connection)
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

/// What a test does inside a transaction of the witness before it takes the mutex of the ledger.
#[cfg(debug_assertions)]
#[derive(Debug, Clone, Copy)]
enum Inside {
    /// A read transaction that read a row.
    Read,
    /// A write transaction that wrote a row.
    Write,
    /// A write transaction whose statement failed, on its way to its rollback.
    Rollback,
}

/// A take of the mutex of another part inside a transaction of a part panics, for a read, a write
/// and a rollback, before it waits. After the panic the transaction is rolled back, the connection
/// of the part is back, and the thread holds no mark: the take of the other part then passes.
#[cfg(debug_assertions)]
#[test]
fn a_take_of_another_part_inside_a_transaction_panics() {
    let witness = lock_of(Part::Serials);
    let ledger = lock_of(Part::Control);
    for inside in [Inside::Read, Inside::Write, Inside::Rollback] {
        let panicked = catch_unwind(AssertUnwindSafe(|| {
            let mut connection = witness.take();
            let behavior = match inside {
                Inside::Read => TransactionBehavior::Deferred,
                Inside::Write | Inside::Rollback => TransactionBehavior::Immediate,
            };
            let transaction = connection.transaction_with_behavior(behavior).unwrap();
            match inside {
                Inside::Read => {
                    let _: i64 = transaction
                        .query_row("SELECT COUNT(*) FROM rows", [], |row| row.get(0))
                        .unwrap();
                }
                Inside::Write => {
                    transaction
                        .execute("INSERT INTO rows (value) VALUES (1)", [])
                        .unwrap();
                }
                Inside::Rollback => {
                    transaction
                        .execute("INSERT INTO rows (value) VALUES (NULL)", [])
                        .unwrap_err();
                }
            }
            let _ledger = ledger.take();
            transaction.commit().unwrap();
        }));
        let panic = panicked.expect_err("the take of another part panics");
        let message = message(panic.as_ref());
        assert!(
            message.contains("control") && message.contains("serials"),
            "{inside:?}: {message}"
        );
        let connection = witness
            .try_take()
            .expect("the connection of the witness is back");
        assert_eq!(
            connection.transaction_state(None::<&str>).unwrap(),
            rusqlite::TransactionState::None,
            "{inside:?}: the transaction rolled back"
        );
        let rows: i64 = connection
            .query_row("SELECT COUNT(*) FROM rows", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 0, "{inside:?}: nothing was written");
        drop(connection);
        assert!(write::marked().is_none(), "{inside:?}: the mark went");
        drop(ledger.take());
    }
}

/// The stores take their mutex through the lock of their part: inside a transaction of the
/// witness, a read of the ledger panics before it waits.
#[cfg(debug_assertions)]
#[test]
fn a_read_of_the_ledger_inside_a_transaction_of_the_witness_panics() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = ControlStore::open(dir.path()).unwrap();
    let (witness, _) = SerialWitness::open(dir.path()).unwrap();
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        let mut connection = witness.lock_for_tests();
        let _transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let _ = ledger.witness_since();
    }));
    let panic = panicked.expect_err("the read of the ledger panics");
    assert!(message(panic.as_ref()).contains("control"));
    assert!(
        ledger.witness_since().is_ok(),
        "the ledger reads after the panic"
    );
    assert!(witness.file().is_ok(), "the witness reads after the panic");
}

/// Two locks of one part, such as the witness of an archive beside the witness of the node, are
/// held at once on one thread only through the way in that names the copy. A plain take of the
/// copy panics, and so does a second take of a lock that the thread holds, by either way, which
/// waits for itself. Each panics before it waits.
#[cfg(debug_assertions)]
#[test]
fn a_nested_take_of_one_part_needs_the_way_in_of_a_copy() {
    let node = lock_of(Part::Serials);
    let archive = lock_of(Part::Serials);
    let first = node.take();
    let copy = catch_unwind(AssertUnwindSafe(|| drop(archive.take())))
        .expect_err("a plain take of a copy panics");
    assert!(message(copy.as_ref()).contains("another copy"));
    for again in [
        catch_unwind(AssertUnwindSafe(|| drop(node.take()))),
        catch_unwind(AssertUnwindSafe(|| drop(node.take_beside_a_copy()))),
    ] {
        let again = again.expect_err("a second take of one lock panics");
        assert!(message(again.as_ref()).contains("second take"));
    }
    let second = archive.take_beside_a_copy();
    assert_eq!(write::marked(), Some(Part::Serials));
    drop(second);
    drop(first);
    assert_eq!(write::marked(), None);
    drop(archive.take());
}

/// A write whose deadline passed before its take gets no connection, even a free one.
#[test]
fn a_deadline_that_passed_gets_no_connection() {
    let lock = lock_of(Part::Auth);
    let error = lock
        .take_by(Deadline::after(Duration::ZERO))
        .expect_err("an expired write takes nothing");
    assert!(
        matches!(
            &error,
            StoreError::Failed {
                operation: "waiting to write",
                ..
            }
        ),
        "{error}"
    );
    assert!(lock.try_take().is_some(), "the connection stayed free");
}

/// A write whose deadline passes after its wait for the connection ends and before it takes it,
/// with the connection free, gets no connection. The holder lets go once the writer waits, and the
/// hook of the writer holds it after its wake until the holder let go and the deadline passed.
#[test]
fn a_deadline_that_passes_before_the_take_gets_no_connection() {
    let lock = lock_of(Part::Auth);
    let (held, holding) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let (gone, has_gone) = mpsc::channel();
    std::thread::scope(|scope| {
        let lock = &lock;
        let holder = scope.spawn(move || {
            let taken = lock.take();
            held.send(()).unwrap();
            released.recv_timeout(HANG).unwrap();
            drop(taken);
            gone.send(()).unwrap();
        });
        holding.recv_timeout(HANG).unwrap();
        let deadline = Deadline::after(Duration::from_millis(300));
        WOKE.with(|woke| {
            *woke.borrow_mut() = Some(Box::new(move || {
                release.send(()).unwrap();
                has_gone.recv_timeout(HANG).unwrap();
                std::thread::sleep(deadline.left() + Duration::from_millis(1));
            }));
        });
        let error = lock
            .take_by(deadline)
            .expect_err("the deadline passed before the take");
        assert!(
            matches!(
                &error,
                StoreError::Failed {
                    operation: "waiting to write",
                    ..
                }
            ),
            "{error}"
        );
        holder.join().unwrap();
    });
    assert!(lock.try_take().is_some(), "the connection stayed free");
}

/// A write whose deadline passes at the mutex of its part, while another thread holds it, gives up
/// within its wait. A waiter with no deadline behind it still gets the connection when the holder
/// lets it go.
#[test]
fn a_deadline_that_passes_at_the_mutex_gives_up() {
    let lock = lock_of(Part::Auth);
    let wait = Duration::from_millis(300);
    let (held, holding) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    std::thread::scope(|scope| {
        let lock = &lock;
        let holder = scope.spawn(move || {
            let _taken = lock.take();
            held.send(()).unwrap();
            released.recv_timeout(HANG).unwrap();
        });
        holding.recv_timeout(HANG).unwrap();
        let (waiting, waits) = mpsc::channel();
        let untimed = scope.spawn(move || {
            waiting.send(()).unwrap();
            let taken = lock.take();
            taken
                .execute("INSERT INTO rows (value) VALUES (2)", [])
                .unwrap();
        });
        waits.recv_timeout(HANG).unwrap();
        let asked = Instant::now();
        let error = lock
            .take_by(Deadline::after(wait))
            .expect_err("the deadline passes at the mutex");
        let took = asked.elapsed();
        assert!(
            matches!(&error, StoreError::Failed { operation: "waiting to write", problem } if problem.contains("auth")),
            "{error}"
        );
        assert!(
            took >= wait && took < wait + Duration::from_secs(3),
            "it gave up after {took:?}"
        );
        release.send(()).unwrap();
        holder.join().unwrap();
        untimed.join().unwrap();
    });
    let taken = lock
        .take_by(Deadline::after(HANG))
        .expect("a free mutex is taken");
    let rows: i64 = taken
        .query_row("SELECT COUNT(*) FROM rows", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 1, "the waiter with no deadline wrote");
}
