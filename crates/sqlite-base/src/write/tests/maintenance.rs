//! The helper of maintenance: the checkpoint that cuts the log, with no busy handler, and the
//! give-back of free pages in steps.

use super::*;

/// A reader of another process that holds a snapshot of the file, so no checkpoint can fold the
/// frames after it.
fn reader(root: &Path) -> Connection {
    let reader = other_process(root);
    reader.execute_batch("BEGIN").expect("the reader begins");
    let _: i64 = reader
        .query_row("SELECT COUNT(*) FROM accounts", [], |row| row.get(0))
        .expect("the reader reads");
    reader
}

/// The longest time of a checkpoint that answers at once. One that waits for a busy handler of a
/// deadline or a busy timeout takes [`WRITE_WAIT`].
const AT_ONCE: Duration = Duration::from_secs(2);

/// Run the checkpoint of `queue` on `connection`, and give what it did and whether it answered at
/// once with no call of any busy handler on this thread.
fn checkpoint(queue: &WriteQueue, connection: &Connection) -> Checkpoint {
    let before = calls().len();
    let started = Instant::now();
    let done = queue
        .ask()
        .checkpoint(connection)
        .expect("the checkpoint runs");
    assert!(started.elapsed() < AT_ONCE, "the checkpoint waited");
    assert_eq!(
        calls().len(),
        before,
        "a busy handler ran in the checkpoint"
    );
    done
}

/// The helper runs right after a write that armed the busy handler of its deadline, and after a
/// write whose body panicked: each checkpoint answers busy at once behind a reader, with no call of
/// any handler. A later write gets the handler of its own deadline, and between writes the
/// connection holds no handler: a begin of its own against a held lock answers busy with no call.
#[test]
fn the_helper_runs_with_no_handler_after_a_write_and_a_panic() {
    let dir = state_root();
    let root = dir.path();
    let queue = WriteQueue::new();
    let mut connection = open(root, Part::Auth);
    queue
        .ask()
        .write(&mut connection, |transaction| {
            insert(transaction, Part::Auth)
        })
        .expect("a write commits");
    let reader = reader(root);
    queue
        .ask()
        .write(&mut connection, |transaction| {
            insert(transaction, Part::Auth)
        })
        .expect("a write commits past the snapshot of the reader");
    assert_eq!(checkpoint(&queue, &connection), Checkpoint::Busy);

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = queue.ask().write(&mut connection, |_| -> Result<(), _> {
            panic!("the body of the test panics");
        });
    }));
    assert!(panicked.is_err());
    assert_eq!(checkpoint(&queue, &connection), Checkpoint::Busy);

    // A write of its own deadline, while another process holds the lock and lets it go from the
    // first call of the handler.
    let other = other_process(root);
    other
        .execute_batch("BEGIN IMMEDIATE")
        .expect("the other process takes the write lock");
    let before = calls().len();
    let ask = queue.ask();
    let deadline = ask.deadline();
    after_check(move || {
        other
            .execute_batch("ROLLBACK")
            .expect("the other process lets go");
    });
    ask.write(&mut connection, |transaction| {
        insert(transaction, Part::Auth)
    })
    .expect("the write waits for the other process, then commits");
    let handled = &calls()[before..];
    assert!(!handled.is_empty(), "the write waited through its handler");
    assert!(
        handled.iter().all(|held| *held == deadline),
        "a handler of another deadline ran: {handled:?}"
    );

    let other = other_process(root);
    other
        .execute_batch("BEGIN IMMEDIATE")
        .expect("the other process takes the write lock");
    let before = calls().len();
    let begun = connection.execute_batch("BEGIN IMMEDIATE");
    let error = begun.expect_err("with no handler, a begin answers busy");
    assert_eq!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy)
    );
    assert_eq!(calls().len(), before, "a handler stayed between writes");
    other
        .execute_batch("ROLLBACK")
        .expect("the other process lets go");

    drop(reader);
    assert_eq!(checkpoint(&queue, &connection), Checkpoint::Cut);
    let log = std::fs::metadata(root.join(format!("{}-wal", part::FILE)))
        .expect("the log")
        .len();
    assert_eq!(log, 0, "the cut leaves an empty log");
}

/// The checkpoint runs inside the queue: behind a writer that holds its place, it waits for that
/// writer, by its deadline.
#[test]
fn the_checkpoint_waits_in_the_queue() {
    let dir = state_root();
    let root = dir.path();
    let queue = queue_of(Duration::from_millis(300));
    let (held, holding) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let queue = &queue;
    // Each open sets up its connection under the write lock, so both come before any write.
    let mut holding_connection = open(root, Part::Control);
    let connection = open(root, Part::Auth);
    std::thread::scope(|scope| {
        let holder = scope.spawn(move || {
            queue
                .ask()
                .write(&mut holding_connection, |transaction| {
                    insert(transaction, Part::Control)?;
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
        let error = queue
            .ask()
            .checkpoint(&connection)
            .expect_err("the checkpoint waits for the holder, past its deadline");
        assert!(is_late(&error, "in the write queue"), "{error}");
        release.send(()).expect("the holder waits");
        holder.join().expect("the holder");
    });
}

/// The give-back frees the free pages in steps of its size, each in a write of its own, and runs as
/// a long write, through the long slot.
#[test]
fn the_give_back_frees_pages_in_steps_through_the_long_slot() {
    let dir = state_root();
    let root = dir.path();
    let queue = WriteQueue::new();
    let mut connection = open(root, Part::Control);
    queue
        .ask()
        .write(&mut connection, |transaction| {
            for _ in 0..200 {
                transaction
                    .execute("INSERT INTO commands (value) VALUES (zeroblob(4000))", [])
                    .map_err(|error| StoreError::failed("a write of the test", &error))?;
            }
            Ok(())
        })
        .expect("the rows go in");
    queue
        .ask()
        .write(&mut connection, |transaction| {
            transaction
                .execute("DELETE FROM commands", [])
                .map(drop)
                .map_err(|error| StoreError::failed("a delete of the test", &error))
        })
        .expect("the rows go");
    let free = |root: &Path| -> i64 {
        other_process(root)
            .query_row("PRAGMA freelist_count", [], |row| row.get(0))
            .expect("the free pages")
    };
    let mut left = free(root);
    assert!(left > 100, "the delete left {left} free pages");
    let step = NonZeroU32::new(50).expect("a step");
    let mut steps = 0;
    while left > 0 && steps < 100 {
        queue
            .ask_long()
            .give_back(&mut connection, step)
            .expect("a step of the give-back");
        let now = free(root);
        assert_eq!(now, (left - 50).max(0), "a step gives back its pages");
        left = now;
        steps += 1;
    }
    assert_eq!(left, 0);
    let me = std::thread::current().id();
    let events = queue.events.all();
    assert_eq!(instants(&events, me, Step::Slot).len(), steps);
    assert_eq!(instants(&events, me, Step::Ended).len(), steps);
}

/// The helper refuses on a connection of a part that runs no maintenance: the authorizer of the
/// part denies the pragmas.
#[test]
fn a_part_that_runs_no_maintenance_runs_no_helper() {
    let dir = state_root();
    let root = dir.path();
    let queue = WriteQueue::new();
    let mut connection = open(root, Part::RecordTimes);
    queue
        .ask()
        .checkpoint(&connection)
        .expect_err("the authorizer denies the checkpoint");
    queue
        .ask_long()
        .give_back(&mut connection, NonZeroU32::MIN)
        .expect_err("the authorizer denies the give-back");
}

/// A write from another thread, which passes only where the queue is free within [`HANG`].
fn passes(root: &Path, queue: &WriteQueue) {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let mut connection = open(root, Part::Control);
                queue.ask().write(&mut connection, |transaction| {
                    insert(transaction, Part::Control)
                })
            })
            .join()
            .expect("a writer")
            .expect("the queue is free");
    });
}

/// A checkpoint that fails and a checkpoint that panics each let the queue go: a writer of
/// another thread then passes.
#[test]
fn a_checkpoint_that_fails_or_panics_lets_the_queue_go() {
    let dir = state_root();
    let root = dir.path();
    let queue = queue_of(HANG);
    let refused = open(root, Part::RecordTimes);
    queue
        .ask()
        .checkpoint(&refused)
        .expect_err("the authorizer denies the checkpoint");
    passes(root, &queue);

    let connection = open(root, Part::Auth);
    checkpoint_runs(|| panic!("the checkpoint of the test panics"));
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = queue.ask().checkpoint(&connection);
    }));
    assert!(panicked.is_err());
    passes(root, &queue);
    assert_eq!(rows(root, Part::Control), 2);
}

/// The variable that runs [`a_long_write_that_panics_lets_the_slot_go`] as the child of itself.
const CHILD: &str = "TADORU_TEST_WRITE_SLOT_CHILD";

/// A long write whose body panics lets the long slot go, with the gap of its hold: the next long
/// write of another thread takes the lock after that gap, and a short write passes. A slot that
/// the panic leaves taken makes the next long write wait with no deadline, so the test runs in a
/// child process of its own, which the test ends after [`HANG`].
#[test]
fn a_long_write_that_panics_lets_the_slot_go() {
    if std::env::var_os(CHILD).is_some() {
        long_write_that_panics();
        return;
    }
    let name = "write::tests::maintenance::a_long_write_that_panics_lets_the_slot_go";
    let child = std::process::Command::new(std::env::current_exe().expect("the test binary"))
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("the child test");
    let pid = child.id();
    let (ended, has_ended) = std::sync::mpsc::channel();
    let waiter = std::thread::spawn(move || {
        let _ = ended.send(child.wait_with_output());
    });
    let output = match has_ended.recv_timeout(HANG) {
        Ok(output) => output.expect("the output of the child"),
        Err(_) => {
            let _ = std::process::Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .status();
            let _ = waiter.join();
            panic!("the child test ran past {HANG:?}: a long write that panicked kept the slot");
        }
    };
    waiter.join().expect("the waiter of the child");
    let out = String::from_utf8_lossy(&output.stdout);
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && out.contains("1 passed"),
        "{out}\n{err}"
    );
}

/// The body of [`a_long_write_that_panics_lets_the_slot_go`], in its child process.
fn long_write_that_panics() {
    let dir = state_root();
    let root = dir.path();
    let queue = queue_of(HANG);
    let mut connection = open(root, Part::Control);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = queue
            .ask_long()
            .write(&mut connection, |_| -> Result<(), _> {
                std::thread::sleep(Duration::from_millis(30));
                panic!("the long write of the test panics");
            });
    }));
    assert!(panicked.is_err());
    let next = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let mut connection = open(root, Part::Auth);
                queue
                    .ask_long()
                    .write(&mut connection, |transaction| {
                        insert(transaction, Part::Auth)
                    })
                    .expect("the next long write passes");
                std::thread::current().id()
            })
            .join()
            .expect("a long writer")
    });
    passes(root, &queue);
    let events = queue.events.all();
    let me = std::thread::current().id();
    let (locked, ended) = (
        instants(&events, me, Step::Locked)[0],
        instants(&events, me, Step::Ended)[0],
    );
    let next_locked = instants(&events, next, Step::Locked)[0];
    assert!(next_locked >= ended + ended.duration_since(locked));
}
