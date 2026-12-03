//! The order of the queue, and the duty cycle of the long writes.
//!
//! Handshakes order the competing asks: a long write ends only once the writer that the test needs
//! in the line has joined it. The queue is first in first out, so each assert on the order then
//! holds on any scheduler. The sleep inside a long write after its handshake is its hold, the load
//! of the test, and no assert counts the writes that pass in a time.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;

use super::*;

/// The hold of each long write of the tests, after its handshake.
const HOLD: Duration = Duration::from_millis(60);

/// The instant of the last `step` of `thread`.
fn last(events: &[Event], thread: ThreadId, step: Step) -> Option<Instant> {
    instants(events, thread, step).last().copied()
}

/// Wait, inside a write of this thread, until a writer of `others` joined the line behind it. The
/// queue notes each entry under the lock of its line, so the order of the entries is the order of
/// the line: a writer that entered after this write waits for it.
fn wait_for_one_of(queue: &WriteQueue, others: &[ThreadId]) {
    let me = std::thread::current().id();
    queue
        .events
        .wait_for("a short writer in the line", |events| {
            let Some(entered) = last(events, me, Step::Entered) else {
                return false;
            };
            events.iter().any(|event| {
                event.step == Step::Entered && others.contains(&event.thread) && event.at > entered
            })
        });
}

/// A long write of `part` on `connection`: it waits until a writer of `others` is in the line,
/// then holds the lock for [`HOLD`].
fn long_write(queue: &WriteQueue, connection: &mut Connection, part: Part, others: &[ThreadId]) {
    queue
        .ask_long()
        .write(connection, |transaction| {
            insert(transaction, part)?;
            wait_for_one_of(queue, others);
            std::thread::sleep(HOLD);
            Ok(())
        })
        .expect("a long write commits");
}

/// The lock and the end of each long write of `thread`, in their order.
fn long_writes(events: &[Event], thread: ThreadId) -> Vec<(Instant, Instant)> {
    let locked = instants(events, thread, Step::Locked);
    let ended = instants(events, thread, Step::Ended);
    assert_eq!(locked.len(), ended.len(), "each long write ended");
    locked.into_iter().zip(ended).collect()
}

/// Each long write starts at or after the end of the one before it plus its hold, the gap of the
/// duty cycle, whichever thread wrote it. `writes` are in the order of their locks.
fn assert_gaps(writes: &[(Instant, Instant)]) {
    for pair in writes.windows(2) {
        let (locked, ended) = pair[0];
        let hold = ended.duration_since(locked);
        assert!(
            pair[1].0 >= ended + hold,
            "a long write took the lock {:?} after the one before it ended, within its hold of \
             {hold:?}",
            pair[1].0.duration_since(ended)
        );
    }
}

/// The locks of `locks` that lie between the lock of each long write and the lock of the next.
/// The count starts at the lock of the long write and not at its end: its end is noted when it
/// lets the slot go, after it let its place go, so the writer queued behind it can take the lock
/// before that instant. No other writer takes the lock while the long write holds it.
fn in_each_gap(writes: &[(Instant, Instant)], locks: &[Instant]) -> Vec<usize> {
    writes
        .windows(2)
        .map(|pair| {
            locks
                .iter()
                .filter(|at| **at > pair[0].0 && **at < pair[1].0)
                .count()
        })
        .collect()
}

/// A writer that commits and begins again at once, and a short writer that asks while the first
/// is in its body: the short writer takes the lock before the next write of the first. The hook
/// of the first waits in its body until the short writer joined the line. Without the line, both
/// meet at the busy handler of SQLite, which sleeps while the first takes the lock again and
/// again.
#[test]
fn a_short_writer_waits_for_one_write_and_not_for_many() {
    let dir = state_root();
    let root = dir.path();
    let queue = queue_of(HANG);
    let stop = AtomicBool::new(false);
    let (first, in_body) = mpsc::channel();
    // Each open sets up its connection under the write lock, so all come before any write.
    let mut busy_connection = open(root, Part::Control);
    let mut connection = open(root, Part::Auth);
    std::thread::scope(|scope| {
        let busy = scope.spawn(|| {
            let connection = &mut busy_connection;
            let mut first = Some(first);
            let mut writes = 0;
            while !stop.load(Ordering::SeqCst) && writes < 100_000 {
                queue
                    .ask()
                    .write(connection, |transaction| {
                        insert(transaction, Part::Control)?;
                        if let Some(first) = first.take() {
                            first
                                .send(std::thread::current().id())
                                .expect("the test waits");
                            queue
                                .events
                                .wait_for("the short writer in the line", |events| {
                                    events.iter().any(|event| {
                                        event.step == Step::Entered
                                            && event.thread != std::thread::current().id()
                                    })
                                });
                        }
                        Ok(())
                    })
                    .expect("the busy writer commits");
                writes += 1;
            }
        });
        let busy_thread = in_body
            .recv_timeout(HANG)
            .expect("the busy writer in its body");
        queue
            .ask()
            .write(&mut connection, |transaction| {
                insert(transaction, Part::Auth)
            })
            .expect("the short write commits");
        stop.store(true, Ordering::SeqCst);
        busy.join().expect("the busy writer");

        let events = queue.events.all();
        let me = std::thread::current().id();
        let entered = instants(&events, me, Step::Entered)[0];
        let locked = instants(&events, me, Step::Locked)[0];
        let between = instants(&events, busy_thread, Step::Locked)
            .into_iter()
            .filter(|at| *at > entered && *at < locked)
            .count();
        assert_eq!(
            between, 0,
            "the short writer waited for {between} more writes of the busy writer"
        );
    });
}

/// Long writes one after another, and a login thread of short writes. Each long write ends only
/// once a login joined the line, so a login passes in each gap, each long write waits for the gap
/// of the one before it, and no login waits for more than one long write. A queue that lets a
/// long writer take the lock back at once leaves no gap.
#[test]
fn logins_pass_in_the_gaps_of_the_duty_cycle() {
    let dir = state_root();
    let root = dir.path();
    let queue = queue_of(HANG);
    let done = AtomicBool::new(false);
    // Each open sets up its connection under the write lock, so all come before any write.
    let mut producer_connection = open(root, Part::Control);
    let mut login_connection = open(root, Part::RecordTimes);
    let (producer_thread, login_thread) = std::thread::scope(|scope| {
        let login = scope.spawn(|| {
            let connection = &mut login_connection;
            let mut logins = 0;
            while !done.load(Ordering::SeqCst) && logins < 100_000 {
                queue
                    .ask()
                    .write(connection, |transaction| {
                        insert(transaction, Part::RecordTimes)
                    })
                    .expect("a login commits");
                logins += 1;
            }
            std::thread::current().id()
        });
        let login_thread = login.thread().id();
        let (queue, done, producer_connection) = (&queue, &done, &mut producer_connection);
        let producer = scope.spawn(move || {
            for _ in 0..5 {
                long_write(queue, producer_connection, Part::Control, &[login_thread]);
            }
            done.store(true, Ordering::SeqCst);
            std::thread::current().id()
        });
        (
            producer.join().expect("the producer"),
            login.join().expect("the login thread"),
        )
    });
    let events = queue.events.all();
    let writes = long_writes(&events, producer_thread);
    assert_eq!(writes.len(), 5);
    assert_gaps(&writes);
    let logins = instants(&events, login_thread, Step::Locked);
    let passed = in_each_gap(&writes, &logins);
    assert!(
        passed.iter().all(|logins| *logins >= 1),
        "a gap of the duty cycle let no login pass: {passed:?}"
    );
    let entered = instants(&events, login_thread, Step::Entered);
    for (asked, locked) in entered.iter().zip(&logins) {
        let waited_for = writes
            .iter()
            .filter(|(long, _)| long > asked && long < locked)
            .count();
        assert!(
            waited_for <= 1,
            "a login waited for {waited_for} long writes"
        );
    }
}

/// Two producers of long writes that take turns, beside short writes: the gap of the duty cycle
/// holds across the two, and the short writes pass. A duty cycle of each producer lets the other
/// take the lock in its gap. With a gap of at least its hold after each long write but the last,
/// the holds take at most half of the span plus the last hold.
#[test]
fn two_producers_of_long_writes_share_one_duty_cycle() {
    let dir = state_root();
    let root = dir.path();
    let queue = queue_of(HANG);
    let producing = AtomicUsize::new(2);
    // Each open sets up its connection under the write lock, so all come before any write.
    let connections = [0, 1].map(|_| open(root, Part::Control));
    let mut short_connection = open(root, Part::Auth);
    let (producers, short_thread) = std::thread::scope(|scope| {
        let short = scope.spawn(|| {
            let connection = &mut short_connection;
            let mut writes = 0;
            while producing.load(Ordering::SeqCst) > 0 && writes < 100_000 {
                queue
                    .ask()
                    .write(connection, |transaction| insert(transaction, Part::Auth))
                    .expect("a short write commits");
                writes += 1;
            }
            std::thread::current().id()
        });
        let short_thread = short.thread().id();
        let producers = connections.map(|mut connection| {
            let (queue, producing) = (&queue, &producing);
            scope.spawn(move || {
                for _ in 0..4 {
                    long_write(queue, &mut connection, Part::Control, &[short_thread]);
                }
                producing.fetch_sub(1, Ordering::SeqCst);
                std::thread::current().id()
            })
        });
        (
            producers.map(|producer| producer.join().expect("a producer")),
            short.join().expect("the short writer"),
        )
    });
    let events = queue.events.all();
    let mut writes: Vec<_> = producers
        .iter()
        .flat_map(|producer| long_writes(&events, *producer))
        .collect();
    writes.sort();
    assert_eq!(writes.len(), 8);
    assert_gaps(&writes);
    let held: Duration = writes
        .iter()
        .map(|(locked, ended)| ended.duration_since(*locked))
        .sum();
    let span = writes[7].1.duration_since(writes[0].0);
    let last_hold = writes[7].1.duration_since(writes[7].0);
    assert!(
        held * 2 <= span + last_hold,
        "the long writes held {held:?} of {span:?}"
    );
    let shorts = instants(&events, short_thread, Step::Locked);
    let passed = in_each_gap(&writes, &shorts);
    assert!(
        passed.iter().all(|writes| *writes >= 1),
        "a gap let no short write pass: {passed:?}"
    );
}

/// Two long writes that ask at once, and a short write after them: the second long write takes
/// the lock only after the gap of the first, and the short write passes in that gap. The hooks
/// order the asks: the second asks while the first is in its body, the short write asks once the
/// second waits, and the first ends once the short write joined the line. A second long write
/// that waits in the queue, and not for the slot, stands in the line ahead of the short write.
#[test]
fn a_second_long_write_waits_for_the_slot_and_not_in_the_queue() {
    let dir = state_root();
    let root = dir.path();
    let queue = queue_of(HANG);
    let me = std::thread::current().id();
    let (in_body, first_in_body) = mpsc::channel();
    // Each open sets up its connection under the write lock, so all come before any write.
    let mut first_connection = open(root, Part::Control);
    let mut second_connection = open(root, Part::RecordTimes);
    let mut connection = open(root, Part::Auth);
    let (first, second) = std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            queue
                .ask_long()
                .write(&mut first_connection, |transaction| {
                    insert(transaction, Part::Control)?;
                    in_body.send(()).expect("the test waits");
                    wait_for_one_of(&queue, &[me]);
                    Ok(())
                })
                .expect("the first long write commits");
            std::thread::current().id()
        });
        first_in_body
            .recv_timeout(HANG)
            .expect("the first long write in its body");
        let second = scope.spawn(|| {
            queue
                .ask_long()
                .write(&mut second_connection, |transaction| {
                    insert(transaction, Part::RecordTimes)
                })
                .expect("the second long write commits");
            std::thread::current().id()
        });
        let second_thread = second.thread().id();
        queue
            .events
            .wait_for("the second long write waiting", |events| {
                has(events, second_thread, Step::SlotWaits)
                    || has(events, second_thread, Step::Entered)
            });
        queue
            .ask()
            .write(&mut connection, |transaction| {
                insert(transaction, Part::Auth)
            })
            .expect("the short write commits");
        (
            first.join().expect("the first long write"),
            second.join().expect("the second long write"),
        )
    });
    let events = queue.events.all();
    let (first_locked, first_ended) = long_writes(&events, first)[0];
    let (second_locked, _) = long_writes(&events, second)[0];
    let short_locked = instants(&events, me, Step::Locked)[0];
    assert!(
        second_locked >= first_ended + first_ended.duration_since(first_locked),
        "the second long write took the lock within the gap of the first"
    );
    assert!(
        short_locked < second_locked,
        "the short write waited for the second long write"
    );
}
