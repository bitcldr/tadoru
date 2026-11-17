#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use super::*;

/// How long a test waits for another thread at most.
const DEADLINE: Duration = Duration::from_secs(30);

/// A reader on a thread of its own: it enters, says so, holds the gate until told, and leaves.
/// The log names each entry and each exit in their order.
struct Reader {
    entered: mpsc::Receiver<()>,
    leave: mpsc::Sender<()>,
}

/// Wait, within [`DEADLINE`], until `count` readers wait inside `Gate::enter`, so a test frees
/// the gate only once they wait there (review PS-A-009).
fn until_waiting(gate: &Gate, count: usize) {
    let began = Instant::now();
    while gate.waiting() < count {
        assert!(
            began.elapsed() < DEADLINE,
            "{count} readers did not reach the gate"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Wait, within [`DEADLINE`], until a release set the turn of the watch.
fn until_turn(gate: &Gate) -> Instant {
    let began = Instant::now();
    loop {
        if let Some(until) = gate.priority_until() {
            return until;
        }
        assert!(
            began.elapsed() < DEADLINE,
            "the release set no turn for the watch"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn reader(gate: &Arc<Gate>, name: &'static str, log: &Arc<Mutex<Vec<String>>>) -> Reader {
    let (said, entered) = mpsc::channel();
    let (leave, told) = mpsc::channel::<()>();
    let gate = Arc::clone(gate);
    let log = Arc::clone(log);
    std::thread::spawn(move || {
        let entry = gate.enter();
        log.lock().unwrap().push(format!("{name} in"));
        let _ = said.send(());
        let _ = told.recv_timeout(DEADLINE);
        log.lock().unwrap().push(format!("{name} out"));
        drop(entry);
    });
    Reader { entered, leave }
}

/// The turn of a reader that is not the watch: it waits while a read runs, and while a due watch
/// has its turn after a release. Once the turn ends, or with no watch due, it enters.
/// Break: let a reader enter a busy gate, or leave `due` out of the turn.
#[test]
fn a_reader_waits_for_a_read_and_for_the_turn_of_the_watch() {
    let now = Instant::now();
    let later = now + Duration::from_secs(5);
    let state = |busy, due, priority_until| State {
        busy,
        due,
        priority_until,
    };
    assert_eq!(state(false, false, None).turn(now), Turn::Enter);
    assert_eq!(state(true, false, None).turn(now), Turn::Busy);
    assert_eq!(state(true, true, Some(later)).turn(now), Turn::Busy);
    assert_eq!(
        state(false, true, Some(later)).turn(now),
        Turn::Watch(later)
    );
    assert_eq!(state(false, true, Some(later)).turn(later), Turn::Enter);
    assert_eq!(state(false, false, Some(later)).turn(now), Turn::Enter);
}

/// One read runs at a time, through threads: a second reader enters only once the first left.
/// The order of the threads holds whatever their timing. The turn of a reader holds the rule, and
/// its test holds the break.
#[test]
fn one_read_runs_at_a_time() {
    // No turn for the watch, which this test turns away and never lets in.
    let gate = Arc::new(Gate::new(Duration::ZERO));
    let log = Arc::default();
    let first = reader(&gate, "first", &log);
    first.entered.recv_timeout(DEADLINE).unwrap();
    let second = reader(&gate, "second", &log);
    until_waiting(&gate, 1);
    assert!(
        gate.try_enter_watch().is_none(),
        "the watch entered a busy gate"
    );
    first.leave.send(()).unwrap();
    second.entered.recv_timeout(DEADLINE).unwrap();
    second.leave.send(()).unwrap();
    let log = log.lock().unwrap().clone();
    assert_eq!(log[..3], ["first in", "first out", "second in"]);
}

/// R7: the watch, turned away by a busy gate, goes first after the release, before a reader
/// that waited the whole time. The release tells the watch.
/// Break: do not notify the watch at the release.
#[tokio::test]
async fn a_watch_turned_away_goes_first_after_the_release() {
    let gate = Arc::new(Gate::new(DEADLINE * 2));
    let log = Arc::default();
    let first = reader(&gate, "first", &log);
    first.entered.recv_timeout(DEADLINE).unwrap();
    assert!(gate.try_enter_watch().is_none());
    let waiting = reader(&gate, "waiting", &log);
    until_waiting(&gate, 1);
    let told = gate.released();
    first.leave.send(()).unwrap();
    tokio::time::timeout(DEADLINE, told)
        .await
        .expect("the release did not tell the watch");
    let watch = gate.try_enter_watch().expect("the watch enters first");
    log.lock().unwrap().push(String::from("watch in"));
    assert!(
        waiting.entered.try_recv().is_err(),
        "a reader came before the watch"
    );
    drop(watch);
    waiting.entered.recv_timeout(DEADLINE).unwrap();
    waiting.leave.send(()).unwrap();
    let log = log.lock().unwrap().clone();
    assert_eq!(
        log[..4],
        ["first in", "first out", "watch in", "waiting in"]
    );
}

/// R7c: the turn of the watch counts from the release, however long the gate was held, and a
/// reader that re-enters at once waits for the watch.
/// Break: count the deadline from the time that the watch was turned away.
#[test]
fn the_turn_of_the_watch_counts_from_the_release() {
    let gate = Arc::new(Gate::new(DEADLINE * 2));
    let log = Arc::default();
    let first = reader(&gate, "first", &log);
    first.entered.recv_timeout(DEADLINE).unwrap();
    assert!(gate.try_enter_watch().is_none());
    let turned_away = Instant::now();
    std::thread::sleep(Duration::from_millis(50));
    let released = Instant::now();
    first.leave.send(()).unwrap();
    let until = until_turn(&gate);
    let again = reader(&gate, "again", &log);
    until_waiting(&gate, 1);
    assert!(
        until >= released + DEADLINE * 2,
        "the turn counts from the turn-away"
    );
    assert!(until > turned_away + DEADLINE * 2);
    assert!(
        again.entered.try_recv().is_err(),
        "a reader came before the watch"
    );
    let watch = gate.try_enter_watch().expect("the watch enters");
    drop(watch);
    again.entered.recv_timeout(DEADLINE).unwrap();
    again.leave.send(()).unwrap();
}

/// A commit whose source is no PKCS #12 file forgets a due watch, and a reader then enters at
/// once rather than at the end of the turn.
/// Break: make `forget_due` keep `due`.
#[test]
fn a_due_watch_is_forgotten_where_no_file_is_read() {
    let gate = Arc::new(Gate::new(DEADLINE * 4));
    let log = Arc::default();
    let first = reader(&gate, "first", &log);
    first.entered.recv_timeout(DEADLINE).unwrap();
    assert!(gate.try_enter_watch().is_none());
    first.leave.send(()).unwrap();
    until_turn(&gate);
    gate.forget_due();
    let next = reader(&gate, "next", &log);
    next.entered
        .recv_timeout(DEADLINE)
        .expect("a reader waited for a forgotten watch");
    next.leave.send(()).unwrap();
}
