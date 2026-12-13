//! The redaction of the flow, up to its step 3: the requests and their tickets, the epoch and
//! the pause, the hold of `prune.lock`, the files of step 1, the boundary, and the `Debug` of the
//! handles.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::redact::{
    Board, Cleared, Found, JOB_FILE, Outcome, RESULTS, RedactError, Ticket, job_of,
};
use super::testing::{NOW, PATIENCE, Run, free, send, shown, switch, taken, until};
use crate::Column;
use crate::frame::Job;

/// The job that the job file of `run` holds, where it holds one that reads.
fn job_file(run: &Run) -> Option<Job> {
    let bytes = std::fs::read(run.telemetry().join(JOB_FILE)).ok()?;
    match job_of(&bytes) {
        Found::Job(job) => Some(*job),
        Found::None | Found::Unreadable => None,
    }
}

/// Wait until the job file of `run` holds a job for which `holds`.
fn until_job(run: &Run, what: &str, holds: impl Fn(&Job) -> bool) -> Job {
    until(what, || job_file(run).is_some_and(|job| holds(&job)));
    job_file(run).unwrap()
}

/// Whether the job of `run` is past its step 2.
fn after_step_2(run: &Run) -> bool {
    run.flow().shared().lock().redaction.after_step_2
}

/// The requests that wait for the writer, or for their caller.
fn asks(run: &Run) -> usize {
    run.flow().shared().lock().redaction.asks.len()
}

/// A request of `who` for `column` in a thread of its own, with the limit `limit`.
fn ask_in_thread(
    run: &Run,
    column: Column,
    purge: bool,
    who: &'static str,
    limit: Duration,
) -> std::thread::JoinHandle<Result<Ticket, RedactError>> {
    let shared = Arc::clone(run.flow().shared());
    std::thread::spawn(move || super::redact::ask(&shared, (column, purge), (who, NOW), limit))
}

/// Lets a hook that holds a thread of the flow go when it drops, also where the test fails first.
struct Release(Arc<AtomicBool>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// A `who` that is empty or of 1,025 bytes gives `BadWho`, and the job file is not written. A
/// valid request then gets its ticket, and the job file holds it. Break: check `who` in the writer
/// after the write.
#[test]
fn a_who_that_is_empty_or_too_long_writes_no_job() {
    let run = Run::started();
    let long = "a".repeat(1025);
    for who in ["", long.as_str()] {
        let refused = run.flow().redact(Column::Name, false, who, NOW, PATIENCE);
        assert_eq!(refused, Err(RedactError::BadWho));
    }
    assert!(!run.telemetry().join(JOB_FILE).exists());
    let ticket = run
        .flow()
        .redact(Column::Name, false, &"a".repeat(1024), NOW, PATIENCE)
        .unwrap();
    let job = job_file(&run).unwrap();
    assert_eq!((job.id, ticket.request()), (ticket.job(), 0));
    assert_eq!(job.requests.len(), 1);
    assert_eq!(job.requests[0].who.len(), 1024);
    assert_eq!(asks(&run), 0, "the answer is taken");
}

/// Three requests of one asker and column before step 2: one request, one ticket, and the one
/// with `purge` makes the request purge, with the job file written before its answer. Break: a
/// matching request makes a new request.
#[test]
fn requests_of_one_asker_and_column_before_step_2_share_a_ticket() {
    let held = Arc::new(AtomicBool::new(false));
    let mut run = Run::new();
    run.start(switch(Arc::clone(&held)));
    run.until_started();
    held.store(true, Ordering::Release);
    let mut threads = Vec::new();
    for (count, purge) in [(1, false), (2, false), (3, true)] {
        threads.push(ask_in_thread(&run, Column::Name, purge, "admin", PATIENCE));
        until("the request waits", || asks(&run) == count);
    }
    held.store(false, Ordering::Release);
    run.step(Duration::from_secs(1));
    let tickets: Vec<Ticket> = threads
        .into_iter()
        .map(|thread| thread.join().unwrap().unwrap())
        .collect();
    assert!(
        tickets.iter().all(|ticket| *ticket == tickets[0]),
        "{tickets:?}"
    );
    let job = job_file(&run).unwrap();
    assert_eq!(job.requests.len(), 1);
    assert!(job.requests[0].purge);
    assert_eq!(job.id, tickets[0].job());
}

/// A send that the intake has not kept holds the job in step 2. Each request then goes to the
/// next job: a new one, a match of the job, and one with `purge`, which joins the request of the
/// next job and never makes the job purge. Once the send is kept, the job goes on with no tick:
/// it pauses, writes what waits, seals and writes the boundary, with a line at or past each row
/// sent before, and the hour that the rows of the pause need sealed. Breaks: a request after step
/// 2 gets the ticket of the job; a stronger `purge` goes into the job; `due` is read at the
/// pause, before the frames that wait are counted.
#[test]
fn a_request_after_step_2_goes_to_the_next_job() {
    let run = Run::started();
    send(&run, 0, 10, NOW);
    taken(&run);
    shown(&run, 10);
    let shared = Arc::clone(run.flow().shared());
    let epoch = shared.enter_epoch();
    let first = run
        .flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    until("step 2", || after_step_2(&run));
    let again = run
        .flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    assert_ne!(again.job(), first.job());
    assert_eq!(again.request(), 0);
    let stronger = run
        .flow()
        .redact(Column::Name, true, "admin", NOW, PATIENCE)
        .unwrap();
    assert_eq!(stronger, again);
    let other = run
        .flow()
        .redact(Column::Client, false, "admin", NOW, PATIENCE)
        .unwrap();
    assert_eq!((other.job(), other.request()), (again.job(), 1));
    let job = job_file(&run).unwrap();
    assert!(
        !job.requests[0].purge,
        "no purge goes into a job past step 2"
    );
    let next = job.next.as_ref().unwrap();
    assert_eq!(next.id, again.job());
    assert!(next.requests[0].purge);
    assert!(job.boundary.is_none());
    assert!(
        !shared.lock().pause.asked,
        "no pause before the old epoch drained"
    );
    shared.leave_epoch(epoch);
    let job = until_job(&run, "the boundary", |job| job.boundary.is_some());
    let boundary = job.boundary.unwrap();
    // The rows waited in memory at the pause: `due` is read after their frames are counted.
    let due = boundary
        .due
        .expect("the open hour counted the rows of the pause");
    assert_eq!(
        due.hour,
        NOW.div_euclid(super::testing::HOUR) * super::testing::HOUR
    );
    let ids = run.ids_on_disk();
    assert_eq!(ids.len(), 10);
    assert!(
        ids.iter().all(|id| *id <= boundary.line),
        "{ids:?} {boundary:?}"
    );
    assert!(run.flow().snapshot().segment() > Some(boundary.segment));
    assert!(!shared.lock().pause.asked, "the intake goes");
    assert_eq!(
        run.flow().wait_redaction(first, Duration::ZERO),
        Outcome::TimedOut
    );
}

/// A backup holds `prune.lock` when the job reaches step 3: the job waits on its tick with no
/// pause, the intake keeps each item, and none drops. After the backup, step 3 runs. Break: ask
/// the pause before the hold.
#[test]
fn a_backup_before_step_3_holds_the_job_with_no_pause() {
    let held = Arc::new(AtomicBool::new(false));
    let mut run = Run::new();
    run.start(switch(Arc::clone(&held)));
    run.until_started();
    let shared = Arc::clone(run.flow().shared());
    let epoch = shared.enter_epoch();
    run.flow()
        .redact(Column::Client, false, "admin", NOW, PATIENCE)
        .unwrap();
    until("step 2", || after_step_2(&run));
    held.store(true, Ordering::Release);
    let segment = run.flow().snapshot().segment();
    shared.leave_epoch(epoch);
    for _ in 0..5 {
        run.step(Duration::from_millis(200));
        std::thread::sleep(Duration::from_millis(20));
        assert!(!shared.lock().pause.asked);
        assert_eq!(
            run.flow().snapshot().segment(),
            segment,
            "no seal while a backup holds"
        );
    }
    send(&run, 0, 20, NOW);
    taken(&run);
    assert_eq!(shared.dropped.total(), 0);
    assert!(job_file(&run).unwrap().boundary.is_none());
    held.store(false, Ordering::Release);
    run.step(Duration::from_secs(1));
    let job = until_job(&run, "the boundary", |job| job.boundary.is_some());
    assert_eq!(shared.dropped.total(), 0);
    let boundary = job.boundary.unwrap();
    assert!(run.ids_on_disk().iter().all(|id| *id <= boundary.line));
}

/// A request while a backup holds `prune.lock`: with a short limit it gives `Busy` and writes
/// nothing, and with a long one it gets its ticket once the backup ends. Break: write the job
/// file with no hold.
#[test]
fn a_request_waits_for_a_backup_or_gives_busy() {
    let held = Arc::new(AtomicBool::new(false));
    let mut run = Run::new();
    run.start(switch(Arc::clone(&held)));
    run.until_started();
    held.store(true, Ordering::Release);
    let short = ask_in_thread(&run, Column::Name, false, "admin", Duration::from_secs(1));
    until("the request waits", || asks(&run) == 1);
    let deadline = Instant::now() + PATIENCE;
    while !short.is_finished() {
        assert!(
            Instant::now() < deadline,
            "the short request: not within {PATIENCE:?}"
        );
        run.step(Duration::from_millis(500));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(short.join().unwrap(), Err(RedactError::Busy));
    assert!(!run.telemetry().join(JOB_FILE).exists());
    let long = ask_in_thread(&run, Column::Name, false, "admin", PATIENCE);
    until("the request waits", || asks(&run) == 1);
    run.step(Duration::from_secs(1));
    held.store(false, Ordering::Release);
    run.step(Duration::from_secs(1));
    let ticket = long.join().unwrap().unwrap();
    assert_eq!(job_file(&run).unwrap().id, ticket.job());
}

/// A request while the job holds `prune.lock` writes under that hold, with no `Busy`, though a
/// backup would hold the lock now: the job keeps its hold from the take of step 3 to the
/// boundary. The intake is held in the take of an item, so the pause waits for its ack. Break:
/// the request takes a hold of its own while the job holds one.
#[test]
fn a_request_writes_under_the_hold_of_the_job() {
    let held = Arc::new(AtomicBool::new(false));
    let mut run = Run::new();
    run.start(switch(Arc::clone(&held)));
    run.until_started();
    let shared = Arc::clone(run.flow().shared());
    let epoch = shared.enter_epoch();
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    until("step 2", || after_step_2(&run));
    let go = Arc::new(AtomicBool::new(false));
    let release = Release(Arc::clone(&go));
    shared.in_take.set({
        let go = Arc::clone(&go);
        move || {
            let deadline = Instant::now() + PATIENCE;
            while !go.load(Ordering::Acquire) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    });
    send(&run, 0, 1, NOW);
    shared.leave_epoch(epoch);
    until("the pause", || shared.lock().pause.asked);
    held.store(true, Ordering::Release);
    let ticket = run
        .flow()
        .redact(Column::Client, false, "other", NOW, PATIENCE)
        .unwrap();
    let job = job_file(&run).unwrap();
    assert_eq!(job.next.as_ref().map(|next| next.id), Some(ticket.job()));
    assert!(job.boundary.is_none());
    drop(release);
    let job = until_job(&run, "the boundary", |job| job.boundary.is_some());
    assert!(
        run.ids_on_disk()
            .iter()
            .all(|id| *id <= job.boundary.unwrap().line)
    );
    held.store(false, Ordering::Release);
}

/// The files of step 1: a file set aside, and stray `.new` files under `log` and `rollups`. Each
/// is deleted under the hold, and the job lists each among its deleted names. Break: leave a
/// `.new` that is not the file in work.
#[test]
fn step_1_deletes_the_files_set_aside_and_the_stray_new_files() {
    let run = Run::started();
    let telemetry = run.telemetry();
    for (folder, name) in [
        ("set-aside", "old-0001.seg"),
        ("log", "stray.new"),
        ("rollups", "stray.new"),
    ] {
        std::fs::create_dir_all(telemetry.join(folder)).unwrap();
        std::fs::write(telemetry.join(folder).join(name), b"raw rows").unwrap();
    }
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    let job = until_job(&run, "step 1", |job| job.deleted.len() == 3);
    assert_eq!(
        job.deleted,
        [
            "log/stray.new",
            "rollups/stray.new",
            "set-aside/old-0001.seg"
        ]
    );
    until("the deletes", || {
        !telemetry.join("set-aside/old-0001.seg").exists()
            && !telemetry.join("log/stray.new").exists()
            && !telemetry.join("rollups/stray.new").exists()
    });
}

/// The `Debug` of the flow, its feed, its snapshot and a row that waits holds no name of a row,
/// before a job and while one runs. Break: `Feed` derives `Debug` again.
#[test]
fn the_debug_of_the_handles_holds_no_row() {
    let run = Run::started();
    let feed = run.flow().feed();
    send(&run, 0, 5, NOW);
    taken(&run);
    shown(&run, 5);
    let seen = |run: &Run| {
        let snapshot = run.flow().snapshot();
        let rows: Vec<String> = snapshot.waiting().map(|row| format!("{row:?}")).collect();
        let shared = run.flow().shared();
        format!(
            "{:?} {feed:?} {snapshot:?} {rows:?} {shared:?} {:?}",
            run.flow(),
            shared.lock()
        )
    };
    let before = seen(&run);
    assert!(!before.contains("host-"), "{before}");
    run.flow()
        .redact(Column::Name, false, "admin@example.org", NOW, PATIENCE)
        .unwrap();
    let during = seen(&run);
    assert!(
        !during.contains("host-") && !during.contains("admin@"),
        "{during}"
    );
}

/// A wait on a ticket of the job gives `TimedOut` past its limit, and a ticket that the flow
/// does not know gives `Unknown`.
#[test]
fn a_wait_gives_timed_out_or_unknown() {
    let run = Run::started();
    let ticket = run
        .flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    assert_eq!(
        run.flow().wait_redaction(ticket, Duration::ZERO),
        Outcome::TimedOut
    );
    let unknown = Ticket {
        job: ticket.job() ^ 1,
        request: 0,
    };
    assert_eq!(
        run.flow().wait_redaction(unknown, PATIENCE),
        Outcome::Unknown
    );
}

/// The flow keeps the last 128 results: the first of 129 is gone, and its wait is `Unknown`
/// where no job holds it. Break: keep the oldest results.
#[test]
fn the_flow_keeps_the_last_results() {
    let mut board = Board::default();
    let cleared = Cleared { record_lost: false };
    let ticket = |job: u64| Ticket { job, request: 0 };
    for job in 1..=u64::try_from(RESULTS).unwrap() + 1 {
        board.finished(ticket(job), cleared);
    }
    assert_eq!(board.results.len(), RESULTS);
    assert_eq!(board.outcome(ticket(1)), None);
    assert_eq!(board.outcome(ticket(2)), Some(Outcome::Done(cleared)));
    board.pending.job = Some((1, vec![0]));
    assert_eq!(board.outcome(ticket(1)), Some(Outcome::Pending));
}

/// A start with a job in the file that has a boundary sets "after step 2" before the first turn
/// of the writer: a matching request then goes to the next job. With no boundary, the job goes on
/// from step 1, and counts its start in the file before its seal. Breaks: leave the flag false
/// for a job with a boundary; count the start after the seal.
#[test]
fn a_start_takes_up_the_job_of_the_file() {
    let mut run = Run::new();
    run.start(free());
    run.until_started();
    let shared = Arc::clone(run.flow().shared());
    let epoch = shared.enter_epoch();
    let first = run
        .flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    until("step 2", || after_step_2(&run));
    let job = job_file(&run).unwrap();
    assert_eq!(job.starts, 0);
    assert!(job.boundary.is_none());
    // A cut before the boundary: the next start goes on from step 1, and counts its start.
    assert!(run.stop());
    shared.leave_epoch(epoch);
    run.start(free());
    run.until_started();
    let job = until_job(&run, "the boundary after the start", |job| {
        job.boundary.is_some()
    });
    assert_eq!((job.id, job.starts), (first.job(), 1));
    // A cut after the boundary: the next start is past step 2 at once.
    assert!(run.stop());
    run.start(free());
    run.until_started();
    assert!(after_step_2(&run));
    let again = run
        .flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    assert_ne!(again.job(), first.job());
    let job = job_file(&run).unwrap();
    assert_eq!(job.starts, 1, "a start past the boundary counts no start");
    assert_eq!(job.next.map(|next| next.id), Some(again.job()));
}
