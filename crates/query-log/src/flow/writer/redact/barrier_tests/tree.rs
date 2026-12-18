//! One barrier for each root, in the flows: a job of a later flow waits for a read and for a body
//! of an earlier flow, also across three flows, the reads of a stopped flow refuse once a later
//! flow opens, and a start refuses while the writer of an earlier flow on the root can still run.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::{
    NEWEST, attach_again, held_read, lease_waits, open_gate, page, plant, reads_of, refused,
    until_done, until_the_job_waits, with_rows,
};
use crate::flow::clock::Clock;
use crate::flow::redact::{Cleared, Ticket};
use crate::flow::testing::{NOW, PATIENCE, Run, STATS_DAYS, free, send, shown, taken, until};
use crate::flow::{Flow, Settings};
use crate::index::Catalog;
use crate::reads::{Ask, PageBody, ReadError};
use crate::{Filter, Privacy};

/// The bound of the drain of a stop in these tests: a read that is held outlives it.
const SHORT_DRAIN: Duration = Duration::from_millis(50);

/// The planted file that step 1 of a job deletes: while it is there, the job took no step.
const ASIDE: &str = "set-aside/old-0001.seg";

/// Stop the flow of `run` with the short drain, as a read of it is held: the stop gives `true`.
fn stop_past_the_drain(run: &mut Run) {
    *run.flow().shared().drain_limit.lock().unwrap() = SHORT_DRAIN;
    assert!(run.stop(), "the stop of the earlier flow");
}

/// Start a later flow on the tree of `run`, and wait for its start.
fn start_again(run: &mut Run) {
    attach_again(run);
    run.start(free());
    run.until_started();
}

/// The bytes of each file under `log/` and `rollups/` of the store of `run`.
fn files_of(run: &Run) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(at: &Path, into: &mut BTreeMap<PathBuf, Vec<u8>>) {
        let Ok(entries) = std::fs::read_dir(at) else {
            return;
        };
        for entry in entries.map(Result::unwrap) {
            let path = entry.path();
            match entry.file_type().unwrap().is_dir() {
                true => walk(&path, into),
                false => {
                    into.insert(path.clone(), std::fs::read(&path).unwrap());
                }
            }
        }
    }
    let mut files = BTreeMap::new();
    walk(&run.telemetry().join("log"), &mut files);
    walk(&run.telemetry().join("rollups"), &mut files);
    files
}

/// Ask a redaction of the later flow of `run`, and hold that its job waits for a lease of the
/// reads for 30 seconds of the clock, three times `READ_TIME`, with no step: the planted file
/// stays, the job is not past step 2, and each file of before holds its bytes, or more after them
/// where the writer appended. Give the ticket.
fn a_job_that_waits(run: &Run) -> Ticket {
    plant(run, ASIDE, b"raw rows");
    let before = files_of(run);
    let aside = run.telemetry().join(ASIDE);
    let waits = lease_waits(run);
    let ticket = super::ask(run, "admin");
    until_the_job_waits(run, &waits, || !aside.exists());
    for _ in 0..3 * crate::reads::READ_TIME.as_secs() {
        run.step(Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(5));
        assert!(
            aside.exists(),
            "a step of the later job under a lease of the earlier flow"
        );
        assert!(!super::after_step_2(run));
    }
    let now = files_of(run);
    for (path, bytes) in &before {
        let kept = now.get(path).is_some_and(|now| now.starts_with(bytes));
        assert!(kept, "{} was written again", path.display());
    }
    ticket
}

/// The end of the job of `ticket` of `run`, once nothing of an earlier flow holds it.
fn the_job_ends(run: &Run, ticket: Ticket) {
    open_gate(run);
    assert_eq!(until_done(run, ticket), Cleared { record_lost: false });
    assert!(!run.telemetry().join(ASIDE).exists());
}

/// A page of every row of the flow of `run`, as a body.
fn body_of(run: &Run) -> PageBody {
    let filter = Filter::default();
    run.flow()
        .page(&Ask {
            from: i64::MIN,
            to: i64::MAX,
            order: NEWEST,
            cursor: crate::cursor::Cursor::Newest,
            limit: 1000,
            filter: &filter,
        })
        .unwrap()
}

/// A read of an earlier flow holds its lease past the drain of its stop: a job of a later
/// flow on the tree waits for it with no time bound, and ends once it ends. The bytes are taken
/// after the start of the later flow, as the start can write. Breaks: a claim makes a new core
/// each time; `quiet` counts the leases of its own barrier alone.
#[test]
fn a_later_flow_waits_for_a_held_read_of_an_earlier_one() {
    let mut run = with_rows();
    let reads = reads_of(&run, Catalog::default());
    let (go, answer) = held_read(&reads);
    stop_past_the_drain(&mut run);
    start_again(&mut run);
    let ticket = a_job_that_waits(&run);
    go.send(()).unwrap();
    assert!(answer.recv_timeout(PATIENCE).unwrap().is_ok());
    the_job_ends(&run, ticket);
}

/// A body of an earlier flow, and its last chunk, kept after the flow went: a job of a later
/// flow waits until both dropped. Breaks: as the test of a held read.
#[test]
fn a_body_of_an_earlier_flow_holds_a_later_job() {
    let mut run = with_rows();
    let mut body = body_of(&run);
    stop_past_the_drain(&mut run);
    start_again(&mut run);
    let chunk = body.next_chunk().unwrap();
    let ticket = a_job_that_waits(&run);
    drop(body);
    for _ in 0..3 {
        run.step(Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(5));
        assert!(
            run.telemetry().join(ASIDE).exists(),
            "the chunk does not hold the job"
        );
    }
    drop(chunk);
    the_job_ends(&run, ticket);
}

/// The reads of a flow that stopped refuse once a later flow on the tree opened with no job
/// file: a lease of the earlier barrier refuses and a page gives `Clearing`, while the later flow
/// takes its leases. Break: a lease does not look at the owner.
#[test]
fn the_reads_of_a_stopped_flow_refuse_after_a_later_flow_opens() {
    let mut run = with_rows();
    let reads = reads_of(&run, Catalog::default());
    let barrier = Arc::clone(run.flow().shared().barrier());
    assert!(page(&reads).is_ok());
    assert!(run.stop());
    start_again(&mut run);
    until("the open of the later flow", || !refused(&run));
    assert!(barrier.lease().is_none(), "a lease of the stopped flow");
    assert!(matches!(page(&reads), Err(ReadError::Clearing)));
    assert!(run.flow().shared().barrier().lease().is_some());
}

/// Three flows. A body of the first outlives it while the second claims, and then drops,
/// the last holder of the barrier of the first. A body of the second outlives it, and the third
/// flow's job waits for that body. Break: the drop of a barrier removes the entry of its root,
/// so the third claim makes a new core and its job runs under the body of the second.
#[test]
fn a_body_of_the_first_of_three_flows_holds_the_job_of_the_third() {
    let mut run = with_rows();
    let first = body_of(&run);
    stop_past_the_drain(&mut run);
    start_again(&mut run);
    drop(first);
    let second = body_of(&run);
    stop_past_the_drain(&mut run);
    start_again(&mut run);
    let ticket = a_job_that_waits(&run);
    drop(second);
    the_job_ends(&run, ticket);
}

/// The settings of a start of these tests.
fn settings(run: &Run) -> Settings {
    Settings {
        privacy: Privacy::STORE_ALL,
        size_bound: run.size_bound,
        stats_days: STATS_DAYS,
        log_bytes: run.log_bytes,
        retention_days: run.retention_days,
        rollups_bytes: None,
    }
}

/// A new tree of the store of `run`. A test that holds the disk makes it before the hold, as the
/// make syncs the folders of the tree.
fn tree_of(run: &Run) -> crate::durable::Tree {
    crate::durable::Tree::make(run.root.path(), "telemetry", free()).unwrap()
}

/// A start of a later flow on `tree` of `run`, with its result.
fn start_on(run: &Run, tree: crate::durable::Tree) -> std::io::Result<Flow> {
    Flow::start_on(
        tree,
        run.part_at(),
        settings(run),
        Clock::Manual(Arc::clone(&run.clock)),
    )
}

/// A start of a later flow on a new tree of `run`, with its result.
fn try_start(run: &Run) -> std::io::Result<Flow> {
    start_on(run, tree_of(run))
}

/// Whether a start refused as a root whose earlier writer can still run. A start that went is
/// stopped at once: the test fails.
fn busy(started: std::io::Result<Flow>) -> bool {
    match started {
        Ok(flow) => {
            flow.stop(Duration::from_millis(300));
            false
        }
        Err(error) => error.kind() == std::io::ErrorKind::ResourceBusy,
    }
}

/// A stop whose limit ends while a write of the drain waits on the disk gives `false`, and
/// does not release: a later start on the root refuses, also after the writer ended, while
/// anything of the earlier flow lives. Once it all went, a start goes. Breaks: a stop releases
/// where its threads did not end; a claim does not look at the release.
#[test]
fn a_start_refuses_while_the_writer_of_an_earlier_flow_runs() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 5, NOW);
    taken(&run);
    shown(&run, 5);
    let (early, late) = (tree_of(&run), tree_of(&run));
    let still = run.recorder.hold();
    let flow = run.flow.take().unwrap();
    let stopping = std::thread::spawn(move || flow.stop(Duration::from_millis(300)));
    assert!(
        run.recorder.until_waiting(1, Duration::from_secs(30)),
        "the drain waits on the disk"
    );
    until("the end of the stop", || stopping.is_finished());
    assert!(!stopping.join().unwrap(), "the stop waited for the write");
    assert!(busy(start_on(&run, early)), "a start while the writer runs");
    drop(still);
    until("the end of the flow", || shared.threads_ended());
    assert!(
        busy(start_on(&run, late)),
        "a start after a stop that gave false"
    );
    let core = shared.barrier().core_watch();
    drop(shared);
    until("the end of the core of the earlier flow", || !core.lives());
    attach_again(&mut run);
    let started = try_start(&run).unwrap();
    assert!(started.stop(PATIENCE));
}

/// A flow that drops with no stop never releases: a later start on the root refuses. The test
/// then ends the threads of the dropped flow through its shared state, as a stop does. Breaks:
/// a claim does not look at the release; a drop of the flow releases.
#[test]
fn a_start_refuses_after_a_flow_dropped_with_no_stop() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    let feed = run.flow().feed();
    drop(run.flow.take());
    assert!(
        busy(try_start(&run)),
        "a start after a flow dropped with no stop"
    );
    shared.stop_by.store(0, Ordering::Release);
    shared.stopping.store(true, Ordering::Release);
    {
        let _state = shared.lock();
        shared.turned.notify_all();
    }
    feed.wake();
    until("the end of the dropped flow", || shared.threads_ended());
    assert!(busy(try_start(&run)), "a start once the dropped flow ended");
    drop(feed);
    let core = shared.barrier().core_watch();
    drop(shared);
    until("the end of the core of the dropped flow", || !core.lives());
}

/// A start whose intake does not spawn runs no thread, so it releases what it claimed: while a
/// lease of an earlier flow that stopped holds the core, a later start on the root goes. Break:
/// no release where the intake does not spawn.
#[test]
fn a_start_whose_intake_does_not_spawn_releases_the_root() {
    let mut run = with_rows();
    let reads = reads_of(&run, Catalog::default());
    let (go, answer) = held_read(&reads);
    stop_past_the_drain(&mut run);
    let telemetry = run.telemetry();
    crate::flow::running::INTAKE_FAILS
        .lock()
        .unwrap()
        .push(telemetry.clone());
    let failed = try_start(&run).map(drop);
    crate::flow::running::INTAKE_FAILS
        .lock()
        .unwrap()
        .retain(|path| *path != telemetry);
    let error = failed.unwrap_err();
    assert_ne!(error.kind(), std::io::ErrorKind::ResourceBusy, "{error}");
    let started = try_start(&run).unwrap();
    go.send(()).unwrap();
    assert!(answer.recv_timeout(PATIENCE).unwrap().is_ok());
    assert!(started.stop(PATIENCE));
}
