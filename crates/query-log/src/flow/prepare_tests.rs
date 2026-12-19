//! The start of a flow in two phases: the items sent between [`Flow::prepare`] and
//! [`Prepared::start`] read back once and in order, a full queue drops them as it drops any item,
//! a refused start counts each as lost, also where a thread does not spawn, a job that resumes
//! at the start covers them, the barrier before the second phase is shut, the place of a caller
//! lives as long as the job of its read, one stop answers every caller within one deadline, and a
//! send never waits for the lock of the state.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusRecorder};

use super::clock::Clock;
use super::running::Prepared;
use super::testing::{NOW, PATIENCE, Run, STATS_DAYS, free, row, shown, taken, until};
use super::{Flow, QUEUE_DEPTH, Settings};
use crate::cursor::{Cursor, Direction, Order, Sort};
use crate::durable::Tree;
use crate::reads::{Ask, ThreadPoint};
use crate::stats::StatsError;
use crate::{Carried, Column, Filter, Privacy, Top};

/// The first phase of a flow on the clock of `run`, with every column stored.
fn prepared(run: &Run) -> Prepared {
    let prepared = Flow::prepare(Clock::Manual(Arc::clone(&run.clock)));
    prepared.set_privacy(Privacy::STORE_ALL);
    prepared
}

/// The tree of the store of `run`.
fn tree_of(run: &Run) -> Tree {
    Tree::make(run.root.path(), "telemetry", free()).unwrap()
}

/// The settings of a start of `run`, with every column stored.
fn settings_of(run: &Run) -> Settings {
    Settings {
        privacy: Privacy::STORE_ALL,
        size_bound: run.size_bound,
        stats_days: STATS_DAYS,
        log_bytes: run.log_bytes,
        retention_days: run.retention_days,
        rollups_bytes: None,
    }
}

/// The second phase of `prepared` on the tree of `run`, which then holds the flow.
fn start(run: &mut Run, prepared: Prepared) {
    let tree = tree_of(run);
    let settings = Settings {
        privacy: Privacy::STORE_ALL,
        size_bound: run.size_bound,
        stats_days: STATS_DAYS,
        log_bytes: run.log_bytes,
        retention_days: run.retention_days,
        rollups_bytes: None,
    };
    let flow = prepared
        .start(tree, run.part_at(), settings)
        .map_err(|(_, error)| error)
        .unwrap();
    run.flow = Some(flow);
}

/// The names of the rows of a page of every row of `run`, oldest first.
fn names(run: &Run) -> Vec<String> {
    let filter = Filter::default();
    let mut body = run
        .flow()
        .page(&Ask {
            from: i64::MIN,
            to: i64::MAX,
            order: Order {
                sort: Sort::Time,
                direction: Direction::Ascending,
            },
            cursor: Cursor::Newest,
            limit: 1000,
            filter: &filter,
        })
        .unwrap();
    let bytes: Vec<u8> = std::iter::from_fn(|| body.next_chunk())
        .flat_map(|chunk| chunk.bytes().to_vec())
        .collect();
    let page: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    page["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["name"].as_str().unwrap().to_owned())
        .collect()
}

/// What `recorder` counted of the rows that dropped for `reason`.
fn dropped(recorder: &PrometheusRecorder, reason: &str) -> u64 {
    let label = format!("reason=\"{reason}\"");
    recorder
        .handle()
        .render()
        .lines()
        .filter(|line| line.starts_with(crate::telemetry::DROPPED) && line.contains(&label))
        .filter_map(|line| line.rsplit(' ').next())
        .map(|value| value.trim().parse::<u64>().unwrap())
        .sum()
}

/// Items sent after the first phase and before the second read back after it, each once and
/// in the order of their sends. Break: give the second phase a channel of its own, so the items of
/// the first phase are never read.
#[test]
fn the_items_of_the_first_phase_read_back_once_and_in_order() {
    let mut run = Run::new();
    let prepared = prepared(&run);
    let feed = prepared.feed();
    for n in 0..5 {
        feed.record_stamped(row(NOW, n));
    }
    start(&mut run, prepared);
    run.until_started();
    taken(&run);
    shown(&run, 5);
    run.flush_until("the five rows on the disk", |_| {
        run.ids_on_disk().len() == 5
    });
    assert_eq!(
        names(&run),
        (0..5)
            .map(|n| format!("host-{n}.example."))
            .collect::<Vec<_>>()
    );
    assert!(run.stop());
}

/// Items past the depth of the queue before the second phase drop as a full queue does,
/// each counted once, with their times in what the flow lost. Break: count them in the metric
/// alone, and the flow holds no loss.
#[test]
fn a_full_queue_before_the_second_phase_drops_as_it_drops_any_item() {
    let recorder = Arc::new(PrometheusBuilder::new().build_recorder());
    let mut run = Run::new();
    let prepared = prepared(&run);
    let shared = Arc::clone(prepared.shared());
    metrics::with_local_recorder(recorder.as_ref(), || {
        let feed = prepared.feed();
        for n in 0..QUEUE_DEPTH as u64 + 3 {
            feed.record_stamped(row(NOW, n));
        }
    });
    assert_eq!(dropped(&recorder, crate::telemetry::QUEUE_FULL), 3);
    assert_eq!(shared.dropped.ever(), 3);
    start(&mut run, prepared);
    run.until_started();
    taken(&run);
    assert!(run.stop());
    assert_eq!(run.ids_on_disk().len(), QUEUE_DEPTH);
}

/// A refused start counts each item that waits once as `log_off`, and each later send too.
/// Break: drop the waiting items with no count.
#[test]
fn a_refused_start_counts_each_item_once_as_log_off() {
    let recorder = Arc::new(PrometheusBuilder::new().build_recorder());
    let run = Run::new();
    let prepared = prepared(&run);
    let shared = Arc::clone(prepared.shared());
    let feed = prepared.feed();
    metrics::with_local_recorder(recorder.as_ref(), || {
        feed.record_stamped(row(NOW, 0));
        feed.record_stamped(row(NOW, 1));
        prepared.refuse();
        assert_eq!(dropped(&recorder, crate::telemetry::LOG_OFF), 2);
        feed.record_stamped(row(NOW, 2));
    });
    assert_eq!(dropped(&recorder, crate::telemetry::LOG_OFF), 3);
    assert_eq!(dropped(&recorder, crate::telemetry::QUEUE_FULL), 0);
    assert_eq!(shared.dropped.ever(), 3);
    assert_eq!(shared.queued.load(Ordering::Acquire), 0);
}

/// Before the second phase sets it, the barrier of the flow is shut and owns no root: a
/// lease is refused. Break: give an open barrier before the set.
#[test]
fn the_barrier_before_the_second_phase_gives_no_lease() {
    let run = Run::new();
    let prepared = prepared(&run);
    assert!(prepared.shared().barrier().lease().is_none());
    prepared.refuse();
}

/// A place of a caller, which says when it drops.
struct Place(Arc<AtomicBool>);

impl Drop for Place {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// The place that a caller gives to `top` drops when the job of the read ends, and not when
/// the call gives up at twice `READ_TIME`. Break: drop the place at the return of the call.
#[test]
fn the_place_of_a_caller_lives_as_long_as_the_job_of_its_read() {
    let run = Run::started();
    let hold = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let entered = Arc::new(AtomicBool::new(false));
    {
        let (hold, entered) = (Arc::clone(&hold), Arc::clone(&entered));
        run.flow().flow_reads().thread_hooks().set(move |point| {
            if point == ThreadPoint::Start {
                entered.store(true, Ordering::SeqCst);
                let (open, moved) = &*hold;
                let mut open = open.lock().unwrap();
                let began = Instant::now();
                while !*open && began.elapsed() < PATIENCE {
                    open = moved.wait_timeout(open, PATIENCE).unwrap().0;
                }
            }
        });
    }
    let gone = Arc::new(AtomicBool::new(false));
    let answer = run.flow().top_holding(
        Top::Domains,
        (NOW - 3_600_000, NOW + 3_600_000),
        10,
        Place(Arc::clone(&gone)),
    );
    assert!(matches!(answer, Err(StatsError::Busy)), "{answer:?}");
    assert!(entered.load(Ordering::SeqCst), "the job did not begin");
    assert!(
        !gone.load(Ordering::SeqCst),
        "the place dropped while its job holds"
    );
    run.flow().flow_reads().thread_hooks().clear();
    {
        let (open, moved) = &*hold;
        *open.lock().unwrap() = true;
        moved.notify_all();
    }
    until("the place drops with its job", || {
        gone.load(Ordering::SeqCst)
    });
}

/// A gate that a hook of a thread of the flow waits at, until the test opens it.
#[derive(Default)]
struct Gate {
    state: Mutex<(bool, bool)>,
    moved: Condvar,
}

impl Gate {
    /// Say that the hook came, and wait until the test opens the gate, for [`PATIENCE`] at most.
    fn wait(&self) {
        let mut state = self.state.lock().unwrap();
        state.0 = true;
        self.moved.notify_all();
        let began = Instant::now();
        while !state.1 && began.elapsed() < PATIENCE {
            state = self.moved.wait_timeout(state, PATIENCE).unwrap().0;
        }
    }

    fn reached(&self) -> bool {
        self.state.lock().unwrap().0
    }

    fn open(&self) {
        self.state.lock().unwrap().1 = true;
        self.moved.notify_all();
    }
}

/// An ask for every row, newest first.
fn every_row(filter: &Filter) -> Ask<'_> {
    Ask {
        from: i64::MIN,
        to: i64::MAX,
        order: Order {
            sort: Sort::Time,
            direction: Direction::Descending,
        },
        cursor: Cursor::Newest,
        limit: 10,
        filter,
    }
}

/// A stop through a shared handle while another thread holds the flow and a body of a
/// page. A second caller comes while the first stop waits for the threads, which a hook holds:
/// it waits for the answer of the first, and gets the same one. A third caller whose deadline
/// passes first gets `false` at its deadline. The rows that wait reach the disk, a caller after
/// the end gets the answer at once, and a page after the stop refuses. Break: answer `false` at
/// once while another stop runs.
#[test]
fn one_stop_answers_every_caller() {
    let mut run = Run::started();
    super::testing::send(&run, 0, 3, NOW);
    taken(&run);
    shown(&run, 3);
    let flow = Arc::new(run.flow.take().unwrap());
    let filter = Filter::default();
    let body = flow.page(&every_row(&filter)).unwrap();
    let gate = Arc::new(Gate::default());
    {
        let gate = Arc::clone(&gate);
        flow.shared().within_wait.set(move || gate.wait());
    }
    let first = {
        let flow = Arc::clone(&flow);
        std::thread::spawn(move || flow.stop_by(Instant::now() + PATIENCE))
    };
    until("the first stop waits for the threads", || gate.reached());
    let second = {
        let flow = Arc::clone(&flow);
        std::thread::spawn(move || flow.stop_by(Instant::now() + PATIENCE))
    };
    let began = Instant::now();
    let third = flow.stop_by(Instant::now() + Duration::from_millis(300));
    assert!(!third, "a caller whose deadline passed got an answer");
    assert!(
        began.elapsed() >= Duration::from_millis(300),
        "the third caller did not wait for its deadline"
    );
    assert!(
        !second.is_finished(),
        "the second caller answered while the first stop runs"
    );
    gate.open();
    // The body holds a share of the lease, which the stop drains.
    drop(body);
    let first = first.join().unwrap();
    let second = second.join().unwrap();
    assert!(first, "the stop did not end");
    assert_eq!(first, second);
    let began = Instant::now();
    assert!(flow.stop_by(Instant::now() + PATIENCE));
    assert!(
        began.elapsed() < Duration::from_secs(1),
        "a stop after the end waited"
    );
    assert!(flow.page(&every_row(&filter)).is_err());
    assert_eq!(run.ids_on_disk().len(), 3);
}

/// One deadline holds every wait of a stop through a shared handle: the wait for the threads,
/// the count past it, and the drain of the leases. A hook holds the intake at its drain, so the
/// threads do not end, and a body of a page holds a lease. The stop with a deadline of 500 ms
/// answers `false` by then. Breaks: give the count its second past the deadline; drain the leases
/// for the whole limit after the threads.
#[test]
fn a_stop_by_a_deadline_ends_by_it() {
    let mut run = Run::started();
    super::testing::send(&run, 0, 3, NOW);
    taken(&run);
    shown(&run, 3);
    let flow = run.flow.take().unwrap();
    let filter = Filter::default();
    let body = flow.page(&every_row(&filter)).unwrap();
    let gate = Arc::new(Gate::default());
    {
        let gate = Arc::clone(&gate);
        flow.shared().each_read.set(move || gate.wait());
    }
    let began = Instant::now();
    let ended = flow.stop_by(Instant::now() + Duration::from_millis(500));
    let took = began.elapsed();
    assert!(gate.reached(), "the hook never held the intake");
    assert!(!ended, "the threads ended while the intake was held");
    // The breaks take a second past the deadline at least.
    assert!(
        took < Duration::from_millis(1200),
        "the stop took {took:?} past its deadline of 500 ms"
    );
    gate.open();
    drop(body);
}

/// Name the root of `tree` in `list`, so its next start fails that spawn, until the value drops.
fn spawn_fails(list: &'static Mutex<Vec<std::path::PathBuf>>, tree: &Tree) -> impl Drop + use<> {
    struct Listed(&'static Mutex<Vec<std::path::PathBuf>>, std::path::PathBuf);
    impl Drop for Listed {
        fn drop(&mut self) {
            self.0.lock().unwrap().retain(|path| *path != self.1);
        }
    }
    list.lock().unwrap().push(tree.path().to_path_buf());
    Listed(list, tree.path().to_path_buf())
}

/// A second phase whose writer does not spawn, and one whose intake does not spawn: each gives
/// the first phase back with its queue, whose refusal counts each item that waits once as
/// `log_off`, and each later send. No item drops as a full queue, and the root is free again.
/// Break: give back a new queue where the writer does not spawn, and the items of the first
/// phase go with no count.
#[test]
fn a_thread_that_does_not_spawn_gives_the_queue_back_whole() {
    for list in [&super::running::WRITER_FAILS, &super::running::INTAKE_FAILS] {
        let recorder = Arc::new(PrometheusBuilder::new().build_recorder());
        let run = Run::new();
        let prepared = prepared(&run);
        let shared = Arc::clone(prepared.shared());
        let feed = prepared.feed();
        let tree = tree_of(&run);
        let root = tree.share();
        let _listed = spawn_fails(list, &tree);
        metrics::with_local_recorder(recorder.as_ref(), || {
            for n in 0..3 {
                feed.record_stamped(row(NOW, n));
            }
            let Err((prepared, _)) = prepared.start(tree, run.part_at(), settings_of(&run)) else {
                panic!("the start began with a thread that did not spawn");
            };
            prepared.refuse();
            assert_eq!(dropped(&recorder, crate::telemetry::LOG_OFF), 3);
            feed.record_stamped(row(NOW, 3));
        });
        assert_eq!(dropped(&recorder, crate::telemetry::LOG_OFF), 4);
        assert_eq!(dropped(&recorder, crate::telemetry::QUEUE_FULL), 0);
        assert_eq!(shared.dropped.ever(), 4);
        assert_eq!(shared.queued.load(Ordering::Acquire), 0);
        assert!(crate::reads::Barrier::claim(&root).is_ok());
    }
}

/// The last send of an epoch that a job bumped past gives its count back while another thread
/// holds the lock of the state: the query path never waits for that lock. Break: take the lock
/// of the state before the wake of the writer.
#[test]
fn a_send_gives_its_epoch_back_with_no_lock_of_the_state() {
    let run = Run::new();
    let prepared = prepared(&run);
    let shared = Arc::clone(prepared.shared());
    let state = shared.lock();
    let (done, ended) = std::sync::mpsc::channel();
    {
        let shared = Arc::clone(&shared);
        std::thread::spawn(move || {
            let epoch = shared.enter_epoch();
            shared.bump_epoch();
            shared.leave_epoch(epoch);
            let _ = done.send(());
        });
    }
    let given = ended.recv_timeout(Duration::from_secs(10));
    drop(state);
    assert!(given.is_ok(), "the send waited for the lock of the state");
    prepared.refuse();
}

/// A job of a redaction of names, in its file before the start, resumes at the start and
/// bumps the epoch. Rows with names wait in the queue of the first phase, and one more send is
/// held inside its send, past its count in the epoch. The held send goes on only after the job
/// bumped the epoch, and two hours of the clock later, so the job waits for it before its
/// boundary. Once the job ends, the log carries no name, and no row of the tree, decoded from its
/// frames, holds one.
/// Break: skip the count in the epoch, its entry and its exit, for a send of the first phase,
/// and the held row keeps its name.
#[test]
fn a_job_that_resumes_at_the_start_covers_the_items_of_the_first_phase() {
    let mut run = Run::new();
    let tree = tree_of(&run);
    let telemetry = tree.path().to_path_buf();
    crate::testing::write_job(
        &telemetry,
        &crate::backup::PendingJob {
            id: 1,
            requests: vec![crate::backup::PendingRequest {
                who: String::from("admin"),
                at: NOW,
                number: 0,
                column: Column::Name,
                purge: false,
            }],
            next: None,
        },
        NOW,
    );
    let prepared = prepared(&run);
    let shared = Arc::clone(prepared.shared());
    let feed = prepared.feed();
    for n in 0..3 {
        feed.record_stamped(row(NOW, n));
    }
    let gate = Arc::new(Gate::default());
    {
        let gate = Arc::clone(&gate);
        shared.admitted.set(move || gate.wait());
    }
    let held = std::thread::spawn(move || feed.record_stamped(row(NOW, 3)));
    until("the held send counted in the epoch", || gate.reached());
    let before = shared.epoch_now();
    // A job of the tests waits after its step 4 until the test lets it go on.
    shared
        .redaction_hooks
        .let_finish
        .store(true, Ordering::Release);
    let settings = settings_of(&run);
    let flow = prepared
        .start(tree, run.part_at(), settings)
        .map_err(|(_, error)| error)
        .unwrap();
    run.flow = Some(flow);
    run.step_until("the job bumps the epoch", Duration::from_secs(600), |_| {
        shared.epoch_now() != before
    });
    // The job waits for the held send before its boundary. Give a job that does not wait the
    // time to set its boundary first, which can wait for the end of the hour: two hours of the
    // clock, or until the file holds one.
    let job_file = telemetry.join(super::redact::JOB_FILE);
    let bounded = || {
        std::fs::read(&job_file).is_ok_and(|bytes| match super::redact::job_of(&bytes) {
            super::redact::Found::Job(job) => job.boundary.is_some(),
            _ => false,
        })
    };
    for _ in 0..720 {
        if bounded() {
            break;
        }
        run.step(Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(2));
    }
    gate.open();
    held.join().unwrap();
    until_the_job_ends(&run);
    run.until_started();
    assert_eq!(
        run.flow().carrying(Column::Name).unwrap(),
        Carried::Exact(0)
    );
    assert!(run.stop());
    // Each row of the tree, decoded from its frames, holds no name.
    let mut rows = 0;
    for (file, _) in super::testing::frames(&telemetry) {
        let bytes = std::fs::read(telemetry.join(&file)).unwrap();
        let (mut at, mut unpacked) = (0, Vec::new());
        while let Ok(crate::frame::Read::Valid { header, body }) =
            crate::frame::read(&bytes, at, crate::frame::Before::default(), &mut unpacked)
        {
            if let crate::frame::Body::Rows(found) = &body {
                for row in found {
                    rows += 1;
                    assert_eq!(row.name, None, "row {} keeps its name in {file}", row.id);
                }
            }
            at += header.frame_len();
        }
    }
    assert_eq!(rows, 4, "the four rows on the disk");
}

/// The job file of one job of `requests`, of the asker `admin`, under the tree of `run`.
fn plant_job(telemetry: &std::path::Path, requests: &[Column]) {
    crate::testing::write_job(
        telemetry,
        &crate::backup::PendingJob {
            id: 1,
            requests: requests
                .iter()
                .enumerate()
                .map(|(number, column)| crate::backup::PendingRequest {
                    who: String::from("admin"),
                    at: NOW,
                    number: u32::try_from(number).unwrap(),
                    column: *column,
                    purge: false,
                })
                .collect(),
            next: None,
        },
        NOW,
    );
}

/// Step the clock of `run` until its job file goes, which is after the close of the hour of its
/// boundary.
fn until_the_job_ends(run: &Run) {
    let job = run.telemetry().join(super::redact::JOB_FILE);
    let began = Instant::now();
    while job.exists() {
        assert!(began.elapsed() < PATIENCE, "the job did not end");
        run.step(Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// A job of two requests, of names and of clients, over 3 rows, 2 of them with a name and
/// each with a client: it clears 2 rows of names and 3 of clients. The rows of each ticket are
/// the rows of the record of its request. Break: give each ticket the rows of the whole job.
#[test]
fn the_rows_of_a_ticket_are_the_rows_of_its_record() {
    let mut run = Run::started();
    for n in 0..3 {
        let mut facts = crate::testing::facts(NOW, 1, 0, crate::Source::Cache);
        if n > 0 {
            facts.name = Some(crate::testing::name(&format!("host-{n}.example.")));
        }
        facts.client = Some(std::net::IpAddr::from([
            192,
            0,
            2,
            u8::try_from(n).unwrap(),
        ]));
        run.flow()
            .feed()
            .record_stamped(crate::QueryRow::new(facts, Privacy::STORE_ALL));
    }
    taken(&run);
    shown(&run, 3);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 3);
    assert!(run.stop());
    plant_job(&run.telemetry(), &[Column::Name, Column::Client]);
    run.start(free());
    // A job of the tests waits after its step 4 until the test lets it go on.
    run.flow()
        .shared()
        .redaction_hooks
        .let_finish
        .store(true, Ordering::Release);
    run.until_started();
    until_the_job_ends(&run);
    let records = crate::part::read_redactions(run.root.path(), None).unwrap();
    for (request, rows) in [(0, 2), (1, 3)] {
        let ticket = super::redact::Ticket { job: 1, request };
        let record: u64 = records
            .iter()
            .filter(|record| (record.job, record.request) == (1, request))
            .map(|record| record.rows)
            .sum();
        assert_eq!(record, rows, "the record of {ticket:?}");
        assert_eq!(run.flow().cleared_rows(ticket), Some(rows), "{ticket:?}");
    }
    assert!(run.stop());
}

/// A stop by a deadline does not wait for the lock of the state past that deadline: another
/// thread holds the lock for 2 seconds, and the stop of 300 ms answers by then, with `false`.
/// Once the lock is free, the stop goes on: the threads end and the rows reach the disk. Break:
/// take the lock of the state with no bound before the wake of the threads.
#[test]
fn a_stop_by_a_deadline_does_not_wait_for_the_lock_of_the_state() {
    let mut run = Run::started();
    super::testing::send(&run, 0, 3, NOW);
    taken(&run);
    shown(&run, 3);
    let flow = run.flow.take().unwrap();
    let shared = Arc::clone(flow.shared());
    let (held, holds) = std::sync::mpsc::channel();
    let holder = {
        let shared = Arc::clone(&shared);
        std::thread::spawn(move || {
            let _state = shared.lock();
            held.send(()).unwrap();
            std::thread::sleep(Duration::from_secs(2));
        })
    };
    holds.recv_timeout(PATIENCE).unwrap();
    let began = Instant::now();
    let ended = flow.stop_by(Instant::now() + Duration::from_millis(300));
    let took = began.elapsed();
    assert!(!ended, "the threads ended while the lock was held");
    assert!(
        took < Duration::from_millis(1200),
        "the stop took {took:?} past its deadline of 300 ms"
    );
    holder.join().unwrap();
    until("the threads end", || flow.has_ended());
    until("the rows on the disk", || run.ids_on_disk().len() == 3);
}

/// A barrier whose flow stopped stays shut: no open of it clears its bit again, after a job or
/// with no job, and no lease is granted. Breaks: let `open_unchanged` clear the bit of a stopped
/// flow; the same for `open_after_job`.
#[test]
fn a_stopped_barrier_opens_no_more() {
    let barrier = Arc::new(crate::reads::Barrier::new());
    assert!(barrier.lease().is_some(), "control: an open barrier leases");
    barrier.stop_reads();
    assert!(barrier.lease().is_none());
    barrier.open_unchanged();
    assert!(
        barrier.lease().is_none(),
        "an open with no job cleared the bit"
    );
    barrier.open_after_job();
    assert!(
        barrier.lease().is_none(),
        "an open after a job cleared the bit"
    );
}

/// A writer that takes up its job file after a stop came grants no lease: the take-up of the
/// start is held until the stop asked the threads to end, then goes on, and until the writer
/// ends, each lease is refused. Break: let the take-up open the barrier with no look at the stop.
#[test]
fn a_writer_that_goes_on_after_a_stop_grants_no_lease() {
    let mut run = Run::new();
    let part = crate::testing::state_file(run.root.path());
    let gate = Arc::new(Gate::default());
    {
        let gate = Arc::clone(&gate);
        crate::part::hooks::at_resume(&part, move || gate.wait());
    }
    run.start(free());
    until("the writer takes up the job file", || gate.reached());
    let flow = Arc::new(run.flow.take().unwrap());
    let stopping = {
        let flow = Arc::clone(&flow);
        std::thread::spawn(move || flow.stop_by(Instant::now() + Duration::from_millis(500)))
    };
    until("the stop asks the threads to end", || {
        flow.shared().is_stopping()
    });
    let barrier = Arc::clone(flow.shared().barrier());
    gate.open();
    let began = Instant::now();
    while !flow.has_ended() {
        assert!(barrier.lease().is_none(), "a lease after the stop");
        assert!(began.elapsed() < PATIENCE, "the writer did not end");
        std::thread::yield_now();
    }
    assert!(barrier.lease().is_none());
    let _ = stopping.join().unwrap();
}

/// A refused start never waits for a send on its way: a send that counted its item is held
/// before it hands it to the queue, and the refusal counts the two items of the queue and returns
/// at once. Once the send goes on, its item counts too, once. Break: let the refusal wait for
/// each send on its way.
#[test]
fn a_refusal_never_waits_for_a_send_on_its_way() {
    let run = Run::new();
    let prepared = prepared(&run);
    let shared = Arc::clone(prepared.shared());
    let feed = prepared.feed();
    feed.record_stamped(row(NOW, 0));
    feed.record_stamped(row(NOW, 1));
    let gate = Arc::new(Gate::default());
    {
        let gate = Arc::clone(&gate);
        shared.let_in.set(move || gate.wait());
    }
    let sender = std::thread::spawn(move || feed.record_stamped(row(NOW, 2)));
    until("the send is on its way", || gate.reached());
    // A refusal that waits for the send meets it only once this lets it go.
    let opener = {
        let gate = Arc::clone(&gate);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(2));
            gate.open();
        })
    };
    let began = Instant::now();
    prepared.refuse();
    let took = began.elapsed();
    assert!(
        took < Duration::from_secs(1),
        "the refusal waited {took:?} for the send"
    );
    assert_eq!(shared.dropped.ever(), 2, "the items of the queue");
    opener.join().unwrap();
    sender.join().unwrap();
    until("the item of the send counts", || shared.dropped.ever() == 3);
    until("no item is on its way", || {
        shared.queued.load(Ordering::Acquire) == 0
    });
    assert_eq!(shared.dropped.ever(), 3);
}
