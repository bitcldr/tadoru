//! Step 6 of a redaction: the record of the job and the change-over, the results that the waits
//! read, and the cuts between them. The gate of the tests holds each job after its step 4, so a
//! test that runs a job to its end opens it after each start.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use rusqlite::Connection;
use rustix::io::Errno;

use super::fault_tests::{
    after_step_2, attach_again, failures, fired, job_file, step_until_job, synced,
};
use super::rewrite_tests::{cleared, stalled, tick_until};
use super::{Cleared, JOB_FILE, Outcome, Ticket, job_bytes};
use crate::Column;
use crate::durable::Step;
use crate::durable::images::Image;
use crate::flow::testing::{NOW, PATIENCE, Run, free, send, taken, until};
use crate::frame::{Job, Request};
use crate::part::{Redaction, hooks, read_redactions};

/// The path of the job file below the base of the recorder.
pub(super) const JOB_PATH: &str = "telemetry/redaction.pending";

/// The path of the job file in work, below the base of the recorder.
const JOB_NEW: &str = "telemetry/redaction.pending.new";

/// The tries of an operation at which the job stalls.
const TRIES: usize = 60;

/// Let the job of `run` go past its step 4, until its next start.
pub(super) fn open_gate(run: &Run) {
    run.flow()
        .shared()
        .redaction_hooks
        .let_finish
        .store(true, Ordering::Release);
}

/// Hold the job of `run` after its step 4 again.
pub(super) fn shut_gate(run: &Run) {
    run.flow()
        .shared()
        .redaction_hooks
        .let_finish
        .store(false, Ordering::Release);
}

/// Write `bytes` as the file `file` of the store of `run` through the layer of files, by form 1,
/// so that the recorder of `run` knows it.
pub(super) fn plant(run: &Run, file: &str, bytes: &[u8]) {
    let tree = crate::durable::Tree::make(run.root.path(), "telemetry", free()).unwrap();
    if let Some((folder, _)) = file.rsplit_once('/') {
        tree.make_folders(folder).unwrap();
    }
    let out = tree.backups_out().unwrap().unwrap();
    tree.replace(&out, file, bytes).unwrap();
}

/// A run with ten rows of names, each synced.
pub(super) fn with_rows() -> Run {
    let run = Run::started();
    send(&run, 0, 10, NOW);
    taken(&run);
    synced(&run);
    run
}

/// The address, the name and the group of the client of the row `n` of [`with_client_rows`],
/// and the address of the peer that it came through: values that no other field holds.
pub(super) fn client_of(n: u64) -> (std::net::IpAddr, String, String, std::net::IpAddr) {
    let n = u16::try_from(n).unwrap() + 1;
    (
        std::net::IpAddr::from([0x2001, 0xdb8, 0xc56, 0xc11e, 0, 0, 0, n]),
        format!("client-c56-{n}"),
        format!("group-c56-{n}"),
        std::net::IpAddr::from([0x2001, 0xdb8, 0xc56, 0x7ea, 0, 0, 0, n]),
    )
}

/// The octets of `address`.
fn octets(address: std::net::IpAddr) -> Vec<u8> {
    match address {
        std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
        std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

/// The values of the row `n` of [`with_client_rows`] as a raw walk looks for them, each with
/// its kind: the name of the row, the name and the group of its client, and the octets of the
/// address of the client and of its peer.
fn raw_values(n: u64) -> Vec<(&'static str, Vec<u8>)> {
    let (client, name, group, via) = client_of(n);
    vec![
        ("raw name", format!("host-{n}.example").into_bytes()),
        ("raw client name", name.into_bytes()),
        ("raw client group", group.into_bytes()),
        ("raw client address", octets(client)),
        ("raw via", octets(via)),
    ]
}

/// The row `n` of [`with_client_rows`] at `at`: the name `host-<n>.example.`, the values of
/// [`client_of`] and a transport.
pub(super) fn client_row(n: u64, at: i64) -> crate::QueryRow {
    let mut facts = crate::testing::facts(at, 1, 0, crate::Source::Cache);
    facts.name = Some(crate::testing::name(&format!("host-{n}.example.")));
    let (client, name, group, via) = client_of(n);
    facts.client = Some(client);
    facts.client_name = Some(crate::testing::client(&name));
    facts.client_group = Some(crate::testing::group(&group));
    facts.via = Some(via);
    facts.transport = Some(tadoru_core::Transport::Tls);
    crate::QueryRow::new(facts, crate::Privacy::STORE_ALL)
}

/// [`with_rows`] with a client on each row: the values of [`client_of`] and a transport. The
/// decoded rows of the log show them. A frame holds its rows packed by zstd, so its raw bytes
/// show none of them.
pub(super) fn with_client_rows() -> Run {
    let run = Run::started();
    let feed = run.flow().feed();
    for n in 0..10 {
        feed.record_stamped(client_row(n, NOW));
    }
    taken(&run);
    synced(&run);
    let rows: Vec<String> = (0..10)
        .map(|n| {
            let (client, name, group, via) = client_of(n);
            format!(
                "{:?} {:?} {:?}",
                Some((Some(client), Some(name.as_str()), Some(group.as_str()))),
                Some(via),
                None::<&str>
            )
        })
        .collect();
    crate::flow::testing::until("each client shows in a decoded row", || {
        let found = uncleared(&run.telemetry());
        rows.iter()
            .all(|row| found.iter().any(|seen| seen.contains(row.as_str())))
    });
    run
}

/// Ask the clear of the names for `who` at [`NOW`].
pub(super) fn ask(run: &Run, who: &str) -> Ticket {
    run.flow()
        .redact(Column::Name, false, who, NOW, PATIENCE)
        .unwrap()
}

/// The tickets of two requests of `admin` at `at` that share one job: `first`, then `second`, each
/// a column and whether it purges. No job runs in `run` yet. A request joins a job only before the
/// end of its step 2, which can come before the caller of the first request makes its second one.
/// So the writer stands before the write of the first request until the second one waits. Its next
/// turn takes the requests that wait before it takes a step of the job.
pub(super) fn ask_both(
    run: &Run,
    at: i64,
    first: (Column, bool),
    second: (Column, bool),
) -> [Ticket; 2] {
    let shared = Arc::clone(run.flow().shared());
    let stands = Arc::new(AtomicBool::new(false));
    shared.redaction_hooks.before_write.set({
        let (shared, stands) = (Arc::clone(&shared), Arc::clone(&stands));
        move || {
            stands.store(true, Ordering::Release);
            until("the second request waits", || {
                shared.lock().redaction.waiting()
            });
        }
    });
    let asker = std::thread::spawn(move || super::ask(&shared, first, ("admin", at), PATIENCE));
    until("the writer stands before the first write", || {
        stands.load(Ordering::Acquire)
    });
    let (column, purge) = second;
    let second = run
        .flow()
        .redact(column, purge, "admin", at, PATIENCE)
        .unwrap();
    let first = asker.join().unwrap().unwrap();
    assert_eq!(first.job, second.job, "the second request joins the job");
    [first, second]
}

/// Where `ticket` stands in the board of `run`, with no wait and no look at the records.
pub(super) fn board(run: &Run, ticket: Ticket) -> Option<Outcome> {
    run.flow().shared().lock().redaction.outcome(ticket)
}

/// Step the clock by a tenth of a second until the wait of `ticket` gives `Done`. A ticket that
/// the flow does not know fails the test.
pub(super) fn until_done(run: &Run, ticket: Ticket) -> Cleared {
    let began = Instant::now();
    loop {
        match run.flow().wait_redaction(ticket, Duration::ZERO) {
            Outcome::Done(cleared) => return cleared,
            Outcome::Unknown => panic!("{ticket:?} is unknown"),
            Outcome::Pending | Outcome::TimedOut => {}
        }
        assert!(
            began.elapsed() < PATIENCE,
            "the end of {ticket:?}: not within {PATIENCE:?}, stalled: {:?}",
            stalled(run)
        );
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// The state file of `run`, which holds the part.
pub(super) fn part_file(run: &Run) -> PathBuf {
    run.state_file()
}

/// The records of the part of `run`, the newest first.
pub(super) fn records(run: &Run) -> Vec<Redaction> {
    read_redactions(run.root.path(), None).unwrap()
}

/// The files that a clean store holds none of, by a raw walk: each `.new` under `log/` and
/// `rollups/`, each file of `set-aside/`, and the job file.
pub(super) fn dirt(telemetry: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut walk = vec![telemetry.to_path_buf()];
    while let Some(folder) = walk.pop() {
        for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            let path = entry.path();
            let below = path
                .strip_prefix(telemetry)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            if path.is_dir() {
                walk.push(path);
            } else if below.starts_with("set-aside/")
                || below.starts_with(JOB_FILE)
                || ((below.starts_with("log/") || below.starts_with("rollups/"))
                    && below.ends_with(".new"))
            {
                found.push(below);
            }
        }
    }
    found.sort();
    found
}

/// The lines of the log of the redaction at the level of a warning and above, of every test of
/// the binary, from the first call on. The writer logs on its own thread, so the capture is the
/// default of the process, and a test counts only the lines that name what it made.
fn log() -> &'static Mutex<Vec<u8>> {
    #[derive(Clone)]
    struct Kept(&'static Mutex<Vec<u8>>);
    impl std::io::Write for Kept {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    static KEPT: LazyLock<&'static Mutex<Vec<u8>>> = LazyLock::new(|| {
        let kept: &'static Mutex<Vec<u8>> = Box::leak(Box::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(Kept(kept))
            .with_ansi(false)
            .with_env_filter(tracing_subscriber::EnvFilter::new(
                "state::telemetry::flow::writer::redact=warn",
            ))
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);
        kept
    });
    *KEPT
}

/// Start the capture of [`logged`].
pub(super) fn capture() {
    let _ = log();
}

/// The lines of the log that hold each of `words`.
pub(super) fn logged(words: &[&str]) -> usize {
    String::from_utf8_lossy(&log().lock().unwrap())
        .lines()
        .filter(|line| words.iter().all(|word| line.contains(word)))
        .count()
}

/// A request of the job file that a test writes.
fn request(number: u32, column: Column, who: &str) -> Request {
    Request {
        who: who.to_owned(),
        at: NOW,
        number,
        column,
        purge: false,
    }
}

/// Write into the stopped `run` a job of two requests, of the names and of the clients, and
/// with `next`, a next job of one request. The tickets of the job, then of the next job.
fn two_requests(run: &mut Run, next: bool) -> (Vec<Ticket>, Vec<Ticket>) {
    let job = Job {
        id: 7,
        started_at: NOW,
        requests: vec![
            request(0, Column::Name, "admin"),
            request(1, Column::Client, "admin"),
        ],
        deleted: Vec::new(),
        boundary: None,
        cursor: None,
        in_work: None,
        starts: 0,
        next: next.then(|| crate::frame::Next {
            id: 9,
            requests: vec![request(0, Column::Name, "other")],
        }),
        room: None,
        split: Vec::new(),
        gone: Vec::new(),
    };
    std::fs::write(run.telemetry().join(JOB_FILE), job_bytes(&job).unwrap()).unwrap();
    attach_again(run);
    let tickets = |id, count| {
        (0..count)
            .map(|request| Ticket { job: id, request })
            .collect()
    };
    (tickets(7, 2), if next { tickets(9, 1) } else { Vec::new() })
}

/// A run with rows, stopped with the job of [`two_requests`] in its job file, then started.
fn started_with_two(next: bool) -> (Run, Vec<Ticket>, Vec<Ticket>) {
    started_from(with_rows(), next)
}

/// `run`, stopped with the job of [`two_requests`] in its job file, then started.
fn started_from(mut run: Run, next: bool) -> (Run, Vec<Ticket>, Vec<Ticket>) {
    assert!(run.stop());
    let (job, after) = two_requests(&mut run, next);
    run.start(free());
    run.until_started();
    (run, job, after)
}

/// Copy the part at `from` to `to` as SQLite holds it now, with what waits in its `-wal`.
fn copy_part(from: &Path, to: &Path) {
    let _ = std::fs::remove_file(to);
    Connection::open(from)
        .unwrap()
        .execute("VACUUM INTO ?1", [to.to_str().unwrap()])
        .unwrap();
}

/// Put the bytes `copy` in place of the state file `part`, which holds the part, with no side
/// file.
fn put_part(copy: &[u8], part: &Path) {
    for side in ["-wal", "-shm"] {
        let mut path = part.as_os_str().to_owned();
        path.push(side);
        let _ = std::fs::remove_file(path);
    }
    std::fs::write(part, copy).unwrap();
}

/// Each record of `records`, by its job and request.
fn keys(records: &[Redaction]) -> Vec<(u64, u32)> {
    let mut keys: Vec<_> = records
        .iter()
        .map(|record| (record.job, record.request))
        .collect();
    keys.sort_unstable();
    keys
}

/// A job ends: one record of its request, with the rows that it cleared, no job file, and
/// "after step 2" clear. Before the gate opens, the job waits after step 4 with its ticket
/// pending. Break: the job never ends.
#[test]
fn a_job_ends_with_its_record() {
    let run = with_rows();
    let ticket = ask(&run, "admin");
    let job = step_until_job(&run, "the end of step 4", cleared);
    run.step(Duration::from_secs(5));
    assert_eq!(board(&run, ticket), Some(Outcome::Pending));
    assert!(job_file(&run).is_some());
    open_gate(&run);
    assert_eq!(until_done(&run, ticket), Cleared { record_lost: false });
    assert!(job_file(&run).is_none());
    assert!(!after_step_2(&run));
    let records = records(&run);
    assert_eq!(records.len(), 1, "{records:?}");
    let record = &records[0];
    assert_eq!((record.job, record.request), (ticket.job, ticket.request));
    assert_eq!(
        (record.column, record.who.as_str(), record.at_ms),
        (Column::Name, "admin", NOW)
    );
    assert_eq!(record.rows, job.cursor.unwrap().name_rows);
    assert!(record.rows > 0);
    assert_eq!(record.deleted, Some(Vec::new()));
    assert_eq!(
        run.flow().wait_redaction(ticket, PATIENCE),
        Outcome::Done(Cleared { record_lost: false })
    );
    assert!(stalled(&run).is_none());
}

/// S-3: the change-over fails 60 times, a second apart: the job stalls with the reason in the
/// health. The job file and "after step 2" stay, and the ticket is pending. Break: the
/// change-over tries with no count.
#[test]
fn a_change_over_that_fails_60_times_stalls_the_job() {
    let run = with_rows();
    let ticket = ask(&run, "admin");
    step_until_job(&run, "the end of step 4", cleared);
    for _ in 0..TRIES {
        run.recorder.fail(Step::Unlink, JOB_PATH, Errno::IO);
    }
    open_gate(&run);
    tick_until(&run, "the stall", || stalled(&run).is_some());
    let why = stalled(&run).unwrap();
    assert!(
        why.contains("the change-over of the job file") && why.contains("60 tries"),
        "{why}"
    );
    assert_eq!(failures(&run, Step::Unlink, JOB_PATH), TRIES);
    run.step(Duration::from_secs(5));
    assert_eq!(failures(&run, Step::Unlink, JOB_PATH), TRIES);
    assert!(job_file(&run).is_some());
    assert!(after_step_2(&run));
    assert_eq!(board(&run, ticket), Some(Outcome::Pending));
    assert_eq!(
        run.flow().wait_redaction(ticket, Duration::ZERO),
        Outcome::TimedOut
    );
}

/// R-1 and 12c-22: the record fails 3 times, a log line each time, then the job ends: its result
/// says that the record is lost, and the part holds none. Break: a failed record stalls the job.
#[test]
fn a_record_that_fails_3_times_ends_the_job_with_the_record_lost() {
    capture();
    let run = with_rows();
    let part = part_file(&run);
    let tried = Arc::new(AtomicUsize::new(0));
    hooks::around_record(
        &part,
        {
            let tried = Arc::clone(&tried);
            move || {
                tried.fetch_add(1, Ordering::AcqRel);
            }
        },
        || {},
    );
    hooks::fail_records(&part, 3);
    let failed = logged(&["the record of a redaction failed, and is tried again"]);
    let lost = logged(&["the record of a redaction is lost"]);
    let ticket = ask(&run, "admin");
    step_until_job(&run, "the end of step 4", cleared);
    open_gate(&run);
    assert_eq!(until_done(&run, ticket), Cleared { record_lost: true });
    assert_eq!(tried.load(Ordering::Acquire), 3);
    assert!(records(&run).is_empty());
    assert!(job_file(&run).is_none());
    assert!(logged(&["the record of a redaction failed, and is tried again"]) >= failed + 2);
    assert!(logged(&["the record of a redaction is lost"]) > lost);
    assert!(stalled(&run).is_none());
}

/// W-1: a lost record and a queued next job. A hook holds the writer between the change-over
/// write and the publish: the job file holds the next job, and the ticket of the old job is
/// still pending in the board, never unknown, and a wait on it with a long limit waits. Once the
/// hook lets go, that wait gives `Done` with the loss. Break: the change-over goes through the
/// write of the job, which publishes the tickets of the next job first.
#[test]
fn a_ticket_stays_pending_between_the_change_over_and_the_publish() {
    let run = with_rows();
    hooks::fail_records(&part_file(&run), 3);
    let old = ask(&run, "admin");
    step_until_job(&run, "the end of step 4", cleared);
    let next = ask(&run, "other");
    assert_ne!(old.job, next.job);
    let (go, held) = std::sync::mpsc::channel::<()>();
    let paused = Arc::new(AtomicBool::new(false));
    run.flow().shared().redaction_hooks.before_publish.set({
        let paused = Arc::clone(&paused);
        move || {
            paused.store(true, Ordering::Release);
            let _ = held.recv();
        }
    });
    open_gate(&run);
    tick_until(&run, "the pause before the publish", || {
        paused.load(Ordering::Acquire)
    });
    let job = job_file(&run).unwrap();
    assert_eq!(
        (job.id, job.requests.len(), job.next.is_none()),
        (next.job, 1, true)
    );
    assert_eq!(board(&run, old), Some(Outcome::Pending));
    assert_eq!(board(&run, next), Some(Outcome::Pending));
    assert_eq!(
        run.flow().wait_redaction(old, Duration::ZERO),
        Outcome::TimedOut
    );
    let waiter = asleep(run.flow().shared(), old);
    assert!(
        waiter.try_recv().is_err(),
        "a wait that ended before the publish"
    );
    go.send(()).unwrap();
    assert_eq!(
        waiter.recv_timeout(Duration::from_secs(10)),
        Ok(Outcome::Done(Cleared { record_lost: true }))
    );
    assert_eq!(
        run.flow().wait_redaction(old, PATIENCE),
        Outcome::Done(Cleared { record_lost: true })
    );
    assert_eq!(board(&run, next), Some(Outcome::Pending));
}

/// A wait for `ticket` with a limit of [`PATIENCE`], on a thread of its own, once it sleeps on
/// the state of `shared`. Its outcome comes on the channel.
fn asleep(
    shared: &Arc<crate::flow::shared::Shared>,
    ticket: Ticket,
) -> std::sync::mpsc::Receiver<Outcome> {
    let before = shared.redaction_hooks.waits.load(Ordering::Acquire);
    let (sent, outcome) = std::sync::mpsc::channel();
    {
        let shared = Arc::clone(shared);
        std::thread::spawn(move || {
            let _ = sent.send(super::wait(&shared, ticket, PATIENCE));
        });
    }
    let began = Instant::now();
    while shared.redaction_hooks.waits.load(Ordering::Acquire) == before {
        assert!(began.elapsed() < PATIENCE, "the wait never sleeps");
        std::thread::sleep(Duration::from_millis(1));
    }
    outcome
}

/// The flow of the stopped `run` started again on the real clock, with the gate open, once its
/// start ends, and the account of retention that its tree binds.
pub(super) fn on_the_real_clock(run: &Run) -> (crate::flow::Flow, Arc<crate::retention::Account>) {
    let tree = crate::durable::Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let policy = crate::retention::Policy::of(run.log_bytes, run.size_bound);
    let account = crate::retention::bind(&tree, policy).unwrap();
    let settings = crate::flow::Settings {
        privacy: crate::Privacy::STORE_ALL,
        size_bound: run.size_bound,
        stats_days: crate::flow::testing::STATS_DAYS,
        log_bytes: run.log_bytes,
        retention_days: run.retention_days,
        rollups_bytes: run.rollups_bytes,
    };
    let flow = crate::flow::Flow::start_on(
        tree,
        run.part_at(),
        settings,
        crate::flow::clock::Clock::system(),
    )
    .unwrap();
    flow.shared()
        .redaction_hooks
        .let_finish
        .store(true, Ordering::Release);
    let began = Instant::now();
    while flow.health().starting {
        assert!(began.elapsed() < PATIENCE, "the start");
        std::thread::sleep(Duration::from_millis(5));
    }
    (flow, account)
}

/// W-1 on the real clock, where a wait sleeps until a wake or its limit: a hook holds the
/// writer before the publish, and a wait with a limit of 120 seconds gives `Done` within 5
/// seconds once the hook lets go. Break: the publish wakes no wait.
#[test]
fn the_publish_wakes_a_wait_on_the_real_clock() {
    let mut run = with_rows();
    assert!(run.stop());
    let (flow, _account) = on_the_real_clock(&run);
    let (go, held) = std::sync::mpsc::channel::<()>();
    let paused = Arc::new(AtomicBool::new(false));
    flow.shared().redaction_hooks.before_publish.set({
        let paused = Arc::clone(&paused);
        move || {
            paused.store(true, Ordering::Release);
            let _ = held.recv();
        }
    });
    let at = flow.shared().clock.wall_ms();
    let ticket = flow
        .redact(Column::Name, false, "admin", at, PATIENCE)
        .unwrap();
    let began = Instant::now();
    while !paused.load(Ordering::Acquire) {
        assert!(began.elapsed() < PATIENCE, "the pause before the publish");
        std::thread::sleep(Duration::from_millis(5));
    }
    let waiter = asleep(flow.shared(), ticket);
    assert!(
        waiter.try_recv().is_err(),
        "a wait that ended before the publish"
    );
    go.send(()).unwrap();
    assert_eq!(
        waiter.recv_timeout(Duration::from_secs(5)),
        Ok(Outcome::Done(Cleared { record_lost: false }))
    );
    assert!(flow.stop(PATIENCE));
}

/// W-2: a job ends, then a restart with no job file: the results went with the run, and the
/// wait on its ticket gives `Done` from the record. A ticket with no record is unknown. Break:
/// the start knows the part only where it resumes a job.
#[test]
fn a_wait_after_a_restart_reads_done_from_the_record() {
    let mut run = with_rows();
    let ticket = ask(&run, "admin");
    open_gate(&run);
    until_done(&run, ticket);
    assert!(run.stop());
    run.start(free());
    run.until_started();
    assert_eq!(board(&run, ticket), None);
    assert_eq!(
        run.flow().wait_redaction(ticket, Duration::ZERO),
        Outcome::Done(Cleared { record_lost: false })
    );
    let other = Ticket {
        job: ticket.job + 7,
        request: 0,
    };
    assert_eq!(
        run.flow().wait_redaction(other, Duration::ZERO),
        Outcome::Unknown
    );
}

/// W-3: a part with 10,000 records, one of them with a list of deleted names that does not
/// read. After a restart, the wait on the ticket of the job gives `Done` from a read that decodes
/// its one row, and the list of the restore reads the bad row with no names. Breaks: the wait
/// reads the whole table; a bad list fails the read.
#[test]
fn a_wait_reads_one_record_among_10_000() {
    let mut run = with_rows();
    let ticket = ask(&run, "admin");
    open_gate(&run);
    until_done(&run, ticket);
    assert!(run.stop());
    let part = part_file(&run);
    let connection = Connection::open(&part).unwrap();
    connection
        .execute_batch(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 9999)
             INSERT INTO query_log_redactions (job, request, at, column_name, rows, who, deleted)
             SELECT 100000 + i, 0, i, 'name', i, 'filler', NULL FROM n;
             UPDATE query_log_redactions SET deleted = 'not json' WHERE job = 100005;",
        )
        .unwrap();
    drop(connection);
    run.start(free());
    run.until_started();
    assert_eq!(
        run.flow().wait_redaction(ticket, Duration::ZERO),
        Outcome::Done(Cleared { record_lost: false })
    );
    assert_eq!(hooks::decoded_rows(&part), Some(1));
    let all = read_redactions(run.root.path(), None).unwrap();
    assert_eq!(all.len(), 10_000);
    let bad = all.iter().find(|record| record.job == 100_005).unwrap();
    assert_eq!(bad.deleted, None);
    let real = all.iter().find(|record| record.job == ticket.job).unwrap();
    assert_eq!(real.deleted, Some(Vec::new()));
}

/// The file of the set-aside folder that [`stalled_in_step_5`] plants, unique in the process so
/// that the lines of the log of each test name their own.
fn aside_name(test: &str) -> String {
    format!("{test}-{}", rand::random::<u32>())
}

/// After step 4 of the job of `ticket`, plant a file in `set-aside/` whose delete by step 5
/// fails 60 times, open the gate and step until the job stalls. The path of the file below the
/// store.
pub(super) fn stalled_in_step_5(run: &Run, test: &str) -> String {
    step_until_job(run, "the end of step 4", cleared);
    let path = format!("set-aside/{}", aside_name(test));
    plant(run, &path, b"aside");
    let below = format!("telemetry/{path}");
    for _ in 0..TRIES {
        run.recorder.fail(Step::Unlink, &below, Errno::IO);
    }
    open_gate(run);
    tick_until(run, "the stall", || stalled(run).is_some());
    assert_eq!(failures(run, Step::Unlink, &below), TRIES);
    path
}

/// 12c-26b: a job that stalls in step 5 has no more turns in the run: it writes no record,
/// logs its stall once and gives no result, and its ticket stays pending. A request then waits
/// in the next job. A start ends both jobs with `Done`, a record of each. Breaks: a stalled job
/// writes its record, or its next job goes on, or the stall leaves the job a step that turns.
#[test]
fn a_stalled_job_ends_at_the_next_start() {
    capture();
    let mut run = with_rows();
    let first = ask(&run, "admin");
    let path = stalled_in_step_5(&run, "stalled-ends");
    run.step(Duration::from_secs(5));
    assert!(records(&run).is_empty());
    assert_eq!(board(&run, first), Some(Outcome::Pending));
    let second = ask(&run, "other");
    assert_ne!(second.job, first.job);
    run.step(Duration::from_secs(5));
    assert_eq!(job_file(&run).unwrap().id, first.job);
    assert_eq!(logged(&[&path, "stalls in this run"]), 1);
    assert!(run.telemetry().join(&path).exists());
    assert!(run.stop());
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    open_gate(&run);
    assert_eq!(until_done(&run, first), Cleared { record_lost: false });
    assert_eq!(until_done(&run, second), Cleared { record_lost: false });
    assert!(!run.telemetry().join(&path).exists());
    assert_eq!(keys(&records(&run)), {
        let mut keys = vec![(first.job, 0), (second.job, 0)];
        keys.sort_unstable();
        keys
    });
    let deleted = records(&run)
        .into_iter()
        .find(|record| record.job == first.job)
        .and_then(|record| record.deleted)
        .unwrap();
    assert!(deleted.contains(&path), "{deleted:?}");
}

/// 12c-10: two jobs with the same time, column and asker keep two records. Break: the key of
/// the records is the time, the column and the asker.
#[test]
fn two_jobs_with_the_same_time_column_and_asker_keep_two_records() {
    let run = with_rows();
    open_gate(&run);
    let one = ask(&run, "admin");
    until_done(&run, one);
    let two = ask(&run, "admin");
    assert_ne!(one.job, two.job);
    assert_eq!(until_done(&run, two), Cleared { record_lost: false });
    let records = records(&run);
    assert_eq!(keys(&records), {
        let mut keys = vec![(one.job, 0), (two.job, 0)];
        keys.sort_unstable();
        keys
    });
    assert!(
        records
            .iter()
            .all(|record| record.at_ms == NOW && record.who == "admin")
    );
}

/// Ask `count` requests of the names, each of its own asker, and wait until each is done. The
/// tickets.
fn asks_done(run: &Run, prefix: &str, count: usize) -> Vec<Ticket> {
    let tickets: Vec<Ticket> = (0..count)
        .map(|n| ask(run, &format!("{prefix}{n}")))
        .collect();
    for ticket in &tickets {
        until_done(run, *ticket);
    }
    tickets
}

/// 12b-23: a wait past its limit gives `TimedOut`. Once 129 results came after it, the first
/// ticket gives `Done` from the record. A lost record gives `Done` with the loss while its result
/// is kept, then `Unknown` once the result goes. A start with a pending ticket gives it pending,
/// then `Done`. Break: the wait gives `Unknown` with no look at the records.
#[test]
fn a_wait_reads_the_record_once_the_result_goes() {
    let mut run = with_rows();
    let first = ask(&run, "first");
    assert_eq!(
        run.flow().wait_redaction(first, Duration::ZERO),
        Outcome::TimedOut
    );
    open_gate(&run);
    until_done(&run, first);
    for round in 0..3 {
        asks_done(&run, &format!("r{round}-"), 43);
    }
    assert_eq!(board(&run, first), None);
    assert_eq!(
        run.flow().wait_redaction(first, Duration::ZERO),
        Outcome::Done(Cleared { record_lost: false })
    );
    hooks::fail_records(&part_file(&run), 3);
    let lost = ask(&run, "lost");
    assert_eq!(until_done(&run, lost), Cleared { record_lost: true });
    for round in 0..3 {
        asks_done(&run, &format!("s{round}-"), 43);
    }
    assert_eq!(board(&run, lost), None);
    assert_eq!(
        run.flow().wait_redaction(lost, Duration::ZERO),
        Outcome::Unknown
    );
    shut_gate(&run);
    let pending = ask(&run, "pending");
    step_until_job(&run, "the end of step 4", cleared);
    assert!(run.stop());
    run.start(free());
    run.until_started();
    assert_eq!(board(&run, pending), Some(Outcome::Pending));
    assert_eq!(
        run.flow().wait_redaction(pending, Duration::ZERO),
        Outcome::TimedOut
    );
    open_gate(&run);
    assert_eq!(until_done(&run, pending), Cleared { record_lost: false });
}

/// 12b-38: the record fails once, then a request comes, which goes to the next job, then the
/// change-over fails once, and a request after it goes to the next job too. A request at the
/// change-over, which waits for the writer while the hook before the publish holds it, gets the
/// ticket of the next job once that job is the job. Its column is cleared after its `Done`.
/// Breaks: step 6 clears "after step 2" before its write; the publish keeps it.
#[test]
fn a_request_at_the_change_over_joins_the_next_job() {
    let run = with_rows();
    let part = part_file(&run);
    let tried = Arc::new(AtomicUsize::new(0));
    hooks::around_record(
        &part,
        {
            let tried = Arc::clone(&tried);
            move || {
                tried.fetch_add(1, Ordering::AcqRel);
            }
        },
        || {},
    );
    hooks::fail_records(&part, 1);
    let first = ask(&run, "admin");
    step_until_job(&run, "the end of step 4", cleared);
    open_gate(&run);
    tick_until(&run, "the failed record", || {
        tried.load(Ordering::Acquire) == 1
    });
    let second = ask(&run, "other");
    assert_ne!(second.job, first.job);
    run.recorder.fail(Step::Write, JOB_NEW, Errno::NOSPC);
    let (go, held) = std::sync::mpsc::channel::<()>();
    let paused = Arc::new(AtomicBool::new(false));
    run.flow().shared().redaction_hooks.before_publish.set({
        let paused = Arc::clone(&paused);
        move || {
            paused.store(true, Ordering::Release);
            let _ = held.recv();
        }
    });
    tick_until(&run, "the failed change-over", || {
        fired(&run, Step::Write, JOB_NEW)
    });
    let fourth = ask(&run, "fourth");
    assert_eq!(
        fourth.job, second.job,
        "a request between the two change-overs"
    );
    tick_until(&run, "the pause before the publish", || {
        paused.load(Ordering::Acquire)
    });
    assert_eq!(tried.load(Ordering::Acquire), 2);
    let (sent, third) = std::sync::mpsc::channel();
    {
        let shared = Arc::clone(run.flow().shared());
        std::thread::spawn(move || {
            let _ = sent.send(super::ask(
                &shared,
                (Column::Client, false),
                ("third", NOW),
                PATIENCE,
            ));
        });
    }
    let began = Instant::now();
    while !run
        .flow()
        .shared()
        .lock()
        .redaction
        .asks
        .iter()
        .any(|ask| ask.who == "third" && ask.state == super::Asked::Waiting)
    {
        assert!(began.elapsed() < PATIENCE, "the request of third waits");
        std::thread::sleep(Duration::from_millis(1));
    }
    go.send(()).unwrap();
    let third = third.recv_timeout(PATIENCE).unwrap().unwrap();
    assert_eq!(third.job, second.job, "the ticket of the next job");
    assert_eq!(until_done(&run, first), Cleared { record_lost: false });
    assert_eq!(until_done(&run, second), Cleared { record_lost: false });
    assert_eq!(until_done(&run, third), Cleared { record_lost: false });
    assert_eq!(until_done(&run, fourth), Cleared { record_lost: false });
    let mut expected = vec![
        (first.job, 0),
        (second.job, 0),
        (second.job, fourth.request),
        (second.job, third.request),
    ];
    expected.sort_unstable();
    assert_eq!(keys(&records(&run)), expected);
    let clients = records(&run)
        .into_iter()
        .find(|record| record.column == Column::Client)
        .unwrap();
    assert!(clients.rows > 0, "{clients:?}");
}

/// Arm a cut of `run` just after the commit of the next record: the writer ends there, before
/// the change-over.
fn cut_after_record(run: &Run) {
    hooks::around_record(&part_file(run), || {}, || panic!("a cut after the record"));
}

/// Wait until the writes of `run` stopped at a cut, then stop it.
fn after_cut(run: &mut Run) {
    run.until("the writes stop", |flow| {
        flow.health().writes_stopped.is_some()
    });
    assert!(run.stop());
}

/// 12c-11, the part kept: a cut after the record and before the change-over, then a start. The
/// job ends again: one record of each request, with no loss, and the record is written once more
/// with no failed try. Break: the record has no clause for a record that stands.
#[test]
fn a_cut_after_the_record_keeps_one_record_of_each_request() {
    let (mut run, tickets, _) = started_with_two(false);
    cut_after_record(&run);
    open_gate(&run);
    after_cut(&mut run);
    assert_eq!(
        keys(&read_redactions(run.root.path(), None).unwrap()),
        vec![(7, 0), (7, 1)]
    );
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    let tried = Arc::new(AtomicUsize::new(0));
    hooks::around_record(
        &part_file(&run),
        {
            let tried = Arc::clone(&tried);
            move || {
                tried.fetch_add(1, Ordering::AcqRel);
            }
        },
        || {},
    );
    open_gate(&run);
    for ticket in &tickets {
        assert_eq!(until_done(&run, *ticket), Cleared { record_lost: false });
    }
    assert_eq!(tried.load(Ordering::Acquire), 1);
    assert_eq!(keys(&records(&run)), vec![(7, 0), (7, 1)]);
    assert!(
        dirt(&run.telemetry()).is_empty(),
        "{:?}",
        dirt(&run.telemetry())
    );
}

/// A cut after the record, then a start whose take-up of the job a hook holds: a wait for a
/// ticket of the job in that time never gives `Done`, though its record stands, as the store is
/// not clean yet. Once the take-up ends, the ticket is pending, and the job ends with `Done`.
/// Break: the start sets the path of the part apart from the tickets of the job, and first.
#[test]
fn a_wait_before_the_take_up_of_a_job_reads_no_record_of_it() {
    let (mut run, tickets, _) = started_with_two(false);
    cut_after_record(&run);
    open_gate(&run);
    after_cut(&mut run);
    hooks::around_record(&part_file(&run), || {}, || {});
    let (go, held) = std::sync::mpsc::channel::<()>();
    let entered = Arc::new(AtomicBool::new(false));
    hooks::at_resume(&part_file(&run), {
        let entered = Arc::clone(&entered);
        move || {
            entered.store(true, Ordering::Release);
            let _ = held.recv_timeout(PATIENCE);
        }
    });
    attach_again(&mut run);
    run.start(free());
    let began = Instant::now();
    while !entered.load(Ordering::Acquire) {
        assert!(began.elapsed() < PATIENCE, "the take-up of the job");
        std::thread::sleep(Duration::from_millis(5));
    }
    let early = run.flow().wait_redaction(tickets[0], Duration::ZERO);
    assert!(!matches!(early, Outcome::Done(_)), "{early:?}");
    go.send(()).unwrap();
    run.until_started();
    assert_eq!(board(&run, tickets[0]), Some(Outcome::Pending));
    open_gate(&run);
    for ticket in &tickets {
        assert_eq!(until_done(&run, *ticket), Cleared { record_lost: false });
    }
}

/// 12c-11, the part restored: a cut after the record and before the change-over, and the part
/// from before the record put back. The start writes the record afresh: one record of each
/// request, with no loss. Break: the record has no clause for a record that stands.
#[test]
fn a_part_from_before_the_record_gets_the_record_at_the_start() {
    let (mut run, tickets, _) = started_with_two(false);
    let copy = run.root.path().join("pre.sqlite");
    hooks::around_record(
        &part_file(&run),
        {
            let (part, copy) = (part_file(&run), copy.clone());
            move || copy_part(&part, &copy)
        },
        || panic!("a cut after the record"),
    );
    open_gate(&run);
    after_cut(&mut run);
    put_part(&std::fs::read(&copy).unwrap(), &run.state_file());
    assert!(read_redactions(run.root.path(), None).unwrap().is_empty());
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    open_gate(&run);
    for ticket in &tickets {
        assert_eq!(until_done(&run, *ticket), Cleared { record_lost: false });
    }
    assert_eq!(keys(&records(&run)), vec![(7, 0), (7, 1)]);
}

/// D-2: the record, then a cut before the change-over, then a `.new` under `log/` and a start.
/// The job deletes the `.new`, and the record names it. Break: a record that stands keeps its
/// names.
#[test]
fn a_start_after_the_record_names_a_new_file_in_the_record() {
    let (mut run, tickets, _) = started_with_two(false);
    cut_after_record(&run);
    open_gate(&run);
    after_cut(&mut run);
    std::fs::write(run.telemetry().join("log/stray.seg.new"), b"stray").unwrap();
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    open_gate(&run);
    for ticket in &tickets {
        until_done(&run, *ticket);
    }
    let records = records(&run);
    let first = records.iter().find(|record| record.request == 0).unwrap();
    let deleted = first.deleted.as_ref().unwrap();
    assert!(
        deleted.contains(&"log/stray.seg.new".to_owned()),
        "{deleted:?}"
    );
    assert!(
        dirt(&run.telemetry()).is_empty(),
        "{:?}",
        dirt(&run.telemetry())
    );
}

/// The record of the job is written, then its change-over fails once, and a `.new` comes under
/// `log/` before the next turn. The last scan of step 6 finds it, and the job goes back to step
/// 5, which deletes it. The record is written again and names it. Break: the job keeps its
/// record of the run when it goes back to step 5.
#[test]
fn a_job_back_in_step_5_writes_its_record_again() {
    let run = with_rows();
    let ticket = ask(&run, "admin");
    step_until_job(&run, "the end of step 4", cleared);
    run.recorder.fail(Step::Unlink, JOB_PATH, Errno::IO);
    open_gate(&run);
    tick_until(&run, "the failed change-over", || {
        fired(&run, Step::Unlink, JOB_PATH)
    });
    assert_eq!(records(&run).len(), 1);
    plant(&run, "log/late.seg.new", b"late");
    assert_eq!(until_done(&run, ticket), Cleared { record_lost: false });
    let records = records(&run);
    assert_eq!(records.len(), 1);
    let deleted = records[0].deleted.as_ref().unwrap();
    assert!(
        deleted.contains(&"log/late.seg.new".to_owned()),
        "{deleted:?}"
    );
    assert!(
        dirt(&run.telemetry()).is_empty(),
        "{:?}",
        dirt(&run.telemetry())
    );
}

/// A record of steps 5 and 6 of a job.
struct EndCuts {
    /// The tickets of the job and of the next one.
    tickets: Vec<super::Ticket>,
    /// The time of the start of each image.
    wall: i64,
    /// The bytes of the part of before the record of the job, and of after it.
    pre: Vec<u8>,
    post: Vec<u8>,
    images: Vec<Image>,
}

/// C-56 with `next`: each crash image from step 5 to the publish, with the part of its commits:
/// the copy after the record where the image holds its commit, else the copy before it. The
/// start ends the job and the next job: one record of each request, with no loss, a clean raw
/// walk, and no name and no value of a client of [`with_client_rows`] in a decoded row or in the
/// raw bytes of a file outside the month files.
fn cuts_of_steps_5_and_6(next: bool) -> EndCuts {
    let (run, tickets, after) = started_from(with_client_rows(), next);
    step_until_job(&run, "the end of step 4", cleared);
    // A file that step 5 deletes, with each value of a client in its raw bytes, so that the raw
    // walk of each image has values to find.
    let late: Vec<u8> = raw_values(3)
        .into_iter()
        .flat_map(|(_, value)| value)
        .collect();
    plant(&run, "set-aside/late", &late);
    let found = uncleared(&run.telemetry());
    for (kind, _) in raw_values(3) {
        assert!(
            found.iter().any(|seen| seen.starts_with(kind)),
            "{kind}: {found:?}"
        );
    }
    let part = part_file(&run);
    let (pre, post) = (
        run.root.path().join("pre.sqlite"),
        run.root.path().join("post.sqlite"),
    );
    let commits = Arc::new(AtomicUsize::new(0));
    hooks::around_record(
        &part,
        {
            let (part, pre, commits) = (part.clone(), pre.clone(), Arc::clone(&commits));
            move || {
                if commits.load(Ordering::Acquire) == 0 {
                    copy_part(&part, &pre);
                }
            }
        },
        {
            let (part, post, commits) = (part.clone(), post.clone(), Arc::clone(&commits));
            let recorder = Arc::clone(&run.recorder);
            move || {
                if commits.fetch_add(1, Ordering::AcqRel) == 0 {
                    recorder.commit("record 7");
                    copy_part(&part, &post);
                }
            }
        },
    );
    let to = Arc::new(AtomicUsize::new(usize::MAX));
    run.flow().shared().redaction_hooks.before_publish.set({
        let (recorder, to) = (Arc::clone(&run.recorder), Arc::clone(&to));
        move || to.store(recorder.mark(), Ordering::Release)
    });
    let from = run.recorder.mark();
    let wall = run.flow().shared().clock.wall_ms();
    open_gate(&run);
    until_done(&run, tickets[0]);
    let to = to.load(Ordering::Acquire);
    assert_ne!(to, usize::MAX);
    let mut images = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    run.recorder.each_image_to(from, to, &mut |image| {
        let recorded = image.commits().iter().any(|label| label == "record 7");
        let key: Vec<_> = image
            .tree()
            .iter()
            .filter(|(path, _)| !path.ends_with("state.sqlite"))
            .map(|(path, entry)| (path.clone(), entry.clone()))
            .collect();
        if seen.insert((recorded, key)) {
            images.push(image.clone());
        }
    });
    assert!(images.len() > 3, "{} images", images.len());
    EndCuts {
        tickets: tickets.into_iter().chain(after).collect(),
        wall,
        pre: std::fs::read(&pre).unwrap(),
        post: std::fs::read(&post).unwrap(),
        images,
    }
}

/// The start on `image` of a record of [`cuts_of_steps_5_and_6`], to the end of each job.
fn ends_each_job(cuts: &EndCuts, image: &Image) {
    let recorded = image.commits().iter().any(|label| label == "record 7");
    let mut cut = Run::new();
    cut.clock = crate::flow::clock::Manual::at(cuts.wall);
    image.write_to(cut.root.path()).unwrap();
    let part = if recorded { &cuts.post } else { &cuts.pre };
    put_part(part, &cut.state_file());
    attach_again(&mut cut);
    cut.start(free());
    cut.until_started();
    open_gate(&cut);
    let said = image.describe().to_owned();
    for ticket in &cuts.tickets {
        assert_eq!(
            until_done(&cut, *ticket),
            Cleared { record_lost: false },
            "{said}: {ticket:?}"
        );
    }
    let mut expected: Vec<_> = cuts.tickets.iter().map(|t| (t.job, t.request)).collect();
    expected.sort_unstable();
    assert_eq!(keys(&records(&cut)), expected, "{said}");
    assert!(
        dirt(&cut.telemetry()).is_empty(),
        "{said}: {:?}",
        dirt(&cut.telemetry())
    );
    let left = uncleared(&cut.telemetry());
    assert!(left.is_empty(), "{said}: {left:?}");
    // The walk of every frame and every file. The one span that a cut can leave is a torn tail
    // at the end of the newest segment of the log, which the walk unpacks as far as it goes
    // and searches by its raw bytes too.
    let walked = super::walk_tests::walk(cut.root.path(), &c56_needles(), &c56_cleared());
    assert!(walked.found.is_empty(), "{said}: {:#?}", walked.found);
    walked.assert_torn_tail_at_most(&cut.telemetry(), &said);
}

/// The values of the rows of [`with_client_rows`], which a job of the names and the clients
/// clears.
fn c56_needles() -> super::walk_tests::Needles {
    let mut needles = super::walk_tests::Needles::default();
    for n in 0..10 {
        let (client, name, group, via) = client_of(n);
        needles.names.push(format!("host-{n}.example"));
        needles.addresses.extend([client, via]);
        needles.client_texts.extend([name, group]);
    }
    needles
}

/// A clear of the names and of the clients, with no purge, of every row of the log: the rows of
/// [`with_client_rows`] all come before the job.
fn c56_cleared() -> super::walk_tests::Cleared {
    super::walk_tests::Cleared {
        line: u64::MAX,
        rows: vec![Column::Name, Column::Client],
        lists: Vec::new(),
        through: Some(u64::MAX),
    }
}

/// What a walk of the files under `telemetry` past the month files finds of the names and the
/// clients of [`with_rows`] and [`with_client_rows`]: each decoded row of the log with a field of
/// the name or of the client, with its values, and each file whose raw bytes hold a name, the
/// name or the group of a client, or the octets of the address of a client or of its peer.
fn uncleared(telemetry: &Path) -> Vec<String> {
    let mut found = Vec::new();
    super::fault_tests::frames_under(&telemetry.join("log"), &mut |path, body| {
        if let crate::frame::Body::Rows(rows) = body {
            for row in rows.iter() {
                let client = row
                    .client
                    .as_ref()
                    .filter(|client| {
                        client.address.is_some() || client.name.is_some() || client.group.is_some()
                    })
                    .map(|client| (client.address, client.name, client.group));
                if row.name.is_some()
                    || client.is_some()
                    || row.via.is_some()
                    || row.block_group.is_some()
                    || row.transport.is_some()
                {
                    found.push(format!(
                        "row {} of {}: {:?} {client:?} {:?} {:?} {:?}",
                        row.id,
                        path.display(),
                        row.name,
                        row.via,
                        row.block_group,
                        row.transport
                    ));
                }
            }
        }
    });
    let values: Vec<_> = (0..10).flat_map(raw_values).collect();
    let mut walk = vec![telemetry.to_path_buf()];
    while let Some(folder) = walk.pop() {
        for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                if !path.starts_with(telemetry.join("rollups")) {
                    walk.push(path);
                }
            } else if let Ok(bytes) = std::fs::read(&path) {
                for (kind, value) in &values {
                    if bytes
                        .windows(value.len())
                        .any(|window| window == value.as_slice())
                    {
                        found.push(format!("{kind} in {}: {value:?}", path.display()));
                    }
                }
            }
        }
    }
    found
}

crate::shares::shares! {
    /// C-56 with a queued next job, which takes the place of the job file by form 1. Break: the
    /// change-over comes before the record.
    each_cut_of_steps_5_and_6_with_a_next_job_ends_both_jobs: EndCuts = cuts_of_steps_5_and_6(true), ends_each_job;
    share_1 share_2 share_3 share_4
}

crate::shares::shares! {
    /// C-56 with no next job, where form 5 deletes the job file. Break: the change-over comes before
    /// the record.
    each_cut_of_steps_5_and_6_with_no_next_job_ends_the_job: EndCuts = cuts_of_steps_5_and_6(false), ends_each_job;
    share_1 share_2
}

/// Three requests of the asker of the job: a new column, a retry of the same column, and the
/// same column with a stronger purge. Each gets a ticket of the next job of `run`, as the job is
/// past its step 2.
fn three_asks_go_to_the_next_job(run: &Run, job: u64) {
    let tickets: Vec<Ticket> = [
        (Column::Client, false),
        (Column::Name, false),
        (Column::Name, true),
    ]
    .into_iter()
    .map(|(column, purge)| {
        run.flow()
            .redact(column, purge, "admin", NOW, PATIENCE)
            .unwrap()
    })
    .collect();
    let file = job_file(run).unwrap();
    assert_eq!(file.id, job);
    let next = file.next.unwrap();
    for ticket in &tickets {
        assert_eq!(ticket.job, next.id, "{tickets:?}");
    }
}

/// 12c-28: a start from step 4, and a job stalled in step 5. After each, a new column, a
/// matching retry and a stronger purge each get a ticket of the next job. Break: the start of a
/// job past step 2 keeps "after step 2" clear.
#[test]
fn a_request_after_a_start_from_step_4_goes_to_the_next_job() {
    let mut run = with_rows();
    let first = ask(&run, "admin");
    step_until_job(&run, "the end of step 4", cleared);
    assert!(run.stop());
    run.start(free());
    run.until_started();
    assert!(after_step_2(&run));
    three_asks_go_to_the_next_job(&run, first.job);

    let run = with_rows();
    let first = ask(&run, "admin");
    stalled_in_step_5(&run, "stalled-asks");
    three_asks_go_to_the_next_job(&run, first.job);
}

/// The run of a job holds the gate shut: with no gate, the start of a run ends the job of an
/// earlier run in a test that waits only for its step 4.
#[test]
fn a_start_shuts_the_gate() {
    let mut run = with_rows();
    open_gate(&run);
    assert!(run.stop());
    run.start(free());
    run.until_started();
    let ticket = ask(&run, "admin");
    step_until_job(&run, "the end of step 4", cleared);
    run.step(Duration::from_secs(5));
    assert_eq!(board(&run, ticket), Some(Outcome::Pending));
}

/// The publish of the change-over gives the starts of the next job: a job that a start took up
/// for the fourth time shows its restarts in the health, and once its next job takes its place,
/// with no start of its own, the health shows none. Break: the publish keeps the starts of the
/// job.
#[test]
fn the_publish_gives_the_starts_of_the_next_job() {
    let mut run = with_rows();
    assert!(run.stop());
    let job = Job {
        id: 7,
        started_at: NOW,
        requests: vec![request(0, Column::Name, "admin")],
        deleted: Vec::new(),
        boundary: None,
        cursor: None,
        in_work: None,
        starts: 3,
        next: Some(crate::frame::Next {
            id: 9,
            requests: vec![request(0, Column::Name, "other")],
        }),
        room: None,
        split: Vec::new(),
        gone: Vec::new(),
    };
    std::fs::write(run.telemetry().join(JOB_FILE), job_bytes(&job).unwrap()).unwrap();
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    step_until_job(&run, "the end of step 4", cleared);
    assert_eq!(run.flow().health().redaction_restarts, Some(4));
    open_gate(&run);
    until_done(&run, Ticket { job: 7, request: 0 });
    assert_eq!(run.flow().health().redaction_restarts, None);
    assert_eq!(job_file(&run).unwrap().id, 9);
}

/// A job whose boundary seals its segment while the next segment finds no room for its head for
/// more than 60 turns of the job: the boundary waits with the head, lets go of its hold and spends
/// no try, so the job does not stall, and it ends once the room comes back. The test gives 400
/// refusals at once, and steps the clock for 90 seconds, past the 60 tries of a second each that
/// stall a job, before they are spent. Break: spend a try of the boundary on each wait for room,
/// and the job stalls after 60 of them.
#[test]
fn a_boundary_whose_next_head_waits_past_60_turns_ends_once_room_comes_back() {
    const REFUSALS: usize = 400;
    let run = with_rows();
    let next = "telemetry/log/2026/12/03/002.seg";
    for _ in 0..REFUSALS {
        run.recorder.fail(Step::Allocate, next, Errno::NOSPC);
    }
    open_gate(&run);
    let ticket = ask(&run, "admin");
    let began = Instant::now();
    for _ in 0..90 {
        run.step(Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(5));
        assert!(
            stalled(&run).is_none(),
            "the job stalled: {:?}",
            stalled(&run)
        );
        assert!(began.elapsed() < PATIENCE, "the test took too long");
    }
    let waited = failures(&run, Step::Allocate, next);
    assert!(waited > 2, "the head did not wait: {waited} refusals");
    assert_eq!(until_done(&run, ticket), Cleared { record_lost: false });
    assert!(stalled(&run).is_none());
    assert_eq!(failures(&run, Step::Allocate, next), REFUSALS);
}
