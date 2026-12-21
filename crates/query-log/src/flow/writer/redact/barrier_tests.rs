//! The barrier of the reads in the flow: a job waits for each lease that is out and the writer
//! goes on meanwhile, the reads and the stats refuse while the bit is set, the bit across a
//! request, a change-over, a stall and a start, and the reads right after a job.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod tree;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::io::Errno;

use crate::cursor::{Cursor, Direction, Order, Page, Sort};
use crate::durable::{Step, Tree};
use crate::flow::redact::{Cleared, Found, JOB_FILE, Outcome, Ticket, job_of};
use crate::flow::testing::{
    HOUR, NOW, PATIENCE, Run, STATS_DAYS, free, send, step_shown, switch, taken, until,
};
use crate::frame::{self, Before, Body, Job};
use crate::index::Catalog;
use crate::keep_out::KeepBackupsOut;
use crate::reads::{Published, ReadError, Reads, Slot, View};
use crate::rollup::hour_of;
use crate::stats::{Stats, StatsError};
use crate::{Column, Top};

/// The path of the job file below the base of the recorder, and of its file in work.
const JOB_PATH: &str = "telemetry/redaction.pending";
const JOB_NEW: &str = "telemetry/redaction.pending.new";

/// The tries of an operation at which the job stalls.
const TRIES: usize = 60;

/// The milliseconds of a UTC day, and the start of the UTC day of [`NOW`].
const DAY_MS: i64 = 24 * HOUR;
const DAY1: i64 = NOW - NOW.rem_euclid(DAY_MS);

const NEWEST: Order = Order {
    sort: Sort::Time,
    direction: Direction::Descending,
};

/// The tree of the store of `run`.
fn tree_of(run: &Run) -> Tree {
    Tree::make(run.root.path(), "telemetry", free()).unwrap()
}

/// The reads of the log of `run` behind the barrier of its flow, with `catalog` as their first
/// level.
fn reads_of(run: &Run, catalog: Catalog) -> Arc<Reads> {
    Arc::new(run.flow().reads(Arc::new(tree_of(run)), catalog))
}

/// The reads of `run` with the catalog of the segments that it sealed so far.
fn sealed_reads(run: &Run) -> Arc<Reads> {
    let catalog = crate::reads::testing::catalog_of(&tree_of(run));
    reads_of(run, catalog)
}

/// The stats of `run` behind the barrier of its flow.
fn stats_of(run: &Run) -> Arc<Stats> {
    Arc::new(run.flow().stats(tree_of(run), STATS_DAYS))
}

/// Whether a lease of the barrier of `run` is refused now. A lease that is granted drops at once.
fn refused(run: &Run) -> bool {
    run.flow().shared().barrier().lease().is_none()
}

/// Count each time a step of the job of `run` waits for a lease of the reads.
fn lease_waits(run: &Run) -> Arc<AtomicUsize> {
    let waits = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&waits);
    run.flow()
        .shared()
        .redaction_hooks
        .lease_waits
        .every(move || {
            counted.fetch_add(1, Ordering::AcqRel);
        });
    waits
}

/// Step the clock until the job of `run` waited twice for a lease, or `gone` holds. A job that
/// does not wait makes `gone` hold.
fn until_the_job_waits(run: &Run, waits: &AtomicUsize, gone: impl Fn() -> bool) {
    tick_until(run, "the job waits for a lease", || {
        waits.load(Ordering::Acquire) >= 2 || gone()
    });
}

/// The time of the clock of `run`.
fn wall(run: &Run) -> i64 {
    run.flow().shared().clock.wall_ms()
}

/// Let the job of `run` go past its step 4, until its next start.
fn open_gate(run: &Run) {
    run.flow()
        .shared()
        .redaction_hooks
        .let_finish
        .store(true, Ordering::Release);
}

/// Hold the job of `run` after its step 4 again.
fn shut_gate(shared: &crate::flow::shared::Shared) {
    shared
        .redaction_hooks
        .let_finish
        .store(false, Ordering::Release);
}

/// Ask the clear of the names for `who` at [`NOW`].
fn ask(run: &Run, who: &str) -> Ticket {
    run.flow()
        .redact(Column::Name, false, who, NOW, PATIENCE)
        .unwrap()
}

/// Why the job stalled or stopped, where it did.
fn stalled(run: &Run) -> Option<String> {
    run.flow().health().redaction_stopped
}

/// Step the clock by a tenth of a second until the wait of `ticket` gives `Done`.
fn until_done(run: &Run, ticket: Ticket) -> Cleared {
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

/// Step the clock by a tenth of a second until `holds`.
fn tick_until(run: &Run, what: &str, holds: impl Fn() -> bool) {
    let began = Instant::now();
    while !holds() {
        assert!(
            began.elapsed() < PATIENCE,
            "{what}: not within {PATIENCE:?}"
        );
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// The job that the job file of `run` holds, where it holds one that reads.
fn job_file(run: &Run) -> Option<Job> {
    let bytes = std::fs::read(run.telemetry().join(JOB_FILE)).ok()?;
    match job_of(&bytes) {
        Found::Job(job) => Some(*job),
        Found::None | Found::Unreadable => None,
    }
}

/// Whether a file is at the path of the job file of `run`, whether it reads or not.
fn job_there(run: &Run) -> bool {
    run.telemetry().join(JOB_FILE).exists()
}

/// Wait until the job file of `run` holds a job for which `holds`, stepping the clock by a tick
/// of the job each time.
fn step_until_job(run: &Run, what: &str, holds: impl Fn(&Job) -> bool) -> Job {
    let began = Instant::now();
    loop {
        if let Some(job) = job_file(run).filter(|job| holds(job)) {
            return job;
        }
        assert!(
            began.elapsed() < PATIENCE,
            "{what}: not within {PATIENCE:?}"
        );
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Whether the job of `job` ended its step 4 for the segments.
fn cleared(job: &Job) -> bool {
    job.in_work.is_none()
        && job
            .boundary
            .zip(job.cursor)
            .is_some_and(|(boundary, cursor)| {
                cursor.phase == crate::frame::Phase::Months || cursor.number == boundary.segment
            })
}

/// Whether the job of `run` is past its step 2.
fn after_step_2(run: &Run) -> bool {
    run.flow().shared().lock().redaction.after_step_2
}

/// Step the clock until every row that the intake took is synced.
fn synced(run: &Run) {
    run.step(crate::flow::FLUSH_EVERY);
    run.flush_until("every row synced", |flow| {
        let state = flow.shared().lock();
        state.chunks.is_empty()
            && state.in_flight.is_none()
            && state.fresh_rows == 0
            && state.unnumbered.is_empty()
    });
}

/// Attach a new recorder to `run`, so that it knows by its path each folder that the test made.
fn attach_again(run: &mut Run) {
    run.recorder = crate::durable::hooks::Recorder::attach(run.root.path());
}

/// The faults of `step` on `path` that fired in `run`.
fn failures(run: &Run, step: Step, path: &str) -> usize {
    let failed = format!("{step} {path} failed");
    run.recorder
        .lines(0)
        .iter()
        .filter(|line| **line == failed)
        .count()
}

/// Whether a fault of `step` on `path` fired in `run`.
fn fired(run: &Run, step: Step, path: &str) -> bool {
    failures(run, step, path) > 0
}

/// Write `bytes` as the file `file` of the store of `run` through the layer of files, so that the
/// recorder of `run` knows it.
fn plant(run: &Run, file: &str, bytes: &[u8]) {
    let tree = tree_of(run);
    if let Some((folder, _)) = file.rsplit_once('/') {
        tree.make_folders(folder).unwrap();
    }
    let out = tree.backups_out().unwrap().unwrap();
    tree.replace(&out, file, bytes).unwrap();
}

/// A run with ten rows of names at [`NOW`], each synced.
fn with_rows() -> Run {
    let run = Run::started();
    send(&run, 0, 10, NOW);
    taken(&run);
    synced(&run);
    run
}

/// Visit each frame of each file under `folder`, with its offset in its file.
fn frames_under(folder: &Path, visit: &mut dyn FnMut(&Path, usize, &Body<'_>)) {
    let mut walk = vec![folder.to_path_buf()];
    while let Some(folder) = walk.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk.push(path);
                continue;
            }
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let mut at = 0;
            let mut unpacked = Vec::new();
            while let Ok(frame::Read::Valid { header, body }) =
                frame::read(&bytes, at, Before::default(), &mut unpacked)
            {
                visit(&path, at, &body);
                at += header.frame_len();
            }
        }
    }
}

/// Whether a month file of `run` holds the daily lists of [`DAY1`].
fn daily_of_day1(run: &Run) -> bool {
    let mut found = false;
    frames_under(&run.telemetry().join("rollups"), &mut |_, _, body| {
        if let Body::DailyLists(daily) = body {
            found |= daily.day == DAY1;
        }
    });
    found
}

/// Whether a month file of `run` holds a seal of the hour `hour`.
fn seal_of(run: &Run, hour: i64) -> bool {
    let mut found = false;
    frames_under(&run.telemetry().join("rollups"), &mut |_, _, body| {
        if let Body::Seal(seal) = body
            && seal.hour <= hour
            && hour < seal.hour + i64::from(seal.hours) * HOUR
        {
            found = true;
        }
    });
    found
}

/// The file and the offset of the hourly lists frame of `hour` in the log of `run`.
fn lists_at(run: &Run, hour: i64) -> Option<(PathBuf, usize)> {
    let mut found = None;
    frames_under(&run.telemetry().join("log"), &mut |path, at, body| {
        if let Body::HourlyLists(lists) = body
            && lists.hour == hour
        {
            found = Some((path.to_path_buf(), at));
        }
    });
    found
}

/// A run with rows of names on the day of [`NOW`], the close of that day, which writes its daily
/// lists with the names into the month file, and rows on the next day.
fn with_daily() -> Run {
    let run = Run::started();
    send(&run, 0, 10, NOW);
    taken(&run);
    synced(&run);
    step_shown(&run, Duration::from_secs(15 * 3_600));
    run.step_until(
        "the daily lists of the day",
        Duration::from_secs(120),
        |_| daily_of_day1(&run),
    );
    send(&run, 10, 5, NOW + 15 * HOUR);
    taken(&run);
    synced(&run);
    run
}

/// A run with ten rows of names in the hour of [`NOW`], in two frames of five, that hour closed
/// with its hourly lists in the segment after the rows, and that segment sealed by the seal of a
/// job that clears the clients, which ended. The names stay. A job of the names writes each frame
/// shorter, so the second frame and the lists move.
fn with_sealed_hour() -> Run {
    let run = Run::started();
    for from in [0, 5] {
        send(&run, from, 5, NOW);
        taken(&run);
        run.flush_until("the frame of the rows", |_| {
            run.ids_on_disk().len() == usize::try_from(from + 5).unwrap()
        });
    }
    run.step(Duration::from_secs(3_600));
    run.step_until(
        "the seal of the hour of the rows",
        Duration::from_secs(600),
        |_| seal_of(&run, hour_of(NOW)),
    );
    let ticket = run
        .flow()
        .redact(Column::Client, false, "seal", NOW, PATIENCE)
        .unwrap();
    open_gate(&run);
    until_done(&run, ticket);
    let mut frames = Vec::new();
    frames_under(&run.telemetry().join("log"), &mut |path, _, body| {
        if let Body::Rows(rows) = body {
            frames.push((path.to_path_buf(), rows.len()));
        }
    });
    assert_eq!(frames.len(), 2, "two frames of rows: {frames:?}");
    assert_eq!(frames[0].0, frames[1].0, "in one segment");
    assert_eq!(
        lists_at(&run, hour_of(NOW)).unwrap().0,
        frames[0].0,
        "the lists in it"
    );
    run
}

/// What a read sees of the writer: no open segment and no row in memory, with each row on the
/// disk synced.
fn on_disk() -> Arc<Published<()>> {
    Arc::new(Published {
        open: None,
        frames: Vec::new(),
        names: None,
        synced: Some(1 << 62),
        chunks: Vec::new(),
        issued: 1 << 62,
    })
}

/// A page of every row of the sealed segments of `reads`, through `slot`.
fn page_with(reads: &Reads, slot: &Slot) -> Result<Page, ReadError> {
    let published = on_disk();
    let take = || Arc::clone(&published);
    let view: &View<'_, ()> = &|_: &()| Vec::new();
    let filter = crate::Filter::default();
    let ask = crate::reads::Ask {
        from: i64::MIN,
        to: i64::MAX,
        order: NEWEST,
        cursor: Cursor::Newest,
        limit: 1000,
        filter: &filter,
    };
    reads.page(slot, &take, view, &ask)
}

/// A page of every row of the sealed segments of `reads`, on a thread of them.
fn page(reads: &Arc<Reads>) -> Result<Page, ReadError> {
    let held = Arc::clone(reads);
    reads
        .run(move |slot| page_with(&held, slot))
        .unwrap()
        .recv()
        .unwrap()
}

/// The rows of `page` that hold a name.
fn named(page: &Page) -> usize {
    page.rows
        .iter()
        .filter(|row| row.row.name.is_some())
        .count()
}

/// A read on a thread of `reads` that took its lease, and then waits until the sender drops or
/// sends, and then reads a page. It took its lease once this returns. A test that fails drops
/// the sender, so the read ends.
fn held_read(reads: &Arc<Reads>) -> (Sender<()>, Receiver<Result<Page, ReadError>>) {
    let (go, gate) = channel::<()>();
    let (began, started) = channel::<()>();
    let held = Arc::clone(reads);
    let answer = reads
        .run(move |slot| {
            began.send(()).unwrap();
            let _ = gate.recv();
            page_with(&held, slot)
        })
        .unwrap();
    started.recv_timeout(PATIENCE).unwrap();
    (go, answer)
}

/// The keys and the counts of `top` of `which`, or of `top_blocked`, through a slot of `reads`.
fn top_on(
    reads: &Arc<Reads>,
    stats: &Arc<Stats>,
    blocked: bool,
    range: (i64, i64),
    now: i64,
) -> Result<Vec<(String, u64)>, StatsError> {
    let (held, stats) = (Arc::clone(reads), Arc::clone(stats));
    reads
        .run(move |slot| {
            let published = on_disk();
            let take = || Arc::clone(&published);
            match blocked {
                false => stats
                    .top(slot, &held, &take, Top::Domains, range, 20, now)
                    .map(|top| {
                        top.answer
                            .ranked
                            .into_iter()
                            .map(|ranked| (ranked.key, ranked.queries))
                            .collect()
                    }),
                true => stats
                    .top_blocked(slot, &held, &take, range, 20, now)
                    .map(|top| {
                        top.answer
                            .names
                            .into_iter()
                            .map(|ranked| (ranked.key, ranked.blocked))
                            .collect()
                    }),
            }
        })
        .unwrap()
        .recv()
        .unwrap()
}

/// A read holds its lease on a thread of the reads, a file waits in `set-aside/`, and a request
/// makes a job. For 30 seconds of the clock the job does not start: the file stays and "after step
/// 2" stays false. Rows sent meanwhile reach the disk by the flushes. Once the read ends, the job
/// ends with `Done`. Breaks: `job_step` does not look at `quiet()`; the job waits for the leases in
/// a loop of the writer, so no flush runs.
#[test]
fn a_job_waits_for_a_read_and_the_writer_goes_on() {
    let run = Run::started();
    plant(&run, "set-aside/old-0001.seg", b"raw rows");
    let aside = run.telemetry().join("set-aside/old-0001.seg");
    let reads = reads_of(&run, Catalog::default());
    let (go, answer) = held_read(&reads);
    let waits = lease_waits(&run);
    let ticket = ask(&run, "admin");
    assert!(refused(&run), "a lease after the request");
    until_the_job_waits(&run, &waits, || !aside.exists());
    for _ in 0..30 {
        run.step(Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(5));
        assert!(
            aside.exists(),
            "a step of the job while a read holds a lease"
        );
        assert!(!after_step_2(&run));
    }
    send(&run, 0, 10, NOW);
    taken(&run);
    run.flush_until("the flushes of the writer", |_| {
        run.ids_on_disk().len() == 10
    });
    assert!(aside.exists());
    go.send(()).unwrap();
    assert!(
        answer.recv_timeout(PATIENCE).unwrap().is_ok(),
        "the read took its lease first"
    );
    open_gate(&run);
    assert_eq!(until_done(&run, ticket), Cleared { record_lost: false });
    assert!(!aside.exists());
    assert!(!refused(&run));
}

/// A place of the stats of the flow, held, holds its lease: the job of a request does not start
/// until the place drops. Break: `place()` drops its lease at its return.
#[test]
fn a_job_waits_for_a_place_of_the_stats() {
    let run = Run::started();
    plant(&run, "set-aside/old-0001.seg", b"raw rows");
    let aside = run.telemetry().join("set-aside/old-0001.seg");
    let stats = stats_of(&run);
    let place = stats.place().unwrap();
    assert_eq!(
        run.flow().shared().barrier().leases(),
        1,
        "the lease of the place"
    );
    let waits = lease_waits(&run);
    let ticket = ask(&run, "admin");
    until_the_job_waits(&run, &waits, || !aside.exists());
    for _ in 0..10 {
        run.step(Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(5));
        assert!(
            aside.exists(),
            "a step of the job while a place holds a lease"
        );
    }
    assert!(refused(&run));
    drop(place);
    open_gate(&run);
    assert_eq!(until_done(&run, ticket), Cleared { record_lost: false });
    assert!(!aside.exists());
    assert!(stats.place().is_ok());
}

/// A job held after its step 4: a page, `hourly` and `latency` each give `Clearing`. After `Done`,
/// each answers. Break: `place()` takes no lease.
#[test]
fn the_reads_of_the_flow_refuse_while_a_job_holds() {
    let run = with_rows();
    let reads = reads_of(&run, Catalog::default());
    let stats = stats_of(&run);
    let hour = hour_of(NOW);
    let ticket = ask(&run, "admin");
    step_until_job(&run, "the end of step 4", cleared);
    let now = wall(&run);
    assert!(matches!(page(&reads), Err(ReadError::Clearing)), "a page");
    assert!(
        matches!(
            stats.hourly(hour, hour + HOUR, now),
            Err(StatsError::Clearing)
        ),
        "hourly"
    );
    assert!(
        matches!(
            stats.latency(hour, hour + HOUR, now),
            Err(StatsError::Clearing)
        ),
        "latency"
    );
    open_gate(&run);
    assert_eq!(until_done(&run, ticket), Cleared { record_lost: false });
    let now = wall(&run);
    page(&reads).unwrap();
    stats.hourly(hour, hour + HOUR, now).unwrap();
    stats.latency(hour, hour + HOUR, now).unwrap();
}

/// A whole day with its daily lists in its month file, and a job held after its step 4. The reads
/// have no catalog, so the day reads from the month file. Through a slot of the reads of the flow,
/// the top read gives `Clearing`, and through a slot of reads behind another barrier, `Refused`, so
/// a top read that does not look at its slot answers. After `Done`, the top through the reads of
/// the flow answers as before the job.
fn a_top_of_a_day_refuses_while_a_job_holds(blocked: bool) {
    let run = with_daily();
    let stats = stats_of(&run);
    let reads = reads_of(&run, Catalog::default());
    let other = Arc::new(Reads::new(Arc::new(tree_of(&run)), Catalog::default()));
    let day = (DAY1, DAY1 + DAY_MS - 1);
    let before = top_on(&reads, &stats, blocked, day, wall(&run)).unwrap();
    assert!(
        blocked || !before.is_empty(),
        "the names of the daily lists"
    );
    let ticket = ask(&run, "admin");
    step_until_job(&run, "the end of step 4", cleared);
    let now = wall(&run);
    let flow = top_on(&reads, &stats, blocked, day, now);
    assert!(matches!(flow, Err(StatsError::Clearing)), "{flow:?}");
    let unbound = top_on(&other, &stats, blocked, day, now);
    assert!(
        matches!(unbound, Err(StatsError::Refused(_))),
        "{unbound:?}"
    );
    open_gate(&run);
    assert_eq!(until_done(&run, ticket), Cleared { record_lost: false });
    let now = wall(&run);
    assert_eq!(top_on(&reads, &stats, blocked, day, now).unwrap(), before);
    let unbound = top_on(&other, &stats, blocked, day, now);
    assert!(
        matches!(unbound, Err(StatsError::Refused(_))),
        "{unbound:?}"
    );
}

/// The case of `top`. Break: `top` does not look at its slot.
#[test]
fn a_top_of_a_day_refuses_while_a_job_holds_for_the_names() {
    a_top_of_a_day_refuses_while_a_job_holds(false);
}

/// The case of `top_blocked`. Break: `top_blocked` does not look at its slot.
#[test]
fn a_top_of_a_day_refuses_while_a_job_holds_for_the_blocked() {
    a_top_of_a_day_refuses_while_a_job_holds(true);
}

/// Stats behind the barrier that no flow holds, with a slot of the reads of a flow: `top` and
/// `top_blocked` refuse. Break: `top` does not look at the barrier of the lease of its slot.
#[test]
fn stats_of_no_flow_refuse_a_slot_of_the_flow() {
    let run = with_rows();
    let reads = reads_of(&run, Catalog::default());
    let stats = Arc::new(Stats::new(tree_of(&run), STATS_DAYS));
    let range = (hour_of(NOW), hour_of(NOW) + HOUR - 1);
    for blocked in [false, true] {
        let top = top_on(&reads, &stats, blocked, range, wall(&run));
        assert!(
            matches!(top, Err(StatsError::Refused(_))),
            "{blocked}: {top:?}"
        );
    }
    assert!(top_on(&reads, &stats_of(&run), false, range, wall(&run)).is_ok());
}

/// At the hook just before the replace of the job file of a request that makes a new job, a lease
/// refuses. Break: the bit is set after the replace.
#[test]
fn a_new_job_sets_the_bit_before_its_file() {
    let run = Run::started();
    assert!(!refused(&run));
    let seen = Arc::new(Mutex::new(None));
    run.flow().shared().redaction_hooks.before_replace.set({
        let (seen, shared) = (Arc::clone(&seen), Arc::clone(run.flow().shared()));
        move || {
            *seen.lock().unwrap() = Some(shared.barrier().lease().is_none());
        }
    });
    let ticket = ask(&run, "admin");
    assert_eq!(
        *seen.lock().unwrap(),
        Some(true),
        "a lease before the replace"
    );
    assert!(refused(&run));
    open_gate(&run);
    until_done(&run, ticket);
    assert!(!refused(&run));
}

/// The write of the job file of a new job fails before its rename: the request is refused, no file
/// is there, and a lease is granted after. Break: the bit never opens after a failed replace.
#[test]
fn a_failed_write_of_a_new_job_opens_the_bit() {
    let run = Run::started();
    run.recorder.fail(Step::Write, JOB_NEW, Errno::NOSPC);
    let asked = run
        .flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE);
    assert!(asked.is_err(), "{asked:?}");
    assert!(fired(&run, Step::Write, JOB_NEW));
    assert!(!job_there(&run));
    assert!(!refused(&run), "a failed write before the rename");
}

/// The replace of the job file of a new job fails after its rename, at the sync of the folder: the
/// request is refused, the file is there, and leases refuse. A stop and a start take the job of the
/// file up, and after its end leases are granted. Break: the bit opens at each failed replace.
#[test]
fn a_replace_that_fails_after_its_rename_keeps_the_bit() {
    let mut run = Run::started();
    run.recorder.fail(Step::Sync, "telemetry", Errno::IO);
    let asked = run
        .flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE);
    assert!(asked.is_err(), "{asked:?}");
    assert!(fired(&run, Step::Sync, "telemetry"));
    let job = job_file(&run).expect("the rename put the job file in place");
    assert!(refused(&run), "a failed replace that left the file");
    run.step(Duration::from_secs(5));
    assert!(refused(&run));
    assert!(run.stop());
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    assert!(refused(&run));
    open_gate(&run);
    let ticket = Ticket {
        job: job.id,
        request: 0,
    };
    assert_eq!(until_done(&run, ticket), Cleared { record_lost: false });
    assert!(!job_there(&run));
    assert!(!refused(&run));
}

/// A second request after step 2 makes a next job. At the hook before the publish of the first job
/// and after its `Done`, leases refuse, until the `Done` of the next job. The hook holds the next
/// job after its step 4. Break: `job_ended` opens the bit at each change-over.
#[test]
fn a_next_job_keeps_the_bit_set() {
    let run = with_rows();
    let first = ask(&run, "admin");
    tick_until(&run, "step 2", || after_step_2(&run));
    let second = ask(&run, "other");
    assert_ne!(second.job(), first.job());
    let seen = Arc::new(Mutex::new(None));
    run.flow().shared().redaction_hooks.before_publish.set({
        let (seen, shared) = (Arc::clone(&seen), Arc::clone(run.flow().shared()));
        move || {
            shut_gate(&shared);
            *seen.lock().unwrap() = Some(shared.barrier().lease().is_none());
        }
    });
    open_gate(&run);
    assert_eq!(until_done(&run, first), Cleared { record_lost: false });
    assert_eq!(
        *seen.lock().unwrap(),
        Some(true),
        "a lease at the change-over"
    );
    assert!(
        refused(&run),
        "a lease after the first job, with the next one"
    );
    step_until_job(&run, "the end of step 4 of the next job", |job| {
        job.id == second.job() && cleared(job)
    });
    run.step(Duration::from_secs(5));
    assert!(refused(&run));
    open_gate(&run);
    assert_eq!(until_done(&run, second), Cleared { record_lost: false });
    assert!(!refused(&run));
}

/// The remove of the job file at the change-over fails once: leases refuse, the next try works, and
/// then leases are granted. Break: the bit opens before the change-over.
#[test]
fn a_failed_change_over_keeps_the_bit_set() {
    let run = with_rows();
    let ticket = ask(&run, "admin");
    step_until_job(&run, "the end of step 4", cleared);
    run.recorder.fail(Step::Unlink, JOB_PATH, Errno::IO);
    open_gate(&run);
    tick_until(&run, "the failed change-over", || {
        fired(&run, Step::Unlink, JOB_PATH)
    });
    assert!(job_there(&run));
    assert!(refused(&run), "a lease after a failed change-over");
    assert_eq!(until_done(&run, ticket), Cleared { record_lost: false });
    assert!(!job_there(&run));
    assert!(!refused(&run));
}

/// A start that a backup holds, with the job file of `run` in place. A lease refuses while the
/// start waits, and after the job is taken up, until its end; then leases are granted. `up` waits
/// until the job is taken up.
fn a_held_start_keeps_the_bit(run: &mut Run, up: impl Fn(&Run)) {
    let held = Arc::new(AtomicBool::new(true));
    attach_again(run);
    run.start(switch(Arc::clone(&held)));
    for _ in 0..5 {
        run.step(Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(10));
        assert!(run.flow().health().starting, "a start that a backup holds");
        assert!(refused(run), "a lease while the start waits");
    }
    held.store(false, Ordering::Release);
    run.step(Duration::from_secs(5));
    run.until_started();
    up(run);
    assert!(refused(run), "a lease after the job is taken up");
    open_gate(run);
    tick_until(run, "the end of the job", || !job_there(run));
    until("the open after the change-over", || !refused(run));
}

/// A cut after step 4, and then a start that a backup holds: leases refuse while the start waits,
/// and after it, until `Done`. Then a start with a job file that does not read: leases refuse while
/// the start waits and after `resume`, until the job ends. Breaks: only `resume` sets the bit;
/// `resume` opens the bit for `Found::Unreadable`.
#[test]
fn a_start_with_a_job_file_keeps_the_bit() {
    let mut run = with_rows();
    let ticket = ask(&run, "admin");
    step_until_job(&run, "the end of step 4", cleared);
    assert!(run.stop());
    a_held_start_keeps_the_bit(&mut run, |run| {
        step_until_job(run, "the job of the file", cleared);
    });
    assert_eq!(
        run.flow().wait_redaction(ticket, Duration::ZERO),
        Outcome::Done(Cleared { record_lost: false })
    );
    assert!(run.stop());
    std::fs::write(run.telemetry().join(JOB_FILE), b"no frame of a job").unwrap();
    a_held_start_keeps_the_bit(&mut run, |run| {
        step_until_job(run, "the job of the start", cleared);
    });
}

/// A job stalls at its boundary, whose write fails 60 times: leases refuse in the run. A stop and a
/// start: the job goes on from step 1 and stops there, at a delete that fails, so "after step 2" is
/// false, and leases still refuse. A third start ends the job, and then leases are granted. Break:
/// the bit follows "after step 2".
#[test]
fn a_stalled_job_keeps_the_bit_across_a_start() {
    let mut run = with_rows();
    let shared = Arc::clone(run.flow().shared());
    let epoch = shared.enter_epoch();
    let ticket = ask(&run, "admin");
    until("step 2", || after_step_2(&run));
    for _ in 0..TRIES {
        run.recorder.fail(Step::Write, JOB_NEW, Errno::NOSPC);
    }
    shared.leave_epoch(epoch);
    let began = Instant::now();
    while stalled(&run).is_none() {
        assert!(began.elapsed() < PATIENCE, "the stall of the boundary");
        run.step(Duration::from_millis(900));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(job_file(&run).unwrap().boundary.is_none());
    assert!(refused(&run), "a lease while the job stalls");
    run.step(Duration::from_secs(5));
    assert!(refused(&run));
    plant(&run, "set-aside/hold", b"aside");
    assert!(run.stop());
    attach_again(&mut run);
    for _ in 0..3 {
        run.recorder
            .fail(Step::Unlink, "telemetry/set-aside/hold", Errno::IO);
    }
    run.start(free());
    run.until_started();
    run.step_until("the stop of the job", Duration::from_secs(10), |flow| {
        flow.health().redaction_stopped.is_some()
    });
    assert!(!after_step_2(&run));
    assert!(refused(&run), "a lease while the job is in its step 1");
    assert!(run.stop());
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    assert!(refused(&run));
    open_gate(&run);
    assert_eq!(until_done(&run, ticket), Cleared { record_lost: false });
    assert!(!refused(&run));
}

/// A plain start with no job file: leases are granted once it is done. Break: the start sets the
/// bit and nothing opens it.
#[test]
fn a_start_with_no_job_file_opens_the_bit() {
    let run = Run::started();
    assert!(!refused(&run));
    assert!(!job_there(&run));
}

/// A start with no job file whose writes stop in the start of the log, after the look at the job
/// file: leases are granted. Break: the look at the job file does not open the bit.
#[test]
fn a_start_whose_writes_stop_opens_the_bit_with_no_job_file() {
    let keep_out: Arc<dyn KeepBackupsOut> = Arc::new(|| {
        Err(crate::StoreError::Unopenable {
            path: PathBuf::from("prune.lock"),
            problem: String::from("the hold of the test fails"),
        })
    });
    let mut run = Run::new();
    run.start(keep_out);
    run.until("the stop", |flow| flow.health().writes_stopped.is_some());
    let why = run.flow().health().writes_stopped.unwrap();
    assert!(why.contains("the hold of the backups"), "{why}");
    assert!(!refused(&run));
}

/// The look of the start finds a job file, which then goes before the read of the job file, while a
/// backup holds the start: that read finds no file, and leases are granted after `resume`. Break:
/// `resume` does not open the bit for `Found::None`.
#[test]
fn a_start_whose_job_file_goes_opens_the_bit_at_resume() {
    let mut run = Run::started();
    assert!(run.stop());
    std::fs::write(run.telemetry().join(JOB_FILE), b"a job file").unwrap();
    let (held, tried) = (
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicUsize::new(0)),
    );
    let keep_out: Arc<dyn KeepBackupsOut> = {
        let (held, tried) = (Arc::clone(&held), Arc::clone(&tried));
        Arc::new(move || {
            tried.fetch_add(1, Ordering::AcqRel);
            Ok((!held.load(Ordering::Acquire)).then(|| Box::new(()) as crate::keep_out::Hold))
        })
    };
    run.start(keep_out);
    tick_until(&run, "two tries of the start", || {
        tried.load(Ordering::Acquire) >= 2
    });
    assert!(refused(&run), "a lease with the job file there");
    std::fs::remove_file(run.telemetry().join(JOB_FILE)).unwrap();
    held.store(false, Ordering::Release);
    run.step(Duration::from_secs(5));
    run.until_started();
    until("the open at resume", || !refused(&run));
    assert!(!job_there(&run));
}

/// Rows with names in a sealed segment, and a read that takes its lease before the request. The
/// request sets the bit, and that read then runs a page that loads the index of the segment. Its
/// lease drops, and the job of the names runs to `Done`. A waiter that pages the moment its wait
/// gives `Done`, and a page at once with no step of the clock, each give every row, none with a
/// name. Breaks: the generation moves at the set of the bit, not at the open; the bit opens after
/// the publish of the results, with a wait between.
#[test]
fn a_page_right_after_a_job_reads_the_new_files() {
    let run = with_sealed_hour();
    let reads = sealed_reads(&run);
    assert_eq!(page(&reads).unwrap().rows.len(), 10);
    let (go, answer) = held_read(&reads);
    let ticket = ask(&run, "admin");
    assert!(refused(&run));
    go.send(()).unwrap();
    let early = answer.recv_timeout(PATIENCE).unwrap().unwrap();
    assert_eq!(
        (early.rows.len(), named(&early)),
        (10, 10),
        "a read of before the job"
    );
    assert_eq!(reads.cache().len(), 1, "the index of the sealed segment");
    // The writer waits after the publish until the waiter tried its page, so an open of the bit
    // after the publish comes after that page.
    let paged = Arc::new(AtomicBool::new(false));
    run.flow().shared().redaction_hooks.after_publish.set({
        let paged = Arc::clone(&paged);
        move || {
            let began = Instant::now();
            while !paged.load(Ordering::Acquire) && began.elapsed() < PATIENCE {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    });
    open_gate(&run);
    let waiter = {
        let (shared, reads) = (Arc::clone(run.flow().shared()), Arc::clone(&reads));
        let paged = Arc::clone(&paged);
        std::thread::spawn(move || {
            let page = match crate::flow::redact::wait(&shared, ticket, PATIENCE) {
                Outcome::Done(_) => page(&reads),
                other => panic!("the wait gave {other:?}"),
            };
            paged.store(true, Ordering::Release);
            page
        })
    };
    until_done(&run, ticket);
    let waited = waiter.join().unwrap().unwrap();
    assert_eq!((waited.rows.len(), named(&waited)), (10, 0), "the waiter");
    let at_once = page(&reads).unwrap();
    assert_eq!((at_once.rows.len(), named(&at_once)), (10, 0));
}

/// As the page right after a job, with a top read of the hour of the rows as the first read after
/// `Done`. Its hourly lists frame comes after the rows in the sealed segment, so its offset moves
/// when the job writes the rows again with no name. The day has no daily lists and the stats no
/// view, so the read takes the frame. It answers the counts of the names of before the job, and the
/// offset of the frame moved. Break: `frame_within` does not look at the generation.
#[test]
fn a_top_right_after_a_job_reads_the_new_files() {
    let run = with_sealed_hour();
    let hour = hour_of(NOW);
    let (path, before) = lists_at(&run, hour).unwrap();
    let reads = sealed_reads(&run);
    let stats = stats_of(&run);
    let range = (hour, hour + HOUR - 1);
    let mut names: Vec<(String, u64)> =
        (0..10).map(|n| (format!("host-{n}.example."), 1)).collect();
    names.sort();
    let mut top = top_on(&reads, &stats, false, range, wall(&run)).unwrap();
    top.sort();
    assert_eq!(top, names, "the hourly lists of the hour");
    let (go, answer) = held_read(&reads);
    let ticket = ask(&run, "admin");
    go.send(()).unwrap();
    assert_eq!(named(&answer.recv_timeout(PATIENCE).unwrap().unwrap()), 10);
    assert_eq!(reads.cache().len(), 1, "the index of the sealed segment");
    open_gate(&run);
    assert_eq!(until_done(&run, ticket), Cleared { record_lost: false });
    let (moved, after) = lists_at(&run, hour).unwrap();
    assert_eq!(moved, path, "the frame stays in its segment");
    assert_ne!(
        after, before,
        "the job wrote the rows before the frame again"
    );
    let mut top = top_on(&reads, &stats, false, range, wall(&run)).unwrap();
    top.sort();
    assert_eq!(top, names, "the first read after the job");
}

/// The writes stop in the read of the month files at the start, before the start of the log, with
/// no job file: the look at the job file came first, so leases are granted. Break: the look runs
/// in the start of the log.
#[test]
fn a_start_whose_writes_stop_before_the_log_opens_the_bit() {
    let mut run = Run::started();
    assert!(run.stop());
    let telemetry = run.telemetry();
    std::fs::remove_dir_all(telemetry.join("rollups")).unwrap();
    std::fs::create_dir_all(telemetry.join("elsewhere")).unwrap();
    std::os::unix::fs::symlink(telemetry.join("elsewhere"), telemetry.join("rollups")).unwrap();
    attach_again(&mut run);
    run.start(free());
    run.until("the stop", |flow| flow.health().writes_stopped.is_some());
    let why = run.flow().health().writes_stopped.unwrap();
    assert!(why.contains("the month files of the rollups"), "{why}");
    assert!(!refused(&run));
}

/// A replace of the job file of a new job that fails keeps the step on the disk of the turn: the
/// look at the job file after it runs in that step, so a stop past its limit still finds a step
/// that runs. Break: the look after a failed replace is a step of its own.
#[test]
fn a_failed_replace_keeps_the_turn_in_its_step() {
    let run = Run::started();
    let seen = Arc::new(Mutex::new(None));
    run.flow()
        .shared()
        .redaction_hooks
        .after_failed_replace
        .set({
            let (seen, shared) = (Arc::clone(&seen), Arc::clone(run.flow().shared()));
            move || {
                *seen.lock().unwrap() = Some(shared.in_step.load(Ordering::Acquire));
            }
        });
    run.recorder.fail(Step::Write, JOB_NEW, Errno::NOSPC);
    let asked = run
        .flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE);
    assert!(asked.is_err(), "{asked:?}");
    assert_eq!(*seen.lock().unwrap(), Some(true), "the step of the turn");
    assert!(!refused(&run));
}

/// The reads of a flow that stopped refuse: a later flow on the same tree runs a job, and a read
/// of the first flow takes no lease. Break: neither the stop nor the end of the writer sets the
/// bit.
#[test]
fn the_reads_of_a_stopped_flow_refuse() {
    let mut run = with_rows();
    let reads = reads_of(&run, Catalog::default());
    let barrier = Arc::clone(run.flow().shared().barrier());
    assert!(page(&reads).is_ok());
    assert!(run.stop());
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    let ticket = ask(&run, "admin");
    step_until_job(&run, "the end of step 4", cleared);
    assert!(barrier.lease().is_none(), "a lease of the stopped flow");
    assert!(matches!(page(&reads), Err(ReadError::Clearing)));
    open_gate(&run);
    until_done(&run, ticket);
    assert!(
        barrier.lease().is_none(),
        "a lease of the stopped flow after the job"
    );
}

/// Run the redaction of a flow started again on the tree of `run` to the end of its step 4, and
/// hold that `reads` and `barrier`, of a flow that stopped, refuse there and after the job.
fn a_later_job_refuses(run: &mut Run, reads: &Arc<Reads>, barrier: &Arc<crate::reads::Barrier>) {
    attach_again(run);
    run.start(free());
    run.until_started();
    send(run, 100, 10, NOW);
    taken(run);
    synced(run);
    let ticket = ask(run, "admin");
    step_until_job(run, "the end of step 4", cleared);
    assert!(barrier.lease().is_none(), "a lease of the stopped flow");
    assert!(matches!(page(reads), Err(ReadError::Clearing)));
    open_gate(run);
    until_done(run, ticket);
    assert!(
        barrier.lease().is_none(),
        "a lease of the stopped flow after the job"
    );
    assert!(matches!(page(reads), Err(ReadError::Clearing)));
}

/// A flow whose writes stop at the read of the month files, so that its writer ends with the bit
/// open, and which then stops: its reads refuse while a later flow on the tree runs a job. Break:
/// the stop does not set the bit.
#[test]
fn a_stop_after_the_writer_ended_on_the_month_files_sets_the_bit() {
    let mut run = with_rows();
    assert!(run.stop());
    let telemetry = run.telemetry();
    std::fs::rename(telemetry.join("rollups"), telemetry.join("kept")).unwrap();
    std::fs::create_dir_all(telemetry.join("elsewhere")).unwrap();
    std::os::unix::fs::symlink(telemetry.join("elsewhere"), telemetry.join("rollups")).unwrap();
    attach_again(&mut run);
    run.start(free());
    run.until("the end of the writer", |flow| {
        flow.shared().writer_ended.load(Ordering::Acquire)
    });
    let why = run.flow().health().writes_stopped.unwrap();
    assert!(why.contains("the month files of the rollups"), "{why}");
    let reads = reads_of(&run, Catalog::default());
    let barrier = Arc::clone(run.flow().shared().barrier());
    assert!(page(&reads).is_ok());
    assert!(run.stop());
    assert!(barrier.lease().is_none(), "a lease right after the stop");
    std::fs::remove_file(telemetry.join("rollups")).unwrap();
    std::fs::rename(telemetry.join("kept"), telemetry.join("rollups")).unwrap();
    a_later_job_refuses(&mut run, &reads, &barrier);
}

/// A flow whose writes stop at the hold of the backups of its start, so that its writer ends with
/// the bit open, and which then stops: its reads refuse while a later flow on the tree runs a job.
/// Break: the stop does not set the bit.
#[test]
fn a_stop_after_the_writer_ended_on_the_hold_of_the_backups_sets_the_bit() {
    let keep_out: Arc<dyn KeepBackupsOut> = Arc::new(|| {
        Err(crate::StoreError::Unopenable {
            path: PathBuf::from("prune.lock"),
            problem: String::from("the hold of the test fails"),
        })
    });
    let mut run = Run::new();
    run.start(keep_out);
    run.until("the end of the writer", |flow| {
        flow.shared().writer_ended.load(Ordering::Acquire)
    });
    let why = run.flow().health().writes_stopped.unwrap();
    assert!(why.contains("the hold of the backups"), "{why}");
    let reads = reads_of(&run, Catalog::default());
    let barrier = Arc::clone(run.flow().shared().barrier());
    assert!(page(&reads).is_ok());
    assert!(run.stop());
    assert!(barrier.lease().is_none(), "a lease right after the stop");
    a_later_job_refuses(&mut run, &reads, &barrier);
}

/// A writer that opens the bit after the stop set it, at the end of a job that the stop finds in
/// its change-over: the writer sets the bit again as it ends, so the reads of the stopped flow
/// refuse. Break: nothing sets the bit at the end of the writer.
#[test]
fn a_writer_that_opens_after_the_stop_sets_the_bit_as_it_ends() {
    let mut run = with_rows();
    let reads = reads_of(&run, Catalog::default());
    let shared = Arc::clone(run.flow().shared());
    let barrier = Arc::clone(shared.barrier());
    let reached = Arc::new(AtomicBool::new(false));
    let (go, gone) = channel::<()>();
    shared.redaction_hooks.before_publish.set({
        let reached = Arc::clone(&reached);
        move || {
            reached.store(true, Ordering::Release);
            gone.recv_timeout(PATIENCE).unwrap();
        }
    });
    let _ticket = ask(&run, "admin");
    open_gate(&run);
    tick_until(&run, "the hook before the publish", || {
        reached.load(Ordering::Acquire)
    });
    assert!(barrier.lease().is_none(), "a lease before the publish");
    let flow = run.flow.take().unwrap();
    let stopping = std::thread::spawn(move || flow.stop(PATIENCE));
    until("the shut of the stop", || shared.is_stopping());
    assert!(
        barrier.lease().is_none(),
        "a lease after the shut of the stop"
    );
    go.send(()).unwrap();
    assert!(stopping.join().unwrap());
    assert!(shared.writer_ended.load(Ordering::Acquire));
    assert!(
        barrier.lease().is_none(),
        "a lease after the end of the writer"
    );
    assert!(matches!(page(&reads), Err(ReadError::Clearing)));
}

/// Count each drain of the barrier of `run` that finds a lease out, on `drains`.
fn on_drain(run: &Run) -> Receiver<()> {
    let (drains, drained) = channel::<()>();
    let drains = Mutex::new(drains);
    run.flow().shared().barrier().set_hook(move |point| {
        if point == crate::reads::BarrierPoint::Drains {
            let _ = drains.lock().unwrap().send(());
        }
    });
    drained
}

/// A read of the flow holds its lease as the flow stops: the stop waits, after the end of the
/// writer, until the read ends, and the end of the read wakes it. Breaks: the stop does not drain;
/// the take back of the last lease wakes no drain.
#[test]
fn a_read_that_holds_its_lease_holds_the_stop_back() {
    let mut run = with_rows();
    let reads = reads_of(&run, Catalog::default());
    let shared = Arc::clone(run.flow().shared());
    let drained = on_drain(&run);
    let (go, answer) = held_read(&reads);
    let flow = run.flow.take().unwrap();
    let stopping = std::thread::spawn(move || flow.stop(PATIENCE));
    drained.recv_timeout(PATIENCE).unwrap();
    assert!(
        shared.writer_ended.load(Ordering::Acquire),
        "the drain runs after the end of the writer"
    );
    assert!(
        !stopping.is_finished(),
        "a stop that did not wait for the read"
    );
    assert_eq!(shared.barrier().leases(), 1);
    let dropped = Instant::now();
    go.send(()).unwrap();
    assert!(stopping.join().unwrap());
    assert!(
        dropped.elapsed() < crate::reads::READ_TIME / 2,
        "the end of the read woke the drain"
    );
    assert!(shared.barrier().quiet());
    assert!(answer.recv_timeout(PATIENCE).unwrap().is_ok());
    shared.barrier().clear_hook();
}

/// A writer of the log of one test, for the warnings of a stop.
#[derive(Clone)]
struct Kept(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Kept {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A read of the flow holds its lease past the bound of the drain: the stop logs a warning and
/// returns, and the read still holds its lease. Break: no warning past the bound.
#[test]
fn a_stop_past_the_bound_of_the_drain_warns_and_returns() {
    let mut run = with_rows();
    let reads = reads_of(&run, Catalog::default());
    let shared = Arc::clone(run.flow().shared());
    *shared.drain_limit.lock().unwrap() = Duration::from_millis(50);
    let drained = on_drain(&run);
    let (go, answer) = held_read(&reads);
    let kept = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_writer({
            let kept = Arc::clone(&kept);
            move || Kept(Arc::clone(&kept))
        })
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    let flow = run.flow.take().unwrap();
    let ended = tracing::subscriber::with_default(subscriber, || flow.stop(PATIENCE));
    assert!(ended);
    drained.recv_timeout(PATIENCE).unwrap();
    assert_eq!(
        shared.barrier().leases(),
        1,
        "the read still holds its lease"
    );
    let log = String::from_utf8(kept.lock().unwrap().clone()).unwrap();
    let warned = log
        .lines()
        .filter(|line| {
            line.contains("WARN")
                && line.contains("state::telemetry::flow::running")
                && line.contains("still holds its lease")
        })
        .count();
    assert_eq!(warned, 1, "{log}");
    go.send(()).unwrap();
    assert!(answer.recv_timeout(PATIENCE).unwrap().is_ok());
    assert!(shared.barrier().quiet());
    shared.barrier().clear_hook();
}
