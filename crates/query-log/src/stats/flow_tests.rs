//! The stats of a flow: each body holds the job of a redaction until its last chunk drops, a
//! read holds no place and no thread past its call, each read refuses while a job holds and
//! after a run ended, the view of the open hour comes after a flush, at most once each
//! `VIEW_EVERY`, after a close and after a start, and a purge leaves no name of before it in
//! the view.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{STATS_AT_ONCE, StatsError, VIEW_EVERY};
use crate::durable::Tree;
use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, free, switch, taken, until};
use crate::flow::{Cleared, FLUSH_EVERY, FLUSH_ROWS, Outcome, START_AGAIN, Ticket};
use crate::keep_out::KeepBackupsOut;
use crate::reads::{BodyChunk, CHUNK_BYTES, FaultKind, READ_THREADS};
use crate::{Column, Privacy, QueryRow, Source, Top};

/// The most ranks of a top list that a test asks for.
const LIMIT: usize = 1000;

/// The range of every read of a test: the hour before [`NOW`] to two hours after it.
const FROM: i64 = NOW - HOUR;
const TO: i64 = NOW + 2 * HOUR;

/// The name that a purge must leave in no answer.
const SECRET: &str = "secret.example.";

/// The address of the client that a purge must leave in no answer.
const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 9, 8, 7));

/// Every chunk of a body, each of 1 to `CHUNK_BYTES` bytes, joined.
fn joined(mut next: impl FnMut() -> Option<BodyChunk>) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(chunk) = next() {
        assert!((1..=CHUNK_BYTES).contains(&chunk.bytes().len()));
        out.extend_from_slice(chunk.bytes());
    }
    out
}

/// The JSON of the top list of `which` of `run`, as text.
fn top_text(run: &Run, which: Top) -> String {
    let mut body = run.flow().top(which, FROM, TO, LIMIT).unwrap();
    String::from_utf8(joined(|| body.next_chunk())).unwrap()
}

/// The JSON of the list of the most blocked names of `run`, as text.
fn blocked_text(run: &Run) -> String {
    let mut body = run.flow().top_blocked(FROM, TO, LIMIT).unwrap();
    String::from_utf8(joined(|| body.next_chunk())).unwrap()
}

/// The JSON of the hours of `run`.
fn hours(run: &Run) -> serde_json::Value {
    let mut body = run.flow().hourly(FROM, TO).unwrap();
    serde_json::from_slice(&joined(|| body.next_chunk())).unwrap()
}

/// The questions and `counting` of the hour `hour` in the JSON of the hours, where it is there.
fn hour_in(hours: &serde_json::Value, hour: i64) -> Option<(u64, bool)> {
    hours.as_array().unwrap().iter().find_map(|one| {
        (one["hour"].as_i64() == Some(hour)).then(|| {
            (
                one["queries"].as_u64().unwrap(),
                one["counting"].as_bool().unwrap(),
            )
        })
    })
}

/// The answer of each of the four reads of the stats of `run`, with its body dropped.
fn each(run: &Run) -> [Result<(), StatsError>; 4] {
    let flow = run.flow();
    [
        flow.hourly(FROM, TO).map(drop),
        flow.latency(FROM, TO).map(drop),
        flow.top(Top::Domains, FROM, TO, LIMIT).map(drop),
        flow.top_blocked(FROM, TO, LIMIT).map(drop),
    ]
}

/// Whether each answer of `answers` is `Clearing`.
fn all_clearing(answers: &[Result<(), StatsError>; 4]) -> bool {
    answers
        .iter()
        .all(|answer| matches!(answer, Err(StatsError::Clearing)))
}

/// Whether each answer of `answers` is a fault of the kind `Ended`.
fn all_ended(answers: &[Result<(), StatsError>]) -> bool {
    answers.iter().all(
        |answer| matches!(answer, Err(StatsError::Fault(fault)) if fault.kind() == FaultKind::Ended),
    )
}

/// The views that the writer of `run` built so far.
fn built(run: &Run) -> u64 {
    run.flow().shared().views.built()
}

/// Wait until the writer of `run` ended every turn that the clock asked for up to now.
fn settled(run: &Run) {
    let clock = Arc::clone(&run.clock);
    until("the writer waits", move || {
        clock.writer_waits() >= clock.mono()
    });
}

/// Send `count` rows of the name `name` at `at`, from `source`, each from the client `client`.
fn send_named(run: &Run, name: &str, count: u64, at: i64, source: Source, client: IpAddr) {
    let feed = run.flow().feed();
    for _ in 0..count {
        let mut facts = crate::testing::facts(at, 1, 0, source);
        facts.name = Some(crate::testing::name(name));
        facts.client = Some(client);
        feed.record_stamped(QueryRow::new(facts, Privacy::STORE_ALL));
    }
}

/// Send `count` rows at `at`, each of its own name from `from`, from the client [`CLIENT`].
fn send_many(run: &Run, from: u64, count: u64, at: i64) {
    let feed = run.flow().feed();
    for n in from..from + count {
        feed.record_stamped(crate::flow::testing::row(at, n));
    }
}

/// Step the clock by flushes until the files of `run` hold `count` rows, then until the writer
/// built a view after them and ended that turn. The count of the views rises before a build, and
/// the view goes into the slot only at the end of it: a read before the end of the turn can find
/// the slot with no view of the rows.
fn viewed(run: &Run, count: usize) {
    taken(run);
    let before = built(run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == count);
    run.step_until("a view of the rows", VIEW_EVERY * 2, |_| {
        built(run) > before
    });
    settled(run);
}

/// The leases of the barrier of `run` that are out.
fn leases(run: &Run) -> u64 {
    run.flow().shared().barrier().leases()
}

/// Whether a lease of the barrier of `run` is refused now.
fn refused(run: &Run) -> bool {
    run.flow().shared().barrier().lease().is_none()
}

/// Write `bytes` as `file` of the store of `run` through the layer of files. A file in
/// `set-aside/` goes at the first step of a job, so while it stays the job waits.
fn plant(run: &Run, file: &str, bytes: &[u8]) {
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    if let Some((folder, _)) = file.rsplit_once('/') {
        tree.make_folders(folder).unwrap();
    }
    let out = tree.backups_out().unwrap().unwrap();
    tree.replace(&out, file, bytes).unwrap();
}

/// A file in `set-aside/` of `run`, whose delete shows that a job went on.
fn aside(run: &Run) -> std::path::PathBuf {
    plant(run, "set-aside/old-0001.seg", b"raw rows");
    run.telemetry().join("set-aside/old-0001.seg")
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

/// Let the job of `run` go past its step 4.
fn open_gate(run: &Run) {
    run.flow()
        .shared()
        .redaction_hooks
        .let_finish
        .store(true, Ordering::Release);
}

/// Ask the clear of `column`, with `purge`, at the clock of `run`.
fn ask(run: &Run, column: Column, purge: bool) -> Ticket {
    let at = run.flow().shared().clock.wall_ms();
    run.flow()
        .redact(column, purge, "admin", at, PATIENCE)
        .unwrap()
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

/// Step the clock until the wait of `ticket` gives `Done`.
fn until_done(run: &Run, ticket: Ticket) -> Cleared {
    let began = Instant::now();
    loop {
        match run.flow().wait_redaction(ticket, Duration::ZERO) {
            Outcome::Done(cleared) => return cleared,
            Outcome::Unknown => panic!("{ticket:?} is unknown"),
            Outcome::Pending | Outcome::TimedOut => {}
        }
        assert!(began.elapsed() < PATIENCE, "the end of {ticket:?}");
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Step the clock by a second `seconds` times. The file at `aside` stays each time: the job waits.
fn job_waits(run: &Run, aside: &std::path::Path, seconds: u32, what: &str) {
    for _ in 0..seconds {
        run.step(Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(5));
        assert!(aside.exists(), "a step of the job while {what}");
    }
}

/// A request, then the job waits for a lease, and for ten seconds of the clock the file at
/// `aside` stays.
fn job_held(run: &Run, aside: &std::path::Path, what: &str) -> Ticket {
    let waits = lease_waits(run);
    let ticket = ask(run, Column::Name, false);
    assert!(refused(run), "a lease after the request");
    tick_until(run, "the job waits for a lease", || {
        waits.load(Ordering::Acquire) >= 2 || !aside.exists()
    });
    job_waits(run, aside, 10, what);
    ticket
}

/// A started run with a file in `set-aside/`, and 60 questions of the open hour from `source`,
/// each with a name of 1004 characters, in a view: a top list of them is more than twice
/// [`CHUNK_BYTES`].
fn with_long_names(source: Source) -> (Run, std::path::PathBuf) {
    let run = Run::started();
    let feed = run.flow().feed();
    for key in 0..60 {
        let mut facts = crate::testing::facts(NOW + 5, 1, 0, source);
        facts.name = Some(crate::testing::longest_name(key));
        feed.record_stamped(QueryRow::new(facts, Privacy::STORE_ALL));
    }
    drop(feed);
    viewed(&run, 60);
    let aside = aside(&run);
    (run, aside)
}

/// A body of more than two chunks of `run`, half read, holds the job of a request: for ten
/// seconds the file in `set-aside/` stays. The body drops, and a chunk that it gave is still
/// held: the file stays. The chunk drops: `Done`.
fn a_body_holds_the_job(
    run: &Run,
    aside: &std::path::Path,
    mut next: impl FnMut() -> Option<BodyChunk>,
    body: impl FnOnce(),
) {
    let first = next().unwrap();
    let second = next().unwrap();
    assert!(next().is_some(), "a body of more than two chunks");
    assert_eq!(leases(run), 1, "one share for the body and its chunks");
    let ticket = job_held(run, aside, "a body is half read");
    body();
    drop(first);
    assert_eq!(leases(run), 1, "the share of the chunk that is held");
    job_waits(run, aside, 10, "a chunk is held");
    drop(second);
    assert_eq!(leases(run), 0);
    open_gate(run);
    assert_eq!(until_done(run, ticket), Cleared { record_lost: false });
    assert!(!aside.exists());
}

/// E-1t. A `TopBody` holds the job until its last chunk drops. Break: the job sends no share, and
/// the body takes a lease of the barrier that no flow holds.
#[test]
fn a_top_body_holds_the_job_until_its_last_chunk_drops() {
    let (run, aside) = with_long_names(Source::Cache);
    let whole = top_text(&run, Top::Domains);
    assert!(whole.len() > 2 * CHUNK_BYTES, "{} bytes", whole.len());
    assert_eq!(leases(&run), 0);
    let body = Arc::new(Mutex::new(Some(
        run.flow().top(Top::Domains, FROM, TO, LIMIT).unwrap(),
    )));
    let next = {
        let body = Arc::clone(&body);
        move || body.lock().unwrap().as_mut().unwrap().next_chunk()
    };
    a_body_holds_the_job(&run, &aside, next, || drop(body.lock().unwrap().take()));
}

/// E-1b. A `BlockedBody` holds the job until its last chunk drops. Break: as for the top list,
/// in `top_blocked`.
#[test]
fn a_blocked_body_holds_the_job_until_its_last_chunk_drops() {
    let (run, aside) = with_long_names(Source::Blocked);
    assert!(blocked_text(&run).len() > 2 * CHUNK_BYTES);
    let body = Arc::new(Mutex::new(Some(
        run.flow().top_blocked(FROM, TO, LIMIT).unwrap(),
    )));
    let next = {
        let body = Arc::clone(&body);
        move || body.lock().unwrap().as_mut().unwrap().next_chunk()
    };
    a_body_holds_the_job(&run, &aside, next, || drop(body.lock().unwrap().take()));
}

/// A started run with ten questions of the open hour in a view, and a file in `set-aside/`.
fn with_open_hour() -> (Run, std::path::PathBuf) {
    let run = Run::started();
    send_many(&run, 0, 10, NOW + 5);
    viewed(&run, 10);
    let aside = aside(&run);
    (run, aside)
}

/// E-1h and E-1l. A body of `hourly` or `latency`, unread, holds the job: the file in
/// `set-aside/` stays. Its one chunk read and held, the body dropped: it stays. The chunk drops:
/// `Done`. Breaks: the leased read of `hourly`, then of `latency`, gives a lease of the barrier
/// that no flow holds.
#[test]
fn a_body_of_the_hours_or_of_the_latency_holds_the_job_until_its_chunk_drops() {
    for latency in [false, true] {
        let (run, aside) = with_open_hour();
        let mut hourly = (!latency).then(|| run.flow().hourly(FROM, TO).unwrap());
        let mut timed = latency.then(|| run.flow().latency(FROM, TO).unwrap());
        assert_eq!(leases(&run), 1, "the share of the body");
        let ticket = job_held(&run, &aside, "a body is unread");
        let chunk = match (&mut hourly, &mut timed) {
            (Some(body), _) => body.next_chunk().unwrap(),
            (_, Some(body)) => body.next_chunk().unwrap(),
            _ => unreachable!(),
        };
        drop((hourly, timed));
        assert_eq!(leases(&run), 1, "the share of the chunk");
        job_waits(&run, &aside, 10, "a chunk is held");
        drop(chunk);
        assert_eq!(leases(&run), 0);
        open_gate(&run);
        assert_eq!(until_done(&run, ticket), Cleared { record_lost: false });
        assert!(!aside.exists());
    }
}

/// More bodies held at once than reads run at once: each read answers, as a body holds no place
/// and no thread of the reads. Once every body dropped, no lease is out. Breaks: the
/// leased read forgets its place, so the count of places never falls; the job of `top` leaks a
/// share of its lease.
#[test]
fn bodies_hold_no_place_and_no_thread_of_the_reads() {
    let (run, _aside) = with_open_hour();
    let flow = run.flow();
    let at_once = |count: usize, read: &dyn Fn() -> Result<Box<dyn Send>, StatsError>| {
        (0..count)
            .map(|_| {
                // A read that finds no place within the wait is busy.
                read().unwrap()
            })
            .collect::<Vec<_>>()
    };
    let mut held = at_once(STATS_AT_ONCE + 1, &|| {
        flow.hourly(FROM, TO)
            .map(|body| Box::new(body) as Box<dyn Send>)
    });
    held.extend(at_once(STATS_AT_ONCE + 1, &|| {
        flow.latency(FROM, TO)
            .map(|body| Box::new(body) as Box<dyn Send>)
    }));
    held.extend(at_once(READ_THREADS + 1, &|| {
        flow.top(Top::Domains, FROM, TO, LIMIT)
            .map(|body| Box::new(body) as Box<dyn Send>)
    }));
    held.extend(at_once(READ_THREADS + 1, &|| {
        flow.top_blocked(FROM, TO, LIMIT)
            .map(|body| Box::new(body) as Box<dyn Send>)
    }));
    assert_eq!(leases(&run), held.len() as u64);
    drop(held);
    assert_eq!(leases(&run), 0, "a lease out after every body dropped");
}

/// E-9s. A job held at step 5: `hourly` and `latency` give `Clearing`, and so do the two top
/// reads. After `Done`, each answers. The reads that run on the thread of the caller are checked
/// first, on their own, so a barrier of their own fails at that check. Breaks: the stats of the
/// flow are on a barrier of their own; on the barrier that no flow holds.
#[test]
fn each_read_of_the_stats_refuses_while_a_job_holds() {
    let (run, _aside) = with_open_hour();
    let caller = |run: &Run| {
        [
            run.flow().hourly(FROM, TO).map(drop),
            run.flow().latency(FROM, TO).map(drop),
        ]
    };
    assert!(caller(&run).iter().all(Result::is_ok));
    let ticket = ask(&run, Column::Name, false);
    let answers = caller(&run);
    assert!(
        answers
            .iter()
            .all(|answer| matches!(answer, Err(StatsError::Clearing))),
        "{answers:?}"
    );
    let answers = each(&run);
    assert!(all_clearing(&answers), "{answers:?}");
    open_gate(&run);
    assert_eq!(until_done(&run, ticket), Cleared { record_lost: false });
    let answers = each(&run);
    assert!(answers.iter().all(Result::is_ok), "{answers:?}");
}

/// A hold of the backups that fails, as a test makes it.
fn failing_hold() -> Arc<dyn KeepBackupsOut> {
    Arc::new(|| {
        Err(crate::StoreError::Unopenable {
            path: std::path::PathBuf::from("prune.lock"),
            problem: String::from("the hold of the test fails"),
        })
    })
}

/// R-s1. A start with a job file whose writes stop, as the hold of the backups fails, never ends
/// the job: each read ends with a fault of the kind `Ended`. Break: `Clearing` whenever the bit
/// is set.
#[test]
fn each_read_of_a_start_with_a_job_file_that_stopped_ends() {
    let mut run = Run::started();
    assert!(run.stop());
    std::fs::write(run.telemetry().join("redaction.pending"), b"a job file").unwrap();
    run.start(failing_hold());
    run.until("the stop", |flow| flow.health().writes_stopped.is_some());
    assert!(run.flow().shared().lock().ids.is_none(), "no ids");
    assert!(refused(&run), "the bit of the job file");
    let answers = each(&run);
    assert!(all_ended(&answers), "{answers:?}");
}

/// R-s2. The bit is set and the writes stop while `hourly` and `latency` wait for their place, as
/// a stop does: each ends with a fault of the kind `Ended`. Break: the leased reads give their
/// `Clearing` as it is.
#[test]
fn a_read_whose_run_ended_in_the_wait_for_its_place_ends() {
    let run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    *run.flow().flow_stats().in_place.lock().unwrap() = Some(Box::new(move || {
        shared.barrier().shut();
        let _ = shared.stopped.set(String::from("a test stops the writes"));
    }));
    let answers = [
        run.flow().hourly(FROM, TO).map(drop),
        run.flow().latency(FROM, TO).map(drop),
    ];
    assert!(all_ended(&answers), "{answers:?}");
}

/// R-s3. A start whose writes stop before it has its ids, with the bit open: each read ends with a
/// fault of the kind `Ended`, never `Busy`. Break: `Busy` while the ids are none, whatever the
/// writer did.
#[test]
fn each_read_of_a_start_that_stopped_with_no_ids_ends() {
    let mut run = Run::new();
    run.start(failing_hold());
    run.until("the stop", |flow| flow.health().writes_stopped.is_some());
    assert!(run.flow().shared().lock().ids.is_none(), "no ids");
    assert!(!refused(&run), "the bit is open");
    let answers = each(&run);
    assert!(all_ended(&answers), "{answers:?}");
}

/// V-1. Questions of the open hour and a flush, then the clock past `VIEW_EVERY`: `hourly` gives
/// the open hour with them, still counting. Break: a flush marks no view as waiting.
#[test]
fn a_flush_brings_the_open_hour_into_the_view() {
    let run = Run::started();
    send_many(&run, 0, 7, NOW + 5);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 7);
    run.step_until("the open hour in the hours", VIEW_EVERY * 2, |_| {
        hour_in(&hours(&run), NOW) == Some((7, true))
    });
}

/// V-2 and V-5. After a view, more frames come within `VIEW_EVERY`, in flushes of `FLUSH_ROWS`
/// rows: no view is built. Then no row and no flush comes, and the clock passes `VIEW_EVERY`
/// after the last view, below the timer of the flush: one view is built, and `hourly` gives every
/// question. Breaks: a view after each flush; the view only at the end of a flush.
#[test]
fn a_view_that_waits_comes_once_after_view_every_with_no_flush() {
    let run = Run::started();
    send_many(&run, 0, 3, NOW + 5);
    viewed(&run, 3);
    settled(&run);
    let (last, views) = (run.clock.mono(), built(&run));
    let mut sent = 3;
    let mut flushes = 0;
    while run.clock.mono() + Duration::from_secs(2) < last + VIEW_EVERY {
        for _ in 0..4 {
            send_many(&run, sent, FLUSH_ROWS as u64 / 4, NOW + 10);
            sent += FLUSH_ROWS as u64 / 4;
            taken(&run);
        }
        let on_disk = usize::try_from(sent).unwrap();
        run.step_until("a flush of the rows", Duration::from_secs(2), |_| {
            run.ids_on_disk().len() == on_disk
        });
        settled(&run);
        assert_eq!(built(&run), views, "a view within VIEW_EVERY");
        flushes += 1;
    }
    assert!(flushes >= 2, "{flushes} flushes");
    while run.clock.mono() < last + VIEW_EVERY {
        run.step(Duration::from_millis(500));
    }
    assert!(run.clock.mono() < last + FLUSH_EVERY);
    until("the view that waits", || built(&run) > views);
    settled(&run);
    assert_eq!(built(&run), views + 1);
    assert_eq!(hour_in(&hours(&run), NOW), Some((sent, true)));
}

/// V-3. The close of the open hour, with no question after it: `hourly` gives that hour once, as
/// sealed and not counting. Break: no publish after a close.
#[test]
fn a_close_brings_its_seal_into_the_view() {
    let run = Run::started();
    send_many(&run, 0, 5, NOW + 5);
    viewed(&run, 5);
    // A view that the writer built in the flush before the rows were counted can end `viewed`.
    run.step_until("the open hour in the view", VIEW_EVERY * 2, |_| {
        hour_in(&hours(&run), NOW) == Some((5, true))
    });
    run.step(Duration::from_secs(3_600));
    run.step_until("the hour sealed", FLUSH_EVERY * 3, |_| {
        hour_in(&hours(&run), NOW) == Some((5, false))
    });
}

/// V-4. A start held by a hold of the backups, with the bit open and no ids: each read gives
/// `Busy`. Once the ids come, with no flush, `hourly` gives the open hour that the start counted
/// from the log. Breaks: no look at the ids in the reads of the stats; no publish after a close,
/// as the close of the start is the one that publishes.
#[test]
fn a_start_gives_busy_until_its_ids_and_then_the_open_hour_it_counted() {
    let mut run = Run::started();
    send_many(&run, 0, 6, NOW + 5);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 6);
    assert!(run.stop());
    let held = Arc::new(AtomicBool::new(true));
    run.start(switch(Arc::clone(&held)));
    run.step(START_AGAIN * 2);
    run.until("the bit opens", |_| !refused(&run));
    assert!(run.flow().health().starting, "the start waits");
    assert!(run.flow().shared().lock().ids.is_none(), "no ids yet");
    let answers = each(&run);
    assert!(
        answers
            .iter()
            .all(|answer| matches!(answer, Err(StatsError::Busy))),
        "{answers:?}"
    );
    held.store(false, Ordering::Release);
    run.step_until("the start", START_AGAIN * 4, |flow| !flow.health().starting);
    assert_eq!(hour_in(&hours(&run), NOW), Some((6, true)));
}

/// The views built at a hook of the job of `run`, once it runs: `set` sets the hook to the step
/// that it is given.
fn built_at(run: &Run, set: impl FnOnce(Box<dyn FnOnce() + Send>)) -> Arc<AtomicU64> {
    let at = Arc::new(AtomicU64::new(u64::MAX));
    let (shared, into) = (Arc::clone(run.flow().shared()), Arc::clone(&at));
    set(Box::new(move || {
        into.store(shared.views.built(), Ordering::Release);
    }));
    at
}

/// P-1a. Questions of [`SECRET`] in the open hour, blocked too, in a view: the top lists name it.
/// A purge of the names. After `Done`, no chunk of a top list names it, and no view was built
/// from step 6 on. Break: a publish does nothing while the bit is set, at the purge and at the
/// close of the job alike.
#[test]
fn a_purge_leaves_no_name_of_the_open_hour_in_the_view() {
    let run = Run::started();
    send_named(&run, SECRET, 4, NOW + 5, Source::Cache, CLIENT);
    send_named(&run, SECRET, 3, NOW + 6, Source::Blocked, CLIENT);
    viewed(&run, 7);
    assert!(top_text(&run, Top::Domains).contains("secret"));
    assert!(blocked_text(&run).contains("secret"));
    let at = built_at(&run, |step| {
        run.flow().shared().redaction_hooks.before_finish.set(step);
    });
    let ticket = ask(&run, Column::Name, true);
    open_gate(&run);
    until_done(&run, ticket);
    let (top, blocked) = (top_text(&run, Top::Domains), blocked_text(&run));
    assert!(!top.contains("secret"), "{top}");
    assert!(!blocked.contains("secret"), "{blocked}");
    assert_eq!(
        built(&run),
        at.load(Ordering::Acquire),
        "a view after step 6"
    );
}

/// A started run with questions of the next hour alone, from `source`, of [`SECRET`] from
/// [`CLIENT`], in a view. The open hour is empty, so a job seals no hour early.
fn with_next_hour(source: Source) -> Run {
    let run = Run::started();
    send_named(&run, SECRET, 5, NOW + HOUR + 5, source, CLIENT);
    viewed(&run, 5);
    run
}

/// A purge of `column` of `run`. After `Done`, `read` names `key` in no chunk, and no view was
/// built from right after the purge on.
fn purged_away(run: &Run, column: Column, key: &str, read: impl Fn(&Run) -> String) {
    assert!(read(run).contains(key), "{}", read(run));
    let at = built_at(run, |step| {
        run.flow().shared().redaction_hooks.after_seal.set(step);
    });
    let ticket = ask(run, column, true);
    open_gate(run);
    until_done(run, ticket);
    let text = read(run);
    assert!(!text.contains(key), "{text}");
    assert_eq!(
        built(run),
        at.load(Ordering::Acquire),
        "a view after the purge"
    );
}

/// P-1b. Names in the next hour alone, so the job seals no open hour: after a purge of the names
/// and `Done`, the top list names none of them. Break: no publish after the purge.
#[test]
fn a_purge_leaves_no_name_of_the_next_hour_in_the_view() {
    let run = with_next_hour(Source::Cache);
    purged_away(&run, Column::Name, "secret", |run| {
        top_text(run, Top::Domains)
    });
}

/// P-1c. As P-1b, for the blocked names, and for the clients with a purge of the clients. Break:
/// no publish after the purge.
#[test]
fn a_purge_leaves_no_blocked_name_or_client_of_the_next_hour_in_the_view() {
    let run = with_next_hour(Source::Blocked);
    purged_away(&run, Column::Name, "secret", blocked_text);
    let run = with_next_hour(Source::Cache);
    purged_away(&run, Column::Client, "10.9.8.7", |run| {
        top_text(run, Top::Clients)
    });
}
