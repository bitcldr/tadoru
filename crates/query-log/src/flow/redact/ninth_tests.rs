//! A ninth job of a UTC day, whose day has no early seal left: its line is its pause, and it waits
//! for the ordinary close of the hour of that pause, an hour at most. A question of the next hour
//! that a flush counts before the job looks moves that hour on by no hour, the close at midnight
//! spends no early seal of the new day, a close that a flush ran first counts one try, and the
//! intake and the flushes go on through the wait. A job whose step 3.8 first runs past the end of
//! its hour seals no hour early either.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rustix::io::Errno;

use super::fault_tests::{attach_again, failures, frames_under, job_file, step_until_job, synced};
use super::finish_tests::open_gate;
use super::months_tests::seal_keys;
use super::rewrite_tests::{named_rows, tries_of};
use super::split_tests::{settled, walk};
use super::{Outcome, Ticket};
use crate::durable::Step;
use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, free, send, taken};
use crate::flow::writer::Writer;
use crate::frame::{Body, Job};
use crate::reads::{Ask, ReadError};
use crate::rollup::day_of;
use crate::{Column, Cursor, Direction, Filter, Order, Privacy, QueryRow, Sort, Source};

/// A minute of the wall clock.
const MINUTE: i64 = 60_000;

/// The failed tries of the close of step 3.8, as the tries name them.
const CLOSE: &str = "the close of the hour of the boundary";

/// The margin past the end of the hour of `due` by which the job ends.
const MARGIN: Duration = Duration::from_secs(120);

/// Put the eight early seals of the day of `day` into its month file, one in each of its first
/// eight hours, each before the seal that ends its hour: the day has no early seal left.
fn share_used_on(run: &Run, day: i64) {
    let tree = crate::durable::Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let (year, month) = crate::rollup::month_of(day);
    let found = crate::rollup::read_month(&tree, year, month).unwrap();
    let mut file = crate::rollup::MonthFile::open(&tree, year, month, found.as_ref()).unwrap();
    for n in 0..i64::from(crate::rollup::EARLY_SEALS_A_DAY) {
        for early in [true, false] {
            let seal = crate::frame::Seal {
                hour: day + n * HOUR,
                hours: 1,
                counters: crate::frame::Counters::default(),
                devices: 0,
                percentiles: None,
                devices_estimated: false,
                times_estimated: false,
                early,
                purged: false,
                sampling: crate::frame::Sampling::default(),
                origin: None,
                early_parts: u8::from(!early),
                lists: None,
                covers: None,
                corrections: Vec::new(),
            };
            file.append(&Body::Seal(Box::new(seal))).unwrap();
        }
    }
    file.sync().unwrap();
}

/// A run whose clock is `ahead` past [`NOW`] and whose day of [`NOW`] has no early seal left,
/// started.
fn ninth_run(ahead: Duration) -> Run {
    run_at(ahead, true)
}

/// A run whose clock is `ahead` past [`NOW`], started, and whose day of [`NOW`] has no early seal
/// left where `used`.
fn run_at(ahead: Duration, used: bool) -> Run {
    let mut run = Run::new();
    if used {
        share_used_on(&run, day_of(NOW));
    }
    run.clock.step(ahead);
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    open_gate(&run);
    run
}

/// The wall clock of `run`.
fn wall(run: &Run) -> i64 {
    run.flow().shared().clock.wall_ms()
}

/// Step the clock of `run` until its wall reads `at`, and wait until the writer ended each turn
/// that the step asked for.
fn step_to(run: &Run, at: i64) {
    let now = wall(run);
    assert!(now <= at, "{now} > {at}");
    run.step(Duration::from_millis(u64::try_from(at - now).unwrap()));
    settled(run);
}

/// The path of the month file of [`NOW`] below the base of the recorder.
fn month_of_now() -> String {
    let (year, month) = crate::rollup::month_of(NOW);
    format!("telemetry/{}", crate::rollup::month_path(year, month))
}

/// Run `step` on the writer of `run` in its next wait for a turn, and wait for it.
fn on_writer(run: &Run, step: impl FnOnce(&mut Writer) + Send + 'static) {
    let (answer, answered) = std::sync::mpsc::channel();
    *run.flow().shared().on_writer.lock().unwrap() = Some(Box::new(move |writer: &mut Writer| {
        step(writer);
        let _ = answer.send(());
    }));
    answered.recv_timeout(PATIENCE).unwrap();
}

/// The seal of the hour `hour` in the month files of `run` that is not early: its questions,
/// its devices and whether its devices are an estimate.
fn ordinary_seal(run: &Run, hour: i64) -> Option<(u64, u64, bool)> {
    seal_counters(run, hour).map(|(queries, devices, estimated, _)| (queries, devices, estimated))
}

/// [`ordinary_seal`], with the questions over UDP.
fn seal_counters(run: &Run, hour: i64) -> Option<(u64, u64, bool, u64)> {
    let mut found = None;
    frames_under(&run.telemetry().join("rollups"), &mut |_, body| {
        if let Body::Seal(seal) = body
            && seal.hour == hour
            && seal.hours == 1
            && !seal.early
        {
            found = Some((
                seal.counters.queries,
                seal.devices,
                seal.devices_estimated,
                seal.counters.transports[0],
            ));
        }
    });
    found
}

/// Set the mode of the file at `path` to `mode`.
fn set_mode(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// The early seals of the UTC day of `day` under the store of `run`.
fn early_seals(run: &Run, day: i64) -> usize {
    seal_keys(&run.telemetry())
        .iter()
        .filter(|(hour, _, early)| *early && day_of(*hour) == day)
        .count()
}

/// The seals of the hour `hour` under the store of `run`: its hours and whether it is early.
fn seals_of(run: &Run, hour: i64) -> Vec<(u32, bool)> {
    seal_keys(&run.telemetry())
        .iter()
        .filter(|(at, _, _)| *at == hour)
        .map(|(_, hours, early)| (*hours, *early))
        .collect()
}

/// Whether the job of `ticket` is done.
fn done(run: &Run, ticket: Ticket) -> bool {
    matches!(
        run.flow().wait_redaction(ticket, Duration::ZERO),
        Outcome::Done(_)
    )
}

/// Whether a page of `run` gives `Clearing`, as every read of the log does while a job runs.
pub(super) fn clearing(run: &Run) -> bool {
    let filter = Filter::default();
    let ask = Ask {
        from: i64::MIN,
        to: i64::MAX,
        order: Order {
            sort: Sort::Time,
            direction: Direction::Descending,
        },
        cursor: Cursor::Newest,
        limit: 10,
        filter: &filter,
    };
    matches!(run.flow().page(&ask), Err(ReadError::Clearing))
}

/// The last synced id of `run`.
fn synced_id(run: &Run) -> u64 {
    run.flow().snapshot().synced().unwrap_or(0)
}

/// Step the clock of `run` a second at a time until the job of `ticket` is done, for `most` of
/// the clock at most. Each second, the threads get a little real time to act on it.
fn until_done_within(run: &Run, ticket: Ticket, most: Duration, said: &str) {
    run.step_until(said, most, |flow| {
        matches!(
            flow.wait_redaction(ticket, Duration::ZERO),
            Outcome::Done(_)
        )
    });
}

/// Ask the clear of `column` with `purge` at the clock of `run`, and step until the job file
/// holds its boundary, a tenth of a second at a time.
fn ask_to_boundary(run: &Run, column: Column, purge: bool) -> (Ticket, Job) {
    let ticket = run
        .flow()
        .redact(column, purge, "admin", wall(run), PATIENCE)
        .unwrap();
    let job = step_until_job(run, "the boundary", |job| job.boundary.is_some());
    (ticket, job)
}

/// A ninth job asked 50 minutes into its hour H pauses at once: its boundary is on the
/// disk within the clock of H, with H as the hour that needs a seal. Then questions of H+1 come and
/// a flush counts them before the end of H, so the open hour past the close of H holds questions,
/// as a flush that comes before the next look of the job leaves it. The reads give `Clearing`,
/// rows of H still sync while the job waits, and no try of the close counts before the end of H.
/// The job ends by the end of H and 2 minutes, H has its ordinary seal alone, and the day keeps
/// its 8 early seals. Break: the wait of step 3.1 for a day with no share comes back, and the
/// job waits through H+1.
#[test]
fn a_ninth_job_ends_at_the_close_of_its_hour_when_rows_of_the_next_hour_come_first() {
    let hour = NOW;
    let run = ninth_run(Duration::ZERO);
    send(&run, 0, 20, hour + 1_000);
    taken(&run);
    synced(&run);
    step_to(&run, hour + 50 * MINUTE);
    let ticket = run
        .flow()
        .redact(Column::Name, false, "admin", wall(&run), PATIENCE)
        .unwrap();
    // The boundary by 55 minutes into H, a tenth of a second of the clock at a time, each step
    // with the turn of the writer ended. A job that waits at step 3.1, as before the fix, writes
    // none in H.
    let mut boundary = None;
    while wall(&run) < hour + 55 * MINUTE {
        boundary = job_file(&run).and_then(|job| job.boundary);
        if boundary.is_some() {
            break;
        }
        run.step(Duration::from_millis(100));
        settled(&run);
    }
    let inside = boundary.is_some();
    // Rows of H after the request, and questions of H+1 that a flush counts before the end of H.
    let before = synced_id(&run);
    send(&run, 100, 20, wall(&run));
    send(&run, 200, 30, hour + HOUR + 30_000);
    taken(&run);
    synced(&run);
    let rose = synced_id(&run) > before;
    let read_clearing = clearing(&run);
    step_to(&run, hour + HOUR - 1_000);
    let tries = tries_of(&run, CLOSE);
    let still = !done(&run, ticket) && clearing(&run);
    until_done_within(
        &run,
        ticket,
        Duration::from_secs(1) + MARGIN,
        "the end of the ninth job by the end of its hour and 2 minutes",
    );
    assert!(inside, "no boundary by 55 minutes into its hour");
    let boundary = boundary.unwrap();
    assert_eq!(boundary.due.map(|due| due.hour), Some(hour));
    assert!(rose, "no row synced while the job waited");
    assert!(read_clearing && still, "a read ran while the job waited");
    assert_eq!(tries, 0, "a try of the close before the end of its hour");
    assert_eq!(seals_of(&run, hour), vec![(1, false)]);
    assert_eq!(early_seals(&run, day_of(hour)), 8);
    assert_eq!(named_rows(&run, boundary.segment, boundary.line), 0);
}

/// A ninth job at 23:50 of a day with no share left. A question of the first
/// hour of the next day is synced before midnight, and so is a flush 3 minutes before it, with
/// the turn of the writer ended, so the job looks first past midnight: it has its turn before a
/// flush in the same wait. Its close is the ordinary close: the last hour of the day has its
/// ordinary seal alone, and neither day takes an early seal more. Break: the close of step 3.8
/// past the end of the hour is an early close, which seals the first hour of the next day early.
#[test]
fn a_ninth_job_at_midnight_spends_no_early_seal_of_the_next_day() {
    let day = day_of(NOW);
    let last = day + 23 * HOUR;
    let run = ninth_run(Duration::from_millis(
        u64::try_from(last + 50 * MINUTE - NOW).unwrap(),
    ));
    send(&run, 0, 20, last + 50 * MINUTE + 1_000);
    taken(&run);
    synced(&run);
    let (ticket, job) = ask_to_boundary(&run, Column::Name, false);
    assert_eq!(job.boundary.unwrap().due.map(|due| due.hour), Some(last));
    send(&run, 100, 5, last + HOUR + 30_000);
    taken(&run);
    step_to(&run, last + HOUR - 3 * MINUTE);
    synced(&run);
    settled(&run);
    let at = wall(&run);
    assert!(at < last + HOUR, "{at}");
    until_done_within(
        &run,
        ticket,
        Duration::from_millis(u64::try_from(last + HOUR - at).unwrap()) + MARGIN,
        "the end of the ninth job past midnight",
    );
    assert_eq!(seals_of(&run, last), vec![(1, false)]);
    assert_eq!(early_seals(&run, day), 8);
    assert_eq!(early_seals(&run, day + 24 * HOUR), 0);
}

/// A job of a day with its share whose step 3.8 first runs past the end of
/// its hour H: the write of its boundary fails each second until the clock passes the end of H,
/// and a question of H+1 is counted before. Its close is the ordinary close, so H has its
/// ordinary seal and H+1 no early seal. Break: the close past the end of the hour is an early
/// close where the day has its share, and H+1 is sealed early for nothing.
#[test]
fn a_job_whose_close_comes_past_its_hour_seals_no_hour_early() {
    let hour = NOW;
    let run = run_at(Duration::ZERO, false);
    send(&run, 0, 20, hour + 1_000);
    send(&run, 100, 5, hour + HOUR + 30_000);
    taken(&run);
    synced(&run);
    step_to(&run, hour + HOUR - 20_000);
    const JOB_NEW: &str = "telemetry/redaction.pending.new";
    // The write of the boundary fails from the seal on: the hook of the seal plants the first
    // fault, before the write of the boundary, so no write of step 1 meets one.
    let injected = Arc::new(AtomicUsize::new(0));
    run.flow().shared().redaction_hooks.after_seal.set({
        let (recorder, injected) = (Arc::clone(&run.recorder), Arc::clone(&injected));
        move || {
            if injected.load(Ordering::Acquire) == 0 {
                recorder.fail(Step::Write, JOB_NEW, Errno::NOSPC);
                injected.store(1, Ordering::Release);
            }
        }
    });
    let ticket = run
        .flow()
        .redact(Column::Name, false, "admin", wall(&run), PATIENCE)
        .unwrap();
    while wall(&run) < hour + HOUR - 1_000 {
        let planted = injected.load(Ordering::Acquire);
        if planted > 0 && failures(&run, Step::Write, JOB_NEW) == planted {
            run.recorder.fail(Step::Write, JOB_NEW, Errno::NOSPC);
            injected.store(planted + 1, Ordering::Release);
        }
        run.step(Duration::from_secs(1));
        settled(&run);
    }
    assert!(
        injected.load(Ordering::Acquire) > 0,
        "no seal before the end of its hour"
    );
    assert!(
        job_file(&run).is_some_and(|job| job.boundary.is_none()),
        "the boundary came before the end of its hour"
    );
    // The fault that waits fires at the last try in H. The next try, past the end, works, and
    // the job goes on to its end at once, so its job file goes.
    step_to(&run, hour + HOUR);
    until_done_within(&run, ticket, MARGIN, "the end of the job");
    assert_eq!(seals_of(&run, hour), vec![(1, false)]);
    assert_eq!(seals_of(&run, hour + HOUR), Vec::new());
    assert_eq!(early_seals(&run, day_of(hour)), 0);
}

/// A ninth job waits for the close of its hour H. At the end of H, a flush
/// runs the ordinary close before the job looks, and its seal finds no room. The job counts that
/// failure as one try at its next look. Each later failed close counts once too, so the job stalls
/// at 60 tries with 60 failed writes of the month file. Break: step 3.8 counts only its own closes,
/// so the failure of the flush counts no try, and the job stalls at the 61st failed write.
#[test]
fn a_close_that_a_flush_runs_first_counts_one_try_of_the_ninth_job() {
    let hour = NOW;
    let run = ninth_run(Duration::ZERO);
    send(&run, 0, 20, hour + 1_000);
    taken(&run);
    synced(&run);
    step_to(&run, hour + 50 * MINUTE);
    let (_, job) = ask_to_boundary(&run, Column::Name, false);
    assert_eq!(job.boundary.unwrap().due.map(|due| due.hour), Some(hour));
    step_to(&run, hour + HOUR - 2_000);
    let month = month_of_now();
    let mut injected = failures(&run, Step::Write, &month);
    run.recorder.fail(Step::Write, &month, Errno::NOSPC);
    injected += 1;
    let clock = Arc::clone(&run.clock);
    // The flush first: the wall passes the end of H with no step of the monotonic clock, so the
    // job has no look due, and the writer runs the close that a flush runs after its sync.
    on_writer(&run, move |writer| {
        clock.step_wall(3_000);
        writer.close_as_a_flush();
    });
    assert_eq!(
        failures(&run, Step::Write, &month),
        1,
        "the close of the flush"
    );
    assert_eq!(tries_of(&run, CLOSE), 0);
    run.step(Duration::from_millis(200));
    settled(&run);
    assert_eq!(
        tries_of(&run, CLOSE),
        1,
        "the failure of the flush counts one try"
    );
    let began = Instant::now();
    while run.flow().health().redaction_stopped.is_none() {
        assert!(
            began.elapsed() < PATIENCE,
            "the stall: not within {PATIENCE:?}"
        );
        if failures(&run, Step::Write, &month) == injected {
            run.recorder.fail(Step::Write, &month, Errno::NOSPC);
            injected += 1;
        }
        run.step(Duration::from_secs(60));
        settled(&run);
    }
    let why = run.flow().health().redaction_stopped.unwrap();
    assert!(why.contains(CLOSE) && why.contains("60 tries"), "{why}");
    assert_eq!(tries_of(&run, CLOSE), 60);
    assert_eq!(failures(&run, Step::Write, &month), 60);
}

/// A ninth job under load, asked `into` its hour. Rows come every 10 seconds
/// of the clock through the wait, more than the depth of the queue before the end of the hour.
/// After each step the intake took the rows and showed them, and the writer ended its turn. Inside
/// the hour and past the boundary, no pause is held. No item drops, the synced id rises inside the
/// hour, no try of the close counts before the end of the hour, the job ends by the end of the hour
/// of its `due` and 2 minutes, and the day keeps its 8 early seals.
fn ninth_under_load(into: i64) {
    let hour = NOW;
    let run = ninth_run(Duration::ZERO);
    send(&run, 0, 20, hour + 1_000);
    taken(&run);
    synced(&run);
    step_to(&run, hour + into);
    let (ticket, job) = ask_to_boundary(&run, Column::Name, false);
    let due = job.boundary.unwrap().due.unwrap().hour;
    assert_eq!(due, hour);
    let steps = u64::try_from((hour + HOUR - wall(&run)) / 10_000).unwrap();
    let each = (crate::flow::QUEUE_DEPTH as u64 + 200)
        .div_ceil(steps.max(1))
        .max(20);
    let shared = Arc::clone(run.flow().shared());
    let first = synced_id(&run);
    let (mut inside, mut n) = (0, 1_000);
    let (mut tries_before, mut during) = (0, first);
    let ended = loop {
        if done(&run, ticket) {
            break wall(&run);
        }
        assert!(
            wall(&run) <= due + HOUR + MARGIN.as_millis() as i64,
            "the job did not end by the end of the hour of its due and 2 minutes"
        );
        let in_hour = wall(&run) < hour + HOUR;
        if in_hour {
            assert!(
                !shared.lock().pause.asked,
                "the pause is held inside the hour, after the boundary"
            );
        }
        send(&run, n, each, wall(&run));
        n += each;
        if in_hour {
            inside += each;
        }
        intake_took(&run, false);
        run.step(Duration::from_secs(10));
        intake_took(&run, true);
        settled(&run);
        if in_hour && wall(&run) < hour + HOUR {
            tries_before = tries_of(&run, CLOSE);
            during = synced_id(&run);
        }
    };
    taken(&run);
    synced(&run);
    assert!(
        ended <= due + HOUR + MARGIN.as_millis() as i64,
        "the job ended at {ended}"
    );
    assert_eq!(seals_of(&run, hour), vec![(1, false)]);
    assert_eq!(early_seals(&run, day_of(hour)), 8);
    assert_eq!(
        tries_before, 0,
        "a try of the close before the end of its hour"
    );
    assert!(during > first, "no row synced inside the hour");
    assert_eq!(shared.dropped.ever(), 0, "an item dropped");
    assert!(
        inside > crate::flow::QUEUE_DEPTH as u64,
        "{inside} items inside the hour"
    );
}

/// Wait, for real, until the intake of `run` took each item that the queue took, and with `shown`
/// until it showed the rows that it took to the writer too, as it does at its tick after a step of
/// the clock. While a pause is asked, the intake takes nothing, so the wait ends at once, and the
/// asserts of the test then say what the pause held. A wait past [`PATIENCE`] fails with its own
/// message.
fn intake_took(run: &Run, shown: bool) {
    let shared = Arc::clone(run.flow().shared());
    let began = Instant::now();
    loop {
        if shared.lock().pause.asked {
            return;
        }
        if shared.queued.load(Ordering::Acquire) == 0
            && shared.handled.load(Ordering::Acquire) == shared.sent.load(Ordering::Acquire)
            && (!shown || shared.open_rows.load(Ordering::Acquire) == 0)
        {
            return;
        }
        assert!(
            began.elapsed() < PATIENCE,
            "the intake took the queue, shown {shown}: not within {PATIENCE:?}"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A ninth job under load, asked in the first minutes of its hour. Breaks: the job holds the pause
/// until step 3.8 ends, and the pause is held inside the hour; the checks of the share are off in
/// the job and in the rollups, and the hour takes an early seal.
#[test]
fn a_ninth_job_asked_early_in_its_hour_drops_nothing_under_load() {
    ninth_under_load(2 * MINUTE);
}

/// A ninth job under load, asked 90 seconds before the end of its hour: the wait holds one turn of
/// the timer of the flushes at least, so a row syncs inside the hour.
#[test]
fn a_ninth_job_asked_just_before_the_end_of_its_hour_drops_nothing_under_load() {
    ninth_under_load(HOUR - 90_000);
}

/// A row of `at` with the name `host-<n>.ninth.`, the client `198.51.100.<n % 250 + 1>` and UDP.
fn client_row(at: i64, n: u64) -> QueryRow {
    let mut facts = crate::testing::facts(at, 1, 0, Source::Cache);
    facts.name = Some(crate::testing::name(&format!("host-{n}.ninth.")));
    facts.transport = Some(tadoru_core::Transport::Udp);
    facts.client = Some(std::net::IpAddr::from([
        198,
        51,
        100,
        u8::try_from(n % 250).unwrap() + 1,
    ]));
    QueryRow::new(facts, Privacy::STORE_ALL)
}

/// Send the rows of [`client_row`] numbered `numbers` at `at`, and sync them.
fn send_clients(run: &Run, numbers: impl IntoIterator<Item = u64>, at: i64) {
    let feed = run.flow().feed();
    for n in numbers {
        feed.record_stamped(client_row(at, n));
    }
    taken(run);
    synced(run);
}

/// The keys of the clients in the hourly lists of `hour` under the store of `run`, by a raw
/// walk of the log and of the month files.
fn client_keys(run: &Run, hour: i64) -> Vec<String> {
    let mut keys = Vec::new();
    for folder in ["log", "rollups"] {
        frames_under(&run.telemetry().join(folder), &mut |_, body| {
            if let Body::HourlyLists(lists) = body
                && lists.hour == hour
            {
                keys.extend(lists.lists.clients.entries.iter().map(|e| e.key.to_owned()));
            }
        });
    }
    keys.sort();
    keys.dedup();
    keys
}

/// The rows of the log of `run` by their id: the name and the address of the client of each.
fn rows_of(run: &Run) -> BTreeMap<u64, (Option<String>, Option<String>)> {
    let mut rows = BTreeMap::new();
    frames_under(&run.telemetry().join("log"), &mut |_, body| {
        if let Body::Rows(found) = body {
            for row in found {
                let client = row
                    .client
                    .as_ref()
                    .and_then(|client| client.address)
                    .map(|address| address.to_string());
                let before = rows.insert(row.id, (row.name.map(str::to_owned), client));
                assert!(before.is_none(), "the id {} twice in the log", row.id);
            }
        }
    });
    rows
}

/// A ninth purge of the clients, cut by the power at each disk operation from the end of the
/// write of its boundary to the sync of the rows after the pause, and started again at the wall
/// time of that sync. The client 198.51.100.21 asks on both sides of the pause. Each start keeps
/// the boundary, and with the turns of the writer ended, the rows up to the line stay whole until
/// the seal of the hour. Past the end of the hour the job ends. The ordinary seal of the hour
/// counts each question that the image kept. Its devices are an estimate: the 6 of before the
/// pause, and one for each row after it. Each row keeps its id, once, and its name. No row up to
/// the line holds a field of the client, and each row after the pause that the image kept keeps
/// its client. The hourly lists of the hour hold none of the clients of before the pause, and,
/// where the image kept the rows after the pause, each of theirs. Break: a start with a boundary
/// goes on with step 4 before the seal of the hour of its due.
#[test]
fn a_cut_while_a_ninth_purge_of_clients_waits_for_its_seal_goes_on_after_a_start() {
    let hour = NOW;
    let run = ninth_run(Duration::ZERO);
    send_clients(&run, (0..5).chain([20]), hour + 1_000);
    step_to(&run, hour + 50 * MINUTE);
    let from = Arc::new(AtomicUsize::new(usize::MAX));
    run.flow().shared().redaction_hooks.after_boundary.set({
        let (recorder, from) = (Arc::clone(&run.recorder), Arc::clone(&from));
        move || from.store(recorder.mark(), Ordering::Release)
    });
    let (_, job) = ask_to_boundary(&run, Column::Client, true);
    let boundary = job.boundary.unwrap();
    assert_eq!(boundary.due.map(|due| due.hour), Some(hour));
    send_clients(&run, (10..13).chain([20]), wall(&run));
    let to = run.recorder.mark();
    let at_cut = wall(&run);
    assert!(at_cut < hour + HOUR, "{at_cut}");
    let from = from.load(Ordering::Acquire);
    assert_ne!(from, usize::MAX);
    let before: Vec<String> = (0..5).map(|n| format!("198.51.100.{}", n + 1)).collect();
    let after: Vec<String> = (10..13)
        .chain([20])
        .map(|n| format!("198.51.100.{}", n + 1))
        .collect();
    let (mut images, mut whole) = (0, 0);
    let mut seen = std::collections::BTreeSet::new();
    run.recorder.each_image(from, &mut |image| {
        if image.cut > to {
            return;
        }
        let Some(bytes) = image.file(&format!("telemetry/{}", super::JOB_FILE)) else {
            return;
        };
        let super::Found::Job(at_image) = super::job_of(bytes) else {
            return;
        };
        let key: Vec<_> = image
            .tree()
            .iter()
            .map(|(path, entry)| (path.clone(), entry.clone()))
            .collect();
        if at_image.boundary.is_none() || !seen.insert(key) {
            return;
        }
        images += 1;
        let said = image.describe().to_owned();
        let mut cut = Run::new();
        cut.size_bound = run.size_bound;
        image.write_to(cut.root.path()).unwrap();
        // The rows that the image kept: a cut before the sync of the rows after the pause loses
        // them.
        let kept_rows = rows_of(&cut);
        let past_line = kept_rows.keys().filter(|id| **id > boundary.line).count();
        cut.clock
            .step(Duration::from_millis(u64::try_from(at_cut - NOW).unwrap()));
        attach_again(&mut cut);
        cut.start(free());
        cut.until_started();
        open_gate(&cut);
        let kept = job_file(&cut).unwrap().boundary.unwrap();
        assert_eq!(
            (kept.segment, kept.line),
            (boundary.segment, boundary.line),
            "{said}"
        );
        cut.step(Duration::from_secs(2));
        settled(&cut);
        let held = walk(&cut, Column::Client, boundary.line).kept.len();
        assert_eq!(held, 6, "{said}: the rows up to the line after the start");
        step_to(&cut, hour + HOUR - 1_000);
        let held = walk(&cut, Column::Client, boundary.line).kept.len();
        assert_eq!(
            held, 6,
            "{said}: the rows up to the line just before the seal"
        );
        assert_eq!(
            ordinary_seal(&cut, hour),
            None,
            "{said}: a seal before the end"
        );
        let ticket = Ticket {
            job: at_image.id,
            request: 0,
        };
        // The last second of the hour goes first: the wait gives each second of the clock a half
        // second of real time, and the job cannot end before it.
        cut.step(Duration::from_secs(1));
        until_done_within(&cut, ticket, MARGIN, &format!("{said}: the end of the job"));
        let (questions, devices, estimated) = ordinary_seal(&cut, hour)
            .unwrap_or_else(|| panic!("{said}: no ordinary seal of the hour"));
        assert_eq!(questions, kept_rows.len() as u64, "{said}: the questions");
        // The 6 devices of before the pause stay as a base, and each row after it is a device of
        // its own: the client that asked on both sides counts twice, as an estimate.
        assert!(estimated, "{said}: the devices are not an estimate");
        assert_eq!(devices, 6 + past_line as u64, "{said}: the devices");
        let rows = rows_of(&cut);
        assert_eq!(
            rows.keys().collect::<Vec<_>>(),
            kept_rows.keys().collect::<Vec<_>>(),
            "{said}: the ids"
        );
        for (id, (name, client)) in &rows {
            let (old_name, old_client) = &kept_rows[id];
            assert_eq!(name, old_name, "{said}: the name of {id}");
            if *id <= boundary.line {
                assert_eq!(*client, None, "{said}: the client of {id}");
            } else {
                assert_eq!(client, old_client, "{said}: the client of {id}");
            }
        }
        let walked = walk(&cut, Column::Client, boundary.line);
        assert!(walked.kept.is_empty(), "{said}: {:?}", walked.kept);
        let keys = client_keys(&cut, hour);
        for client in &before {
            assert!(!keys.contains(client), "{said}: {client} in {keys:?}");
        }
        if past_line == 4 {
            whole += 1;
            for client in &after {
                assert!(keys.contains(client), "{said}: {client} not in {keys:?}");
            }
        }
    });
    eprintln!("{images} images, {whole} with the rows after the pause");
    assert!(images > 0, "no image checked");
    assert!(whole > 0, "no image kept the rows after the pause");
}

/// A ninth job of the names, asked 50 minutes into its hour, that waits at step 3.8, with the
/// clock 2 seconds before the end of that hour.
fn waiting_ninth() -> Run {
    let hour = NOW;
    let run = ninth_run(Duration::ZERO);
    send(&run, 0, 20, hour + 1_000);
    taken(&run);
    synced(&run);
    step_to(&run, hour + 50 * MINUTE);
    let (_, job) = ask_to_boundary(&run, Column::Name, false);
    assert_eq!(job.boundary.unwrap().due.map(|due| due.hour), Some(hour));
    step_to(&run, hour + HOUR - 2_000);
    run
}

/// Run `closes` closes of a flush on the writer of `run` with the wall 3 seconds past the end of
/// the hour and no step of the monotonic clock, so the job has no look due, then step the wall by
/// `back` milliseconds. Then let the job look once.
fn flushes_first(run: &Run, closes: usize, back: i64) {
    let clock = Arc::clone(&run.clock);
    on_writer(run, move |writer| {
        clock.step_wall(3_000);
        for _ in 0..closes {
            writer.close_as_a_flush();
        }
        clock.step_wall(back);
    });
    assert_eq!(tries_of(run, CLOSE), 0, "a try before the look of the job");
    run.step(Duration::from_millis(200));
    settled(run);
}

/// The close of a flush past the end of the hour of a ninth job meets a lock of the month files
/// that does not open, and not a backup. The lock opens again right after. The next look of the
/// job counts that failure as one try. Break: the writer takes each close that stopped at the lock
/// as a backup, and counts none.
#[test]
fn a_lock_that_does_not_open_at_the_close_of_a_flush_counts_one_try() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let run = waiting_ninth();
    let lock = crate::backup::testing::lock_path(run.root.path());
    set_mode(&lock, 0o000);
    // The lock opens again right after the close of the flush, so a close of the job itself at
    // its look would seal, and count no try: only the failure of the flush counts.
    let clock = Arc::clone(&run.clock);
    let again = lock.clone();
    on_writer(&run, move |writer| {
        clock.step_wall(3_000);
        writer.close_as_a_flush();
        set_mode(&again, 0o600);
    });
    assert_eq!(tries_of(&run, CLOSE), 0, "a try before the look of the job");
    run.step(Duration::from_millis(200));
    settled(&run);
    assert_eq!(
        tries_of(&run, CLOSE),
        1,
        "the lock that does not open counts one try"
    );
}

/// Three closes of flushes past the end of the hour of a ninth job each find no room for the seal,
/// before the job looks: its next look counts three tries. Break: a look counts one try for any
/// number of closes that failed since the last one.
#[test]
fn failed_closes_of_flushes_between_two_looks_count_each() {
    let run = waiting_ninth();
    let month = month_of_now();
    for _ in 0..3 {
        run.recorder.fail(Step::Write, &month, Errno::NOSPC);
    }
    flushes_first(&run, 3, 0);
    assert_eq!(
        failures(&run, Step::Write, &month),
        3,
        "the closes of the flushes"
    );
    assert_eq!(tries_of(&run, CLOSE), 3);
}

/// A close of a flush past the end of the hour of a ninth job finds no room for the seal, then the
/// clock of the system steps back into the hour before the job looks: the look counts it as one
/// try all the same. Break: the look counts the failed closes only where its own clock is past
/// the end of the hour.
#[test]
fn a_failed_close_before_a_step_back_of_the_clock_counts_one_try() {
    let run = waiting_ninth();
    let month = month_of_now();
    run.recorder.fail(Step::Write, &month, Errno::NOSPC);
    flushes_first(&run, 1, -10_000);
    assert!(
        wall(&run) < NOW + HOUR,
        "the clock stepped back into the hour"
    );
    assert_eq!(failures(&run, Step::Write, &month), 1);
    assert_eq!(tries_of(&run, CLOSE), 1);
}

/// A ninth clear of the clients whose line takes questions of the next hour H+1: they were synced
/// 50 minutes into its hour H, before its pause. Its due is H+1, with no position, so the job waits
/// for the ordinary close of H+1 and writes no row again before it. A restart past the seal of H
/// and before the seal of H+1 counts H+1 again from rows that still hold their clients: the seal
/// of H+1 counts their questions, their devices and their transports. Then their rows lose the
/// client. Break: the due of a ninth job is the open hour, so step 4 clears the rows of H+1 after
/// the seal of H.
#[test]
fn a_ninth_job_whose_line_takes_rows_of_the_next_hour_waits_for_their_seal() {
    let hour = NOW;
    let mut run = ninth_run(Duration::ZERO);
    send_clients(&run, 0..5, hour + 1_000);
    step_to(&run, hour + 50 * MINUTE);
    send_clients(&run, 10..13, hour + HOUR + 30_000);
    let (ticket, job) = ask_to_boundary(&run, Column::Client, false);
    let boundary = job.boundary.unwrap();
    assert_eq!(
        boundary.due.map(|due| (due.hour, due.covers.is_none())),
        Some((hour + HOUR, true))
    );
    // Past the seal of H, the job still waits, and every row up to the line holds its client.
    step_to(&run, hour + HOUR + 5 * MINUTE);
    assert_eq!(seals_of(&run, hour), vec![(1, false)]);
    assert!(!done(&run, ticket), "the job ended before the seal of H+1");
    assert_eq!(walk(&run, Column::Client, boundary.line).kept.len(), 8);
    assert!(run.stop());
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    open_gate(&run);
    step_to(&run, hour + 2 * HOUR - 1_000);
    assert!(!done(&run, ticket), "the job ended before the seal of H+1");
    assert_eq!(walk(&run, Column::Client, boundary.line).kept.len(), 8);
    until_done_within(
        &run,
        ticket,
        Duration::from_secs(1) + MARGIN,
        "the end of the job past the seal of H+1",
    );
    assert_eq!(seal_counters(&run, hour + HOUR), Some((3, 3, false, 3)));
    assert!(walk(&run, Column::Client, boundary.line).kept.is_empty());
    assert_eq!(early_seals(&run, day_of(hour)), 8);
}
