//! The daily lists that the purge of a job held: the job owes them once its step 4 ends, and
//! each turn past step 4 writes them by the rule of tries, after a seal that waits.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustix::io::Errno;

use super::fault_tests::{
    attach_again, failures, frames_under, later_frame, step_until_job, synced,
};
use super::months_tests::{
    DAY_MS, DAY1, daily_days, daily_name_keys, months_done, purge_names, with_daily,
};
use super::rewrite_tests::{stalled, tries_of};
use crate::durable::Step;
use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, free, taken, until};
use crate::frame::Body;
use crate::rollup::{ListsOwed, month_of, month_path};
use crate::testing::facts;
use crate::{Column, Privacy, QueryRow, Source};

/// The path of the job file in work below the base of the recorder.
const JOB_NEW: &str = "telemetry/redaction.pending.new";

/// The failed tries of the daily lists, as the tries name them.
const LISTS: &str = "the write of the daily lists";

/// The path of the month file of [`NOW`] below the base of the recorder.
fn month_of_now() -> String {
    let (year, month) = month_of(NOW);
    format!("telemetry/{}", month_path(year, month))
}

/// A row of `at` with a name and the client `192.0.2.<n + 1>`.
fn client_row(at: i64, n: u64) -> QueryRow {
    let mut facts = facts(at, 1, 0, Source::Cache);
    facts.name = Some(crate::testing::name(&format!("c{n}.lists.example.")));
    facts.client = Some(std::net::IpAddr::from([192, 0, 2, (n % 250) as u8 + 1]));
    QueryRow::new(facts, Privacy::STORE_ALL)
}

/// Send 10 rows with a name and a client at [`NOW`], each with its own client, and sync them.
pub(super) fn send_clients(run: &Run) {
    let feed = run.flow().feed();
    for n in 0..10 {
        feed.record_stamped(client_row(NOW, n));
    }
    taken(run);
    synced(run);
}

/// The passes over the daily lists that the job of `run` owed so far.
pub(super) fn paid(run: &Run) -> Vec<bool> {
    run.flow()
        .shared()
        .redaction_hooks
        .lists_paid
        .lock()
        .unwrap()
        .clone()
}

/// A run with rows of names and clients at [`NOW`], and its clock 30 seconds before the end of
/// that day.
pub(super) fn before_midnight() -> Run {
    before_midnight_in(None)
}

/// [`before_midnight`], in memory mode with the half `half` where it is some.
fn before_midnight_in(half: Option<u64>) -> Run {
    let mut run = Run::new();
    run.rollups_bytes = half;
    run.start(free());
    run.until_started();
    send_clients(&run);
    let wall = run.flow().shared().clock.wall_ms();
    let to = u64::try_from(DAY1 + DAY_MS - 30_000 - wall).unwrap();
    run.step(Duration::from_millis(to));
    run
}

/// What the month phase found: the time of the clock, and whether the month files held the daily
/// lists of [`DAY1`].
pub(super) type Seen = Arc<Mutex<Option<(i64, bool)>>>;

/// Ask the purge of the names, with the writes of the job file failing 50 times from the first
/// segment of step 4 on, so the day of [`DAY1`] ends in step 4. `on_check` runs at that first
/// segment, and `on_month` at the month file, after what the month phase found.
pub(super) fn purge_across_midnight(
    run: &Run,
    on_check: impl FnOnce() + Send + 'static,
    on_month: impl FnOnce() + Send + 'static,
) -> Seen {
    let hooks = &run.flow().shared().redaction_hooks;
    hooks.before_check.set({
        let recorder = Arc::clone(&run.recorder);
        move || {
            for _ in 0..50 {
                recorder.fail(Step::Write, JOB_NEW, Errno::NOSPC);
            }
            on_check();
        }
    });
    let seen: Seen = Arc::default();
    hooks.before_month.set({
        let (seen, shared, telemetry) = (
            Arc::clone(&seen),
            Arc::clone(run.flow().shared()),
            run.telemetry(),
        );
        move || {
            let held = daily_days(&telemetry).contains(&DAY1);
            *seen.lock().unwrap() = Some((shared.clock.wall_ms(), held));
            on_month();
        }
    });
    let at = run.flow().shared().clock.wall_ms();
    run.flow()
        .redact(Column::Name, true, "admin", at, PATIENCE)
        .unwrap();
    seen
}

/// Step the clock a second at a time, with `each` before each look, until `holds`, for `most`
/// seconds of the clock. After each step, the writer ends the turns of that second before the
/// next look: on a loaded machine a fixed pause lets the clock run ahead of the writer.
fn seconds_until(
    run: &Run,
    what: &str,
    most: u32,
    mut each: impl FnMut(),
    holds: impl Fn() -> bool,
) {
    for _ in 0..most {
        each();
        if holds() {
            return;
        }
        run.step(Duration::from_secs(1));
        let now = run.clock.mono();
        until("the turn of the writer at the second", || {
            run.clock.writer_waits() >= now
        });
    }
    assert!(holds(), "{what}: not within {most} seconds of the clock");
}

/// The write of `path` fails at each look where the faults that fired are all that the helper
/// put in, `most` faults in all, with `before` put in before.
fn keep_failing(run: &Run, path: String, before: usize, most: usize) -> impl FnMut() + '_ {
    let mut injected = before;
    move || {
        if injected < most && failures(run, Step::Write, &path) == injected {
            run.recorder.fail(Step::Write, &path, Errno::NOSPC);
            injected += 1;
        }
    }
}

/// The day of [`DAY1`] ends in step 4, while the purge holds its daily lists: the month phase
/// finds none of them on the disk. Once step 4 ends, they are there with no key, from one pass,
/// and the health says that no day owes its lists. Breaks: (a) the debt is paid at the end of the
/// segments, before the month files; (b) the purge of the rollups ends before step 4.
#[test]
fn a_day_that_ends_in_step_4_gets_its_lists_after_it() {
    let run = before_midnight();
    let seen = purge_across_midnight(&run, || {}, || {});
    step_until_job(&run, "the end of step 4", |job| months_done(&run, job));
    let (wall, held) = seen.lock().unwrap().unwrap();
    assert!(
        wall >= DAY1 + DAY_MS,
        "the month phase came before the end of the day"
    );
    assert!(
        !held,
        "the daily lists of the day were on the disk before step 4 ended"
    );
    assert!(failures(&run, Step::Write, JOB_NEW) > 0);
    seconds_until(
        &run,
        "the daily lists",
        10,
        || {},
        || daily_days(&run.telemetry()).contains(&DAY1) && !paid(&run).is_empty(),
    );
    let keys = daily_name_keys(&run.telemetry());
    assert!(keys.is_empty(), "{keys:?}");
    assert_eq!(paid(&run), [true]);
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
    run.step_until("no day owes its lists", Duration::from_secs(10), |flow| {
        flow.health().lists_owed.is_none()
    });
}

/// A start on a job file past its last month file leaves step 4 at once, and pays the debt in
/// one pass. Break: the debt is paid only at the end of the month phase of a run.
#[test]
fn a_start_past_the_last_month_file_pays_the_lists_once() {
    let mut run = with_daily(free());
    purge_names(&run);
    assert!(run.stop());
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    run.step_until("a pass of the lists", Duration::from_secs(30), |_| {
        !paid(&run).is_empty()
    });
    run.step(Duration::from_secs(5));
    assert_eq!(paid(&run), [true]);
    let keys = daily_name_keys(&run.telemetry());
    assert!(keys.is_empty(), "{keys:?}");
}

/// With the rollups off, the debt goes with no pass, as no daily lists can be written. A start
/// with the rollups on again then owes the lists, and pays them in one pass. Break: the debt
/// stays with the rollups off, so the job looks at it at each tick.
#[test]
fn the_rollups_off_then_on_pay_the_lists_once() {
    let mut run = with_daily(free());
    assert!(run.stop());
    let later = run.telemetry().join(month_path(2026, 10));
    std::fs::write(&later, later_frame(0, NOW)).unwrap();
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    assert!(run.flow().health().rollups_stopped.is_some());
    purge_names(&run);
    run.step(Duration::from_secs(5));
    assert!(paid(&run).is_empty(), "{:?}", paid(&run));
    assert!(run.flow().shared().lock().redaction.pending.job.is_some());
    assert!(run.stop());
    std::fs::remove_file(&later).unwrap();
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    run.step_until("a pass of the lists", Duration::from_secs(30), |_| {
        !paid(&run).is_empty()
    });
    run.step(Duration::from_secs(5));
    assert_eq!(paid(&run), [true]);
    assert!(run.flow().health().rollups_stopped.is_none());
}

/// A purge of the names after rows with names and clients: the job leaves step 4, and the day
/// of the rows rolls. The month file then holds a new daily lists frame of that day, whose list
/// of clients holds each client with its count, whose lists of names and of blocked names are
/// empty, and whose masks of names name no hour. Its mask of missing hours names no hour of the
/// rows. Break: no pass over the debt in a running writer, so the purge of the rollups never
/// ends and the day gets no daily lists.
#[test]
fn the_day_of_a_purge_gets_its_daily_lists_with_the_clients_and_no_name() {
    let run = Run::started();
    send_clients(&run);
    purge_names(&run);
    run.step_until("a pass of the lists", Duration::from_secs(30), |_| {
        !paid(&run).is_empty()
    });
    assert_eq!(paid(&run), [true]);
    run.step(Duration::from_secs(15 * 3_600));
    run.step_until(
        "the daily lists of the day",
        Duration::from_secs(300),
        |_| daily_days(&run.telemetry()).contains(&DAY1),
    );
    let mut found = Vec::new();
    frames_under(&run.telemetry().join("rollups"), &mut |_, body| {
        if let Body::DailyLists(daily) = body
            && daily.day == DAY1
        {
            let clients: Vec<(String, u64)> = daily
                .lists
                .clients
                .entries
                .iter()
                .map(|entry| (entry.key.to_owned(), entry.count))
                .collect();
            found.push((
                clients,
                daily.lists.names.entries.len(),
                daily.lists.blocked.entries.len(),
                daily.named,
                daily.missing,
            ));
        }
    });
    assert_eq!(found.len(), 1, "{found:?}");
    let (clients, names, blocked, named, missing) = found.pop().unwrap();
    assert_eq!(clients.len(), 10, "{clients:?}");
    assert!(clients.iter().all(|(_, count)| *count == 1), "{clients:?}");
    assert_eq!((names, blocked), (0, 0));
    assert_eq!((named[0], named[2]), (0, 0), "{named:?}");
    let hour = u32::try_from((NOW - DAY1) / HOUR).unwrap();
    assert_eq!(missing & (1 << hour), 0, "{missing:#x}");
    let keys = daily_name_keys(&run.telemetry());
    assert!(keys.is_empty(), "{keys:?}");
}

/// The write of the daily lists fails at each try once step 4 ends: the job stalls at 60 tries,
/// with the write of the daily lists in the reason, and the day still has no daily lists. Break:
/// a failed pass logs its error and counts nothing.
#[test]
fn a_write_of_the_lists_that_fails_at_each_try_stalls_the_job_at_60() {
    let run = before_midnight();
    let month = month_of_now();
    // Each write of the month file fails from the month phase on: no seal comes before the next
    // hour, so each is a write of the daily lists. A pass that a backup held writes nothing.
    purge_across_midnight(&run, || {}, {
        let (recorder, month) = (Arc::clone(&run.recorder), month.clone());
        move || {
            for _ in 0..70 {
                recorder.fail(Step::Write, &month, Errno::NOSPC);
            }
        }
    });
    // About 50 tries of step 4 and 60 of the daily lists. Each step of two seconds brings one try
    // at most, and waits for its fault, so that a loaded machine does not let the clock run ahead
    // of the tries. So step 4 takes more than 100 seconds of the clock, and a flush closes the
    // last hour of the day before the month phase: the pass after step 4 has the day to write.
    let fired = || failures(&run, Step::Write, JOB_NEW) + failures(&run, Step::Write, &month);
    let began = std::time::Instant::now();
    for _ in 0..900 {
        if stalled(&run).is_some() {
            break;
        }
        assert!(
            began.elapsed() < 3 * PATIENCE,
            "the stall: not within {:?}",
            3 * PATIENCE
        );
        let before = fired();
        run.step(Duration::from_secs(2));
        let settle = std::time::Instant::now();
        while settle.elapsed() < Duration::from_millis(300)
            && fired() == before
            && stalled(&run).is_none()
        {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    assert!(
        stalled(&run).is_some(),
        "the stall: not within 1800 seconds of the clock: {} {} {} {:?} {:?}",
        failures(&run, Step::Write, JOB_NEW),
        failures(&run, Step::Write, &month),
        tries_of(&run, LISTS),
        super::fault_tests::job_file(&run).map(|job| job.cursor),
        run.flow().health(),
    );
    assert_eq!(failures(&run, Step::Write, &month), 60);
    let why = stalled(&run).unwrap();
    assert!(why.contains(LISTS) && why.contains("60 tries"), "{why}");
    assert_eq!(tries_of(&run, LISTS), 60);
    assert!(!daily_days(&run.telemetry()).contains(&DAY1));
    // The purge ended at the first pass, so the day waits for a write and not for the purge.
    let owed = ListsOwed {
        days: 1,
        first_day: DAY1,
        held: false,
    };
    run.until("the debt of a write", |flow| {
        flow.health().lists_owed == Some(owed)
    });
}

/// The write of the daily lists fails at each of the 60 tries after step 4, and the job stalls.
/// The health says from the first failure on that the day owes its lists, and that no purge holds
/// them. A later close then writes them in the same run, and the health says that no day owes its
/// lists. Breaks: (a) the writer publishes a debt only where a purge holds it; (b) the writer
/// publishes no None.
#[test]
fn a_write_of_the_lists_that_fails_60_times_clears_at_a_later_close() {
    let run = before_midnight();
    let month = month_of_now();
    let hooks = &run.flow().shared().redaction_hooks;
    hooks.before_lists.set({
        let (recorder, month) = (Arc::clone(&run.recorder), month.clone());
        move || {
            for _ in 0..60 {
                recorder.fail(Step::Write, &month, Errno::NOSPC);
            }
        }
    });
    purge_across_midnight(&run, || {}, || {});
    let owed = ListsOwed {
        days: 1,
        first_day: DAY1,
        held: false,
    };
    // One try of the lists a second, well before the end of the first hour of the next day: no
    // seal takes a fault.
    tick_until_tried(&run);
    run.until("the debt of a write", |flow| {
        flow.health().lists_owed == Some(owed)
    });
    run.step_until("the stall", Duration::from_secs(300), |_| {
        stalled(&run).is_some()
    });
    assert_eq!(failures(&run, Step::Write, &month), 60);
    assert_eq!(tries_of(&run, LISTS), 60);
    assert!(run.flow().shared().clock.wall_ms() < DAY1 + DAY_MS + HOUR - 120_000);
    assert_eq!(run.flow().health().lists_owed, Some(owed));
    assert!(!daily_days(&run.telemetry()).contains(&DAY1));
    // The close of the first hour of the next day writes the day.
    let to_hour = DAY1 + DAY_MS + HOUR - run.flow().shared().clock.wall_ms();
    run.step(Duration::from_millis(u64::try_from(to_hour).unwrap()));
    run.step_until("no day owes its lists", Duration::from_secs(120), |flow| {
        flow.health().lists_owed.is_none()
    });
    assert!(daily_days(&run.telemetry()).contains(&DAY1));
    let keys = daily_name_keys(&run.telemetry());
    assert!(keys.is_empty(), "{keys:?}");
}

/// The write of the daily lists fails once after step 4, then works: the lists are on the disk
/// a few seconds after, with no close of an hour, and one try counted. Break: the debt clears at
/// the first failure, so the lists wait for the close of the next hour.
#[test]
fn a_write_of_the_lists_that_fails_once_goes_again_in_seconds() {
    let run = before_midnight();
    let month = month_of_now();
    purge_across_midnight(&run, || {}, || {});
    // The fault goes in at the first pass of the lists, once the close of the day wrote its
    // seal to the same month file: the next write of that file is the one of the lists.
    run.flow().shared().redaction_hooks.before_lists.set({
        let (recorder, month) = (Arc::clone(&run.recorder), month.clone());
        move || recorder.fail(Step::Write, &month, Errno::NOSPC)
    });
    step_until_job(&run, "the end of step 4", |job| months_done(&run, job));
    tick_until_tried(&run);
    seconds_until(
        &run,
        "the daily lists",
        10,
        || {},
        || daily_days(&run.telemetry()).contains(&DAY1) && paid(&run).len() == 2,
    );
    assert!(run.flow().shared().clock.wall_ms() < DAY1 + DAY_MS + HOUR);
    assert_eq!(tries_of(&run, LISTS), 1);
    let keys = daily_name_keys(&run.telemetry());
    assert!(keys.is_empty(), "{keys:?}");
    assert_eq!(paid(&run), [false, true]);
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
}

/// Step the clock by ticks until the first try of the daily lists failed.
fn tick_until_tried(run: &Run) {
    super::rewrite_tests::tick_until(run, "the first try of the lists", || {
        tries_of(run, LISTS) > 0
    });
}

/// The seal of the hour before the end of the day waits when step 4 ends, and goes on waiting
/// across three more of its deadlines: the debt waits with no try counted, and the close of
/// each deadline runs. Once the seal goes, the daily lists follow within seconds, long before
/// the next hour. Break: the job looks at the debt at each turn while the deadline of the seal
/// has passed, with no close, so the flush that tries the seal never comes.
#[test]
fn the_lists_wait_for_a_seal_that_waits_then_follow_it() {
    let run = before_midnight();
    let month = month_of_now();
    purge_across_midnight(
        &run,
        {
            let (recorder, month) = (Arc::clone(&run.recorder), month.clone());
            move || recorder.fail(Step::Write, &month, Errno::NOSPC)
        },
        || {},
    );
    step_until_job(&run, "the end of step 4", |job| months_done(&run, job));
    let each = keep_failing(&run, month.clone(), 1, 4);
    seconds_until(&run, "the daily lists", 600, each, || {
        daily_days(&run.telemetry()).contains(&DAY1)
    });
    assert_eq!(failures(&run, Step::Write, &month), 4);
    assert!(run.flow().shared().clock.wall_ms() < DAY1 + DAY_MS + HOUR);
    assert_eq!(tries_of(&run, LISTS), 0);
    let keys = daily_name_keys(&run.telemetry());
    assert!(keys.is_empty(), "{keys:?}");
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
}

/// A backup holds `rollups.lock` for its cut from the month phase on, so the pass of the daily
/// lists after step 4 finds the lock busy: 90 seconds go by with no try of the lists counted and
/// no stall, on the disk and in memory mode. Once the cut goes, the lists follow, and the next
/// pass finds every owed day written, so the debt clears, and the job ends. Break: a pass that a
/// backup held counts a try of the daily lists.
#[test]
fn the_lists_wait_for_a_backup_with_no_try() {
    for half in [None, Some(1 << 30)] {
        let run = before_midnight_in(half);
        let telemetry = run.telemetry();
        let cut: Arc<Mutex<Option<crate::backup::CutLock>>> = Arc::default();
        purge_across_midnight(&run, || {}, {
            let (cut, telemetry) = (Arc::clone(&cut), telemetry.clone());
            move || {
                crate::backup::make_lock(&telemetry).unwrap();
                *cut.lock().unwrap() = crate::backup::hold_cut(&telemetry).unwrap();
            }
        });
        step_until_job(&run, "the end of step 4", |job| months_done(&run, job));
        assert!(cut.lock().unwrap().is_some());
        for _ in 0..90 {
            run.step(Duration::from_secs(1));
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(tries_of(&run, LISTS), 0, "{half:?}");
        assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
        assert!(!daily_days(&telemetry).contains(&DAY1));
        assert!(
            paid(&run).iter().all(|written| !written),
            "{half:?}: {:?}",
            paid(&run)
        );
        drop(cut.lock().unwrap().take());
        seconds_until(
            &run,
            "the daily lists",
            30,
            || {},
            || daily_days(&telemetry).contains(&DAY1),
        );
        seconds_until(
            &run,
            "a pass that wrote every owed day",
            10,
            || {},
            || paid(&run).last() == Some(&true),
        );
        assert_eq!(tries_of(&run, LISTS), 0, "{half:?}");
        let keys = daily_name_keys(&telemetry);
        assert!(keys.is_empty(), "{keys:?}");
        super::finish_tests::open_gate(&run);
        run.step_until("the end of the job", Duration::from_secs(120), |_| {
            super::fault_tests::job_file(&run).is_none()
        });
        assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
    }
}

/// Step the clock by a tenth of a second until the job of `run` ended its step 4, and let the writer
/// end the turns of each step before the next one. A clock that runs ahead of a slow writer lets
/// it end step 4 and close the day at once, with no moment for the test between the two.
fn step_to_the_end_of_step_4(run: &Run) {
    let began = std::time::Instant::now();
    while !super::fault_tests::job_file(run).is_some_and(|job| months_done(run, &job)) {
        assert!(
            began.elapsed() < PATIENCE,
            "the end of step 4: not within {PATIENCE:?}"
        );
        run.step(Duration::from_millis(100));
        let now = run.clock.mono();
        until("the turn of the writer at the step", || {
            run.clock.writer_waits() >= now
        });
    }
}

/// After step 4, `rollups.lock` does not open: a folder takes its name. The day of [`DAY1`]
/// cannot close, so the pass of the daily lists counts a try of each look, with no wait for a
/// close that cannot come. Break: a pass that waits for the close of the day counts no try, and
/// the job never moves on.
#[test]
fn a_lock_of_the_month_files_that_does_not_open_counts_a_try_of_the_lists() {
    let run = before_midnight();
    purge_across_midnight(&run, || {}, || {});
    step_to_the_end_of_step_4(&run);
    let lock = run.telemetry().join(crate::backup::ROLLUPS_LOCK);
    let _ = std::fs::remove_file(&lock);
    std::fs::create_dir(&lock).unwrap();
    seconds_until(
        &run,
        "a try of the lists",
        30,
        || {},
        || tries_of(&run, LISTS) > 0,
    );
    assert!(!daily_days(&run.telemetry()).contains(&DAY1));
}
