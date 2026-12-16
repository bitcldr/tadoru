//! The daily lists that the purge of a job holds, where the job stops or stalls, and across a
//! crash: the health says which past days owe their lists and that a purge holds them, the log
//! warns once of the hold of a job that does not go on, and no daily list of a held day is on the
//! disk before step 4 of the job ends.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustix::io::Errno;

use super::fault_tests::{attach_again, failures, frames_under, seal_of};
use super::finish_tests::{capture, logged};
use super::lists_tests::{before_midnight, send_clients};
use super::months_tests::{DAY_MS, DAY1, daily_days, daily_name_keys};
use super::rewrite_tests::{stalled, tick_until};
use super::step_one_tests::{as_root, later_segment, unreadable_month};
use super::{JOB_FILE, job_bytes};
use crate::Column;
use crate::durable::Step;
use crate::flow::clock::Manual;
use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, free, until};
use crate::flow::writer::Writer;
use crate::frame::{Body, Job, Request};
use crate::rollup::ListsOwed;

/// The words of the warning of a job that stopped or stalled while the rollups hold the lists.
const HOLD: &str = "stopped while its purge holds the daily lists";

/// The words of the warning of the first held day of a job that stopped or stalled before it.
const LATER: &str = "a day ended while a stopped job of a redaction holds the daily lists";

/// The path of the set-aside file that the step-1 tests fail to delete, below the base.
const HOLD_FILE: &str = "telemetry/set-aside/hold";

/// The root of `run`, which each warning of its writer names: the capture of the log is shared
/// by the tests that run at once, so each look at it takes this mark.
fn root_of(run: &Run) -> String {
    run.root.path().display().to_string()
}

/// The lines of the log of `run` that hold each of `words`.
fn warned(run: &Run, words: &[&str]) -> usize {
    let root = root_of(run);
    let mut all = vec![root.as_str()];
    all.extend_from_slice(words);
    logged(&all)
}

/// Run `step` on the writer of `run` in its next wait for a turn, and give what it gives. Each
/// turn that came before that wait ended, with its publish of the health.
fn on_writer<T: Send + 'static>(
    run: &Run,
    step: impl FnOnce(&mut Writer) -> T + Send + 'static,
) -> T {
    let (answer, answered) = std::sync::mpsc::channel();
    *run.flow().shared().on_writer.lock().unwrap() = Some(Box::new(move |writer: &mut Writer| {
        let _ = answer.send(step(writer));
    }));
    answered.recv_timeout(PATIENCE).unwrap()
}

/// One past day, [`DAY1`], whose lists a purge holds.
const HELD: ListsOwed = ListsOwed {
    days: 1,
    first_day: DAY1,
    held: true,
};

/// The clients of the daily lists of `day` under `telemetry`, with the count of each.
fn daily_clients(telemetry: &std::path::Path, day: i64) -> Vec<(String, u64)> {
    let mut found = Vec::new();
    frames_under(&telemetry.join("rollups"), &mut |_, body| {
        if let Body::DailyLists(daily) = body
            && daily.day == day
        {
            found.extend(
                daily
                    .lists
                    .clients
                    .entries
                    .iter()
                    .map(|entry| (entry.key.to_owned(), entry.count)),
            );
        }
    });
    found
}

/// Whether an hourly lists frame of a segment under `telemetry` names a key of the names.
fn names_in_segments(telemetry: &std::path::Path) -> bool {
    let mut found = false;
    frames_under(&telemetry.join("log"), &mut |path, body| {
        if let Body::HourlyLists(lists) = body
            && !path.to_string_lossy().ends_with(".new")
            && (!lists.lists.names.entries.is_empty() || !lists.lists.blocked.entries.is_empty())
        {
            found = true;
        }
    });
    found
}

/// Step the clock of `run` to `at`, a second at a time.
fn step_to(run: &Run, at: i64) {
    let now = run.clock.wall_ms();
    run.step(Duration::from_millis(u64::try_from(at - now).unwrap()));
}

/// A purge whose job stalls at step 4, on DAY1, before any past day owes its lists. The log warns
/// of the hold at the stall, with no day, and the health names no day. Once the day ends, the
/// health names it as held, the log warns once of that day, and no daily list of it is on the
/// disk. After a start, the job ends, and the day has its lists with its clients and no name.
/// Breaks: (a) the writer never fills the health; (b) the warning of the first held day is
/// dropped; (c) that warning keeps no flag, so it comes again at each publish.
#[test]
fn a_job_that_stalls_after_its_purge_shows_the_held_lists_and_warns() {
    capture();
    let mut run = Run::started();
    send_clients(&run);
    let day = run.telemetry().join("log/2026/12/03");
    let was = std::fs::metadata(&day).unwrap().permissions().mode() & 0o7777;
    run.flow().shared().redaction_hooks.after_boundary.set({
        let day = day.clone();
        move || std::fs::set_permissions(&day, std::fs::Permissions::from_mode(0o777)).unwrap()
    });
    run.flow()
        .redact(Column::Name, true, "admin", NOW, PATIENCE)
        .unwrap();
    tick_until(&run, "the stall", || stalled(&run).is_some());
    std::fs::set_permissions(&day, std::fs::Permissions::from_mode(was)).unwrap();
    until("the warning of the hold", || warned(&run, &[HOLD]) == 1);
    assert_eq!(warned(&run, &[HOLD, "days="]), 0);
    // A turn ends after the warning: the day of the job is not past, so no day owes its lists.
    on_writer(&run, |_| ());
    assert_eq!(run.flow().health().lists_owed, None);
    step_to(&run, DAY1 + DAY_MS + 60_000);
    run.step_until("the held day", Duration::from_secs(120), |flow| {
        flow.health().lists_owed == Some(HELD)
    });
    let health = run.flow().health();
    assert!(health.redaction_stopped.is_some());
    assert_eq!(health.writes_stopped, None);
    assert!(!daily_days(&run.telemetry()).contains(&DAY1));
    until("the warning of the held day", || {
        warned(&run, &[LATER]) == 1
    });
    assert_eq!(warned(&run, &[LATER, "days=1"]), 1);
    run.step(Duration::from_secs(3_600));
    on_writer(&run, |_| ());
    assert_eq!(warned(&run, &[LATER]), 1);
    assert_eq!(warned(&run, &[HOLD]), 1);
    assert_eq!(run.flow().health().lists_owed, Some(HELD));
    assert!(run.stop());
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    run.step_until("the lists of the day", Duration::from_secs(120), |flow| {
        flow.health().lists_owed.is_none() && daily_days(&run.telemetry()).contains(&DAY1)
    });
    let keys = daily_name_keys(&run.telemetry());
    assert!(keys.is_empty(), "{keys:?}");
    assert_eq!(daily_clients(&run.telemetry(), DAY1).len(), 10);
}

/// A tree whose DAY1 has a seal, hourly lists with names in its segments and no daily lists, and
/// a job file of a purge of the names with no boundary. The start comes on the next day, with a
/// folder of `set-aside/` that the layer does not trust, so step 1 stops the job at once. The
/// purge stays: the health names DAY1 as held, the log warns once with that day, and no daily
/// list of DAY1 is on the disk. Breaks: (a) the stop ends the purge, which writes the lists of
/// DAY1 from hourly lists that step 4 did not clear; (b) the first warning sets no flag for the
/// held day, so the warning of a later day comes too.
#[test]
fn a_start_whose_step_1_stops_holds_the_lists_and_shows_them() {
    capture();
    let mut run = Run::started();
    send_clients(&run);
    run.step(Duration::from_secs(3_600));
    run.step_until("the seal of the hour", Duration::from_secs(120), |_| {
        seal_of(&run.telemetry(), NOW)
    });
    assert!(names_in_segments(&run.telemetry()));
    assert!(!daily_days(&run.telemetry()).contains(&DAY1));
    assert!(run.stop());
    let job = Job {
        id: 7,
        started_at: NOW,
        requests: vec![Request {
            who: "admin".to_owned(),
            at: NOW,
            number: 0,
            column: Column::Name,
            purge: true,
        }],
        deleted: Vec::new(),
        boundary: None,
        cursor: None,
        in_work: None,
        starts: 0,
        next: None,
        room: None,
        split: Vec::new(),
        gone: Vec::new(),
    };
    std::fs::write(run.telemetry().join(JOB_FILE), job_bytes(&job).unwrap()).unwrap();
    let open = run.telemetry().join("set-aside/open");
    std::fs::create_dir_all(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    step_to(&run, DAY1 + DAY_MS + HOUR);
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    run.step_until("the stop", Duration::from_secs(30), |flow| {
        flow.health().redaction_stopped.is_some()
    });
    // The turn of the stop ended: what it wrote is on the disk.
    on_writer(&run, |_| ());
    let keys = daily_name_keys(&run.telemetry());
    assert!(keys.is_empty(), "{keys:?}");
    assert!(!daily_days(&run.telemetry()).contains(&DAY1));
    run.step_until("the held day", Duration::from_secs(30), |flow| {
        flow.health().lists_owed == Some(HELD)
    });
    until("the warning of the hold", || {
        warned(&run, &[HOLD, "days=1"]) == 1
    });
    let why = run.flow().health().redaction_stopped.unwrap();
    assert!(why.contains("step 1"), "{why}");
    run.step(Duration::from_secs(5));
    on_writer(&run, |_| ());
    assert_eq!(warned(&run, &[LATER]), 0);
    assert_eq!(warned(&run, &[HOLD]), 1);
    assert_eq!(run.flow().health().lists_owed, Some(HELD));
}

/// In memory mode, a job of a purge waits in step 1 with the hold of its purge given to the
/// rollups, as a close gives it, and step 1 then stops the job. The hold of the new step does not
/// stand, so no warning of a hold comes, and the health holds no day. Break: the stop gives the
/// rollups no new hold, so they hold the lists by the old one.
#[test]
fn a_stop_at_step_1_in_memory_mode_takes_the_hold_of_its_new_step() {
    capture();
    let mut run = Run::new();
    let aside = run.telemetry().join("set-aside");
    std::fs::create_dir_all(&aside).unwrap();
    std::fs::write(aside.join("hold"), b"x").unwrap();
    attach_again(&mut run);
    for _ in 0..3 {
        run.recorder.fail(Step::Unlink, HOLD_FILE, Errno::IO);
    }
    run.rollups_bytes = Some(1 << 30);
    run.start(free());
    run.until_started();
    run.flow()
        .redact(Column::Name, true, "admin", NOW, PATIENCE)
        .unwrap();
    // One try of step 1 at each tick: the test looks between two of them.
    let began = std::time::Instant::now();
    while failures(&run, Step::Unlink, HOLD_FILE) == 0 {
        assert!(began.elapsed() < PATIENCE, "the first try of step 1");
        run.step(Duration::from_millis(50));
        let settle = std::time::Instant::now();
        while settle.elapsed() < Duration::from_millis(200)
            && failures(&run, Step::Unlink, HOLD_FILE) == 0
        {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    assert_eq!(failures(&run, Step::Unlink, HOLD_FILE), 1);
    assert!(on_writer(&run, Writer::take_hold_for_tests));
    run.step_until("the stop of the job", Duration::from_secs(10), |flow| {
        flow.health().redaction_stopped.is_some()
    });
    assert_eq!(failures(&run, Step::Unlink, HOLD_FILE), 3);
    assert!(!on_writer(&run, |writer| writer.holds_lists_for_tests()));
    assert_eq!(warned(&run, &[HOLD]), 0);
    assert!(run.flow().health().lists_owed.is_none_or(|owed| !owed.held));
}

/// A job of a purge stops at step 1 while the rollups are off, and its owed start of them failed:
/// the rollups hold nothing at the stop, so no warning comes there. The owed start then works,
/// with the purge, and the publish after it warns once of the hold. Break: only the stop and the
/// stall look at the hold.
#[test]
fn an_owed_start_after_a_stop_warns_of_the_hold_once() {
    if as_root() {
        return;
    }
    capture();
    let mut run = Run::started();
    later_segment(&mut run);
    for _ in 0..3 {
        run.recorder.fail(Step::Unlink, HOLD_FILE, Errno::IO);
    }
    run.start(free());
    run.until_started();
    assert!(run.flow().health().rollups_stopped.is_some());
    let month = unreadable_month(&run);
    run.flow()
        .redact(Column::Name, true, "admin", NOW, PATIENCE)
        .unwrap();
    run.step_until("the stop of the job", Duration::from_secs(10), |flow| {
        flow.health().redaction_stopped.is_some()
    });
    assert!(run.flow().health().rollups_stopped.is_some());
    on_writer(&run, |_| ());
    assert_eq!(warned(&run, &[HOLD]), 0);
    std::fs::remove_file(&month).unwrap();
    run.step_until("the owed start", Duration::from_secs(10), |flow| {
        flow.health().rollups_stopped.is_none()
    });
    until("the warning of the hold", || warned(&run, &[HOLD]) == 1);
    run.step(Duration::from_secs(5));
    on_writer(&run, |_| ());
    assert_eq!(warned(&run, &[HOLD]), 1);
}

/// What the first pass of the lists of a start found: the passes so far, and whether the month
/// files held the lists of DAY1 at the first.
type Passes = Arc<(AtomicUsize, Mutex<Option<bool>>)>;

/// Each crash image from the seal of step 3 of a purge, 30 seconds before the end of DAY1, to the
/// first pass of its lists, then a start on the next day. At the first pass of the lists of the start,
/// before its write, no daily list of DAY1 is on the disk: a start that wrote them from hourly
/// lists that step 4 did not clear yet would put names there. Then the day has its lists with its
/// clients and no name, and the health names no day. Some image holds hourly lists with names.
/// Breaks: (a) the start passes no purge to the rollups; (b) neither the end of step 4 nor a turn
/// where the rollups purge owes the lists, so no pass runs and the day gets none.
#[test]
fn each_crash_image_between_the_purge_and_its_end_holds_the_lists_until_step_4_ends() {
    let run = before_midnight();
    let marks = Arc::new((AtomicUsize::new(usize::MAX), AtomicUsize::new(usize::MAX)));
    let hooks = &run.flow().shared().redaction_hooks;
    hooks.after_seal.set({
        let (recorder, marks) = (Arc::clone(&run.recorder), Arc::clone(&marks));
        move || marks.0.store(recorder.mark(), Ordering::Release)
    });
    hooks.before_lists.set({
        let (recorder, marks) = (Arc::clone(&run.recorder), Arc::clone(&marks));
        move || marks.1.store(recorder.mark(), Ordering::Release)
    });
    let at = run.flow().shared().clock.wall_ms();
    run.flow()
        .redact(Column::Name, true, "admin", at, PATIENCE)
        .unwrap();
    run.step_until(
        "the first pass of the lists",
        Duration::from_secs(120),
        |_| marks.1.load(Ordering::Acquire) != usize::MAX,
    );
    let (from, to) = (
        marks.0.load(Ordering::Acquire),
        marks.1.load(Ordering::Acquire),
    );
    assert!(from < to, "{from} {to}");
    let wall = run
        .flow()
        .shared()
        .clock
        .wall_ms()
        .max(DAY1 + DAY_MS + 60_000);
    let job_path = format!("telemetry/{JOB_FILE}");
    let mut seen = std::collections::BTreeSet::new();
    let (mut images, mut qualified) = (0, 0);
    run.recorder.each_image(from, &mut |image| {
        if image.cut > to || image.file(&job_path).is_none() {
            return;
        }
        // An image whose job file, month files and segments are those of an image seen before
        // gives the same start. A start trusts no `.new`.
        let key: Vec<_> = image
            .tree()
            .iter()
            .filter(|(path, _)| {
                (path.starts_with("telemetry/rollups/") || path.starts_with("telemetry/log/"))
                    && !path.ends_with(".new")
                    || path.as_str() == job_path
            })
            .map(|(path, entry)| (path.clone(), entry.clone()))
            .collect();
        if !seen.insert(key) {
            return;
        }
        images += 1;
        let mut cut = Run::new();
        cut.clock = Manual::at(wall);
        image.write_to(cut.root.path()).unwrap();
        if names_in_segments(&cut.telemetry()) {
            qualified += 1;
        }
        attach_again(&mut cut);
        // The month files wait for a cut of a backup until the hook of the first pass is set, so
        // no write of the start comes before it.
        crate::backup::make_lock(&cut.telemetry()).unwrap();
        let held = crate::backup::hold_cut(&cut.telemetry()).unwrap();
        cut.start(free());
        cut.until_started();
        let passes: Passes = Arc::default();
        cut.flow().shared().redaction_hooks.before_lists.every({
            let (passes, telemetry) = (Arc::clone(&passes), cut.telemetry());
            move || {
                if passes.0.fetch_add(1, Ordering::AcqRel) == 0 {
                    *passes.1.lock().unwrap() = Some(daily_days(&telemetry).contains(&DAY1));
                }
            }
        });
        drop(held);
        let said = image.describe().to_owned();
        cut.step_until("the lists of the day", Duration::from_secs(300), |flow| {
            passes.0.load(Ordering::Acquire) >= 1
                && flow.health().lists_owed.is_none()
                && daily_days(&cut.telemetry()).contains(&DAY1)
        });
        assert!(passes.0.load(Ordering::Acquire) >= 1, "{said}");
        assert_eq!(*passes.1.lock().unwrap(), Some(false), "{said}");
        let keys = daily_name_keys(&cut.telemetry());
        assert!(keys.is_empty(), "{said}: {keys:?}");
        assert_eq!(daily_clients(&cut.telemetry(), DAY1).len(), 10, "{said}");
    });
    eprintln!("{images} images started, {qualified} with names in the hourly lists of a segment");
    assert!(images > 1, "{images}");
    assert!(qualified >= 1, "{qualified} of {images}");
}
