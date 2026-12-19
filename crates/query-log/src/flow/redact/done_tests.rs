//! The claims of a redaction once its job is done: what a raw walk of the store finds, what each
//! kind of job keeps, the starts across its cuts, and the job that comes next.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::time::{Duration, Instant};

use super::fault_tests::{
    RAW_VALUE, attach_again, frames_under, job_file, raw_value_under, step_until_job, synced,
};
use super::finish_tests::{ask, dirt, open_gate, records, shut_gate, until_done, with_rows};
use super::months_tests::{daily_days, daily_name_keys, months_done, with_daily};
use super::rewrite_tests::{cleared, stalled, tick_until};
use super::walk_tests::{Cleared as Gone, Needles, walk};
use super::{Cleared, JOB_FILE};
use crate::Column;
use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, free, send, step_shown, taken};
use crate::frame::Body;
use crate::rollup::hour_of;

/// The names of `names` that the walk of the store above `telemetry` finds: in each field of each
/// row, in the names of each trailer, in the unpacked bytes of each frame of rows or of a trailer,
/// and in the raw bytes of each file that is not a file of frames, the part with its side files
/// among them. With `rollups`, the walk takes the keys of the lists too: a clear with no purge
/// keeps the names there. A span that the walk does not decode is unpacked where it can be, and
/// searched by its raw bytes.
fn names_under(telemetry: &Path, names: &[String], rollups: bool) -> Vec<String> {
    let needles = Needles {
        names: names.to_vec(),
        ..Needles::default()
    };
    let cleared = Gone {
        line: 0,
        rows: Vec::new(),
        lists: if rollups {
            vec![Column::Name]
        } else {
            Vec::new()
        },
        through: None,
    };
    walk(telemetry.parent().unwrap(), &needles, &cleared).found
}

/// The names of the rows that [`with_rows`] sends.
fn sent_names() -> Vec<String> {
    (0..10).map(|n| format!("host-{n}.example")).collect()
}

/// Ask the purge of the names at the time of the clock of `run`, and step until step 4 passed
/// each month file.
fn purge(run: &Run) -> super::Ticket {
    let at = run.flow().shared().clock.wall_ms();
    let ticket = run
        .flow()
        .redact(Column::Name, true, "admin", at, PATIENCE)
        .unwrap();
    step_until_job(run, "the end of step 4", |job| months_done(run, job));
    ticket
}

/// 12c-2: after `Done`, the walk reads each file of the store and the part beside it with its
/// `-wal` and `-shm`, and each frame, also one that does not read: no field of the name of a row
/// sent before the request stands, nor such a name in a trailer, in the unpacked bytes of a frame
/// or in the raw bytes of a `.new` of the log that held one. Each name of a trailer is a name of
/// a row of its segment, and the walk meets no span that it does not decode. No `.new` or job file
/// stands. Breaks: neither step 1 nor step 5 deletes a `.new`; the trailer of a segment written
/// again keeps the names of the rows before their clear.
#[test]
fn after_done_a_raw_walk_finds_no_cleared_value() {
    let mut run = with_rows();
    assert!(run.stop());
    let mut held = b"host-3.example ".to_vec();
    held.extend_from_slice(RAW_VALUE);
    std::fs::write(run.telemetry().join("log/held.seg.new"), held).unwrap();
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    let ticket = ask(&run, "admin");
    open_gate(&run);
    assert_eq!(until_done(&run, ticket), Cleared { record_lost: false });
    let found = names_under(&run.telemetry(), &sent_names(), false);
    assert!(found.is_empty(), "{found:?}");
    let needles = Needles {
        names: sent_names(),
        ..Needles::default()
    };
    let cleared = Gone {
        line: u64::MAX,
        rows: vec![Column::Name],
        lists: Vec::new(),
        through: Some(u64::MAX),
    };
    walk(run.root.path(), &needles, &cleared).assert_clean(&[], "after Done");
    assert!(raw_value_under(&run.telemetry()).is_empty());
    assert!(
        dirt(&run.telemetry()).is_empty(),
        "{:?}",
        dirt(&run.telemetry())
    );
    assert!(run.stop());
    let found = names_under(&run.telemetry(), &sent_names(), false);
    assert!(found.is_empty(), "{found:?}");
}

/// 12c-3: the claims of each kind of job. A clear with no purge keeps the daily lists of the
/// rollups, and a purge leaves no name in them. A row sent once the job passed its pause keeps
/// its name, and each row before it has none. Break: the clear with no purge takes the names of
/// the lists too.
#[test]
fn each_kind_of_job_keeps_what_it_claims() {
    let run = with_daily(free());
    let kept = daily_name_keys(&run.telemetry());
    assert!(!kept.is_empty());
    let ticket = ask(&run, "admin");
    step_until_job(&run, "the end of step 4", cleared);
    let wall = run.flow().shared().clock.wall_ms();
    send(&run, 500, 1, wall);
    taken(&run);
    synced(&run);
    open_gate(&run);
    until_done(&run, ticket);
    assert_eq!(
        daily_name_keys(&run.telemetry()),
        kept,
        "a clear keeps the lists"
    );
    let early: Vec<String> = (0..15).map(|n| format!("host-{n}.example")).collect();
    let mut late = Vec::new();
    let mut named = Vec::new();
    frames_under(&run.telemetry().join("log"), &mut |_, body| {
        if let Body::Rows(rows) = body {
            for row in rows.iter() {
                if let Some(name) = row.name.as_ref() {
                    let name = name.to_string();
                    if name.contains("host-500.") {
                        late.push(name);
                    } else if early.iter().any(|early| name.contains(early.as_str())) {
                        named.push(name);
                    }
                }
            }
        }
    });
    assert!(named.is_empty(), "{named:?}");
    assert_eq!(late.len(), 1, "the row after the pause keeps its name");
    // The gate holds the purge after its step 4 again, so the look for the end of step 4 finds
    // the job file before the job ends and deletes it.
    shut_gate(&run);
    let ticket = purge(&run);
    open_gate(&run);
    until_done(&run, ticket);
    let keys = daily_name_keys(&run.telemetry());
    assert!(keys.iter().all(|key| !kept.contains(key)), "{keys:?}");
}

/// 12c-4: a job file that does not read: the start clears both columns with a purge, to the end,
/// with a record of each column. Break: the job of a file that does not read clears the names
/// alone.
#[test]
fn a_job_file_that_does_not_read_clears_both_columns_with_a_purge() {
    let mut run = with_daily(free());
    assert!(run.stop());
    std::fs::write(run.telemetry().join(JOB_FILE), b"no frame of a job").unwrap();
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    open_gate(&run);
    let began = Instant::now();
    while job_file(&run).is_some() || std::fs::metadata(run.telemetry().join(JOB_FILE)).is_ok() {
        assert!(
            began.elapsed() < PATIENCE,
            "the end of the job: {:?}",
            stalled(&run)
        );
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(2));
    }
    let records = records(&run);
    let mut columns: Vec<_> = records
        .iter()
        .map(|record| (record.who.clone(), record.column))
        .collect();
    columns.sort_by_key(|(_, column)| matches!(column, Column::Client));
    assert_eq!(
        columns,
        [
            ("start".to_owned(), Column::Name),
            ("start".to_owned(), Column::Client)
        ]
    );
    assert!(daily_name_keys(&run.telemetry()).is_empty());
    let found = names_under(&run.telemetry(), &sent_names(), true);
    assert!(found.is_empty(), "{found:?}");
}

/// The name of the question of the next hour of [`with_next_hour`], as a key of a list.
const NEXT_NAME: &str = "host-5.example.";

/// The client of the question of the next hour of [`with_next_hour`], as a key of a list.
const NEXT_CLIENT: &str = "192.0.2.6";

/// A run with five questions of the hour of [`NOW`] and, in the same frame, which is the last
/// frame before the line of a job that comes next, one question of the next hour. Each comes
/// from a client of its own. The writer can flush between the two hours, so a run whose rows
/// went into two frames goes, and a fresh run takes its place.
fn with_next_hour() -> Run {
    for _ in 0..10 {
        let run = crate::flow::testing::Run::started();
        record_with_clients(&run, 0, 5, NOW + 1_000);
        record_with_clients(&run, 5, 1, NOW + HOUR + 1_000);
        taken(&run);
        synced(&run);
        let mut together = false;
        frames_under(&run.telemetry().join("log"), &mut |_, body| {
            if let Body::Rows(rows) = body {
                let ats: Vec<i64> = rows.iter().map(|row| row.at).collect();
                together |= ats.contains(&(NOW + 1_000)) && ats.contains(&(NOW + HOUR + 1_000));
            }
        });
        if together {
            return run;
        }
    }
    panic!("the two hours are in two frames in 10 runs");
}

/// The keys of the names and of the clients in the hourly lists of `hour` under `telemetry`,
/// by a raw walk of the log and of the month files.
fn hourly_keys(telemetry: &Path, hour: i64) -> (Vec<String>, Vec<String>) {
    let (mut names, mut clients) = (Vec::new(), Vec::new());
    for folder in ["log", "rollups"] {
        frames_under(&telemetry.join(folder), &mut |_, body| {
            if let Body::HourlyLists(lists) = body
                && lists.hour == hour
            {
                names.extend(lists.lists.names.entries.iter().map(|e| e.key.to_owned()));
                names.extend(lists.lists.blocked.entries.iter().map(|e| e.key.to_owned()));
                clients.extend(lists.lists.clients.entries.iter().map(|e| e.key.to_owned()));
            }
        });
    }
    (names, clients)
}

/// The questions and the devices of each seal of `hour` under `telemetry`.
fn sealed_hour(telemetry: &Path, hour: i64) -> Vec<(u64, u64)> {
    let mut seals = Vec::new();
    frames_under(&telemetry.join("rollups"), &mut |_, body| {
        if let Body::Seal(seal) = body
            && seal.hour == hour
            && seal.hours == 1
        {
            seals.push((seal.counters.queries, seal.devices));
        }
    });
    seals
}

/// 12c-7: a purge of the names cut in step 4, before step 4 wrote any segment again, then a
/// start. The start counts the question of the next hour again from the last frame before the
/// line, and the close of that hour writes no list with its name, before `Done` and after it.
/// After `Done` and the close of the day, no daily list holds a name. Break: a start past step 4
/// passes no purge to the rollups.
#[test]
fn a_start_in_step_4_of_a_purge_writes_no_list_of_a_segment_not_cleared() {
    let mut run = with_next_hour();
    run.flow()
        .shared()
        .redaction_hooks
        .before_check
        .set(|| panic!("a cut in step 4"));
    let at = run.flow().shared().clock.wall_ms();
    let ticket = run
        .flow()
        .redact(Column::Name, true, "admin", at, PATIENCE)
        .unwrap();
    run.until("the writes stop", |flow| {
        flow.health().writes_stopped.is_some()
    });
    assert!(run.stop());
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    run.step(Duration::from_secs(2 * 3_600));
    run.step_until(
        "the seal of the next hour",
        Duration::from_secs(600),
        |_| !sealed_hour(&run.telemetry(), NOW + HOUR).is_empty(),
    );
    let (names, _) = hourly_keys(&run.telemetry(), NOW + HOUR);
    assert!(!names.iter().any(|name| name == NEXT_NAME), "{names:?}");
    open_gate(&run);
    until_done(&run, ticket);
    let (names, _) = hourly_keys(&run.telemetry(), NOW + HOUR);
    assert!(!names.iter().any(|name| name == NEXT_NAME), "{names:?}");
    run.step(Duration::from_secs(14 * 3_600));
    run.step_until(
        "the daily lists of the day",
        Duration::from_secs(600),
        |_| !daily_days(&run.telemetry()).is_empty(),
    );
    let keys = daily_name_keys(&run.telemetry());
    assert!(keys.is_empty(), "{keys:?}");
}

/// Stop `run` and start it again, then step its clock until the seal of the hour after the hour
/// of [`NOW`].
fn sealed_next_hour_after_a_start(run: &mut Run) {
    assert!(run.stop());
    attach_again(run);
    run.start(free());
    run.until_started();
    run.step(Duration::from_secs(2 * 3_600));
    run.step_until(
        "the seal of the next hour",
        Duration::from_secs(600),
        |_| !sealed_hour(&run.telemetry(), NOW + HOUR).is_empty(),
    );
}

/// 12c-14: a purge of the names and of the clients, with the question of the next hour in the
/// last frame before the line, and a cut after step 4, then a start. The start counts that
/// question again: the seal of the next hour has it in its counters, with no name and no device.
/// The control, the same run with no job, seals it with its device, its name and its client.
/// Breaks: the replay of the start keeps the keys of a frame up to the boundary; the start counts
/// from its last seal alone.
#[test]
fn a_start_after_step_4_counts_the_next_hour_with_no_name_and_no_device() {
    let mut control = with_next_hour();
    sealed_next_hour_after_a_start(&mut control);
    assert_eq!(sealed_hour(&control.telemetry(), NOW + HOUR), vec![(1, 1)]);
    let (names, clients) = hourly_keys(&control.telemetry(), NOW + HOUR);
    assert_eq!(
        (names, clients),
        (vec![NEXT_NAME.to_owned()], vec![NEXT_CLIENT.to_owned()])
    );
    drop(control);
    let mut run = with_next_hour();
    let at = run.flow().shared().clock.wall_ms();
    let tickets = [Column::Name, Column::Client].map(|column| {
        run.flow()
            .redact(column, true, "admin", at, PATIENCE)
            .unwrap()
    });
    assert_eq!(tickets[0].job, tickets[1].job);
    let job = step_until_job(&run, "the end of step 4", cleared);
    assert_eq!(job.boundary.unwrap().due.map(|due| due.hour), Some(NOW));
    sealed_next_hour_after_a_start(&mut run);
    assert_eq!(sealed_hour(&run.telemetry(), NOW + HOUR), vec![(1, 0)]);
    let (names, clients) = hourly_keys(&run.telemetry(), NOW + HOUR);
    assert_eq!(
        (names.len(), clients.len()),
        (0, 0),
        "{names:?} {clients:?}"
    );
    open_gate(&run);
    for ticket in tickets {
        assert_eq!(until_done(&run, ticket), Cleared { record_lost: false });
    }
    assert_eq!(sealed_hour(&run.telemetry(), NOW + HOUR), vec![(1, 0)]);
}

/// The day, the keys of the names and the keys of the clients of each daily list under
/// `telemetry`, by a raw walk of the month files.
fn daily_lists(telemetry: &Path) -> Vec<(i64, usize, usize)> {
    let mut days = Vec::new();
    frames_under(&telemetry.join("rollups"), &mut |_, body| {
        if let Body::DailyLists(daily) = body {
            days.push((
                daily.day,
                daily.lists.names.entries.len() + daily.lists.blocked.entries.len(),
                daily.lists.clients.entries.len(),
            ));
        }
    });
    days.sort_unstable();
    days
}

/// Send `count` rows at `at` from the number `from`, each with the name `host-<n>.example.` and
/// the client `192.0.2.<n + 1>`.
fn record_with_clients(run: &Run, from: u64, count: u64, at: i64) {
    let feed = run.flow().feed();
    for n in from..from + count {
        let mut facts = crate::testing::facts(at, 1, 0, crate::Source::Cache);
        facts.name = Some(crate::testing::name(&format!("host-{n}.example.")));
        facts.client = Some(std::net::IpAddr::from([192, 0, 2, (n % 250) as u8 + 1]));
        feed.record_stamped(crate::QueryRow::new(facts, crate::Privacy::STORE_ALL));
    }
}

/// [`record_with_clients`], then wait until each row is synced.
fn send_with_clients(run: &Run, from: u64, count: u64, at: i64) {
    record_with_clients(run, from, count, at);
    taken(run);
    synced(run);
}

/// [`with_daily`] with a client on each row: rows of the day of [`NOW`], the close of that day,
/// and rows of the next day.
fn with_daily_clients(keep_out: std::sync::Arc<dyn crate::KeepBackupsOut>) -> Run {
    let mut run = crate::flow::testing::Run::new();
    run.start(keep_out);
    run.until_started();
    send_with_clients(&run, 0, 10, NOW);
    run.step(Duration::from_secs(15 * 3_600));
    run.step_until(
        "the daily lists of the day",
        Duration::from_secs(120),
        |_| daily_days(&run.telemetry()).contains(&super::months_tests::DAY1),
    );
    send_with_clients(&run, 10, 5, NOW + 15 * HOUR);
    assert!(!daily_name_keys(&run.telemetry()).is_empty());
    run
}

/// The keys of `column` of each daily list under `telemetry`, by a raw walk of the month files.
fn daily_keys(telemetry: &Path, column: Column) -> Vec<String> {
    match column {
        Column::Name => daily_name_keys(telemetry),
        Column::Client => {
            let mut keys = Vec::new();
            frames_under(&telemetry.join("rollups"), &mut |_, body| {
                if let Body::DailyLists(daily) = body {
                    keys.extend(daily.lists.clients.entries.iter().map(|e| e.key.to_owned()));
                }
            });
            keys
        }
    }
}

/// The key of `column` of the row `n` of [`with_daily_clients`].
fn daily_key(column: Column, n: u64) -> String {
    match column {
        Column::Name => format!("host-{n}.example."),
        Column::Client => format!("192.0.2.{}", n % 250 + 1),
    }
}

/// 12c-13 for `column`: the hour of the rows of the second day of [`with_daily_clients`] closes
/// with their keys in its hourly lists, then a purge of the column, in whose step 4 the clock
/// passes the end of that day, so its close comes while the purge holds the daily lists. Then the
/// close of an hour, the close of a day and a start: none writes a cleared key back into the
/// rollups, and the daily lists of both days stand, with the keys of the other column and none of
/// the purged one. Break: the purge of a daily lists frame keeps the keys of the clients.
fn no_close_after_a_purge_writes_a_cleared_value_back(column: Column) {
    let held = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut run = with_daily_clients(crate::flow::testing::switch(std::sync::Arc::clone(&held)));
    let second = super::months_tests::DAY1 + super::months_tests::DAY_MS;
    run.step(Duration::from_secs(2 * 3_600));
    run.step_until("the seal of the hour", Duration::from_secs(600), |_| {
        super::fault_tests::seal_of(&run.telemetry(), NOW + 15 * HOUR)
    });
    assert!(!daily_keys(&run.telemetry(), column).is_empty());
    // At the first segment of step 4, a backup takes the lock, so step 4 waits while the flushes
    // go on, and the clock passes the end of the second day.
    run.flow().shared().redaction_hooks.before_check.set({
        let (clock, held) = (
            std::sync::Arc::clone(&run.clock),
            std::sync::Arc::clone(&held),
        );
        move || {
            held.store(true, std::sync::atomic::Ordering::Release);
            clock.step(Duration::from_secs(24 * 3_600));
        }
    });
    let at = run.flow().shared().clock.wall_ms();
    let ticket = run
        .flow()
        .redact(column, true, "admin", at, PATIENCE)
        .unwrap();
    tick_until(&run, "the backup in step 4", || {
        held.load(std::sync::atomic::Ordering::Acquire)
    });
    for _ in 0..60 {
        run.step(Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(2));
    }
    let keys = daily_keys(&run.telemetry(), column);
    assert!(
        !keys
            .iter()
            .any(|key| (10..15).any(|n| *key == daily_key(column, n))),
        "{keys:?}"
    );
    held.store(false, std::sync::atomic::Ordering::Release);
    step_until_job(&run, "the end of step 4", |job| months_done(&run, job));
    open_gate(&run);
    until_done(&run, ticket);
    run.step(Duration::from_secs(3_600));
    run.step(Duration::from_secs(24 * 3_600));
    run.step_until(
        "the daily lists of the second day",
        Duration::from_secs(600),
        |_| daily_days(&run.telemetry()).contains(&second),
    );
    let keys = daily_keys(&run.telemetry(), column);
    assert!(keys.is_empty(), "{keys:?}");
    let days = daily_lists(&run.telemetry());
    for day in [super::months_tests::DAY1, second] {
        assert!(
            days.iter().any(|&(at, names, clients)| at == day
                && match column {
                    Column::Name => names == 0 && clients > 0,
                    Column::Client => names > 0 && clients == 0,
                }),
            "{day}: {days:?}"
        );
    }
    assert!(run.stop());
    run.start(free());
    run.until_started();
    run.step(Duration::from_secs(HOUR as u64 / 1_000));
    let keys = daily_keys(&run.telemetry(), column);
    assert!(keys.is_empty(), "{keys:?}");
    let needles = kinds_needles(column, true);
    let cleared = Gone {
        line: 0,
        rows: Vec::new(),
        lists: vec![column],
        through: None,
    };
    let found = walk(run.root.path(), &needles, &cleared).found;
    assert!(found.is_empty(), "{found:#?}");
}

/// 12c-13 for the names.
#[test]
fn no_close_after_a_purge_writes_a_cleared_name_back() {
    no_close_after_a_purge_writes_a_cleared_value_back(Column::Name);
}

/// 12c-13 for the clients.
#[test]
fn no_close_after_a_purge_writes_a_cleared_client_back() {
    no_close_after_a_purge_writes_a_cleared_value_back(Column::Client);
}

/// The write of the `.new` of the first segment, as the tries name it.
const NEW_1: &str = "the write of the .new of segment 1";

/// 12c-13b: the hour of [`NOW`] closes with the names of its rows in its hourly lists, before
/// the end of its day. Then a purge of the names, cut in step 4 before any segment is written
/// again, and a start, so the rollups hold no hour in memory and the lists of the day come from
/// the hourly lists in the segments, which still hold the names. The write of the `.new` of the
/// first segment fails 30 times, so step 4 stays at that segment with its hold, while the clock
/// passes the end of that day: no daily list holds a cleared name. After `Done`, the list of the
/// day stands with its clients and no name. Break: the debt of the lists paid before step 4 ends.
#[test]
fn a_start_in_step_4_holds_the_daily_lists_of_a_day_sealed_before_the_cut() {
    let mut run = Run::started();
    send_with_clients(&run, 0, 10, NOW);
    run.step(Duration::from_secs(2 * 3_600));
    run.step_until("the seal of the hour", Duration::from_secs(600), |_| {
        super::fault_tests::seal_of(&run.telemetry(), NOW)
    });
    assert!(daily_days(&run.telemetry()).is_empty());
    let (names, _) = hourly_keys(&run.telemetry(), NOW);
    assert_eq!(names.len(), 10, "{names:?}");
    run.flow()
        .shared()
        .redaction_hooks
        .before_check
        .set(|| panic!("a cut in step 4"));
    let at = run.flow().shared().clock.wall_ms();
    let ticket = run
        .flow()
        .redact(Column::Name, true, "admin", at, PATIENCE)
        .unwrap();
    run.until("the writes stop", |flow| {
        flow.health().writes_stopped.is_some()
    });
    assert!(run.stop());
    attach_again(&mut run);
    let (_, (first, _, _)) = super::rewrite_tests::sealed(&run)
        .into_iter()
        .next()
        .unwrap();
    let new = format!("telemetry/{first}.new");
    for _ in 0..30 {
        run.recorder
            .fail(crate::durable::Step::Write, &new, rustix::io::Errno::IO);
    }
    run.start(free());
    run.until_started();
    let tries = || super::rewrite_tests::tries_of(&run, NEW_1);
    tick_until(&run, "the first failed try of step 4", || tries() >= 1);
    run.clock.step(Duration::from_secs(24 * 3_600));
    for _ in 0..10 {
        run.step(Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(tries() < 30, "{}", tries());
    let job = job_file(&run).unwrap();
    assert!(job.cursor.is_none(), "{job:?}");
    let sent: Vec<String> = (0..10).map(|n| format!("host-{n}.example.")).collect();
    let keys = daily_name_keys(&run.telemetry());
    assert!(!keys.iter().any(|key| sent.contains(key)), "{keys:?}");
    step_until_job(&run, "the end of step 4", |job| months_done(&run, job));
    open_gate(&run);
    assert_eq!(until_done(&run, ticket), Cleared { record_lost: false });
    run.step_until(
        "the daily lists of the day",
        Duration::from_secs(600),
        |_| daily_days(&run.telemetry()).contains(&super::months_tests::DAY1),
    );
    let keys = daily_name_keys(&run.telemetry());
    assert!(keys.is_empty(), "{keys:?}");
    let days = daily_lists(&run.telemetry());
    assert!(
        days.iter()
            .any(|&(day, names, clients)| day == super::months_tests::DAY1
                && names == 0
                && clients > 0),
        "{days:?}"
    );
}

/// 12b-32: job A ends its step 6 with job B queued, then a cut just after the change-over and a
/// start: B goes on from step 1 with its own line, and both end. A raw walk after `Done` finds no
/// cleared name. Break: the change-over keeps the boundary of the job.
#[test]
fn a_cut_after_the_change_over_starts_the_next_job_from_step_1() {
    let mut run = with_rows();
    let first = ask(&run, "admin");
    let job = step_until_job(&run, "the end of step 4", cleared);
    send(&run, 20, 5, NOW);
    taken(&run);
    synced(&run);
    let second = ask(&run, "other");
    assert_ne!(first.job, second.job);
    run.flow()
        .shared()
        .redaction_hooks
        .before_publish
        .set(|| panic!("a cut after the change-over"));
    open_gate(&run);
    run.until("the writes stop", |flow| {
        flow.health().writes_stopped.is_some()
    });
    assert!(run.stop());
    let next = job_file(&run).unwrap();
    assert_eq!(next.id, second.job);
    assert_eq!(
        (next.boundary, next.cursor, next.deleted.len()),
        (None, None, 0)
    );
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    let after = step_until_job(&run, "the boundary of the next job", |job| {
        job.boundary.is_some()
    });
    assert!(
        after.boundary.unwrap().line > job.boundary.unwrap().line,
        "{:?} {:?}",
        after.boundary,
        job.boundary
    );
    open_gate(&run);
    assert_eq!(until_done(&run, second), Cleared { record_lost: false });
    assert_eq!(
        run.flow().wait_redaction(first, Duration::ZERO),
        super::Outcome::Done(Cleared { record_lost: false })
    );
    let mut names = sent_names();
    names.extend((20..25).map(|n| format!("host-{n}.example")));
    let found = names_under(&run.telemetry(), &names, false);
    assert!(found.is_empty(), "{found:?}");
    assert!(
        dirt(&run.telemetry()).is_empty(),
        "{:?}",
        dirt(&run.telemetry())
    );
}

/// A cut of 12b-19: the hook that panics on the writer, as a cut there.
#[derive(Clone, Copy, Debug)]
enum Cut {
    AfterBoundary,
    InStepThree,
    InStepFour,
    AfterRecord,
}

/// Arm `cut` on `run`.
fn arm(run: &Run, cut: Cut) {
    let hooks = &run.flow().shared().redaction_hooks;
    match cut {
        Cut::AfterBoundary => hooks
            .after_boundary
            .set(|| panic!("a cut after the boundary")),
        Cut::InStepThree => hooks.in_step_three.set(|| panic!("a cut in step 3.3")),
        Cut::InStepFour => hooks.before_check.set(|| panic!("a cut in step 4")),
        Cut::AfterRecord => crate::part::hooks::around_record(
            &super::finish_tests::part_file(run),
            || {},
            || panic!("a cut after the record"),
        ),
    }
}

/// The row `n` of the tests of each cut at `at`, with every field of both columns: a name, an
/// upstream, a rule, a chain and a path, and a client with its name and its group, a peer and a
/// transport. An even row is blocked, with the name and the group of its block too. Each text
/// ends in `-x` or `:53`, so no value of one row is a part of a value of another.
fn every_field_row(n: u64, at: i64) -> crate::QueryRow {
    let octet = u8::try_from(n % 250).unwrap() + 1;
    let blocked = n.is_multiple_of(2);
    let source = if blocked {
        crate::Source::Blocked
    } else {
        crate::Source::Forwarded
    };
    let mut facts = crate::testing::facts(at, 1, 0, source);
    facts.name = Some(crate::testing::name(&format!("host-{n}.example.")));
    facts.client = Some(std::net::IpAddr::from([192, 0, 2, octet]));
    facts.client_name = Some(crate::testing::client(&format!("kitchen-{n}-x")));
    facts.client_group = Some(crate::testing::group(&format!("kids-{n}-x")));
    facts.via = Some(std::net::IpAddr::from([198, 51, 100, octet]));
    facts.upstream = Some(crate::testing::upstream(&format!("203.0.113.{octet}:53")));
    facts.block_rule = Some(format!("rule-{n}-x"));
    facts.chain = Some(format!("chain-{n}-x"));
    facts.path = Some(format!("/path-{n}-x"));
    facts.transport = Some(tadoru_core::Transport::Tls);
    if blocked {
        facts.block_list = Some("list".to_owned());
        facts.block_name = Some(format!("blocked-{n}-x.example."));
        facts.block_group = Some(crate::testing::group(&format!("bgroup-{n}-x")));
    }
    crate::QueryRow::new(facts, crate::Privacy::STORE_ALL)
}

/// Record the rows `numbers` of [`every_field_row`] at `at`.
fn record_every_field(run: &Run, numbers: impl IntoIterator<Item = u64>, at: i64) {
    let feed = run.flow().feed();
    for n in numbers {
        feed.record_stamped(every_field_row(n, at));
    }
}

/// The rows of a run of [`each_cut_of_a_job_of`] that the fixture syncs: 0 to 9 at [`NOW`], and
/// with `daily`, 10 to 14 on the next day, past the close of the day of [`NOW`].
fn synced_rows(daily: bool) -> std::ops::Range<u64> {
    if daily { 0..15 } else { 0..10 }
}

/// The rows that wait in the queue at the request: 20 and 21 in the hour of the clock, and 22
/// in the next hour, in the same frame.
const QUEUED_ROWS: [u64; 3] = [20, 21, 22];

/// A started run with the rows of [`synced_rows`], each synced, then the rows of
/// [`QUEUED_ROWS`] with no sync: they wait at the hour of the clock, the last in the next hour.
/// Where `queued` is false, the run has no row of the queue, as after a cut that lost them. The
/// hour of the clock.
fn every_field_fixture(daily: bool, queued: bool) -> (Run, i64) {
    let mut run = Run::new();
    run.start(free());
    run.until_started();
    record_every_field(&run, 0..10, NOW);
    taken(&run);
    synced(&run);
    if daily {
        run.step(Duration::from_secs(15 * 3_600));
        run.step_until(
            "the daily lists of the day",
            Duration::from_secs(120),
            |_| daily_days(&run.telemetry()).contains(&super::months_tests::DAY1),
        );
        record_every_field(&run, 10..15, NOW + 15 * HOUR);
        taken(&run);
        synced(&run);
    }
    let at = run.flow().shared().clock.wall_ms();
    let hour = hour_of(at);
    if queued {
        record_every_field(&run, QUEUED_ROWS[..2].iter().copied(), at);
        record_every_field(&run, [QUEUED_ROWS[2]], hour + HOUR + 30_000);
        let shared = std::sync::Arc::clone(run.flow().shared());
        crate::flow::testing::until("the rows wait in the queue", || shared.pending() > 0);
    }
    (run, hour)
}

/// The needles of `column` of the rows `numbers` of [`every_field_row`]: each value of each
/// field of the column.
fn every_field_needles(column: Column, numbers: impl IntoIterator<Item = u64>) -> Needles {
    let mut needles = Needles::default();
    for n in numbers {
        let octet = n % 250 + 1;
        match column {
            Column::Name => needles.names.extend([
                format!("host-{n}.example."),
                format!("203.0.113.{octet}:53"),
                format!("rule-{n}-x"),
                format!("chain-{n}-x"),
                format!("/path-{n}-x"),
                format!("blocked-{n}-x.example."),
            ]),
            Column::Client => {
                needles.addresses.extend([
                    format!("192.0.2.{octet}")
                        .parse::<std::net::IpAddr>()
                        .unwrap(),
                    format!("198.51.100.{octet}")
                        .parse::<std::net::IpAddr>()
                        .unwrap(),
                ]);
                needles.client_texts.extend([
                    format!("kitchen-{n}-x"),
                    format!("kids-{n}-x"),
                    format!("bgroup-{n}-x"),
                ]);
            }
        }
    }
    needles
}

/// The needles of `column` of the rows of [`with_daily_clients`], for 12c-13.
fn kinds_needles(column: Column, _daily: bool) -> Needles {
    let mut needles = Needles::default();
    for n in 0..15 {
        match column {
            Column::Name => needles.names.push(format!("host-{n}.example.")),
            Column::Client => needles.addresses.push(std::net::IpAddr::from([
                192,
                0,
                2,
                u8::try_from(n % 250).unwrap() + 1,
            ])),
        }
    }
    needles
}

/// Add the counters `more` to `total`.
fn add_counters(total: &mut crate::frame::Counters, more: &crate::frame::Counters) {
    total.queries += more.queries;
    total.blocked += more.blocked;
    total.cached += more.cached;
    total.failed += more.failed;
    total.failures += more.failures;
    total.authoritative += more.authoritative;
    for (sum, add) in total.sources.iter_mut().zip(more.sources) {
        *sum += add;
    }
    for (sum, add) in total.transports.iter_mut().zip(more.transports) {
        *sum += add;
    }
    for (sum, add) in total.bands.iter_mut().zip(more.bands) {
        *sum += add;
    }
    for (sum, add) in total.band_sums.iter_mut().zip(more.band_sums) {
        *sum += add;
    }
    let merge = |into: &mut Vec<(u16, u64)>, from: &[(u16, u64)]| {
        for (code, count) in from {
            match into.iter_mut().find(|(have, _)| have == code) {
                Some((_, sum)) => *sum += count,
                None => into.push((*code, *count)),
            }
        }
        into.sort_unstable();
    };
    merge(&mut total.types, &more.types);
    merge(&mut total.rcodes, &more.rcodes);
    total.other_types += more.other_types;
    total.other_rcodes += more.other_rcodes;
}

/// The counters of every seal of `hour` under `telemetry` added up, the most devices of one,
/// and whether one of them is the seal that ends the hour, not an early one.
fn hour_counters(telemetry: &Path, hour: i64) -> (crate::frame::Counters, u64, bool) {
    let mut total = crate::frame::Counters::default();
    let (mut devices, mut ended) = (0, false);
    frames_under(&telemetry.join("rollups"), &mut |_, body| {
        if let Body::Seal(seal) = body
            && seal.hour == hour
            && seal.hours == 1
        {
            add_counters(&mut total, &seal.counters);
            devices = devices.max(seal.devices);
            ended |= !seal.early;
        }
    });
    (total, devices, ended)
}

/// Step the clock of `run` past the end of the hour after `hour`, until the seals that end
/// `hour` and the next hour are in the month files. The writer sees each row that the intake took
/// first: else a row of `hour` that the step passes falls in the hour that the step reaches.
fn seal_two_hours(run: &Run, hour: i64) {
    let now = run.flow().shared().clock.wall_ms();
    let end = hour + 2 * HOUR + 60_000;
    if now < end {
        taken(run);
        step_shown(
            run,
            Duration::from_millis(u64::try_from(end - now).unwrap()),
        );
    }
    run.step_until(
        "the seals that end the two hours",
        Duration::from_secs(600),
        |_| {
            hour_counters(&run.telemetry(), hour).2
                && hour_counters(&run.telemetry(), hour + HOUR).2
        },
    );
}

/// The counters and the devices of the hour `hour` and of the next hour of a run of the fixture
/// with no job, once both hours sealed.
fn control(daily: bool, queued: bool) -> [(crate::frame::Counters, u64); 2] {
    let (run, hour) = every_field_fixture(daily, queued);
    seal_two_hours(&run, hour);
    [hour, hour + HOUR].map(|at| {
        let (counters, devices, _) = hour_counters(&run.telemetry(), at);
        (counters, devices)
    })
}

/// 12b-19 for `column`: three jobs, a clear, a purge with daily lists and a purge with none,
/// each cut at four places by a panic of the writer: after the boundary, in step 3.3, in step 4
/// and after the record. Each row has every field of both columns, and three rows wait in the
/// queue at the request, the last of them in the next hour, in the last frame before the line. A
/// cut in step 3.3 loses those three, as a crash loses each row that no sync covered. Each start
/// ends the job. Then the hour of the request and the next hour seal, each by the seal that ends
/// it. The walk finds no value of the column in a row or a trailer, nor with a purge in a list,
/// and no `.new` or job file stands. With no purge, the hourly lists of the hour hold each key of
/// the column of its rows. A control run with the same rows and no job gives the counters of the
/// two hours. The seals of the hour of the request, which the seal of step 3 covers, add up to
/// every counter of the control: the questions, the sources, the types, the codes, the
/// transports and the bands, and as many devices. The next hour counts the questions of the
/// control, and at most its devices, as a start can count its question again after step 4. A
/// second start, a question of the hour after, the seal that ends that hour, and the walk again.
/// Breaks: the start of a job with no purge purges its column; the clear of the client keeps
/// `via`, its transport, or the group of its block; the clear of the name keeps its path; a purge
/// of the clients loses the count of the devices of the hour; a start counts the questions of the
/// next hour in the frames up to the line twice.
fn each_cut_of_a_job_of(column: Column) {
    for (purge, daily) in [(false, false), (true, false), (true, true)] {
        let controls = [control(daily, true), control(daily, false)];
        for cut in [
            Cut::AfterBoundary,
            Cut::InStepThree,
            Cut::InStepFour,
            Cut::AfterRecord,
        ] {
            let said = format!("{column:?}, purge {purge}, daily {daily}, {cut:?}");
            let (mut run, hour) = every_field_fixture(daily, true);
            arm(&run, cut);
            if matches!(cut, Cut::AfterRecord) {
                open_gate(&run);
            }
            let at = run.flow().shared().clock.wall_ms();
            let ticket = run
                .flow()
                .redact(column, purge, "admin", at, PATIENCE)
                .unwrap();
            run.until("the writes stop", |flow| {
                flow.health().writes_stopped.is_some()
            });
            assert!(run.stop());
            attach_again(&mut run);
            run.start(free());
            run.until_started();
            open_gate(&run);
            assert_eq!(
                until_done(&run, ticket),
                Cleared { record_lost: false },
                "{said}"
            );
            seal_two_hours(&run, hour);
            // A cut in step 3.3 comes before the sync of the rows of the queue, so they are lost
            // with it. Every other cut comes after their sync.
            let lost = matches!(cut, Cut::InStepThree);
            let rows: Vec<u64> = synced_rows(daily)
                .chain(QUEUED_ROWS.into_iter().filter(|_| !lost))
                .collect();
            let needles = every_field_needles(column, rows.iter().copied());
            let cleared = Gone {
                line: u64::MAX,
                rows: vec![column],
                lists: if purge { vec![column] } else { Vec::new() },
                through: Some(u64::MAX),
            };
            let found = walk(run.root.path(), &needles, &cleared).found;
            assert!(found.is_empty(), "{said}: {found:#?}");
            assert!(dirt(&run.telemetry()).is_empty(), "{said}");
            if !purge {
                let (names, clients) = hourly_keys(&run.telemetry(), hour);
                let of_hour = rows.iter().filter(|n| {
                    if daily {
                        (10..15).contains(*n) || **n < 22 && **n >= 20
                    } else {
                        **n < 22
                    }
                });
                for n in of_hour {
                    let (keys, key) = match column {
                        Column::Name => (&names, format!("host-{n}.example.")),
                        Column::Client => (&clients, format!("192.0.2.{}", n % 250 + 1)),
                    };
                    assert!(keys.contains(&key), "{said}: {key} not in {keys:?}");
                }
            }
            let [of_hour, next] = &controls[usize::from(lost)];
            let (counters, devices, _) = hour_counters(&run.telemetry(), hour + HOUR);
            assert_eq!(counters.queries, next.0.queries, "{said}: the next hour");
            assert!(
                devices <= next.1,
                "{said}: {devices} devices in the next hour"
            );
            let (counters, devices, _) = hour_counters(&run.telemetry(), hour);
            assert_eq!(
                (&counters, devices),
                (&of_hour.0, of_hour.1),
                "{said}: the counters and the devices of the hour"
            );
            assert!(run.stop());
            run.start(free());
            run.until_started();
            // A question of the hour after the next, and the close of that hour, which the walk
            // waits for. That question comes after the job, so the walk clears up to the rows
            // before it.
            let line = run.ids_on_disk().into_iter().max().unwrap_or(0);
            let after = hour + 2 * HOUR;
            let now = run.flow().shared().clock.wall_ms();
            // Its values are no part of a value of a row before it: an address of 192.0.2.31
            // holds the text of 192.0.2.3.
            let mut facts =
                crate::testing::facts(now.max(after + 1_000), 1, 0, crate::Source::Cache);
            facts.name = Some(crate::testing::name("later.example."));
            facts.client = Some(std::net::IpAddr::from([10, 9, 8, 7]));
            run.flow()
                .feed()
                .record_stamped(crate::QueryRow::new(facts, crate::Privacy::STORE_ALL));
            taken(&run);
            run.step(Duration::from_millis(
                u64::try_from((after + HOUR + 60_000 - now).max(0)).unwrap(),
            ));
            run.step_until(
                "the seal that ends the hour after",
                Duration::from_secs(600),
                |_| hour_counters(&run.telemetry(), after).2,
            );
            let cleared = Gone { line, ..cleared };
            let found = walk(run.root.path(), &needles, &cleared).found;
            assert!(found.is_empty(), "{said}: {found:#?}");
            assert_eq!(
                run.flow().wait_redaction(ticket, Duration::ZERO),
                super::Outcome::Done(Cleared { record_lost: false }),
                "{said}"
            );
        }
    }
}

/// [`each_cut_of_a_job_of`] for the names.
#[test]
fn each_cut_of_a_job_of_the_names_ends_clean_after_a_start() {
    each_cut_of_a_job_of(Column::Name);
}

/// [`each_cut_of_a_job_of`] for the clients.
#[test]
fn each_cut_of_a_job_of_the_clients_ends_clean_after_a_start() {
    each_cut_of_a_job_of(Column::Client);
}

/// 12b-33: the requests after `Done`. At `Done`, the pending tickets hold no job. The same asker
/// and column asks again, then the same with a purge, then the other column. Each gets a ticket
/// of a new job, never of the job that ended, and its job file holds the request. After each
/// answer, a raw walk finds no cleared name, and once the writer settles at the gate, the job
/// file and no other file of the redaction. Breaks: a request after `Done` gets the ticket of the job that ended, and the publish
/// keeps the tickets of the job that ended.
#[test]
fn the_requests_after_done_make_a_new_job() {
    let run = with_rows();
    let first = ask(&run, "admin");
    open_gate(&run);
    until_done(&run, first);
    let pending = run.flow().shared().lock().redaction.pending.clone();
    assert!(!pending.holds(first), "{pending:?}");
    assert!(
        pending.job.is_none() && pending.next.is_none(),
        "{pending:?}"
    );
    super::finish_tests::shut_gate(&run);
    let asked = [
        (Column::Name, false),
        (Column::Name, true),
        (Column::Client, false),
    ];
    let mut tickets = Vec::new();
    for (column, purge) in asked {
        let ticket = run
            .flow()
            .redact(column, purge, "admin", NOW, PATIENCE)
            .unwrap();
        let said = format!("{column:?} purge {purge}: {ticket:?}");
        assert_ne!(ticket.job, first.job, "{said}");
        let file = job_file(&run).unwrap();
        let holds = |job: u64, requests: &[crate::frame::Request]| {
            job == ticket.job
                && requests
                    .iter()
                    .any(|request| request.number == ticket.request && request.column == column)
        };
        assert!(
            holds(file.id, &file.requests)
                || file
                    .next
                    .as_ref()
                    .is_some_and(|next| holds(next.id, &next.requests)),
            "{said}"
        );
        let found = names_under(&run.telemetry(), &sent_names(), false);
        assert!(found.is_empty(), "{said}: {found:?}");
        let others = || -> Vec<String> {
            dirt(&run.telemetry())
                .into_iter()
                .filter(|path| path != JOB_FILE)
                .collect()
        };
        tick_until(&run, &format!("{said}: at first {:?}", others()), || {
            others().is_empty()
        });
        tickets.push(ticket);
    }
    open_gate(&run);
    for ticket in tickets {
        assert_eq!(until_done(&run, ticket), Cleared { record_lost: false });
    }
    assert_eq!(
        run.flow().wait_redaction(first, Duration::ZERO),
        super::Outcome::Done(Cleared { record_lost: false })
    );
}

/// 12c-19: a job of the segments of a log with no traffic, on the real clock, ends within 5
/// seconds. Break: each file of step 4 waits a second before the next.
#[test]
fn a_job_with_no_traffic_ends_within_5_seconds_on_the_real_clock() {
    let mut run = super::rewrite_tests::with_flushes(free(), 40);
    let files = super::rewrite_tests::sealed(&run).len();
    assert!(files >= 10, "{files}");
    assert!(run.stop());
    let (flow, _account) = super::finish_tests::on_the_real_clock(&run);
    let at = flow.shared().clock.wall_ms();
    let asked = Instant::now();
    let ticket = flow
        .redact(Column::Name, false, "admin", at, PATIENCE)
        .unwrap();
    let outcome = flow.wait_redaction(ticket, Duration::from_secs(5));
    let took = asked.elapsed();
    assert_eq!(
        outcome,
        super::Outcome::Done(Cleared { record_lost: false }),
        "{files} files, {took:?}"
    );
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert!(flow.stop(PATIENCE));
}
