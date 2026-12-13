//! The redaction of the client column of a stored day, each case in a fresh child process.
//!
//! The parent writes a day of the mix with the driver, every question a row, to the end of the
//! second day on the manual clock, so every hour is sealed and the day has its daily lists. It
//! walks the store once with plain reads: the rows, their ids, the rows that carry a client or a
//! name, and the keys of the client lists and of the name lists, in the hourly lists of the
//! segments and the daily lists of the month files. The walk is the model of every check.
//!
//! Each case copies the store and runs in a child: the child drops the pages of the files,
//! starts the flow, and then, with a thread that steps the manual clock, asks for the redaction
//! of the clients and waits for its job to end. The figures run from just before the request to
//! the `Done` of its outcome, which is how long the routes of the log answer 503. After the stop
//! the child walks the store again. No row may carry a client, the ids and the names must be as
//! before, the lists of the clients must be as before, or with a purge empty, the lists of the
//! names must be as before, and no job file stands.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use query_log::Column;
use query_log::durable::counts::counts;
use query_log::durable::{Step, Tree};
use query_log::flow::{Cleared, Flow, Manual, Outcome, PartAt};
use query_log::frame::{self, Before, Body, Read};

use super::crash::{END, evict};
use super::drive::{Drive, PATIENCE, Pace, free, settings, until};
use super::measure;
use super::peak;
use super::reads::read_io;
use super::tree;
use super::workload::{D1, Day, MINUTE, Questions};

/// The clock steps this much of its own time for each pause of the stepper, so a timer of the
/// writer of 100 ms runs out within a few milliseconds of real time.
const STEP: Duration = Duration::from_millis(10);

/// The longest that a job may take in real time, under the deadline of the parent.
const JOB_CAP: Duration = Duration::from_secs(3_600);

/// The pause of the stepper between two steps.
const PAUSE: Duration = Duration::from_micros(500);

/// The most that the clock may move in a case. The clock starts at an hour boundary, so the first
/// close of an hour comes after 1 h, and a close that came would write into the figures. The bound
/// stays under it.
const MOST_STEPPED: Duration = Duration::from_secs(50 * 60);

/// The bounds of the memory that a redaction presses, read from the code and not held by a test:
/// the lists of the rollups 48 MiB, the catalog of the month files 16 MiB, and one segment held
/// whole with its copy written again, twice the size of a segment of the settings of this run. The
/// queue stays out, as the intake is paused. The worst case, a segment of 64 MiB, comes beside it.
fn table() -> String {
    let segment = settings().size_bound >> 20;
    format!(
        "the bounds that a redaction presses sum to {} MiB as read from the code: the lists of the \
         rollups 48, the catalog of the month files 16, and one segment held whole with its copy \
         written again 2 x {segment} = {}; with a segment of 64 MiB the sum is {} MiB",
        64 + 2 * segment,
        2 * segment,
        64 + 2 * 64
    )
}

/// The day of a redaction at `rate`: the whole day, or three hours from 21:00 in a quick run.
pub const fn day(rate: u64, quick: bool) -> Day {
    let (first_minute, minutes) = if quick { (21 * 60, 180) } else { (0, 1440) };
    Day {
        rate,
        one_in: 1,
        first_minute,
        minutes,
    }
}

/// What a walk of a store found.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Walk {
    pub rows: u64,
    pub first: u64,
    pub last: u64,
    /// The rows that carry a field of the column of the clients (the client, its via, its group
    /// or its transport), and those that carry a name.
    pub clients: u64,
    pub names: u64,
    /// A hash of every row over each field outside the column of the clients.
    pub others: u64,
    /// The keys of the client lists and of the name lists, in the hourly lists of the segments and
    /// the daily lists of the month files.
    pub hourly_clients: u64,
    pub daily_clients: u64,
    pub hourly_names: u64,
    pub daily_names: u64,
}

impl Walk {
    fn fields(&self) -> [u64; 10] {
        [
            self.rows,
            self.first,
            self.last,
            self.clients,
            self.names,
            self.others,
            self.hourly_clients,
            self.daily_clients,
            self.hourly_names,
            self.daily_names,
        ]
    }

    fn of(fields: &[u64]) -> Self {
        Self {
            rows: fields[0],
            first: fields[1],
            last: fields[2],
            clients: fields[3],
            names: fields[4],
            others: fields[5],
            hourly_clients: fields[6],
            daily_clients: fields[7],
            hourly_names: fields[8],
            daily_names: fields[9],
        }
    }
}

fn files(folder: &Path, extension: &str, into: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if path.is_dir() {
            files(&path, extension, into);
        } else if path.extension().is_some_and(|found| found == extension) {
            into.push(path);
        }
    }
}

/// Each frame of `bytes` that reads, from the start to the first that does not.
fn frames(bytes: &[u8], mut each: impl FnMut(&Body<'_>)) {
    let (mut at, mut unpacked) = (0, Vec::new());
    while let Ok(Read::Valid { header, body }) =
        frame::read(bytes, at, Before::default(), &mut unpacked)
    {
        each(&body);
        at += header.frame_len();
    }
}

/// Walk the store whose folder is `telemetry`, with plain reads. The ids of the rows must go up
/// by one from the first row to the last, in the order of the log.
pub fn walk(telemetry: &Path) -> Walk {
    let mut walk = Walk::default();
    let mut prev: Option<u64> = None;
    let mut hasher = DefaultHasher::new();
    let mut paths = Vec::new();
    files(&telemetry.join("log"), "seg", &mut paths);
    paths.sort();
    let mut months = Vec::new();
    files(
        &telemetry.join(query_log::rollup::MONTH_FOLDER),
        "rollup",
        &mut months,
    );
    for path in paths.iter().chain(&months) {
        let bytes = std::fs::read(path).expect("a file of the store");
        frames(&bytes, |body| match body {
            Body::Rows(rows) => {
                for row in rows {
                    if let Some(prev) = prev {
                        assert_eq!(
                            row.id,
                            prev + 1,
                            "the ids of the rows in {}",
                            path.display()
                        );
                    } else {
                        walk.first = row.id;
                    }
                    prev = Some(row.id);
                    walk.rows += 1;
                    walk.clients += u64::from(
                        row.client.is_some()
                            || row.via.is_some()
                            || row.block_group.is_some()
                            || row.transport.is_some(),
                    );
                    let mut rest = row.clone();
                    rest.client = None;
                    rest.via = None;
                    rest.block_group = None;
                    rest.transport = None;
                    format!("{rest:?}").hash(&mut hasher);
                    walk.names += u64::from(row.name.is_some());
                }
            }
            Body::HourlyLists(lists) => {
                walk.hourly_clients += lists.lists.clients.entries.len() as u64;
                walk.hourly_names += lists.lists.names.entries.len() as u64;
            }
            Body::DailyLists(lists) => {
                walk.daily_clients += lists.lists.clients.entries.len() as u64;
                walk.daily_names += lists.lists.names.entries.len() as u64;
            }
            _ => {}
        });
    }
    walk.last = prev.unwrap_or(0);
    walk.others = hasher.finish();
    walk
}

/// The phase of the child of a redaction, with the walk of the store before it.
pub fn phase(purge: bool, day: Day, before: &Walk) -> String {
    let fields: Vec<String> = before.fields().iter().map(u64::to_string).collect();
    format!(
        "redact:{}:{}:{}:{}:{}",
        u8::from(purge),
        day.rate,
        day.first_minute,
        day.minutes,
        fields.join(":")
    )
}

/// What a case measured, from the baselines right before the request to the end of its job.
struct Figures {
    ticketed: Duration,
    took: Duration,
    ops: query_log::durable::counts::Counts,
    io: (u64, u64),
    block: u64,
    cpu: u64,
    stepped: Duration,
}

/// In the child: run the phase of a redaction.
pub fn child(phase: &str) {
    let parts: Vec<&str> = phase.split(':').collect();
    assert_eq!(parts[0], "redact", "no phase is named {}", parts[0]);
    let number = |at: usize| -> u64 {
        parts
            .get(at)
            .and_then(|part| part.parse().ok())
            .unwrap_or_else(|| panic!("the phase {phase} has no number at {at}"))
    };
    let purge = number(1) == 1;
    let rate = number(2);
    let name = format!(
        "redact {} at {rate} a day",
        if purge {
            "with a purge"
        } else {
            "with no purge"
        }
    );
    let before = Walk::of(&(5..15).map(number).collect::<Vec<_>>());
    let root = PathBuf::from(std::env::var_os("TADORU_BENCH_DIR").expect("the store"));
    let telemetry = root.join("telemetry");
    let load = measure::load();
    // The setup, outside the measure: the pages of the files dropped, the tree, the start of the
    // flow, and the thread of its writer.
    let setup = || {
        evict(&telemetry);
        let threads = measure::threads();
        let tree = Tree::make(&root, "telemetry", free()).expect("the tree of the store");
        let clock = Manual::at(END);
        // The copy of the store holds the state file of its parent, with the part of the log.
        let flow =
            Flow::start_manual_for_tests(tree, PartAt::new(&root), settings(), Arc::clone(&clock))
                .expect("the threads of the flow");
        until(&|| format!("{name}: the start"), || !flow.health().starting);
        assert_eq!(flow.health().writes_stopped, None, "{name}: writes stopped");
        let mut writer = 0;
        until(&|| format!("{name}: the writer"), || {
            measure::threads()
                .into_iter()
                .find(|(tid, comm)| {
                    comm.starts_with("query-log-writ") && !threads.iter().any(|(old, _)| old == tid)
                })
                .is_some_and(|(tid, _)| {
                    writer = tid;
                    true
                })
        });
        (flow, clock, writer)
    };
    let (flow, figures) = peak::measure(&name, &table(), setup, |(flow, clock, writer)| {
        let done = AtomicBool::new(false);
        let steps = AtomicU64::new(0);
        let figures = std::thread::scope(|scope| {
            let stepper = scope.spawn(|| {
                while !done.load(Ordering::Acquire) {
                    clock.step(STEP);
                    steps.fetch_add(1, Ordering::Relaxed);
                    std::thread::sleep(PAUSE);
                }
            });
            let ops = counts();
            let (io, block, cpu) = (
                read_io(),
                measure::block_written(),
                measure::cpu_nanos(writer).unwrap_or(0),
            );
            let began = Instant::now();
            let ticket = flow
                .redact(
                    Column::Client,
                    purge,
                    "bench",
                    clock.wall_ms(),
                    Duration::from_secs(3_600),
                )
                .unwrap_or_else(|error| panic!("{name}: no ticket: {error}"));
            let ticketed = began.elapsed();
            let outcome = loop {
                match flow.wait_redaction(ticket, Duration::ZERO) {
                    Outcome::Pending | Outcome::TimedOut => {
                        let health = flow.health();
                        assert_eq!(health.writes_stopped, None, "{name}: the writes stopped");
                        assert!(
                            measure::cpu_nanos(writer).is_some(),
                            "{name}: the writer ended"
                        );
                        assert_eq!(health.redaction_stopped, None, "{name}: the job stalled");
                        assert!(
                            STEP * u32::try_from(steps.load(Ordering::Relaxed)).unwrap_or(u32::MAX)
                                < MOST_STEPPED,
                            "{name}: the job ran past the clock that the figures allow"
                        );
                        assert!(began.elapsed() < JOB_CAP, "{name}: the job did not end");
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    other => break other,
                }
            };
            let took = began.elapsed();
            let figures = Figures {
                ticketed,
                took,
                ops: counts().since(&ops),
                io: {
                    let now = read_io();
                    (now.0 - io.0, now.1 - io.1)
                },
                block: measure::block_written().saturating_sub(block),
                cpu: measure::cpu_nanos(writer).unwrap_or(0).saturating_sub(cpu),
                stepped: STEP * u32::try_from(steps.load(Ordering::Relaxed)).unwrap_or(u32::MAX),
            };
            done.store(true, Ordering::Release);
            stepper.join().expect("the stepper");
            assert_eq!(
                outcome,
                Outcome::Done(Cleared { record_lost: false }),
                "{name}: the outcome of the job"
            );
            figures
        });
        (flow, figures)
    });
    assert!(
        figures.stepped < MOST_STEPPED,
        "{name}: the clock moved {:?}",
        figures.stepped
    );
    let health = flow.health();
    assert_eq!(health.writes_stopped, None, "{name}: writes stopped");
    assert!(flow.stop(PATIENCE), "{name}: the stop did not end");
    #[expect(clippy::cast_precision_loss, reason = "figures of a record")]
    let (ms, per_row) = (
        |nanos: u64| nanos as f64 / 1e6,
        |bytes: u64| bytes as f64 / before.rows as f64,
    );
    let ops = figures.ops;
    println!(
        "redact: {name}: {} rows, the ticket in {:.1} ms, the job in {:.1} ms, the writer {:.1} ms of CPU, \
         the clock moved {:.1} s, rchar {} and read_bytes {}, block write {} ({:.1} B a row), \
         load {load} then {}",
        before.rows,
        figures.ticketed.as_secs_f64() * 1e3,
        figures.took.as_secs_f64() * 1e3,
        ms(figures.cpu),
        figures.stepped.as_secs_f64(),
        figures.io.0,
        figures.io.1,
        figures.block,
        per_row(figures.block),
        measure::load()
    );
    println!(
        "  ops: {} write ({} bytes, {:.1} B a row), {} fdatasync, {} fsync, {} rename, {} create, {} cut, {} unlink",
        ops.of(Step::Write).count,
        ops.written,
        per_row(ops.written),
        ops.of(Step::SyncData).count,
        ops.of(Step::Sync).count,
        ops.of(Step::Rename).count,
        ops.of(Step::Create).count,
        ops.of(Step::Cut).count,
        ops.of(Step::Unlink).count
    );
    check(&telemetry, &name, purge, &before);
    println!("redact: {name}: the checks passed");
}

/// The checks of a store after a redaction of the clients, against the walk before it.
fn check(telemetry: &Path, name: &str, purge: bool, before: &Walk) {
    let after = walk(telemetry);
    assert_eq!(
        (after.rows, after.first, after.last),
        (before.rows, before.first, before.last),
        "{name}: the rows"
    );
    assert_eq!(after.clients, 0, "{name}: rows that still carry a client");
    assert_eq!(after.names, before.names, "{name}: the names of the rows");
    assert_eq!(
        after.others, before.others,
        "{name}: a field outside the column of the clients changed"
    );
    assert_eq!(
        (after.hourly_names, after.daily_names),
        (before.hourly_names, before.daily_names),
        "{name}: the lists of the names"
    );
    let want = if purge {
        (0, 0)
    } else {
        (before.hourly_clients, before.daily_clients)
    };
    assert_eq!(
        (after.hourly_clients, after.daily_clients),
        want,
        "{name}: the lists of the clients"
    );
    assert!(
        !telemetry.join("redaction.pending").exists(),
        "{name}: a job file stands"
    );
}

/// In the parent: write the day `day` in a store under `base`, walk it, and run a redaction of
/// the clients on a copy of it for each of the two cases, each in a fresh child of this binary
/// that fails past `deadline`. The stores go at the end unless `keep`.
pub fn cases(base: &Path, day: Day, deadline: Duration, keep: bool) {
    let tag = format!("{}m", day.rate / 1_000_000);
    let fixture = base.join(format!("{tag}-redact-fixture"));
    std::fs::create_dir_all(&fixture).expect("the folder of the store");
    let began = Instant::now();
    let mut drive = Drive::start(
        &fixture,
        D1 + i64::from(day.first_minute) * MINUTE,
        Pace::Plain,
    );
    let mut questions = Questions::new(day);
    for minute in day.first_minute..day.first_minute + day.minutes {
        let items = questions.minute_items(D1, minute);
        drive.minute(D1 + i64::from(minute) * MINUTE, items);
    }
    drive.empty_hours_to(END);
    let (first, rows) = (drive.first.expect("the first id"), drive.rows);
    drive.stop();
    let before = walk(&fixture.join("telemetry"));
    assert_eq!(rows, day.questions(), "the rows of the store");
    assert_eq!(
        (before.rows, before.first, before.last),
        (rows, first, first + rows - 1),
        "the walk of the store"
    );
    // The checks of the cases can fail only where the store holds what they clear.
    assert!(before.clients > 0, "no row carries a field of the clients");
    assert_eq!(before.clients, rows, "every row of the mix has a client");
    assert!(before.names > 0, "no row carries a name");
    assert!(
        before.hourly_clients > 0 && before.daily_clients > 0,
        "no list of the clients"
    );
    assert!(
        before.hourly_names > 0 && before.daily_names > 0,
        "no list of the names"
    );
    println!(
        "redact: the store of {rows} rows at {} a day, written in {:.1} s",
        day.rate,
        began.elapsed().as_secs_f64()
    );
    let mut stores = vec![fixture.clone()];
    for purge in [false, true] {
        let store = base.join(format!(
            "{tag}-redact-{}",
            if purge { "purge" } else { "plain" }
        ));
        tree::copy(&fixture, &store);
        peak::run(&phase(purge, day, &before), &store, deadline);
        stores.push(store);
    }
    if !keep {
        for store in stores {
            std::fs::remove_dir_all(&store).expect("a store of the cases goes");
        }
    }
}
