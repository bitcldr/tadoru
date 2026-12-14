//! The start after a crash: a store whose process was killed with an hour of frames past its
//! last seal, the cut of a torn tail, and the start of each case in a fresh child process.
//!
//! The crash is of the process alone: a child writes the day with the driver, and once the flush
//! of 23:58 synced and the writer ended its turn at 23:59:00, it says so and waits. The parent
//! kills it with SIGKILL there. The page cache keeps every write, so the image holds each frame
//! that the child synced. No close of the hour 23:00 ran: the clock never reached its end.
//!
//! Every question of the day is a row, so the ids of the rows are the first id and those after
//! it, and the questions of each hour come from the plan of the day alone. That is the model of
//! every check here.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use query_log::Stats;
use query_log::durable::counts::{Counts, counts};
use query_log::durable::{Step, Tree};
use query_log::flow::{Flow, Manual, PartAt};
use query_log::frame::Kind;

use super::disk::{self, Frame};
use super::drive::{Drive, PATIENCE, Pace, free, settings, until};
use super::measure;
use super::peak;
use super::reads::{self, read_io};
use super::tree;
use super::workload::{D1, DAY, Day, HOUR, MINUTE, Questions};

/// The end of the clock of a clean run: 00:00 of the day after the next.
pub const END: i64 = D1 + 2 * DAY;

/// The case of a start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Case {
    /// The killed image as it is: the start counts the frames of the open hour again.
    Hour,
    /// The killed image with its last frame cut in its middle: a torn tail.
    Torn,
    /// A clean store with its month files taken away: the start counts each frame again.
    Day,
    /// A clean stop and a start, the reference.
    Clean,
}

impl Case {
    pub const ALL: [Self; 4] = [Self::Hour, Self::Torn, Self::Day, Self::Clean];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Hour => "hour",
            Self::Torn => "torn",
            Self::Day => "day",
            Self::Clean => "clean",
        }
    }

    fn of(name: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|case| case.name() == name)
            .unwrap_or_else(|| panic!("no case is named {name}"))
    }
}

/// The day of the crash of `rate`: up to 23:59 of the first day, from 21:00 in a quick run.
pub const fn day(rate: u64, quick: bool) -> Day {
    let first_minute = if quick { 21 * 60 } else { 0 };
    Day {
        rate,
        one_in: 1,
        first_minute,
        minutes: 1439 - first_minute,
    }
}

/// The moment of the crash of `day`: the end of its last minute.
pub fn crashed_at(day: Day) -> i64 {
    D1 + i64::from(day.first_minute + day.minutes) * MINUTE
}

/// The questions of each hour of `day`.
pub fn hours(day: Day) -> [u64; 24] {
    let mut hours = [0; 24];
    for minute in day.first_minute..day.first_minute + day.minutes {
        hours[(minute / 60) as usize] += day.in_minute(minute);
    }
    hours
}

/// The rows that a cut lost: the ids of the frame cut, and its minute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lost {
    pub from: u64,
    pub to: u64,
    pub min_at: i64,
}

/// In the child: write `day` in a new store in `root`, say `crash: ready <first id>` at the
/// moment of the crash, and wait to be killed.
pub fn write_and_wait(root: &Path, day: Day) -> ! {
    std::fs::create_dir_all(root).expect("the folder of the store");
    let mut drive = Drive::start(root, D1 + i64::from(day.first_minute) * MINUTE, Pace::Plain);
    let mut questions = Questions::new(day);
    for minute in day.first_minute..day.first_minute + day.minutes {
        let items = questions.minute_items(D1, minute);
        drive.minute(D1 + i64::from(minute) * MINUTE, items);
    }
    assert_eq!(drive.now(), crashed_at(day), "the clock at the crash");
    println!("crash: ready {}", drive.first.expect("the first id"));
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

/// In the parent: write the crash image of `day` in `root` in a child of this binary, kill it at
/// the moment of the crash, check the image, and give the first id.
pub fn image(root: &Path, day: Day, deadline: Duration) -> u64 {
    let began = Instant::now();
    let exe = std::env::current_exe().expect("the path of the bench");
    let mut child = Command::new(exe)
        .env(
            "TADORU_BENCH_PEAK",
            format!("crash:{}:{}", day.rate, u8::from(day.first_minute > 0)),
        )
        .env("TADORU_BENCH_DIR", root)
        .env_remove("TADORU_BENCH_KEEP")
        .stdout(Stdio::piped())
        .spawn()
        .expect("the child of the crash");
    let out = child.stdout.take().expect("the output of the child");
    let (said, heard) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(out).lines() {
            let Ok(line) = line else { break };
            println!("{line}");
            if let Some(first) = line.strip_prefix("crash: ready ") {
                let _ = said.send(first.parse::<u64>().expect("the first id"));
            }
        }
    });
    let first = loop {
        if let Ok(first) = heard.recv_timeout(Duration::from_millis(100)) {
            break first;
        }
        if let Some(status) = child.try_wait().expect("the state of the child") {
            panic!("the crash: the child ended with {status} before the crash");
        }
        if began.elapsed() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the crash: the child ran past {deadline:?}");
        }
    };
    // SIGKILL: no stop of the flow, no last write.
    child.kill().expect("the kill of the child");
    let status = child.wait().expect("the end of the child");
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(9),
        "the crash: the child ended with {status}"
    );
    check_image(root, day, first);
    println!(
        "crash: the image of {} rows at {} a day, killed at 23:59, in {:.1} s",
        day.questions(),
        day.rate,
        began.elapsed().as_secs_f64()
    );
    first
}

/// The frames of the store in `root`, in the order of the log.
fn frames(root: &Path) -> Vec<Frame> {
    disk::segments(&root.join("telemetry"))
        .into_iter()
        .flat_map(|segment| segment.frames)
        .collect()
}

/// The image of a crash holds the seals up to 23:00 and no later, and past them the frames of
/// every row of the hour 23:00, the last row of the day last.
fn check_image(root: &Path, day: Day, first: u64) {
    let months = disk::months(&root.join("telemetry"));
    let open = D1 + 23 * HOUR;
    assert_eq!(
        months.sealed_to, open,
        "the crash: the seals end at {}, not at 23:00",
        months.sealed_to
    );
    let frames = frames(root);
    assert!(
        frames.iter().all(|frame| frame.kind != Kind::Gap),
        "the crash: a gap frame"
    );
    let rows: Vec<&Frame> = frames
        .iter()
        .filter(|frame| frame.kind == Kind::Rows)
        .collect();
    let past: u64 = rows
        .iter()
        .filter(|frame| frame.min_at >= open)
        .map(|frame| u64::from(frame.rows))
        .sum();
    let in_hour = hours(day)[23];
    assert!(in_hour > 0, "the crash: the hour 23:00 holds no question");
    assert_eq!(
        past, in_hour,
        "the crash: the durable rows past the last seal"
    );
    assert_eq!(
        rows.last().map(|frame| frame.last_id),
        Some(first + day.questions() - 1),
        "the crash: the last row synced"
    );
}

/// Cut the last frame of the newest segment of the store in `root` in its middle, and give the
/// rows that it held.
pub fn cut_tail(root: &Path) -> Lost {
    let segments = disk::segments(&root.join("telemetry"));
    let newest = segments.last().expect("a segment");
    let last = newest.frames.last().expect("a frame");
    assert_eq!(
        last.kind,
        Kind::Rows,
        "the torn tail: the last frame holds no rows"
    );
    let at: usize = newest.frames[..newest.frames.len() - 1]
        .iter()
        .map(|frame| frame.len)
        .sum();
    let cut = at + last.len / 2;
    let path = root.join("telemetry").join(&newest.path);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("the newest segment");
    file.set_len(u64::try_from(cut).expect("a length"))
        .expect("the cut of the tail");
    file.sync_all().expect("the sync of the cut");
    let after = disk::segments(&root.join("telemetry"));
    assert_eq!(
        after.last().map(|segment| segment.frames.len()),
        Some(newest.frames.len() - 1),
        "the torn tail: the cut frame still reads"
    );
    Lost {
        from: last.first_id,
        to: last.last_id,
        min_at: last.min_at,
    }
}

/// Drop the pages of every file under `folder` from the page cache, as after a reboot. Each file
/// is synced first, as a copy leaves its pages dirty, and only a clean page goes. The advice is a
/// hint: a page can stay.
pub fn evict(folder: &Path) {
    sync(folder);
    reads::evict(folder);
}

/// Sync every file under `folder`.
fn sync(folder: &Path) {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if path.is_dir() {
            sync(&path);
        } else if let Ok(file) = std::fs::File::open(&path) {
            file.sync_all().expect("the sync of a file of the store");
        }
    }
}

/// The phase of the child of the start of `case`, with what its checks need.
pub fn phase(case: Case, day: Day, first: u64, lost: Option<Lost>) -> String {
    let lost = lost.map_or((0, 0, 0), |lost| (lost.from, lost.to, lost.min_at));
    format!(
        "start:{}:{}:{}:{}:{first}:{}:{}:{}",
        case.name(),
        day.rate,
        day.first_minute,
        day.minutes,
        lost.0,
        lost.1,
        lost.2
    )
}

/// In the child: run the phase of a crash or of a start.
pub fn child(phase: &str) {
    let parts: Vec<&str> = phase.split(':').collect();
    let number = |at: usize| -> u64 {
        parts
            .get(at)
            .and_then(|part| part.parse().ok())
            .unwrap_or_else(|| panic!("the phase {phase} has no number at {at}"))
    };
    let root = PathBuf::from(std::env::var_os("TADORU_BENCH_DIR").expect("the store"));
    match parts[0] {
        "crash" => write_and_wait(&root, day(number(1), number(2) == 1)),
        "start" => {
            let minute = |at: usize| u32::try_from(number(at)).expect("a minute");
            let day = Day {
                rate: number(2),
                one_in: 1,
                first_minute: minute(3),
                minutes: minute(4),
            };
            let lost = (number(6) > 0).then(|| Lost {
                from: number(6),
                to: number(7),
                min_at: i64::try_from(number(8)).expect("a moment"),
            });
            start(&root, Case::of(parts[1]), day, number(5), lost);
        }
        other => panic!("no phase is named {other}"),
    }
}

/// What a start measured, from the baselines right before it to the moment it ended.
struct Started {
    took: Duration,
    ops: Counts,
    io: (u64, u64),
    io_before: (u64, u64),
}

/// The bounds of the memory that a start presses, of the table of the memory of the store, in MiB.
const TABLE: &str = "the bounds that a start presses sum to about 185 MiB with five years of \
    seals, and one segment read whole beside them: the maps of the top lists of two hours 64, the \
    devices and the times of two hours 24, the lists of the days 48, the seals of five years 36.3, \
    the dictionary and the index 6, the index of each segment 6, and the sink of damage 0.4";

/// Start the store in `root` for `case`, measure the start, then check what it holds.
fn start(root: &Path, case: Case, day: Day, first: u64, lost: Option<Lost>) {
    let name = format!("{} at {} a day", case.name(), day.rate);
    let at = match case {
        Case::Hour | Case::Torn => crashed_at(day),
        Case::Day | Case::Clean => END,
    };
    let telemetry = root.join("telemetry");
    if case == Case::Day {
        let seals = disk::months(&telemetry).seals;
        assert_eq!(seals, 0, "{name}: the store still holds {seals} seals");
    }
    let load = measure::load();
    // The setup, outside the measure and before the baselines: the tree, whose make can sync the
    // file system, the clock, the threads before the start, and the pages of the files.
    let setup = || {
        let tree = Tree::make(root, "telemetry", free()).expect("the tree of the store");
        query_log::testing::state_file(root);
        let clock = Manual::at(at);
        let before = measure::threads();
        evict(&telemetry);
        (tree, clock, before)
    };
    let (flow, clock, before, started) = peak::measure(
        &format!("start {name}"),
        TABLE,
        setup,
        |(tree, clock, before)| {
            // The baselines, right before the start; the figures, as soon as it ended.
            let (ops, io, began) = (counts(), read_io(), Instant::now());
            let flow = Flow::start_manual_for_tests(
                tree,
                PartAt::new(root),
                settings(),
                Arc::clone(&clock),
            )
            .expect("the threads of the flow");
            until(&|| format!("{name}: the start"), || !flow.health().starting);
            let started = Started {
                took: began.elapsed(),
                ops: counts().since(&ops),
                io: read_io(),
                io_before: io,
            };
            (flow, clock, before, started)
        },
    );
    assert_eq!(
        flow.health().writes_stopped,
        None,
        "{name}: the writes stopped"
    );
    let thread = |prefix: &str| {
        measure::threads()
            .into_iter()
            .find(|(tid, comm)| {
                comm.starts_with(prefix) && !before.iter().any(|(old, _)| old == tid)
            })
            .and_then(|(tid, _)| measure::cpu_nanos(tid))
            .unwrap_or(0)
    };
    let (writer, intake) = (thread("query-log-writ"), thread("query-log-inta"));
    let Started {
        took,
        ops,
        io: io_after,
        io_before: io,
    } = started;
    #[expect(clippy::cast_precision_loss, reason = "figures of a record")]
    let ms = |nanos: u64| nanos as f64 / 1e6;
    println!(
        "start: {name}: ready in {:.1} ms, the writer {:.1} ms and the intake {:.1} ms of CPU, \
         rchar {} and read_bytes {}, load {load} then {}",
        took.as_secs_f64() * 1e3,
        ms(writer),
        ms(intake),
        io_after.0 - io.0,
        io_after.1 - io.1,
        measure::load()
    );
    println!(
        "  ops: {} write ({} bytes), {} fdatasync, {} fsync, {} rename, {} create, {} cut, {} unlink",
        ops.of(Step::Write).count,
        ops.written,
        ops.of(Step::SyncData).count,
        ops.of(Step::Sync).count,
        ops.of(Step::Rename).count,
        ops.of(Step::Create).count,
        ops.of(Step::Cut).count,
        ops.of(Step::Unlink).count
    );
    // After the start of a crash, the close of the hour 23:00 seals the frames that the start
    // counted again; the clock then goes to the end of a clean run, an hour at a time, each turn
    // of the writer ended and each hour sealed.
    let mut now = at;
    while matches!(case, Case::Hour | Case::Torn) && now < END {
        let next = (now / HOUR + 1) * HOUR;
        clock.step(Duration::from_millis((next - now).unsigned_abs()));
        now = next;
        let mono = clock.mono();
        until(
            &|| format!("{name}: the turn of the writer at {now}"),
            || clock.writer_waits() >= mono,
        );
        let sealed = disk::months(&telemetry).sealed_to;
        assert!(sealed >= now, "{name}: the seals end at {sealed}, at {now}");
    }
    assert!(flow.stop(PATIENCE), "{name}: the stop did not end");
    check(root, case, day, first, lost);
    println!("start: {name}: the checks passed");
}

/// The checks of a store after its start: each id of the day once, less the rows that a cut
/// lost, and the questions of each hour of the day as the plan of the day gives them, less those.
fn check(root: &Path, case: Case, day: Day, first: u64, lost: Option<Lost>) {
    let name = case.name();
    let frames = frames(root);
    let gaps = frames
        .iter()
        .filter(|frame| frame.kind == Kind::Gap)
        .count();
    match case {
        Case::Torn => assert!(gaps > 0, "{name}: no gap frame for the cut"),
        _ => assert_eq!(gaps, 0, "{name}: a gap frame"),
    }
    let mut ids: Vec<(u64, u64)> = frames
        .iter()
        .filter(|frame| frame.kind == Kind::Rows)
        .map(|frame| (frame.first_id, frame.last_id))
        .collect();
    ids.sort_unstable();
    let last = first + day.questions() - 1;
    let want: Vec<(u64, u64)> = match lost {
        Some(lost) => {
            assert_eq!(lost.to, last, "{name}: the cut frame is not the last");
            vec![(first, lost.from - 1)]
        }
        None => vec![(first, last)],
    };
    // Each frame of rows holds a run of ids, so the runs joined must be exactly those wanted.
    let mut joined: Vec<(u64, u64)> = Vec::new();
    for (from, to) in ids {
        match joined.last_mut() {
            Some(run) if run.1 + 1 == from => run.1 = to,
            Some(run) => {
                assert!(run.1 < from, "{name}: the id {from} is in two frames");
                joined.push((from, to));
            }
            None => joined.push((from, to)),
        }
    }
    assert_eq!(joined, want, "{name}: the ids of the rows on the disk");
    let mut hours = hours(day);
    if let Some(lost) = lost {
        let hour = usize::try_from((lost.min_at - D1) / HOUR).expect("an hour of the day");
        hours[hour] -= lost.to - lost.from + 1;
    }
    let tree = Tree::make(root, "telemetry", free()).expect("the tree of the store");
    let stats = Stats::new(tree, settings().stats_days);
    let found: BTreeMap<i64, u64> = stats
        .hourly(D1 - DAY, END, END)
        .expect("the hourly stats")
        .into_iter()
        .map(|hour| (hour.hourly.hour, hour.hourly.queries))
        .collect();
    let want: BTreeMap<i64, u64> = (0..24)
        .filter(|hour| hours[*hour] > 0)
        .map(|hour| {
            (
                D1 + i64::try_from(hour).expect("an hour") * HOUR,
                hours[hour],
            )
        })
        .collect();
    assert_eq!(found, want, "{name}: the questions of each hour of the day");
    let months = disk::months(&root.join("telemetry"));
    assert!(
        months.sealed_to >= END,
        "{name}: the seals end at {}",
        months.sealed_to
    );
    assert!(
        months.daily.contains(&D1),
        "{name}: no daily lists of the day"
    );
    assert_eq!(months.marks, 0, "{name}: a mark says a day is not exact");
}

/// In the parent: the four cases of `day` in stores under `base`, each start in a fresh child of
/// this binary, which fails past `deadline`. The stores go at the end unless `keep`.
pub fn cases(base: &Path, day: Day, deadline: Duration, keep: bool) {
    let tag = format!("{}m", day.rate / 1_000_000);
    let store = |case: &str| base.join(format!("{tag}-{case}"));
    let crashed = store("crash");
    let first = image(&crashed, day, deadline);
    let (hour, torn) = (store(Case::Hour.name()), store(Case::Torn.name()));
    tree::copy(&crashed, &hour);
    tree::copy(&crashed, &torn);
    let lost = cut_tail(&torn);
    println!(
        "crash: the cut lost the rows {} to {}, {} rows",
        lost.from,
        lost.to,
        lost.to - lost.from + 1
    );
    peak::run(&phase(Case::Hour, day, first, None), &hour, deadline);
    peak::run(&phase(Case::Torn, day, first, Some(lost)), &torn, deadline);
    // The store of the hour now ran to the end of a clean run and stopped: the source of the
    // clean start and of the start that replays the day.
    let (replay, clean) = (store(Case::Day.name()), store(Case::Clean.name()));
    tree::copy(&hour, &replay);
    tree::copy(&hour, &clean);
    std::fs::remove_dir_all(
        replay
            .join("telemetry")
            .join(query_log::rollup::MONTH_FOLDER),
    )
    .expect("the month files go");
    peak::run(&phase(Case::Day, day, first, None), &replay, deadline);
    peak::run(&phase(Case::Clean, day, first, None), &clean, deadline);
    if !keep {
        for folder in [crashed, hour, torn, replay, clean] {
            std::fs::remove_dir_all(&folder).expect("a store of the cases goes");
        }
    }
}
