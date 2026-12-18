//! The life of a row in the segment log: a day of questions through the queue, the intake and the
//! writer of the flow, on a manual clock, and what the day leaves on the disk.
//!
//! ```text
//! CARGO_PROFILE_BENCH_DEBUG_ASSERTIONS=true cargo bench -p query-log --features test-support,bench-internals --bench life
//! ```
//!
//! The manual clock and the counts of the layer exist only in a build with debug assertions, so the
//! bench runs in an instrumented optimized build: `debug_assert!` runs, and each op of the layer
//! adds a few atomic adds. The bytes, the syncs and the frames do not change with that. The figures
//! of the CPU carry it. A build without debug assertions says so and ends with success.
//!
//! For each rate it makes two fixtures of a day: every question a row, and a sampled day that
//! keeps one question in 10 as a row and counts the rest. The first question of the day is the
//! probe, a row that gives the first id, and the last question of each minute is a row. The
//! clock starts at 00:00 UTC of 2026-12-03, the questions fill that day, and the clock then steps
//! an hour at a time to 00:00 of the day after the next. So the segment of the next day, which
//! holds the last minute of the first, seals by its day too. Then the flow stops.
//!
//! The checks of each fixture, which fail the run:
//!
//! - Each frame of rows holds exactly the rows of one minute, in the order of the minutes, and no
//!   gap frame says that an item dropped.
//! - The rows on the disk are the rows sent, and the rows with the questions of the counts frames
//!   are the questions sent.
//! - Each segment that holds a row of the first day ends in a footer that reads.
//! - The month files hold no mark, the seals of every hour up to the end, and the daily lists of
//!   the first day.
//! - A walk of the pages of the reads, from a start of the log as a restart makes it, gives each
//!   id sent once. The questions of each hour, as the stats read them, are those sent.
//! - The sampled day holds counts frames.
//!
//! On a copy of each fixture where every question is a row, one prune drops the oldest segments
//! that hold 30 percent of the sealed data, or more, by the target of the size. It must take the
//! oldest segments in their order, by that bound alone. The files that stand after it, read
//! again, must be exactly the newer segments that the blocks and the target name, the newest of
//! all among them, and the account must hold their blocks. The record gives its time and its ops.
//!
//! The peak of the memory runs in a child process of the bench for each phase: `life`, the day of
//! the mix, and `worst`, one hour of the worst rows and its close. Each prints the rise of the heap
//! of every thread, of `VmHWM` and of `RssFile`, beside the sum of the bounds that it presses.
//!
//! A run with no question on the same clock gives the fixed cost of a store: its start, its empty
//! flushes, its seals and its stop.
//!
//! The settings, by environment variable:
//!
//! - `TADORU_BENCH_DIR`: the directory of the stores, on the file system to measure. A temporary
//!   directory by default. `/dev/shm` measures the tmpfs of memory mode.
//! - `TADORU_BENCH_RATE`: `1m` or `5m`, the questions of a day. Both by default.
//! - `TADORU_BENCH_KEEP=1`: keep the fixtures, for the benches that read them.
//! - `TADORU_BENCH_QUICK=1`: a check of the bench itself. Three hours from 21:00 at the rate of 1
//!   million a day, every question a row, run twice: plainly, and with the timing of the threads
//!   shaken, which must give the same frames and the same counts of the ops. Then the sampled day
//!   on the same hours, and the two hard cases of the driver: a minute that comes in two bursts,
//!   and a minute whose rows pass the 4 MiB of a flush. The drop runs on the same hours in
//!   segments of 512 KiB, and the peak of `life` on those hours, and of `worst` for 5 minutes.

#![allow(
    clippy::expect_used,
    clippy::print_stdout,
    reason = "a bench fails on a wrong fixture and prints its record"
)]

#[cfg(debug_assertions)]
mod common;

#[cfg(not(debug_assertions))]
fn main() {
    println!(
        "life: this bench needs the manual clock of a build with debug assertions. Run it as\n  \
         CARGO_PROFILE_BENCH_DEBUG_ASSERTIONS=true cargo bench -p query-log --features test-support,bench-internals --bench life"
    );
}

#[cfg(debug_assertions)]
fn main() {
    run::main();
}

#[cfg(debug_assertions)]
mod run {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    use query_log::durable::counts::{Counts, counts};
    use query_log::durable::{Step, Tree};
    use query_log::frame::Kind;
    use query_log::index::Catalog;
    use query_log::reads::{Ask, Published, Reads};
    use query_log::retention::{self, Bound, Policy};
    use query_log::rollup::Found;
    use query_log::{Cursor, Direction, Filter, MAX_PAGE, Order, Sort, Stats};

    use super::common::disk::{self, Months, Segment};
    use super::common::drive::{Drive, PATIENCE, Pace, free, settings};
    use super::common::tree::{self, Base};
    use super::common::workload::{D1, DAY, Day, FED, HOUR, Item, MINUTE, Model, Questions, worst};
    use super::common::{measure, peak};

    /// The end of the clock of every run: 00:00 of the day after the next.
    const END: i64 = D1 + 2 * DAY;

    /// A run of the bench.
    struct Shape {
        name: String,
        day: Day,
        pace: Pace,
        /// The bound of the size of a segment, where it is not that of the settings.
        size_bound: Option<u64>,
    }

    /// What a run gave.
    struct Outcome {
        name: String,
        day: Day,
        model: Model,
        first: Option<u64>,
        wall: Duration,
        load: (String, String),
        ops: Counts,
        block: u64,
        cpu: (u64, u64),
        segments: Vec<Segment>,
        months: Months,
        root: PathBuf,
    }

    pub fn main() {
        if let Some(phase) = peak::phase() {
            child(&phase);
            return;
        }
        let quick = std::env::var("TADORU_BENCH_QUICK").is_ok_and(|quick| quick == "1");
        let held = Base::from_env();
        let base = held.path().to_path_buf();
        println!(
            "life: {} processors, load {}, in {}, the settings {:?}",
            measure::processors(),
            measure::load(),
            base.display(),
            settings()
        );
        match quick {
            true => self::quick(&base),
            false => full(&base),
        }
        held.finish("life");
    }

    fn quick(base: &Path) {
        peak::check_failures();
        let window = |rate: u64, one_in: u32| Day {
            rate,
            one_in,
            first_minute: 21 * 60,
            minutes: 180,
        };
        let shape = |name: &str, day: Day, pace: Pace| Shape {
            name: name.to_owned(),
            day,
            pace,
            size_bound: None,
        };
        let control = life(base, &shape("control", window(0, 1), Pace::Plain));
        report(&control, None);
        let plain = life(base, &shape("1m-every", window(1_000_000, 1), Pace::Plain));
        check(&plain);
        let shaken = life(
            base,
            &shape("1m-every-shaken", window(1_000_000, 1), Pace::Shaken),
        );
        check(&shaken);
        same(&plain, &shaken);
        report(&plain, Some(&control));
        let sampled = life(
            base,
            &shape("1m-sampled", window(1_000_000, 10), Pace::Plain),
        );
        check(&sampled);
        report(&sampled, Some(&control));
        hard(base);
        let small = life(
            base,
            &Shape {
                size_bound: Some(512 << 10),
                ..shape("1m-every-small", window(1_000_000, 1), Pace::Plain)
            },
        );
        check(&small);
        drop_oldest(&small);
        let deadline = Duration::from_secs(600);
        peak::run("life:1000000:1260:180", base, deadline);
        peak::run("worst:1000000:5", base, deadline);
        println!("life: the quick run passed");
    }

    fn full(base: &Path) {
        peak::check_failures();
        let rates: Vec<u64> = match std::env::var("TADORU_BENCH_RATE").as_deref() {
            Ok("1m") => vec![1_000_000],
            Ok("5m") => vec![5_000_000],
            _ => vec![1_000_000, 5_000_000],
        };
        let day = |rate: u64, one_in: u32| Day {
            rate,
            one_in,
            first_minute: 0,
            minutes: 1440,
        };
        let control = life(
            base,
            &Shape {
                name: "control".to_owned(),
                day: day(0, 1),
                pace: Pace::Plain,
                size_bound: None,
            },
        );
        report(&control, None);
        for rate in rates {
            for one_in in [1, 10] {
                let kind = if one_in == 1 { "every" } else { "sampled" };
                let outcome = life(
                    base,
                    &Shape {
                        name: format!("{}m-{kind}", rate / 1_000_000),
                        day: day(rate, one_in),
                        pace: Pace::Plain,
                        size_bound: None,
                    },
                );
                check(&outcome);
                report(&outcome, Some(&control));
                if one_in == 1 {
                    drop_oldest(&outcome);
                }
            }
            let deadline = Duration::from_secs(4 * 3_600);
            peak::run(&format!("life:{rate}:0:1440"), base, deadline);
            peak::run(&format!("worst:{rate}:60"), base, deadline);
        }
    }

    /// One day of `shape` in a new store under `base`.
    fn life(base: &Path, shape: &Shape) -> Outcome {
        let root = base.join(&shape.name);
        std::fs::create_dir_all(&root).expect("the folder of the run");
        let day = shape.day;
        let (ops, block, load, began) = (
            counts(),
            measure::block_written(),
            measure::load(),
            Instant::now(),
        );
        let settings = query_log::flow::Settings {
            size_bound: shape.size_bound.unwrap_or(settings().size_bound),
            ..settings()
        };
        let at = D1 + i64::from(day.first_minute) * MINUTE;
        let mut drive = Drive::start_with(&root, at, shape.pace, settings);
        let mut questions = Questions::new(day);
        for minute in day.first_minute..day.first_minute + day.minutes {
            let items = questions.minute(D1, minute);
            drive.minute(D1 + i64::from(minute) * MINUTE, items);
        }
        drive.empty_hours_to(END);
        let cpu = (
            measure::cpu_nanos(drive.writer).unwrap_or(0),
            measure::cpu_nanos(drive.intake).unwrap_or(0),
        );
        let (first, telemetry) = (drive.first, drive.telemetry.clone());
        let held = drive.stop();
        if shape.pace == Pace::Shaken {
            assert!(held > 0, "{}: the delay held no sync back", shape.name);
            println!("life: {}: the delay held {held} syncs back", shape.name);
        }
        let wall = began.elapsed();
        Outcome {
            name: shape.name.clone(),
            day,
            model: questions.model,
            first,
            wall,
            load: (load, measure::load()),
            ops: counts().since(&ops),
            block: measure::block_written().saturating_sub(block),
            cpu,
            segments: disk::segments(&telemetry),
            months: disk::months(&telemetry),
            root,
        }
    }

    /// The checks of a fixture: see the module.
    fn check(outcome: &Outcome) {
        let name = &outcome.name;
        let model = &outcome.model;
        let first = outcome.first.expect("the probe gave the first id");
        let frames: Vec<_> = outcome
            .segments
            .iter()
            .flat_map(|segment| &segment.frames)
            .collect();
        assert!(
            frames.iter().all(|frame| frame.kind != Kind::Gap),
            "{name}: a gap frame: an item dropped or a part of the log went"
        );
        let rows: Vec<_> = frames
            .iter()
            .filter(|frame| frame.kind == Kind::Rows)
            .collect();
        let minutes: Vec<u64> = model
            .minute_rows
            .iter()
            .copied()
            .filter(|rows| *rows > 0)
            .collect();
        assert_eq!(
            rows.len(),
            minutes.len(),
            "{name}: the frames of rows against the minutes"
        );
        let mut next = first;
        for (minute, (frame, sent)) in rows.iter().zip(&minutes).enumerate() {
            assert_eq!(
                (frame.first_id, frame.last_id, u64::from(frame.rows)),
                (next, next + sent - 1, *sent),
                "{name}: the frame of the minute {minute} of the run holds another minute"
            );
            next += sent;
        }
        let kept = next - first;
        assert_eq!(kept, model.total_rows(), "{name}: the rows on the disk");
        let counted: u64 = frames.iter().map(|frame| frame.queries).sum();
        assert_eq!(
            kept + counted,
            model.total_questions(),
            "{name}: the questions on the disk"
        );
        assert_eq!(
            model.total_questions(),
            outcome.day.questions(),
            "{name}: the questions sent"
        );
        for segment in outcome
            .segments
            .iter()
            .filter(|segment| segment.rows_before(D1 + DAY))
        {
            assert!(
                segment.footer,
                "{name}: {} holds rows of the day and no footer",
                segment.path
            );
        }
        let months = &outcome.months;
        assert_eq!(months.marks, 0, "{name}: a mark says a day is not exact");
        assert!(
            months.sealed_to >= END,
            "{name}: the seals end at {}",
            months.sealed_to
        );
        assert!(
            months.daily.contains(&D1),
            "{name}: no daily lists of the day"
        );
        if outcome.day.one_in > 1 {
            assert!(
                frames
                    .iter()
                    .any(|frame| frame.kind == Kind::Counts && frame.len > 0),
                "{name}: the sampled day holds no counts frame"
            );
        }
        let read = read_ids(&outcome.root);
        let unique: std::collections::BTreeSet<u64> = read.iter().copied().collect();
        assert_eq!(
            unique.len(),
            read.len(),
            "{name}: the reads gave a row twice"
        );
        assert_eq!(
            unique.into_iter().collect::<Vec<_>>(),
            (first..first + kept).collect::<Vec<_>>(),
            "{name}: the reads against the rows sent"
        );
        let hourly = hourly(&outcome.root);
        for hour in 0..24 {
            let found = hourly
                .get(&(D1 + i64::from(hour) * HOUR))
                .copied()
                .unwrap_or(0);
            assert_eq!(
                found, model.questions[hour as usize],
                "{name}: the questions of the hour {hour}"
            );
        }
        assert!(
            hourly.keys().all(|hour| (D1..D1 + DAY).contains(hour)),
            "{name}: the stats hold questions outside the day"
        );
    }

    /// Every id that a walk of the pages of the reads gives, newest first, from a start of the log
    /// of the store in `root`, as a restart reads it: its catalog, and its open segment.
    fn read_ids(root: &Path) -> Vec<u64> {
        let tree = Tree::make(root, "telemetry", free()).expect("the tree of the store");
        let started = query_log::segment::start(
            &tree,
            &query_log::segment::Start {
                store: [0; 16],
                now: END,
                covered: None,
                size_bound: settings().size_bound,
                bound: query_log::frame::HeadBound::Unknown,
            },
        )
        .expect("a start of the log");
        let published = Arc::new(Published::<()> {
            open: Some(started.open.number()),
            frames: vec![Arc::from(started.open.entries().to_vec())],
            names: None,
            synced: started.report.last_id,
            chunks: Vec::new(),
            issued: started.report.last_id.unwrap_or(0),
        });
        let reads = Arc::new(Reads::new(Arc::new(tree), Catalog::of_start(&started)));
        let mut ids = Vec::new();
        let mut cursor = Cursor::Newest;
        loop {
            let (held, published) = (Arc::clone(&reads), Arc::clone(&published));
            let page = reads
                .run(move |slot| {
                    let filter = Filter::default();
                    let ask = Ask {
                        from: D1 - DAY,
                        to: END + DAY,
                        order: Order {
                            sort: Sort::Time,
                            direction: Direction::Descending,
                        },
                        cursor,
                        limit: MAX_PAGE,
                        filter: &filter,
                    };
                    held.page(slot, &|| Arc::clone(&published), &|_: &()| Vec::new(), &ask)
                })
                .expect("a free thread of the reads")
                .recv()
                .expect("the read answers")
                .expect("a page");
            ids.extend(
                page.rows
                    .iter()
                    .map(|row| u64::try_from(row.id).expect("an id")),
            );
            match page.before {
                Some(before) => cursor = Cursor::Before(before),
                None => break,
            }
        }
        drop(started);
        ids
    }

    /// The questions of each hour of the store in `root`, as the stats read them.
    fn hourly(root: &Path) -> BTreeMap<i64, u64> {
        let tree = Tree::make(root, "telemetry", free()).expect("the tree of the store");
        let stats = Stats::new(tree, settings().stats_days);
        stats
            .hourly(D1 - DAY, END, END)
            .expect("the hourly stats")
            .into_iter()
            .map(|hour| (hour.hourly.hour, hour.hourly.queries))
            .collect()
    }

    /// What a run shows of the frames: the kind, the rows, the length of the body and the ids of
    /// each, in the order of the log.
    fn signature(outcome: &Outcome) -> Vec<(Kind, u32, u32, u64, u64)> {
        outcome
            .segments
            .iter()
            .flat_map(|segment| &segment.frames)
            .map(|frame| {
                (
                    frame.kind,
                    frame.rows,
                    frame.body_len,
                    frame.first_id,
                    frame.last_id,
                )
            })
            .collect()
    }

    const STEPS: [Step; 14] = [
        Step::MakeFolder,
        Step::Create,
        Step::Open,
        Step::Stat,
        Step::Write,
        Step::SyncData,
        Step::Sync,
        Step::SyncAll,
        Step::Cut,
        Step::Allocate,
        Step::Rename,
        Step::Link,
        Step::Unlink,
        Step::RemoveFolder,
    ];

    /// The ops of each step, and the bytes written.
    fn op_counts(ops: &Counts) -> (Vec<(Step, u64)>, u64) {
        let each = STEPS
            .iter()
            .map(|step| (*step, ops.of(*step).count))
            .collect();
        (each, ops.written)
    }

    /// A plain run and a shaken one of the same day must leave the same frames and the same ops.
    fn same(plain: &Outcome, shaken: &Outcome) {
        let (one, two) = (signature(plain), signature(shaken));
        if let Some(at) = one.iter().zip(&two).position(|(one, two)| one != two) {
            panic!(
                "{} and {}: the frame {at} differs: {:?} against {:?}",
                plain.name, shaken.name, one[at], two[at]
            );
        }
        assert_eq!(
            one.len(),
            two.len(),
            "{} and {}: the frames",
            plain.name,
            shaken.name
        );
        assert_eq!(
            op_counts(&plain.ops),
            op_counts(&shaken.ops),
            "{} and {}: the ops of the layer",
            plain.name,
            shaken.name
        );
        println!(
            "life: {} and {} left the same {} frames and the same ops",
            plain.name,
            shaken.name,
            one.len()
        );
    }

    /// The hard cases of the driver, in a store of their own.
    fn hard(base: &Path) {
        let root = base.join("hard");
        std::fs::create_dir_all(&root).expect("the folder of the run");
        let at = D1 + 21 * HOUR;
        let mut drive = Drive::start(&root, at, Pace::Loose);
        let day = Day {
            rate: 600 * 1440,
            one_in: 1,
            first_minute: 21 * 60,
            minutes: 2,
        };
        let mut questions = Questions::new(day);
        // Two bursts, the second one after a tick of 30 s.
        let mut items = questions.minute(D1, day.first_minute);
        let second = items.split_off(items.len() / 2);
        drive.part(items, at + MINUTE);
        drive.step_to(at + 30_000);
        drive.part(second, at + MINUTE);
        drive.end_at(at + MINUTE);
        // Rows with a path of 8,000 bytes, past the 4 MiB of a flush.
        let long: Vec<Item> = (0..600)
            .map(|_| {
                let mut facts =
                    query_log::testing::facts(at + MINUTE, 1, 0, query_log::Source::Recursed);
                facts.name = Some(query_log::testing::name("long.example."));
                facts.path = Some(format!("[\"{}\"]", "p".repeat(7_990)));
                Item::Row(query_log::QueryRow::new(
                    facts,
                    query_log::Privacy::STORE_ALL,
                ))
            })
            .collect();
        drive.part(long, at + 2 * MINUTE);
        drive.end_at(at + 2 * MINUTE);
        let (first, rows, telemetry) = (drive.first, drive.rows, drive.telemetry.clone());
        drive.stop();
        let first = first.expect("the first id");
        let segments = disk::segments(&telemetry);
        let frames: Vec<_> = segments
            .iter()
            .flat_map(|segment| &segment.frames)
            .collect();
        assert!(
            frames.iter().all(|frame| frame.kind != Kind::Gap),
            "hard: a gap frame"
        );
        let ids: Vec<(u64, u64)> = frames
            .iter()
            .filter(|frame| frame.kind == Kind::Rows)
            .map(|frame| (frame.first_id, frame.last_id))
            .collect();
        let mut next = first;
        for (from, to) in &ids {
            assert_eq!(*from, next, "hard: the ids of the frames of rows");
            next = to + 1;
        }
        assert_eq!(next - first, rows, "hard: the rows on the disk");
        println!(
            "life: hard: {rows} rows in {} frames of rows, as sent",
            ids.len()
        );
    }

    /// The bounds of the memory that the phases of this bench press, of the table of the memory of
    /// the store, in MiB.
    const TABLE: &str = "the bounds that the phase presses sum to 177 MiB: the queue 16, the rows \
        that wait 8, the maps of the top lists of two hours 64, the devices and the times of two \
        hours 24, the lists of the days 48, the dictionary and the index 6, the encoder 5, and the \
        index of each segment 6";

    /// A child of the peak: run `phase`, `life:<rate>:<first minute>:<minutes>` or
    /// `worst:<rate>:<minutes>`, in a new store, and check that the store holds each row sent.
    fn child(phase: &str) {
        let held = Base::from_env();
        let root = held.path().join("store");
        std::fs::create_dir_all(&root).expect("the folder of the store");
        let parts: Vec<&str> = phase.split(':').collect();
        let number = |at: usize| -> u32 {
            parts
                .get(at)
                .and_then(|part| part.parse().ok())
                .unwrap_or_else(|| panic!("the phase {phase} has no number at {at}"))
        };
        let (rate, (drive, ahead)) = (
            u64::from(number(1)),
            match parts[0] {
                "life" => {
                    let day = Day {
                        rate: u64::from(number(1)),
                        one_in: 1,
                        first_minute: number(2),
                        minutes: number(3),
                    };
                    let at = D1 + i64::from(day.first_minute) * MINUTE;
                    let setup = || (Questions::new(day), Drive::start(&root, at, Pace::Plain));
                    peak::measure(phase, TABLE, setup, |(mut questions, mut drive)| {
                        for minute in day.first_minute..day.first_minute + day.minutes {
                            let items = questions.minute_items(D1, minute);
                            drive.minute(D1 + i64::from(minute) * MINUTE, items);
                        }
                        drive.empty_hours_to(END);
                        (drive, questions.most_ahead())
                    })
                }
                "worst" => {
                    let at = D1 + 12 * HOUR;
                    let setup = || Drive::start(&root, at, Pace::Loose);
                    peak::measure(phase, TABLE, setup, |mut drive| {
                        let (mut key, mut ahead) = (0, 0);
                        for minute in 0..number(2) {
                            let count = Day {
                                rate: u64::from(number(1)),
                                one_in: 1,
                                first_minute: 0,
                                minutes: 1440,
                            }
                            .in_minute(12 * 60 + minute);
                            let start = at + i64::from(minute) * MINUTE;
                            // Each row is made as the driver takes it, so the bench holds no
                            // more than the row in hand beside what the store holds.
                            let items = (0..count).map(|n| {
                                key += 1;
                                ahead = ahead.max(
                                    u64::from(key).saturating_sub(FED.load(Ordering::Relaxed)),
                                );
                                let spread = i64::try_from(n).expect("a row") * MINUTE;
                                let count = i64::try_from(count).expect("a count");
                                Item::Row(worst(start + spread / count, key))
                            });
                            // A minute of worst rows passes the bound of the intake, so the writer
                            // flushes before the end of the minute, and its timer then runs from
                            // that flush. The completion of each minute would step the clock past
                            // the end of the minute to that timer, a little later each minute,
                            // until the driver can step the clock too few times within a minute to
                            // finish it. So the clock keeps the minutes, and the rows that the last
                            // flush of a minute left go with the flushes of the next minute, as on
                            // a server.
                            drive.step_to(start);
                            drive.part(items, start + MINUTE);
                        }
                        // The completion of the end of the hour, whose flush can come past it,
                        // by the timer of the last flush: that turn closes the hour too.
                        drive.end_at(at + HOUR);
                        // Where the last flush of the hour came at a bound, every row is synced
                        // and no turn is due at the end of the hour. The clock then steps a
                        // second at a time, up to the timer of that flush, whose turn closes it.
                        let telemetry = drive.telemetry.clone();
                        let sealed = || peak::apart(|| disk::months(&telemetry).sealed_to);
                        let began = Instant::now();
                        while sealed() < at + HOUR {
                            assert!(
                                began.elapsed() < PATIENCE,
                                "{phase}: the seals end at {}, before the end of the hour",
                                sealed()
                            );
                            drive.step_to(drive.now() + 1_000);
                            std::thread::sleep(Duration::from_millis(50));
                        }
                        (drive, ahead)
                    })
                }
                other => panic!("no phase is named {other}"),
            },
        );
        let (rows, telemetry) = (drive.rows, drive.telemetry.clone());
        drive.stop();
        let frames: Vec<_> = disk::segments(&telemetry)
            .into_iter()
            .flat_map(|segment| segment.frames)
            .collect();
        assert!(
            frames.iter().all(|frame| frame.kind != Kind::Gap),
            "{phase}: a gap frame"
        );
        let kept: u64 = frames
            .iter()
            .filter(|frame| frame.kind == Kind::Rows)
            .map(|frame| u64::from(frame.rows))
            .sum();
        assert_eq!(kept, rows, "{phase}: the rows on the disk");
        // The driver takes one item past the one that it sends: the bench holds no buffer of its
        // own beside the store.
        assert!(
            ahead <= 2,
            "{phase}: the bench made {ahead} items before the driver fed them"
        );
        println!(
            "peak: {phase}: {rows} rows at {rate} a day, each on the disk, at most {ahead} made ahead of the queue"
        );
    }

    /// The drop of the oldest 30 percent of the sealed data, by one prune on a copy of the store of
    /// `outcome`, with the target of the size there. The sealed data is every segment but the
    /// newest, which a prune before a start keeps.
    fn drop_oldest(outcome: &Outcome) {
        let name = format!("{}-drop", outcome.name);
        let root = outcome.root.with_file_name(&name);
        tree::copy(&outcome.root, &root);
        let on_disk = disk::segments(&root.join("telemetry"));
        let newest = on_disk.last().expect("a segment");
        let usage: u64 = on_disk.iter().map(|segment| segment.blocks).sum();
        let data = usage - newest.blocks;
        let target = usage - data.div_ceil(10) * 3;
        let tree = Tree::make(&root, "telemetry", free()).expect("the tree of the copy");
        let policy = Policy {
            limit: settings().log_bytes,
            target,
            max_segments: retention::MAX_SEGMENTS,
        };
        let account = retention::bind(&tree, policy).expect("the account of the log");
        assert_eq!(
            account.usage().bytes,
            usage,
            "{name}: the account against the blocks of the segments"
        );
        // What the drop must do, from the blocks alone: the oldest segments go, in their order,
        // until the blocks that stand are at the target, and the newest stays.
        let mut expected = 0;
        let mut planned = 0;
        while usage - planned > target {
            assert!(
                expected + 1 < on_disk.len(),
                "{name}: the target needs the newest segment"
            );
            planned += on_disk[expected].blocks;
            expected += 1;
        }
        let found = Found::read(&tree).expect("the month files");
        let mut segments = query_log::segment::survey(&tree).expect("a survey of the log");
        let ask = retention::Ask {
            now: END,
            days: settings().retention_days,
            floor: Found::floor_rule(found.seal_ends(), END),
            open: None,
            keep_newest: true,
            keep: retention::carrier(&segments, None),
            slots: 0,
            source: None,
        };
        let out = tree
            .backups_out()
            .expect("the hold of the backups")
            .expect("no backup holds the store");
        let (before, began) = (counts(), Instant::now());
        let pruned = retention::prune(&tree, &out, &account, &mut segments, &ask);
        let took = began.elapsed();
        let ops = counts().since(&before);
        assert!(pruned.failed.is_none(), "{name}: {:?}", pruned.failed);
        // The state after the prune, read again from the files.
        let standing = disk::segments(&root.join("telemetry"));
        let paths = |segments: &[Segment]| -> Vec<String> {
            segments
                .iter()
                .map(|segment| segment.path.clone())
                .collect()
        };
        assert_eq!(
            paths(&standing),
            paths(&on_disk[expected..]),
            "{name}: the segments that stand after the prune"
        );
        assert_eq!(
            standing.last().map(|segment| &segment.path),
            Some(&newest.path),
            "{name}: the newest segment stands"
        );
        let left: u64 = standing.iter().map(|segment| segment.blocks).sum();
        let freed = usage - left;
        assert!(
            freed * 10 >= data * 3,
            "{name}: the drop freed {freed} of {data} bytes"
        );
        assert_eq!(
            account.usage().bytes,
            left,
            "{name}: the account against the blocks that stand"
        );
        assert!(
            left <= target,
            "{name}: {left} bytes stand past the target {target}"
        );
        let gone: Vec<String> = pruned
            .deleted
            .iter()
            .map(|(place, _, bound)| {
                assert_eq!(
                    *bound,
                    Bound::Size,
                    "{name}: a segment went by another bound"
                );
                place.path()
            })
            .collect();
        assert_eq!(
            gone,
            paths(&on_disk[..expected]),
            "{name}: the segments that the prune names against those that went"
        );
        println!(
            "\nlife: {name}: the prune dropped {} of {} segments, {freed} of {data} bytes of sealed \
             data, in {:.2} ms, with {} unlink, {} fsync and {} fdatasync",
            gone.len(),
            on_disk.len(),
            took.as_secs_f64() * 1e3,
            ops.of(Step::Unlink).count,
            ops.of(Step::Sync).count,
            ops.of(Step::SyncData).count
        );
    }

    #[expect(clippy::cast_precision_loss, reason = "figures of a record")]
    fn per_million(value: u64, of: u64) -> f64 {
        match of {
            0 => 0.0,
            of => value as f64 * 1e6 / of as f64,
        }
    }

    /// Print the record of a run. Where `control` is given, the record also gives the figures of
    /// the day less the fixed cost of the store.
    #[expect(clippy::cast_precision_loss, reason = "figures of a record")]
    fn report(outcome: &Outcome, control: Option<&Outcome>) {
        let model = &outcome.model;
        let (questions, rows) = (model.total_questions(), model.total_rows());
        println!("\nlife: {}", outcome.name);
        println!(
            "  questions {questions}, rows {rows}, wall {:.1} s, load {} then {}",
            outcome.wall.as_secs_f64(),
            outcome.load.0,
            outcome.load.1
        );
        let day_segments: Vec<_> = outcome
            .segments
            .iter()
            .filter(|segment| segment.rows_before(D1 + DAY))
            .collect();
        let (len, blocks) = day_segments.iter().fold((0, 0), |(len, blocks), segment| {
            (len + segment.len, blocks + segment.blocks)
        });
        println!(
            "  segments {} in all, {} with rows of the day: {len} bytes, {blocks} on the disk, {:.1} bytes a row",
            outcome.segments.len(),
            day_segments.len(),
            len as f64 / rows.max(1) as f64
        );
        for segment in &outcome.segments {
            println!(
                "    {} {} bytes, {} on the disk, {} frames, footer {}",
                segment.path,
                segment.len,
                segment.blocks,
                segment.frames.len(),
                segment.footer
            );
        }
        let spill: Vec<_> = outcome
            .segments
            .iter()
            .filter(|segment| !segment.path.starts_with("log/2026/12/03"))
            .flat_map(|segment| &segment.frames)
            .filter(|frame| frame.kind == Kind::Rows && frame.min_at < D1 + DAY)
            .collect();
        println!(
            "  the spill into the next day: {} rows in {} bytes of frames",
            spill.iter().map(|frame| u64::from(frame.rows)).sum::<u64>(),
            spill.iter().map(|frame| frame.len).sum::<usize>()
        );
        let mut kinds: BTreeMap<String, (usize, u64)> = BTreeMap::new();
        for frame in outcome.segments.iter().flat_map(|segment| &segment.frames) {
            let kind = kinds.entry(format!("{:?}", frame.kind)).or_default();
            kind.0 += frame.len;
            kind.1 += 1;
        }
        for (kind, (bytes, count)) in &kinds {
            println!(
                "    {kind}: {count} frames, {bytes} bytes, {:.2} bytes a row",
                *bytes as f64 / rows.max(1) as f64
            );
        }
        let months = &outcome.months;
        println!(
            "  month files {} bytes, {} on the disk: {} seals, {} daily lists",
            months.len,
            months.blocks,
            months.seals,
            months.daily.len()
        );
        let ops = &outcome.ops;
        println!(
            "  written {} bytes by the layer, {} by the block layer",
            ops.written, outcome.block
        );
        let fixed = control.map(|control| &control.ops);
        for step in [
            Step::SyncData,
            Step::Sync,
            Step::SyncAll,
            Step::Allocate,
            Step::Write,
            Step::Rename,
            Step::Unlink,
        ] {
            let of = ops.of(step);
            let day = fixed.map_or(String::new(), |fixed| {
                let past = of.count.saturating_sub(fixed.of(step).count);
                format!(
                    ", {past} past the fixed cost, {:.1} a million rows",
                    per_million(past, rows)
                )
            });
            let at = |share: f64| {
                of.at_most(share)
                    .map_or("none".to_owned(), |at| at.to_string())
            };
            println!(
                "    {step}: {}{day}, p50 {}, p99 {}, all {}",
                of.count,
                at(0.5),
                at(0.99),
                at(1.0)
            );
        }
        let (writer, intake) = outcome.cpu;
        println!(
            "  the CPU of the instrumented build: writer {:.0} ms ({:.0} ms a million rows), intake {:.0} ms",
            writer as f64 / 1e6,
            per_million(writer, rows) / 1e6,
            intake as f64 / 1e6
        );
    }
}
