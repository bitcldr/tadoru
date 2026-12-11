//! The life of a row in the segment log: a day of questions through the queue, the intake and the
//! writer of the flow, on a manual clock, and what the day leaves on the disk.
//!
//! ```text
//! CARGO_PROFILE_BENCH_DEBUG_ASSERTIONS=true cargo bench -p query-log --features test-support --bench life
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
//!   and a minute whose rows pass the 4 MiB of a flush.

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
         CARGO_PROFILE_BENCH_DEBUG_ASSERTIONS=true cargo bench -p query-log --features test-support --bench life"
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
    use std::time::{Duration, Instant};

    use query_log::durable::counts::{Counts, counts};
    use query_log::durable::{Step, Tree};
    use query_log::frame::Kind;
    use query_log::index::Catalog;
    use query_log::reads::{Ask, Published, Reads};
    use query_log::{Cursor, Direction, Filter, MAX_PAGE, Order, Sort, Stats};

    use super::common::disk::{self, Months, Segment};
    use super::common::drive::{Drive, Pace, free, settings};
    use super::common::measure;
    use super::common::workload::{D1, DAY, Day, HOUR, Item, MINUTE, Model, Questions};

    /// The end of the clock of every run: 00:00 of the day after the next.
    const END: i64 = D1 + 2 * DAY;

    /// A run of the bench.
    struct Shape {
        name: String,
        day: Day,
        pace: Pace,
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
        let quick = std::env::var("TADORU_BENCH_QUICK").is_ok_and(|quick| quick == "1");
        let keep = std::env::var("TADORU_BENCH_KEEP").is_ok_and(|keep| keep == "1");
        let held = match std::env::var_os("TADORU_BENCH_DIR") {
            Some(dir) => tempfile::tempdir_in(dir),
            None => tempfile::tempdir(),
        }
        .expect("the directory of the bench");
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
        if keep {
            let kept = held.keep();
            println!("life: the fixtures stay in {}", kept.display());
        }
    }

    fn quick(base: &Path) {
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
        println!("life: the quick run passed");
    }

    fn full(base: &Path) {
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
                    },
                );
                check(&outcome);
                report(&outcome, Some(&control));
            }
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
        let mut drive = Drive::start(&root, D1 + i64::from(day.first_minute) * MINUTE, shape.pace);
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
            },
        )
        .expect("a start of the log");
        let published = Arc::new(Published::<()> {
            open: Some(started.open.number()),
            frames: vec![Arc::from(started.open.entries().to_vec())],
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
