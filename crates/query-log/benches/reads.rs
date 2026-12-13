//! The cold reads of the segment log: the pages and the stats of a day that a store holds, each
//! read with the pages of the files dropped from the cache, and once more warm.
//!
//! ```text
//! CARGO_PROFILE_BENCH_DEBUG_ASSERTIONS=true cargo bench -p query-log --features test-support,bench-internals --bench reads
//! TADORU_BENCH_FIXTURE=<dir> cargo bench -p query-log --features test-support,bench-internals --bench reads
//! ```
//!
//! In a build with debug assertions the bench writes its own fixtures with the driver of the life
//! of a row: a day of the mix at 1 and at 5 million questions, every question a row, with the
//! planted rows of the reads in it. `TADORU_BENCH_KEEP=1` keeps them. `TADORU_BENCH_FIXTURE` names
//! a folder of kept fixtures, and then the bench reads them and writes none, in any build. So a
//! release build, with no driver, gives the figures of a pure optimized build on a kept fixture.
//! With no fixture, a release build says what it needs and ends with success.
//!
//! The log is read the way a restart reads it: `segment::start` gives the catalog and the open
//! segment, and the snapshot holds no row that waits. Every row of the day is in a sealed segment.
//! So the reads leave out the open segment and the rows that wait of a running server.
//!
//! A cold try ends each read before it, drops its reads and its stats, and advises the kernel to
//! drop the pages of every file of the store. Then it starts the log, builds new reads and new
//! stats, so the cache of the index and the catalog of the month files are empty, advises the
//! drop again, and runs the read alone on a thread of the reads. The advice can be passed over,
//! and it leaves the folders and the caches of the device. `read_bytes` of `/proc/self/io` shows
//! the reads from the device: a try with none is `not cold`, and on a device the case fails where
//! every try is so. On a file system in memory no read is cold.
//!
//! The reads, each checked against what the day sent:
//!
//! 1. The newest 100 rows of the day.
//! 2. The newest 100 rows of the planted client, 96 a day.
//! 3. The one row of the planted name.
//! 4. The rows whose names hold the planted part, 10 a day: the scan of the dictionaries. Also the
//!    same rows as a subtree, the zone that holds those names alone.
//! 5. The slowest 100 rows, the planted one first.
//! 6. A walk of 50 pages of 100 rows by the cursor, with the time of each page.
//! 7. The busiest 10 names of the middle hour, from its hourly lists, and of the day, with their
//!    counts, busiest first. The questions of each hour of the day, and the bands of the time
//!    taken of the day.
//!
//! Each read runs 5 cold tries and one warm try on the reads of the last cold one. A try is whole
//! where its first page gives the whole answer. A bound can end a page early: the try then goes on
//! by the cursor until the pages together give the whole answer, which they must, and it is
//! `partial`, with the time of all its pages. A read can also answer `busy`. A partial or busy try
//! is not in the median, and neither is a try that read nothing from the device. On a store in
//! memory the median is of the whole tries, given as warm figures. Any other answer fails the run.
//!
//! A time runs from the hand-over of a read to a thread of the reads to the receipt of its answer:
//! the answer to check against is made before, and the check and the read of the CPU of the thread
//! come after. A try of more than one read gives the sum of their times, and the time of each.
//! The times, the CPU, the bytes read and whether a try was cold, partial or busy change with the
//! load of the machine, and are observations.
//!
//! The settings, by environment variable: `TADORU_BENCH_DIR`, `TADORU_BENCH_RATE` (`1m` or `5m`,
//! both by default), `TADORU_BENCH_KEEP=1` and `TADORU_BENCH_QUICK=1`, as the bench of the life
//! has them. The quick mode writes three hours from 21:00 at 1 million a day.

#![allow(
    clippy::expect_used,
    clippy::print_stdout,
    reason = "a bench fails on a wrong answer and prints its record"
)]

#[allow(dead_code, reason = "this bench uses a part of the shared code")]
mod common;

fn main() {
    run::main();
}

mod run {
    use std::collections::{HashMap, HashSet};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use query_log::bands::Sums;
    use query_log::frame::Kind;
    use query_log::reads::ReadError;
    use query_log::stats::Rounded;
    use query_log::{Cursor, Filter, Kept, OTHER, RankedTop, StatsError};

    use super::common::disk;
    use super::common::measure;
    use super::common::reads::{
        Asked, Opened, Ran, client_filter, evict, in_memory, name_filter, part_filter,
        subtree_filter,
    };
    use super::common::workload::{D1, DAY, Day, HOUR, Model, Questions, Tally};

    /// The clock of every read: 00:00 of the day after the next, where the fixtures end.
    const END: i64 = D1 + 2 * DAY;

    /// The cold tries of each read.
    const TRIES: usize = 5;

    /// The rows of a page, and the pages of the walk.
    const PAGE: usize = 100;
    const WALK_PAGES: usize = 50;

    /// The most pages that a read takes to its whole answer, where bounds end its pages early.
    const MOST_PAGES: usize = 100;

    /// The names of a top read.
    const TOP: usize = 10;

    /// The file beside the store of a fixture that says which day it holds.
    const FIXTURE_FILE: &str = "reads-fixture";

    /// A store that holds a day, and what that day sent.
    struct Fixture {
        name: String,
        root: PathBuf,
        day: Day,
        first: u64,
        model: Model,
        tally: Tally,
    }

    pub fn main() {
        let build = match cfg!(debug_assertions) {
            true => "an instrumented optimized build, with debug assertions",
            false => "an optimized build",
        };
        println!(
            "reads: {} processors, load {}, {build}",
            measure::processors(),
            measure::load()
        );
        match std::env::var_os("TADORU_BENCH_FIXTURE") {
            Some(dir) => {
                let fixtures = stored(Path::new(&dir));
                assert!(!fixtures.is_empty(), "reads: no fixture in {dir:?}");
                fixtures.iter().for_each(read_all);
            }
            None => write_and_read(),
        }
    }

    #[cfg(not(debug_assertions))]
    fn write_and_read() {
        println!(
            "reads: a fixture needs the manual clock of a build with debug assertions. Write one as\n  \
             TADORU_BENCH_KEEP=1 CARGO_PROFILE_BENCH_DEBUG_ASSERTIONS=true cargo bench -p query-log --features test-support,bench-internals --bench reads\n\
             and read it in this build with TADORU_BENCH_FIXTURE=<the folder that it names>"
        );
    }

    #[cfg(debug_assertions)]
    fn write_and_read() {
        let held = super::common::tree::Base::from_env();
        let base = held.path().to_path_buf();
        let quick = std::env::var("TADORU_BENCH_QUICK").is_ok_and(|quick| quick == "1");
        let days: Vec<(String, Day)> = match quick {
            true => vec![("quick-1m".to_owned(), day(1_000_000, 21 * 60, 180))],
            false => match std::env::var("TADORU_BENCH_RATE").as_deref() {
                Ok("1m") => vec![1_000_000],
                Ok("5m") => vec![5_000_000],
                _ => vec![1_000_000, 5_000_000],
            }
            .into_iter()
            .map(|rate| (format!("{}m", rate / 1_000_000), day(rate, 0, 1440)))
            .collect(),
        };
        for (name, day) in days {
            let fixture = write(&base, &name, day);
            read_all(&fixture);
        }
        if quick {
            println!("reads: the quick run passed");
        }
        held.finish("reads");
    }

    const fn day(rate: u64, first_minute: u32, minutes: u32) -> Day {
        Day {
            rate,
            one_in: 1,
            first_minute,
            minutes,
        }
    }

    /// Write the fixture `name` of `day` under `base`, with the driver of the life of a row: the
    /// questions of the day, then the empty hours up to [`END`], so every segment with a row of
    /// the day seals, and the stop.
    #[cfg(debug_assertions)]
    fn write(base: &Path, name: &str, day: Day) -> Fixture {
        use super::common::drive::{Drive, Pace};
        use super::common::workload::MINUTE;

        let root = base.join(name);
        std::fs::create_dir_all(&root).expect("the folder of the fixture");
        let began = std::time::Instant::now();
        let at = D1 + i64::from(day.first_minute) * MINUTE;
        let mut drive = Drive::start(&root, at, Pace::Plain);
        let mut questions = Questions::planted(day).tallied();
        for minute in day.first_minute..day.first_minute + day.minutes {
            let items = questions.minute_items(D1, minute);
            drive.minute(D1 + i64::from(minute) * MINUTE, items);
        }
        drive.empty_hours_to(END);
        let first = drive.first.expect("the probe gave the first id");
        drive.stop();
        std::fs::write(
            root.join(FIXTURE_FILE),
            format!(
                "rate {}\nfirst_minute {}\nminutes {}\nfirst {first}\n",
                day.rate, day.first_minute, day.minutes
            ),
        )
        .expect("the file of the fixture");
        println!(
            "\nreads: wrote the fixture {name} in {:.1} s",
            began.elapsed().as_secs_f64()
        );
        Fixture {
            name: name.to_owned(),
            root,
            day,
            first,
            tally: *questions.tally.take().expect("the tally of the day"),
            model: questions.model,
        }
    }

    /// The fixtures in the folder `dir`: each folder there with the file of a fixture. The tally of
    /// each day is made again from the same questions.
    fn stored(dir: &Path) -> Vec<Fixture> {
        let mut roots: Vec<PathBuf> = std::fs::read_dir(dir)
            .expect("the folder of the fixtures")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.join(FIXTURE_FILE).is_file())
            .collect();
        roots.sort();
        roots
            .into_iter()
            .map(|root| {
                let text =
                    std::fs::read_to_string(root.join(FIXTURE_FILE)).expect("a fixture file");
                let field = |name: &str| -> u64 {
                    text.lines()
                        .find_map(|line| line.strip_prefix(name)?.trim().parse().ok())
                        .unwrap_or_else(|| panic!("{}: no {name}", root.display()))
                };
                let minute = |name: &str| u32::try_from(field(name)).expect("a minute");
                let day = day(field("rate "), minute("first_minute "), minute("minutes "));
                let mut questions = Questions::planted(day).tallied();
                for minute in day.first_minute..day.first_minute + day.minutes {
                    questions.minute_items(D1, minute).for_each(drop);
                }
                Fixture {
                    name: root
                        .file_name()
                        .map_or_else(String::new, |name| name.to_string_lossy().into_owned()),
                    day,
                    first: field("first "),
                    tally: *questions.tally.take().expect("the tally of the day"),
                    model: questions.model,
                    root,
                }
            })
            .collect()
    }

    /// The checks of a fixture before its reads: each row of the day on the disk once, in sealed
    /// segments, with every planted row.
    fn verify(fixture: &Fixture) {
        let name = &fixture.name;
        let segments = disk::segments(&fixture.root.join("telemetry"));
        let frames: Vec<_> = segments
            .iter()
            .flat_map(|segment| &segment.frames)
            .collect();
        assert!(
            frames.iter().all(|frame| frame.kind != Kind::Gap),
            "{name}: a gap frame"
        );
        let mut next = fixture.first;
        for frame in frames.iter().filter(|frame| frame.kind == Kind::Rows) {
            assert_eq!(
                (frame.first_id, frame.last_id),
                (next, next + u64::from(frame.rows) - 1),
                "{name}: the ids of the frames of rows"
            );
            next += u64::from(frame.rows);
        }
        let rows = next - fixture.first;
        let tally = &fixture.tally;
        assert_eq!(rows, tally.rows, "{name}: the rows on the disk");
        assert_eq!(
            (fixture.model.total_questions(), fixture.model.total_rows()),
            (fixture.day.questions(), rows),
            "{name}: the questions of the day, every one a row"
        );
        for segment in &segments {
            let holds_rows = segment.frames.iter().any(|frame| frame.kind == Kind::Rows);
            assert!(
                !holds_rows || segment.footer,
                "{name}: {} holds rows and no footer",
                segment.path
            );
        }
        let clients = fixture.day.minutes.div_ceil(15) as usize;
        assert_eq!(
            (
                tally.client.len(),
                tally.one_name.len(),
                tally.rare.len(),
                tally.slowest.len()
            ),
            (clients, 1, 10, 1),
            "{name}: the planted rows"
        );
        println!(
            "reads: {name}: {rows} rows in {} segments, each sealed, the planted rows in them",
            segments.len()
        );
    }

    /// Each file of the store, with its size and the time that it changed.
    fn files(folder: &Path, into: &mut Vec<(PathBuf, u64, i64, i64)>) {
        for entry in std::fs::read_dir(folder)
            .expect("a folder of the store")
            .filter_map(Result::ok)
        {
            let path = entry.path();
            match path.is_dir() {
                true => files(&path, into),
                false => {
                    let meta = std::fs::metadata(&path).expect("a file of the store");
                    into.push((path, meta.len(), meta.mtime(), meta.mtime_nsec()));
                }
            }
        }
        into.sort();
    }

    /// The reads of the planted rows and of the stats.
    #[derive(Debug, Clone, Copy)]
    enum Case {
        Newest,
        Client,
        Name,
        Part,
        Subtree,
        Slowest,
        Walk,
        TopHour,
        TopDay,
        Hourly,
        Latency,
    }

    const CASES: [Case; 11] = [
        Case::Newest,
        Case::Client,
        Case::Name,
        Case::Part,
        Case::Subtree,
        Case::Slowest,
        Case::Walk,
        Case::TopHour,
        Case::TopDay,
        Case::Hourly,
        Case::Latency,
    ];

    /// What a try answered.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Answer {
        Whole,
        Partial,
        Busy,
    }

    /// One try of a read: what it answered, and the sum of what each of its reads measured, with
    /// the time of each. The checks of the bench are outside every time.
    struct Try {
        answer: Answer,
        rows: usize,
        /// The time of each read of the try, from the hand-over of its job to its answer.
        reads: Vec<Duration>,
        cpu: u64,
        rchar: u64,
        read_bytes: u64,
    }

    impl Try {
        fn new() -> Self {
            Self {
                answer: Answer::Whole,
                rows: 0,
                reads: Vec::new(),
                cpu: 0,
                rchar: 0,
                read_bytes: 0,
            }
        }

        /// Add what the read `ran` measured.
        fn add<T>(&mut self, ran: &Ran<T>) {
            self.reads.push(ran.wall);
            self.cpu += ran.cpu;
            self.rchar += ran.rchar;
            self.read_bytes += ran.read_bytes;
        }

        fn wall(&self) -> Duration {
            self.reads.iter().sum()
        }

        /// Whether the try read from the device: a cold try where the advice was taken.
        const fn cold(&self) -> bool {
            self.read_bytes > 0
        }

        const fn ended(mut self, answer: Answer, rows: usize) -> Self {
            self.answer = answer;
            self.rows = rows;
            self
        }
    }

    /// Read every case on `fixture`, and fail where the store changed under the reads.
    fn read_all(fixture: &Fixture) {
        verify(fixture);
        let telemetry = fixture.root.join("telemetry");
        let memory = in_memory(&telemetry);
        let mut before = Vec::new();
        files(&telemetry, &mut before);
        println!(
            "reads: {}: each cold try ends the read before it, drops the pages of the files of the \
             store by advice, and builds a new start, new reads and new stats: so the cache of the \
             index and the catalog of the month files are empty. The advice can be passed over, and \
             the folders and the caches of the device stay. A time runs from the hand-over of a \
             read to its answer, and leaves out the checks of the bench.{}",
            fixture.name,
            match memory {
                true => " The store is in memory, so no read is cold: these are warm figures.",
                false => "",
            }
        );
        for case in CASES {
            let load = measure::load();
            let mut last = None;
            let mut cold = Vec::new();
            for _ in 0..TRIES {
                drop(last.take());
                evict(&telemetry);
                let opened = Opened::new(&fixture.root, END);
                evict(&telemetry);
                cold.push(run(case, &opened, fixture));
                last = Some(opened);
            }
            let opened = last.expect("the reads of the last cold try");
            let warm = run(case, &opened, fixture);
            drop(opened);
            if !memory {
                assert!(
                    cold.iter().any(Try::cold),
                    "{}: {case:?}: no cold try read from the device: the cache was not dropped",
                    fixture.name
                );
            }
            report(
                fixture,
                case,
                memory,
                &cold,
                &warm,
                (&load, &measure::load()),
            );
        }
        let mut after = Vec::new();
        files(&telemetry, &mut after);
        assert_eq!(
            before, after,
            "{}: the starts and the reads changed the files of the store",
            fixture.name
        );
    }

    /// The id of the row `index` of the day.
    fn id(fixture: &Fixture, index: u64) -> i64 {
        i64::try_from(fixture.first + index).expect("an id")
    }

    /// Run `case` once and check its answer. Each answer that it checks against is made before
    /// its reads, and each check runs after them.
    fn run(case: Case, opened: &Opened, fixture: &Fixture) -> Try {
        let tally = &fixture.tally;
        let (from, to) = fixture.day.window(D1);
        let to = to - 1;
        let newest = |indexes: &[u64]| -> Vec<i64> {
            indexes
                .iter()
                .rev()
                .take(PAGE)
                .map(|index| id(fixture, *index))
                .collect()
        };
        let page =
            |asked: Asked, expected: Vec<i64>| pages(opened, fixture, case, asked, &expected);
        match case {
            Case::Newest => {
                let last: Vec<u64> = (tally.rows.saturating_sub(PAGE as u64)..tally.rows).collect();
                page(
                    Asked::newest(from, to, PAGE, Filter::default()),
                    newest(&last),
                )
            }
            Case::Client => page(
                Asked::newest(from, to, PAGE, client_filter()),
                newest(&tally.client),
            ),
            Case::Name => page(
                Asked::newest(from, to, PAGE, name_filter()),
                newest(&tally.one_name),
            ),
            Case::Part => page(
                Asked::newest(from, to, PAGE, part_filter()),
                newest(&tally.rare),
            ),
            Case::Subtree => page(
                Asked::newest(from, to, PAGE, subtree_filter()),
                newest(&tally.rare),
            ),
            Case::Slowest => {
                let slow: Vec<u64> = tally.slow.iter().map(|(_, _, index)| *index).collect();
                page(Asked::slowest(from, to, PAGE), newest(&slow))
            }
            Case::Walk => walk(opened, fixture, (from, to)),
            Case::TopHour => {
                let hour = tally.middle_hour;
                let at = D1 + i64::try_from(hour).expect("an hour") * HOUR;
                let ran = opened.top_names((at, at), TOP, END);
                let mut done = Try::new();
                done.add(&ran);
                let total = fixture.model.questions[hour];
                let (answer, rows) = check_top(fixture, case, ran.answer, &tally.middle, total);
                done.ended(answer, rows)
            }
            Case::TopDay => {
                let ran = opened.top_names((D1, D1 + DAY - HOUR), TOP, END);
                let mut done = Try::new();
                done.add(&ran);
                let total = fixture.model.total_questions();
                let (answer, rows) = check_top(fixture, case, ran.answer, &tally.names, total);
                done.ended(answer, rows)
            }
            Case::Hourly => {
                let ran = opened.hourly((D1, D1 + DAY - HOUR), END);
                let mut done = Try::new();
                done.add(&ran);
                let (answer, rows) = check_hourly(fixture, ran.answer);
                done.ended(answer, rows)
            }
            Case::Latency => {
                let ran = opened.latency((D1, D1 + DAY - 1), END);
                let mut done = Try::new();
                done.add(&ran);
                done.ended(check_latency(fixture, ran.answer), 1)
            }
        }
    }

    /// The pages of `asked` by the cursor until they hold `expected`: whole where the first page
    /// gave it, partial where a bound ended a page early and the next pages gave the rest, and
    /// busy where a read was. Any other answer fails the run, so a short page is never taken for
    /// a whole answer: the rows of every page together must be `expected`, in its order.
    fn pages(
        opened: &Opened,
        fixture: &Fixture,
        case: Case,
        asked: Asked,
        expected: &[i64],
    ) -> Try {
        let (mut done, mut ids, mut cursor) = (Try::new(), Vec::new(), Cursor::Newest);
        while ids.len() < expected.len() && done.reads.len() < MOST_PAGES {
            let ran = opened.page(Asked {
                cursor,
                ..asked.clone()
            });
            done.add(&ran);
            let page = match ran.answer {
                Ok(page) => page,
                Err(ReadError::Busy(_)) => return done.ended(Answer::Busy, ids.len()),
                Err(error) => panic!("{}: {case:?}: the read failed: {error}", fixture.name),
            };
            ids.extend(page.rows.iter().map(|row| row.id));
            match page.before {
                Some(before) => cursor = Cursor::Before(before),
                None => break,
            }
        }
        assert!(
            ids == expected,
            "{}: {case:?}: {} pages gave {} rows, from {:?}, against {} from {:?}",
            fixture.name,
            done.reads.len(),
            ids.len(),
            ids.iter().take(5).collect::<Vec<_>>(),
            expected.len(),
            expected.iter().take(5).collect::<Vec<_>>()
        );
        let answer = match done.reads.len() {
            1 => Answer::Whole,
            _ => Answer::Partial,
        };
        done.ended(answer, ids.len())
    }

    /// The walk of [`WALK_PAGES`] pages of the newest rows by the cursor, each page timed. Where a
    /// bound ends a page early, the walk goes on to the same rows, and the try is partial.
    fn walk(opened: &Opened, fixture: &Fixture, (from, to): (i64, i64)) -> Try {
        let want = PAGE * WALK_PAGES;
        let expected: Vec<i64> = (fixture.tally.rows.saturating_sub(want as u64)
            ..fixture.tally.rows)
            .rev()
            .map(|index| id(fixture, index))
            .collect();
        let (mut done, mut ids, mut cursor, mut short) =
            (Try::new(), Vec::new(), Cursor::Newest, false);
        while ids.len() < want && done.reads.len() < MOST_PAGES {
            let ran = opened.page(Asked {
                cursor,
                ..Asked::newest(from, to, PAGE, Filter::default())
            });
            done.add(&ran);
            let page = match ran.answer {
                Ok(page) => page,
                Err(ReadError::Busy(_)) => return done.ended(Answer::Busy, ids.len()),
                Err(error) => panic!("{}: walk: the read failed: {error}", fixture.name),
            };
            short |= page.rows.len() < PAGE;
            ids.extend(page.rows.iter().map(|row| row.id));
            match page.before {
                Some(before) => cursor = Cursor::Before(before),
                None => break,
            }
        }
        assert!(
            ids == expected,
            "{}: walk: {} pages gave {} rows, against the newest {want}",
            fixture.name,
            done.reads.len(),
            ids.len()
        );
        let answer = match short {
            false => Answer::Whole,
            true => Answer::Partial,
        };
        done.ended(answer, ids.len())
    }

    /// The busiest names against `names`, the questions and the blocked ones of each name of the
    /// range, whose questions are `total`. The names must come busiest first, each once.
    fn check_top(
        fixture: &Fixture,
        case: Case,
        got: Result<Rounded<RankedTop>, StatsError>,
        names: &HashMap<String, (u64, u64)>,
        total: u64,
    ) -> (Answer, usize) {
        let what = format!("{}: {case:?}", fixture.name);
        let top = match got {
            Ok(rounded) => rounded.answer,
            Err(StatsError::Busy) => return (Answer::Busy, 0),
            Err(error) => panic!("{what}: the read failed: {error}"),
        };
        assert_eq!(top.kept, Kept::All, "{what}: what the rows were kept as");
        assert!(!top.names_missing, "{what}: an hour names no name");
        let (listed, other) = match top.ranked.split_last() {
            Some((last, listed)) if last.key == OTHER => (listed, Some(last)),
            _ => (top.ranked.as_slice(), None),
        };
        assert_eq!(
            listed.len(),
            TOP.min(names.len()),
            "{what}: the names listed"
        );
        let keys: HashSet<&str> = listed.iter().map(|ranked| ranked.key.as_str()).collect();
        assert_eq!(keys.len(), listed.len(), "{what}: a name listed twice");
        assert!(
            !keys.contains(OTHER),
            "{what}: the row of the rest is not the last"
        );
        for ranked in listed {
            assert_eq!(
                names.get(&ranked.key),
                Some(&(ranked.queries, ranked.blocked)),
                "{what}: the counts of {}",
                ranked.key
            );
        }
        // The counts in the order of the answer: the busiest first. Names of the same count can
        // come in any order between them.
        let found: Vec<u64> = listed.iter().map(|ranked| ranked.queries).collect();
        let mut busiest: Vec<u64> = names.values().map(|(queries, _)| *queries).collect();
        busiest.sort_unstable_by(|one, two| two.cmp(one));
        busiest.truncate(listed.len());
        assert_eq!(
            found, busiest,
            "{what}: the counts of the busiest names, in order"
        );
        let rest = total - found.iter().sum::<u64>();
        let blocked: u64 = names.values().map(|(_, blocked)| blocked).sum::<u64>()
            - listed.iter().map(|ranked| ranked.blocked).sum::<u64>();
        match other {
            None => assert_eq!(rest, 0, "{what}: no row of the rest"),
            Some(other) => assert_eq!(
                (other.queries, other.blocked),
                (rest, blocked),
                "{what}: the row of the rest"
            ),
        }
        (Answer::Whole, top.ranked.len())
    }

    /// The questions and the blocked ones of each hour of the day.
    fn check_hourly(
        fixture: &Fixture,
        got: Result<Vec<query_log::HourStats>, StatsError>,
    ) -> (Answer, usize) {
        let name = &fixture.name;
        let hours = match got {
            Ok(hours) => hours,
            Err(StatsError::Busy) => return (Answer::Busy, 0),
            Err(error) => panic!("{name}: hourly: the read failed: {error}"),
        };
        let found: Vec<(i64, u64, u64, bool)> = hours
            .iter()
            .map(|hour| {
                (
                    hour.hourly.hour,
                    hour.hourly.queries,
                    hour.hourly.blocked,
                    hour.estimated,
                )
            })
            .collect();
        let expected: Vec<(i64, u64, u64, bool)> = (0..24)
            .filter(|hour| fixture.model.questions[*hour] > 0)
            .map(|hour| {
                (
                    D1 + i64::try_from(hour).expect("an hour") * HOUR,
                    fixture.model.questions[hour],
                    fixture.tally.blocked[hour],
                    false,
                )
            })
            .collect();
        assert_eq!(found, expected, "{name}: hourly: the hours of the day");
        (Answer::Whole, hours.len())
    }

    /// The bands of the 50th, 95th and 99th percentiles of the time taken of the day.
    fn check_latency(fixture: &Fixture, got: Result<query_log::Latency, StatsError>) -> Answer {
        let name = &fixture.name;
        let latency = match got {
            Ok(latency) => latency,
            Err(StatsError::Busy) => return Answer::Busy,
            Err(error) => panic!("{name}: latency: the read failed: {error}"),
        };
        let total = fixture.model.total_questions();
        let sums = Sums::from(fixture.tally.bands);
        assert_eq!(
            (
                latency.answers,
                latency.queries,
                latency.p50,
                latency.p95,
                latency.p99
            ),
            (
                total,
                total,
                sums.percentile(50),
                sums.percentile(95),
                sums.percentile(99)
            ),
            "{name}: latency: the bands of the day"
        );
        Answer::Whole
    }

    fn ms(wall: Duration) -> String {
        format!("{:.2} ms", wall.as_secs_f64() * 1e3)
    }

    #[expect(clippy::cast_precision_loss, reason = "figures of a record")]
    fn line(done: &Try, memory: bool) -> String {
        let pages = match done.reads.as_slice() {
            [_] => String::new(),
            reads => format!(
                ", {} reads of {}",
                reads.len(),
                reads
                    .iter()
                    .map(|read| ms(*read))
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
        };
        format!(
            "{:?} {} rows, {}, CPU {:.2} ms, rchar {}, read_bytes {}{}{pages}",
            done.answer,
            done.rows,
            ms(done.wall()),
            done.cpu as f64 / 1e6,
            done.rchar,
            done.read_bytes,
            match (memory, done.cold()) {
                (true, _) => ", in memory",
                (false, false) => ", not cold",
                (false, true) => "",
            }
        )
    }

    /// Print the record of `case`: each try, and the median and the most of the whole tries that
    /// read from the device. On a store in memory, of the whole tries, as warm figures.
    fn report(
        fixture: &Fixture,
        case: Case,
        memory: bool,
        cold: &[Try],
        warm: &Try,
        load: (&str, &str),
    ) {
        let first = |load: &str| -> f64 {
            load.split_whitespace()
                .next()
                .and_then(|one| one.parse().ok())
                .unwrap_or(0.0)
        };
        #[expect(clippy::cast_precision_loss, reason = "a count of processors")]
        let busy = first(load.0).max(first(load.1)) > measure::processors() as f64;
        println!(
            "\nreads: {}: {case:?}, load {} then {}{}",
            fixture.name,
            load.0,
            load.1,
            if busy { ", busy" } else { "" }
        );
        for (at, done) in cold.iter().enumerate() {
            println!("    cold {}: {}", at + 1, line(done, memory));
        }
        println!("    warm: {}", line(warm, memory));
        let mut counted: Vec<Duration> = cold
            .iter()
            .filter(|done| done.answer == Answer::Whole && (memory || done.cold()))
            .map(Try::wall)
            .collect();
        counted.sort_unstable();
        let kind = match memory {
            true => "whole tries in memory, warm",
            false => "whole cold tries that read from the device",
        };
        match (counted.get(counted.len() / 2), counted.last()) {
            (Some(median), Some(most)) => println!(
                "  {} {kind} of {}: median {}, most {}",
                counted.len(),
                cold.len(),
                ms(*median),
                ms(*most)
            ),
            _ => println!("  no {kind} of {}", cold.len()),
        }
    }
}
