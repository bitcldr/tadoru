//! The peak of the memory of the reads of a stored day, in a fresh child process of the bench.
//!
//! ```text
//! CARGO_PROFILE_BENCH_DEBUG_ASSERTIONS=true cargo bench -p query-log --features test-support,bench-internals --bench peak
//! ```
//!
//! The bench writes the fixture with the driver of the manual clock, so it runs in a build with
//! debug assertions, as the life of a row does. A build without them says so and ends with success.
//! The peaks of the day of the mix and of the worst rows are phases of that bench.
//!
//! For each rate the parent writes a day of the mix, every question a row, from 00:00 UTC of
//! 2026-12-03, with the clock then stepped an hour at a time to 00:00 of the day after the next.
//! The day holds the planted rows of the bench of the reads, which change a few questions of the
//! mix: the client 10.9.9.9 asks the first question of each 15th minute, one row asks
//! `only.zqx-once.example` in the middle minute, and 10 names under `zqx-rare.example` are spread
//! over the day. The mix never makes such a client or such a part of a name.
//!
//! The phases of the start after a crash are those of the bench of the start: the crash image of
//! the day to 23:59, then the starts of the open hour, of a torn tail, of a day to count again and
//! of a clean stop, each in its child. Each prints the peak of its start beside the bounds that a
//! start presses.
//!
//! The phases of the redaction are those of the bench of the redaction: the store of a day with its
//! walk, then the redaction of the clients with no purge and with a purge, each in its child. Each
//! prints the peak of its job beside the bounds that a redaction presses.
//!
//! The child of the phase `reads` starts the log of that store as a restart does, with its
//! catalog, its reads and the reads of the stats. Then it resets the peak and turns the count of
//! the heap on, and runs six reads, four at once on the four threads of the reads: the first four
//! start together. They are the top names and the top blocked names of the day, which press the
//! two merges of the top lists at once, the newest 100 rows of the planted client, the one row of
//! the planted name, and the newest 100 rows whose name holds the planted part, and those of the
//! subtree. The asks are those of the bench of the reads. After the phase it prints the rise of the
//! heap of every thread, of `VmHWM` and of `RssFile`, beside the sum of the bounds of the table of
//! the memory that the reads press. It checks no ceiling.
//!
//! The checks, after the phase and outside its count, fail the run: no read failed or answered
//! busy. Each page gave the newest of the planted rows that its filter takes, in their order, from
//! their ids alone, and a page that gave fewer goes on. Each top read must show that its merge
//! ran over the whole day: it names 100 keys, or every blocked name where there are fewer, and the
//! first is the busiest name, or the most blocked one, with its count. Its lists name keys from
//! the first hour of the day, with no hour that names none. The top names sum to the questions of
//! the day, and the top blocked names to its blocked questions. The parent keeps the tally of the
//! questions as it makes them, and writes in a file beside the store the first id, the tops as
//! scalars, and the index in the day of each planted row. The child reads that file after the
//! phase, so it holds no tally, and the id of a row is the first id plus its index.
//!
//! The settings, by environment variable:
//!
//! - `TADORU_BENCH_DIR`: the directory of the stores. A temporary directory by default.
//! - `TADORU_BENCH_RATE`: `1m` or `5m`, the questions of a day. Both by default.
//! - `TADORU_BENCH_KEEP=1`: keep the fixtures.
//! - `TADORU_BENCH_QUICK=1`: a check of the bench itself, on three hours from 21:00 at the rate
//!   of 1 million a day.

#![allow(
    clippy::expect_used,
    clippy::print_stdout,
    reason = "a bench fails on a wrong fixture and prints its record"
)]

#[cfg(debug_assertions)]
#[allow(dead_code, reason = "the parts that only the other benches use")]
mod common;

#[cfg(not(debug_assertions))]
fn main() {
    println!(
        "peak: this bench needs the manual clock of a build with debug assertions. Run it as\n  \
         CARGO_PROFILE_BENCH_DEBUG_ASSERTIONS=true cargo bench -p query-log --features test-support,bench-internals --bench peak"
    );
}

#[cfg(debug_assertions)]
fn main() {
    run::main();
}

#[cfg(debug_assertions)]
mod run {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::mpsc::{Receiver, TryRecvError};
    use std::sync::{Arc, Barrier};
    use std::time::{Duration, Instant};

    use query_log::frame::Kind;
    use query_log::reads::{Ask, READ_THREADS, ReadError, Reads, Slot};
    use query_log::stats::Rounded;
    use query_log::{BlockedTop, Filter, OTHER, Page, RankedTop, StatsError, Top};

    use super::common::crash;
    use super::common::disk;
    use super::common::drive::{Drive, PATIENCE, Pace};
    use super::common::measure;
    use super::common::peak;
    use super::common::reads::{
        Asked, Opened, client_filter, name_filter, part_filter, subtree_filter,
    };
    use super::common::redact;
    use super::common::tree::Base;
    use super::common::workload::{D1, DAY, Day, MINUTE, Questions, RARE_NAMES, Tally};

    /// The end of the clock of every fixture: 00:00 of the day after the next.
    const END: i64 = D1 + 2 * DAY;

    /// The rows of each page.
    const LIMIT: usize = 100;

    /// The file beside the store of a fixture that says what its reads must give.
    const EXPECTED_FILE: &str = "peak-expected";

    /// The bounds of the memory that the reads press, of the table of the memory of the store, in
    /// MiB.
    const TABLE: &str = "the bounds that the phase presses sum to 276 MiB: the cache of the index \
        32, the index of each segment 6, the copies of that index of four reads 25, the frames of \
        four reads 120, the heap of four pages 24, two merges of the top lists 32, the catalog of \
        the month files 16, and two top reads past their merges 21";

    pub fn main() {
        if let Some(phase) = peak::phase() {
            match phase.split(':').next() {
                Some("reads") => child(&phase),
                Some("redact") => redact::child(&phase),
                _ => crash::child(&phase),
            }
            return;
        }
        let quick = std::env::var("TADORU_BENCH_QUICK").is_ok_and(|quick| quick == "1");
        let keep = std::env::var("TADORU_BENCH_KEEP").is_ok_and(|keep| keep == "1");
        let held = Base::from_env();
        let base = held.path().to_path_buf();
        println!(
            "peak: {} processors, load {}, in {}",
            measure::processors(),
            measure::load(),
            base.display()
        );
        peak::check_failures();
        let day = |rate: u64, first_minute: u32, minutes: u32| Day {
            rate,
            one_in: 1,
            first_minute,
            minutes,
        };
        let (days, deadline) = match quick {
            true => (vec![day(1_000_000, 21 * 60, 180)], Duration::from_secs(600)),
            false => (
                match std::env::var("TADORU_BENCH_RATE").as_deref() {
                    Ok("1m") => vec![day(1_000_000, 0, 1440)],
                    Ok("5m") => vec![day(5_000_000, 0, 1440)],
                    _ => vec![day(1_000_000, 0, 1440), day(5_000_000, 0, 1440)],
                },
                Duration::from_secs(4 * 3_600),
            ),
        };
        for day in days {
            let root = base.join(format!("{}m-reads", day.rate / 1_000_000));
            fixture(&root, day);
            peak::run(
                &format!("reads:{}:{}:{}", day.rate, day.first_minute, day.minutes),
                &root,
                deadline,
            );
            if !keep {
                std::fs::remove_dir_all(&root).expect("the fixture goes");
            }
            crash::cases(&base, crash::day(day.rate, quick), deadline, keep);
            redact::cases(&base, redact::day(day.rate, quick), deadline, keep);
        }
        if quick {
            println!("peak: the quick run passed");
        }
        held.finish("peak");
    }

    /// What the top reads of a day must give, from the tally of the questions that the parent
    /// made: the blocked questions, the blocked names, and the busiest name and the most blocked
    /// name with their counts. The child gets these scalars alone, so it holds no tally.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Tops {
        blocked: u64,
        blocked_names: u64,
        name: String,
        queries: u64,
        blocked_name: String,
        most_blocked: u64,
    }

    impl Tops {
        /// The tops of the counts of each name: queries and blocked.
        fn of(counts: &HashMap<String, (u64, u64)>) -> Self {
            // The most of `pick`, the smallest name of equal counts first.
            let most = |pick: fn(&(u64, u64)) -> u64| {
                counts
                    .iter()
                    .map(|(name, count)| (pick(count), name))
                    .max_by(|one, two| one.0.cmp(&two.0).then(two.1.cmp(one.1)))
                    .map(|(count, name)| (name.clone(), count))
                    .expect("a name")
            };
            let (name, queries) = most(|count| count.0);
            let (blocked_name, most_blocked) = most(|count| count.1);
            Self {
                blocked: counts.values().map(|count| count.1).sum(),
                blocked_names: counts.values().filter(|count| count.1 > 0).count() as u64,
                name,
                queries,
                blocked_name,
                most_blocked,
            }
        }
    }

    /// What the reads of a fixture must give: the id of its first row, its tops, and the index in
    /// the day of each planted row of the client, of the name and of the part, oldest first.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Expected {
        first: u64,
        tops: Tops,
        client: Vec<u64>,
        one_name: Vec<u64>,
        rare: Vec<u64>,
    }

    impl Expected {
        /// The text of the file of the fixture, a field on each line. A name of the mix holds no
        /// space.
        fn text(&self) -> String {
            let list = |indexes: &[u64]| {
                indexes
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            let tops = &self.tops;
            format!(
                "first {}\ntops {} {} {} {} {} {}\nclient {}\none_name {}\nrare {}\n",
                self.first,
                tops.blocked,
                tops.blocked_names,
                tops.name,
                tops.queries,
                tops.blocked_name,
                tops.most_blocked,
                list(&self.client),
                list(&self.one_name),
                list(&self.rare)
            )
        }

        /// What [`Expected::text`] wrote.
        fn parse(text: &str) -> Self {
            let field = |key: &str| -> Vec<&str> {
                text.lines()
                    .find_map(|line| {
                        let mut words = line.split_whitespace();
                        (words.next() == Some(key)).then(|| words.collect())
                    })
                    .unwrap_or_else(|| panic!("the expected reads have no {key}"))
            };
            let number = |word: &str| -> u64 {
                word.parse()
                    .unwrap_or_else(|_| panic!("the expected reads: {word} is no number"))
            };
            let numbers = |key: &str| field(key).into_iter().map(number).collect::<Vec<u64>>();
            let tops = field("tops");
            assert_eq!(tops.len(), 6, "the expected reads: the tops");
            Self {
                first: number(field("first").first().expect("the first id")),
                tops: Tops {
                    blocked: number(tops[0]),
                    blocked_names: number(tops[1]),
                    name: tops[2].to_owned(),
                    queries: number(tops[3]),
                    blocked_name: tops[4].to_owned(),
                    most_blocked: number(tops[5]),
                },
                client: numbers("client"),
                one_name: numbers("one_name"),
                rare: numbers("rare"),
            }
        }
    }

    /// Write the day `day` of the mix, with the planted rows of the reads, in a new store in
    /// `root`, and beside it the file of what its reads must give. That comes from the tally of the
    /// questions as they are made, so it does not rest on the store.
    fn fixture(root: &Path, day: Day) {
        std::fs::create_dir_all(root).expect("the folder of the fixture");
        let began = Instant::now();
        let mut drive = Drive::start(root, D1 + i64::from(day.first_minute) * MINUTE, Pace::Plain);
        let mut questions = Questions::planted(day).tallied();
        for minute in day.first_minute..day.first_minute + day.minutes {
            let items = questions.minute_items(D1, minute);
            drive.minute(D1 + i64::from(minute) * MINUTE, items);
        }
        drive.empty_hours_to(END);
        let (first, rows, telemetry) = (drive.first, drive.rows, drive.telemetry.clone());
        drive.stop();
        let tally: Tally = *questions.tally.take().expect("the tally of the day");
        assert_eq!(rows, day.questions(), "the rows of the fixture");
        assert_eq!(tally.rows, rows, "the rows of the tally");
        let frames: Vec<_> = disk::segments(&telemetry)
            .into_iter()
            .flat_map(|segment| segment.frames)
            .collect();
        assert!(
            frames.iter().all(|frame| frame.kind != Kind::Gap),
            "the fixture: a gap frame"
        );
        let kept: u64 = frames
            .iter()
            .filter(|frame| frame.kind == Kind::Rows)
            .map(|frame| u64::from(frame.rows))
            .sum();
        assert_eq!(kept, rows, "the fixture: the rows on the disk");
        assert_eq!(
            (tally.client.len(), tally.one_name.len(), tally.rare.len()),
            (day.minutes.div_ceil(15) as usize, 1, RARE_NAMES as usize),
            "the fixture: the planted rows of the client, of the name and of the part"
        );
        let expected = Expected {
            first: first.expect("the probe gave the first id"),
            tops: Tops::of(&tally.names),
            client: tally.client,
            one_name: tally.one_name,
            rare: tally.rare,
        };
        assert_eq!(
            expected.tops.blocked,
            tally.blocked.iter().sum::<u64>(),
            "the fixture: the blocked names against the blocked questions of the hours"
        );
        std::fs::write(root.join(EXPECTED_FILE), expected.text())
            .expect("the file of the expected reads");
        println!(
            "peak: the fixture of {rows} rows at {} a day, in {:.1} s",
            day.rate,
            began.elapsed().as_secs_f64()
        );
    }

    /// What a read answered.
    enum Answer {
        Page(Result<Page, ReadError>),
        Top(Result<Rounded<RankedTop>, StatsError>),
        Blocked(Result<Rounded<BlockedTop>, StatsError>),
    }

    type Job = Box<dyn FnOnce(&Slot) -> Answer + Send>;

    /// A page of the newest [`LIMIT`] rows of `filter`, from `from` to `to`.
    fn page(opened: &Opened, filter: Filter, (from, to): (i64, i64)) -> Job {
        let (reads, published) = (Arc::clone(&opened.reads), Arc::clone(&opened.published));
        let asked = Asked::newest(from, to, LIMIT, filter);
        Box::new(move |slot| {
            let ask = Ask {
                from: asked.from,
                to: asked.to,
                order: asked.order,
                cursor: asked.cursor,
                limit: asked.limit,
                filter: &asked.filter,
            };
            let take = || Arc::clone(&published);
            Answer::Page(reads.page(slot, &take, &|_: &()| Vec::new(), &ask))
        })
    }

    /// The six reads of the phase, named, the two top reads first so their merges run at once.
    fn jobs(opened: &Opened, range: (i64, i64)) -> Vec<(&'static str, Job)> {
        let top = |blocked: bool| -> Job {
            let (stats, reads, published) = (
                Arc::clone(&opened.stats),
                Arc::clone(&opened.reads),
                Arc::clone(&opened.published),
            );
            // The hours of the day: the last one is the hour of the last moment before its end.
            let hours = (range.0, range.1 - 1);
            Box::new(move |slot| {
                let take = || Arc::clone(&published);
                match blocked {
                    false => {
                        Answer::Top(stats.top(slot, &reads, &take, Top::Domains, hours, LIMIT, END))
                    }
                    true => {
                        Answer::Blocked(stats.top_blocked(slot, &reads, &take, hours, LIMIT, END))
                    }
                }
            })
        };
        let to = (range.0, END);
        vec![
            ("top names", top(false)),
            ("top blocked", top(true)),
            ("the planted client", page(opened, client_filter(), to)),
            ("the planted name", page(opened, name_filter(), to)),
            ("the planted part", page(opened, part_filter(), to)),
            ("the subtree", page(opened, subtree_filter(), to)),
        ]
    }

    /// Run `jobs` on the threads of the reads, [`READ_THREADS`] at once: the first ones start
    /// together, and each one that ends makes room for the next. The answers come in the order of
    /// the jobs.
    fn at_once(reads: &Reads, jobs: Vec<(&'static str, Job)>) -> Vec<(&'static str, Answer)> {
        let together = Arc::new(Barrier::new(READ_THREADS.min(jobs.len())));
        let mut waiting: Vec<(usize, &'static str, Receiver<Answer>)> =
            Vec::with_capacity(READ_THREADS);
        let mut answers: Vec<Option<(&'static str, Answer)>> = jobs.iter().map(|_| None).collect();
        let mut jobs = jobs.into_iter().enumerate().peekable();
        let began = Instant::now();
        while jobs.peek().is_some() || !waiting.is_empty() {
            assert!(
                began.elapsed() < PATIENCE,
                "the reads: not within {PATIENCE:?}"
            );
            if waiting.len() < READ_THREADS
                && let Some((at, (name, job))) = jobs.next()
            {
                let job: Job = match at < READ_THREADS {
                    true => {
                        let together = Arc::clone(&together);
                        Box::new(move |slot| {
                            together.wait();
                            job(slot)
                        })
                    }
                    false => job,
                };
                // A thread of the reads is free again before its answer goes out, so with fewer
                // than four waiting one is free.
                match reads.run(job) {
                    Ok(receiver) => waiting.push((at, name, receiver)),
                    Err(busy) => panic!("{name}: {busy:?} with {} reads waiting", waiting.len()),
                }
                continue;
            }
            let mut ended = None;
            for (index, (at, name, receiver)) in waiting.iter().enumerate() {
                match receiver.try_recv() {
                    Ok(answer) => {
                        ended = Some((index, *at, *name, answer));
                        break;
                    }
                    Err(TryRecvError::Empty) => {}
                    Err(TryRecvError::Disconnected) => panic!("{name}: the read panicked"),
                }
            }
            match ended {
                Some((index, at, name, answer)) => {
                    waiting.swap_remove(index);
                    answers[at] = Some((name, answer));
                }
                None => std::thread::sleep(Duration::from_millis(1)),
            }
        }
        answers
            .into_iter()
            .map(|answer| answer.expect("each read answered"))
            .collect()
    }

    /// A child of the peak: run `phase`, `reads:<rate>:<first minute>:<minutes>`, on the fixture
    /// in `TADORU_BENCH_DIR`, then check the answers against the file of the fixture.
    fn child(phase: &str) {
        let parts: Vec<&str> = phase.split(':').collect();
        let number = |at: usize| -> u64 {
            parts
                .get(at)
                .and_then(|part| part.parse().ok())
                .unwrap_or_else(|| panic!("the phase {phase} has no number at {at}"))
        };
        let small = |at: usize| u32::try_from(number(at)).expect("a minute");
        assert_eq!(parts[0], "reads", "no phase is named {}", parts[0]);
        let day = Day {
            rate: number(1),
            one_in: 1,
            first_minute: small(2),
            minutes: small(3),
        };
        let root = PathBuf::from(std::env::var_os("TADORU_BENCH_DIR").expect("the fixture"));
        let range = (
            D1 + i64::from(day.first_minute) * MINUTE,
            D1 + i64::from(day.first_minute + day.minutes) * MINUTE,
        );
        let (opened, answers) = peak::measure(
            phase,
            TABLE,
            || Opened::new(&root, END),
            |opened| {
                let jobs = jobs(&opened, range);
                let answers = at_once(&opened.reads, jobs);
                (opened, answers)
            },
        );
        drop(opened);
        let text = std::fs::read_to_string(root.join(EXPECTED_FILE))
            .expect("the file of the expected reads");
        check(day, &Expected::parse(&text), &answers);
    }

    /// The checks of the answers of the reads, against what the parent tallied of `day`.
    fn check(day: Day, expected: &Expected, answers: &[(&'static str, Answer)]) {
        // Each hour of the day holds questions, so the lists name keys from its first hour on.
        let since = Some(D1 + i64::from(day.first_minute) * MINUTE);
        let tops = &expected.tops;
        // The ids of the planted rows that the page `name` takes, newest first.
        let planted = |name: &str| -> Vec<u64> {
            let indexes = match name {
                "the planted client" => &expected.client,
                "the planted name" => &expected.one_name,
                _ => &expected.rare,
            };
            indexes
                .iter()
                .rev()
                .map(|index| expected.first + index)
                .collect()
        };
        let mut said = Vec::new();
        for (name, answer) in answers {
            match answer {
                Answer::Page(page) => {
                    let page = page
                        .as_ref()
                        .unwrap_or_else(|error| panic!("{name}: {error:?}"));
                    let ids: Vec<u64> = page
                        .rows
                        .iter()
                        .map(|row| u64::try_from(row.id).expect("an id"))
                        .collect();
                    let all = planted(name);
                    let want = &all[..all.len().min(LIMIT)];
                    assert_eq!(
                        ids.as_slice(),
                        &want[..ids.len().min(want.len())],
                        "{name}: the rows of the page against the planted rows"
                    );
                    assert!(
                        ids.len() == want.len() || page.before.is_some(),
                        "{name}: the page gave {} of {} rows and ends",
                        ids.len(),
                        want.len()
                    );
                    said.push(format!("{name} {} of {} rows", ids.len(), want.len()));
                }
                Answer::Top(top) => {
                    let top = &top
                        .as_ref()
                        .unwrap_or_else(|error| panic!("{name}: {error:?}"))
                        .answer;
                    let sum: u64 = top.ranked.iter().map(|ranked| ranked.queries).sum();
                    assert_eq!(
                        sum,
                        day.questions(),
                        "{name}: the names against the questions of the day"
                    );
                    let named = top
                        .ranked
                        .iter()
                        .filter(|ranked| ranked.key != OTHER)
                        .count();
                    let busiest = top
                        .ranked
                        .first()
                        .map(|ranked| (ranked.key.as_str(), ranked.queries));
                    assert_eq!(
                        (named, busiest, top.names_since, top.names_missing),
                        (
                            LIMIT,
                            Some((tops.name.as_str(), tops.queries)),
                            since,
                            false
                        ),
                        "{name}: the names of the merge, the busiest, and the hours that the lists cover"
                    );
                    said.push(format!(
                        "{name} {named} names, the busiest {} times",
                        tops.queries
                    ));
                }
                Answer::Blocked(top) => {
                    let top = &top
                        .as_ref()
                        .unwrap_or_else(|error| panic!("{name}: {error:?}"))
                        .answer;
                    let sum: u64 = top.names.iter().map(|ranked| ranked.blocked).sum();
                    assert_eq!(
                        sum, tops.blocked,
                        "{name}: the blocked names against the blocked questions of the day"
                    );
                    let named = top
                        .names
                        .iter()
                        .filter(|ranked| ranked.key != OTHER)
                        .count();
                    let most = top
                        .names
                        .first()
                        .map(|ranked| (ranked.key.as_str(), ranked.blocked));
                    let want = usize::try_from(tops.blocked_names)
                        .expect("a count")
                        .min(LIMIT);
                    assert_eq!(
                        (named, most, top.names_since, top.names_missing),
                        (
                            want,
                            Some((tops.blocked_name.as_str(), tops.most_blocked)),
                            since,
                            false
                        ),
                        "{name}: the names of the merge, the most blocked, and the hours that the lists cover"
                    );
                    said.push(format!("{name} {named} names of {} blocked", tops.blocked));
                }
            }
        }
        println!(
            "peak: reads: {} reads, {READ_THREADS} at once: {}",
            answers.len(),
            said.join(", ")
        );
    }
}
