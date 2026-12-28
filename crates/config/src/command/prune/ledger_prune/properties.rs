//! Property suites of the ledger arm against the real store and the real batch. A run keeps its own
//! real time, the oracle, and a monotonic clock of the host that moves within 500 ppm of it or
//! stops for a suspend. Processes of the server start and stop, or crash, each with a wall clock of
//! its own error and steps. Terminal rows of the three origins commit at random real times, through
//! another connection of the file, some are written again, and some ACME adds are held and let go.
//! Batches run at random moments. After each batch the suites check:
//!
//! - Safety: no row went before 7 days of real time after its last terminal commit.
//! - Progress: a batch with no more to do left no terminal row of the prune with no stamp.
//! - Convergence: a batch with no more to do left no stamp past its frame time.
//! - Eventual deletion: a batch past the start hold with no more to do left no row that can go,
//!   and at the end every row that is not held goes within a bounded number of batches.
//!
//! A batch that says more spent its allowance of 1,000 rows or its 100 deletes. The frame time
//! that the checks read is the test's own: the wall time and the instant that it gave to the first
//! batch of the process.

#![allow(clippy::unwrap_used)]

use std::time::{Duration, Instant};
use tadoru_core::UnixSeconds;

use tadoru_core::{CommandId, CommandState};

use super::*;
use crate::command::tests::{manager, roots_of};

/// The real time at the start of a run.
const REAL: i64 = 1_800_000_000;
const DAY: u64 = 86_400;
/// 7 days, the guarantee, and 7 days and 1 hour, the hold and the keep of a stamp, written out.
const WEEK: u64 = 604_800;
const HOLD: u64 = 608_400;
const ORIGINS: [&str; 3] = ["dynamic-update", "acme", "aging"];

/// A small generator of numbers, seeded so a failure repeats.
struct Seeded(u64);

impl Seeded {
    /// A generator for `seed`. The multiplier is odd, so two seeds never start alike, and the
    /// state is never 0, where the generator would stay (review of the draft: `seed | 1` made the
    /// seeds 2k and 2k + 1 one run).
    fn new(seed: u64) -> Self {
        match seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) {
            0 => Self(1),
            state => Self(state),
        }
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

/// A row that the run wrote: its id, the real time of its last terminal commit, whether it is a
/// held ACME add, and whether it stands.
struct Row {
    id: String,
    committed: u64,
    held: bool,
    stands: bool,
}

/// A process of the server: its manager, the error of its wall clock, and the frame that its first
/// batch read, as the wall time and the instant.
struct Process {
    manager: ConfigManager,
    error: i64,
    frame: Option<(i64, Instant)>,
}

/// One run: the files, the real time in seconds, the monotonic clock of the host in seconds since
/// `base`, its rate, the rows, the process and the generator.
struct Run {
    dir: tempfile::TempDir,
    writer: state::ControlStore,
    base: Instant,
    real: u64,
    monotonic: f64,
    rate: f64,
    /// A rate that stays, for a run that holds the monotonic clock at the edge of the assumption.
    fixed: Option<f64>,
    rows: Vec<Row>,
    process: Option<Process>,
    seeded: Seeded,
    seen: Seen,
}

/// What a run saw, so a suite that checks nothing is seen: its batches, its stamps, caps and
/// deletes, the deletes before its last process, the batches past the start hold before it, the
/// checks past the hold with a held add below the cutoff, rows written again and held adds let go
/// after a stamp, reboots, batches that said more, and the least time in seconds that a deleted row
/// stood past its 7 days.
#[derive(Debug, Default, Clone, Copy)]
struct Seen {
    batches: usize,
    stamped: usize,
    capped: usize,
    deleted: usize,
    early: usize,
    past_hold: usize,
    held_due: usize,
    rewrites: usize,
    releases: usize,
    reboots: usize,
    more: usize,
    slack: Option<u64>,
}

impl Run {
    fn new(seed: u64) -> Self {
        let (dir, manager) = manager();
        drop(manager);
        let writer = state::ControlStore::open(&dir.path().join("state")).unwrap();
        writer
            .lock_for_tests()
            .execute_batch("PRAGMA synchronous = OFF")
            .unwrap();
        Self {
            dir,
            writer,
            base: Instant::now(),
            real: 0,
            monotonic: 1_000.0,
            rate: 1.0,
            fixed: None,
            rows: Vec::new(),
            process: None,
            seeded: Seeded::new(seed),
            seen: Seen::default(),
        }
    }

    fn instant(&self) -> Instant {
        self.base + Duration::from_secs_f64(self.monotonic)
    }

    /// Let `seconds` of real time pass. The monotonic clock moves at its rate, which changes now
    /// and then within 500 ppm, and stops for a suspend.
    fn pass(&mut self, seconds: u64) {
        self.real += seconds;
        self.monotonic += seconds as f64 * self.rate;
        self.rate = match self.seeded.below(10) {
            _ if let Some(rate) = self.fixed => rate,
            0 => 0.0,
            1 => 1.0005,
            2 => 0.9995,
            _ => 1.0 + (self.seeded.below(1_001) as f64 - 500.0) * 1e-6,
        };
    }

    /// A new process, with a wall clock off by one of the errors that the reviews named.
    fn start(&mut self) {
        let day = i64::try_from(DAY).unwrap();
        let error = match self.seeded.below(6) {
            0 => -8 * day,
            1 => -REAL,
            2 => -10 * day,
            3 => 30 * day,
            4 => i64::try_from(self.seeded.below(600)).unwrap() - 300,
            _ => 0,
        };
        let manager = ConfigManager::open(&roots_of(&self.dir)).unwrap();
        // No flush to the disk at each commit, so a run takes seconds: the checks read the file
        // through SQLite, which the flush does not change.
        manager
            .control
            .lock_for_tests()
            .execute_batch("PRAGMA synchronous = OFF")
            .unwrap();
        self.process = Some(Process {
            manager,
            error,
            frame: None,
        });
    }

    /// `count` terminal rows of random origins that commit now, through another connection.
    fn write(&mut self, count: usize) {
        let connection = self.writer.lock_for_tests();
        connection.execute_batch("BEGIN IMMEDIATE").unwrap();
        for _ in 0..count {
            let n = self.rows.len();
            let origin = ORIGINS[usize::try_from(self.seeded.below(3)).unwrap()];
            let id = format!("{origin}:{n:06}");
            let state = ["activated", "failed"][usize::try_from(self.seeded.below(2)).unwrap()];
            connection
                .execute_batch(&format!(
                    "INSERT INTO commands (id, origin, summary, state, received_at, finished_at)
                     VALUES ('{id}', '{origin}', 'a change', '{state}', 1, 1)"
                ))
                .unwrap();
            let held = origin == "acme" && self.seeded.below(4) == 0;
            if origin == "acme" {
                connection
                    .execute_batch(&format!(
                        "INSERT INTO acme_records (command, action, digest, held)
                         VALUES ('{id}', 'add', zeroblob(32), {})",
                        i64::from(held)
                    ))
                    .unwrap();
            }
            self.rows.push(Row {
                id,
                committed: self.real,
                held,
                stands: true,
            });
        }
        connection.execute_batch("COMMIT").unwrap();
    }

    /// A standing row written again with a terminal state, or a held add let go.
    fn touch(&mut self) {
        let standing: Vec<usize> = (0..self.rows.len())
            .filter(|at| self.rows[*at].stands)
            .collect();
        if standing.is_empty() {
            return;
        }
        let at = standing[usize::try_from(self.seeded.below(standing.len() as u64)).unwrap()];
        let stamped: Option<i64> = self
            .writer
            .lock_for_tests()
            .query_row(
                "SELECT kept_from FROM commands WHERE id = ?1",
                [&self.rows[at].id],
                |row| row.get(0),
            )
            .unwrap();
        if self.rows[at].held {
            self.seen.releases += usize::from(stamped.is_some());
            self.writer
                .lock_for_tests()
                .execute_batch(&format!(
                    "UPDATE acme_records SET held = 0 WHERE command = '{}'",
                    self.rows[at].id
                ))
                .unwrap();
            self.rows[at].held = false;
            return;
        }
        self.seen.rewrites += usize::from(stamped.is_some());
        let id = CommandId::new(&self.rows[at].id).unwrap();
        self.writer
            .set_state(
                &id,
                CommandState::Failed,
                Some("again"),
                UnixSeconds::new(1),
            )
            .unwrap();
        self.rows[at].committed = self.real;
    }

    /// One batch of the process, at a wall time with its error and a step now and then, then the
    /// checks. Its marks and deletes, and whether it said more.
    fn batch(&mut self) -> (Marked, usize, bool) {
        let step = match self.seeded.below(8) {
            0 => i64::try_from(self.seeded.below(20 * DAY)).unwrap() - 10 * 86_400,
            _ => 0,
        };
        let at = self.instant();
        let process = self.process.as_mut().unwrap();
        let wall = REAL + i64::try_from(self.real).unwrap() + process.error + step;
        let done = process
            .manager
            .one_batch_at(ConfigManager::ledger_batch, &|| wall, &|| at)
            .unwrap();
        let (fwall, fat) = *process.frame.get_or_insert((wall, at));
        let elapsed = at.saturating_duration_since(fat);
        let time = fwall.saturating_add(i64::try_from(elapsed.as_secs()).unwrap());
        let deleted = done.outcome.clone().unwrap();
        self.seen.batches += 1;
        self.seen.stamped += done.marked.stamped;
        self.seen.capped += done.marked.capped;
        self.seen.deleted += deleted;
        let marks = done.marked.capped + done.marked.stamped + deleted;
        let past_hold = elapsed >= Duration::from_secs(HOLD);
        self.seen.past_hold += usize::from(past_hold);
        self.seen.more += usize::from(done.more);
        if done.more {
            assert!(marks == 1_000 || deleted == 100, "more with {marks} rows");
        }
        self.check(time, past_hold, done.more);
        (done.marked, deleted, done.more)
    }

    /// The checks of a batch at the frame time `time`.
    fn check(&mut self, time: i64, past_hold: bool, more: bool) {
        let connection = self.writer.lock_for_tests();
        let count = |sql: &str| -> i64 { connection.query_row(sql, [], |row| row.get(0)).unwrap() };
        let prune = "revision IS NULL AND origin IN ('dynamic-update', 'acme', 'aging')
                     AND state IN ('activated', 'failed')";
        let standing: std::collections::HashSet<String> = {
            let mut statement = connection.prepare("SELECT id FROM commands").unwrap();
            let ids = statement.query_map([], |row| row.get(0)).unwrap();
            ids.collect::<Result<_, _>>().unwrap()
        };
        for row in self.rows.iter_mut().filter(|row| row.stands) {
            if !standing.contains(&row.id) {
                assert!(
                    self.real - row.committed >= WEEK,
                    "safety: {} went {} s after its commit",
                    row.id,
                    self.real - row.committed
                );
                assert!(!row.held, "safety: {} went while held", row.id);
                let slack = self.real - row.committed - WEEK;
                self.seen.slack = Some(self.seen.slack.map_or(slack, |least| least.min(slack)));
                row.stands = false;
            }
        }
        if more {
            return;
        }
        let unstamped = count(&format!(
            "SELECT count(*) FROM commands WHERE kept_from IS NULL AND {prune}"
        ));
        assert_eq!(unstamped, 0, "progress at {time}");
        let ahead = count(&format!(
            "SELECT count(*) FROM commands WHERE kept_from > {time} AND {prune}"
        ));
        assert_eq!(ahead, 0, "convergence at {time}");
        if past_hold && let Some(cutoff) = time.checked_sub(i64::try_from(HOLD).unwrap()) {
            let held = count(&format!(
                "SELECT count(*) FROM commands AS c WHERE kept_from < {cutoff} AND {prune}
                   AND EXISTS (SELECT 1 FROM acme_records AS a
                                WHERE a.command = c.id AND a.held = 1)"
            ));
            self.seen.held_due += usize::from(held > 0);
            let due = count(&format!(
                "SELECT count(*) FROM commands AS c WHERE kept_from < {cutoff} AND {prune}
                   AND NOT EXISTS (SELECT 1 FROM acme_records AS a
                                    WHERE a.command = c.id AND a.held = 1)"
            ));
            assert_eq!(due, 0, "eventual deletion at {time}");
        }
    }

    /// Batches until one says no more, at most `bound`.
    fn drain(&mut self, bound: usize) {
        for _ in 0..bound {
            if !self.batch().2 {
                return;
            }
        }
        panic!("no end within {bound} batches");
    }
}

/// One random run of `steps` steps for `seed`, then a last process that runs past its hold and
/// drains: every row that is not held goes.
fn run(seed: u64, steps: usize) -> Seen {
    let mut run = Run::new(seed);
    run.start();
    for _ in 0..steps {
        // The weights let most processes outlive their start hold of 7 days and 1 hour.
        match run.seeded.below(40) {
            0..=9 => {
                let seconds =
                    [30, 3_600, DAY, 4 * DAY][usize::try_from(run.seeded.below(4)).unwrap()];
                let seconds = 1 + run.seeded.below(seconds);
                run.pass(seconds);
            }
            10..=17 => {
                let count = if run.seeded.below(20) == 0 {
                    1_500
                } else {
                    1 + run.seeded.below(30)
                };
                run.write(usize::try_from(count).unwrap());
            }
            18..=19 => run.touch(),
            20 => {
                run.process = None;
                if run.seeded.below(2) == 0 {
                    // A reboot: the monotonic clock of the host starts again.
                    run.monotonic = run.seeded.below(1_000) as f64;
                    run.seen.reboots += 1;
                }
                run.start();
            }
            _ => {
                run.batch();
            }
        }
    }
    for row in &mut run.rows {
        if row.held {
            run.writer
                .lock_for_tests()
                .execute_batch(&format!(
                    "UPDATE acme_records SET held = 0 WHERE command = '{}'",
                    row.id
                ))
                .unwrap();
            row.held = false;
        }
    }
    run.seen.early = run.seen.deleted;
    let random = run.seen;
    // A last process stamps and caps the whole backlog, then runs past its hold, with a monotonic
    // clock at the rate of real time, and deletes it.
    run.process = None;
    run.start();
    let rows = run.rows.len();
    run.drain(rows / 1_000 + 2);
    run.rate = 1.0;
    run.pass(HOLD + 3_600);
    run.rate = 1.0;
    run.drain(rows / 100 + 2);
    assert!(
        run.rows.iter().all(|row| !row.stands),
        "eventual deletion: {} rows stand",
        run.rows.iter().filter(|row| row.stands).count()
    );
    Seen {
        slack: run.seen.slack,
        ..random
    }
}

/// The name of a case, how often it has to come up, and its count.
type Case = (&'static str, usize, fn(&Seen) -> usize);

/// The cases that [`Seen`] counts and how often each has to come up over all seeds, before the last
/// process, so a suite that checks nothing is seen.
const CASES: [Case; 10] = [
    ("batches", 500, |seen| seen.batches),
    ("stamps", 1_000, |seen| seen.stamped),
    ("caps", 10, |seen| seen.capped),
    ("deletes before the last process", 100, |seen| seen.early),
    ("batches past the hold", 50, |seen| seen.past_hold),
    ("checks with a held add below the cutoff", 5, |seen| {
        seen.held_due
    }),
    ("rows written again after a stamp", 5, |seen| seen.rewrites),
    ("held adds let go after a stamp", 2, |seen| seen.releases),
    ("reboots", 2, |seen| seen.reboots),
    ("batches that said more", 10, |seen| seen.more),
];

/// The four suites over a random run of 200 steps for `seed`, where each case of [`CASES`] comes up
/// `least` times or more.
fn suites(seed: u64, least: [usize; 10]) {
    let seen = run(seed, 200);
    for ((case, _, count), least) in CASES.iter().zip(least) {
        assert!(count(&seen) >= least, "{case}: under {least}, {seen:?}");
    }
    assert!(seen.slack.is_some(), "{seen:?}");
}

/// The four suites over 8 random runs, one test for each seed. Breaks: the cap left out, which fails
/// convergence after a frame ahead; the stamp left out, which fails progress; and the start hold left
/// out, which fails safety after a restart.
mod the_ledger_keeps_safety_progress_convergence_and_deletion {
    use super::CASES;

    macro_rules! seeds {
        ($($test:ident: $seed:literal, $least:expr;)*) => {
            $(
                #[test]
                fn $test() {
                    super::suites($seed, $least);
                }
            )*

            /// Each seed with its share of each case.
            const SHARES: &[(u64, [usize; 10])] = &[$(($seed, $least)),*];
        };
    }

    // The runs are the same each time, so a share is what the run of its seed reaches or less.
    seeds! {
        with_seed_1: 1, [65, 125, 2, 50, 8, 1, 1, 1, 1, 2];
        with_seed_2: 2, [65, 125, 2, 50, 8, 1, 1, 1, 1, 2];
        with_seed_3: 3, [65, 125, 2, 50, 8, 0, 1, 0, 0, 2];
        with_seed_4: 4, [65, 125, 2, 50, 2, 0, 1, 0, 1, 2];
        with_seed_5: 5, [65, 125, 2, 0, 0, 0, 1, 0, 1, 0];
        with_seed_6: 6, [65, 125, 2, 50, 10, 2, 1, 0, 0, 1];
        with_seed_7: 7, [65, 125, 2, 50, 4, 1, 1, 0, 1, 1];
        with_seed_8: 8, [65, 125, 2, 50, 10, 2, 1, 1, 1, 1];
    }

    /// Each hard case comes up often enough to matter over all seeds, and each seed runs once.
    /// Breaks: a seed left out, a seed that two tests run, and a share that is too small.
    #[test]
    fn the_shares_of_the_seeds_make_each_case() {
        assert!(SHARES.iter().map(|(seed, _)| *seed).eq(1..=8));
        for (at, (case, least, _)) in CASES.iter().enumerate() {
            let all: usize = SHARES.iter().map(|(_, share)| share[at]).sum();
            assert!(all >= *least, "{case}: {all} < {least}");
        }
    }
}

/// The margin of 1 hour covers a monotonic clock 500 ppm fast, the edge of the clock assumption of
/// the prune of the ledger: under such a clock, rows that commit 2 days into a process, with a
/// batch right after the commit and then every 60 s from an hour before their 7 days, no row of the
/// three origins goes before 7 days of real time, and every row goes before 7 days and 2 hours. The
/// cutoff of 7 days and 1 hour of the monotonic clock passes about 3,300 s after 7 days, so the
/// bound has room for the batches. Break: the margin left out of the cutoff, which takes the rows
/// about 5 minutes early.
#[test]
fn the_margin_covers_a_monotonic_clock_500_ppm_fast() {
    let mut run = Run::new(99);
    run.fixed = Some(1.0005);
    run.rate = 1.0005;
    run.start();
    run.process.as_mut().unwrap().error = 0;
    run.batch();
    // The rows come 2 days into the process, so the start hold is over before they can go.
    run.pass(2 * DAY);
    let written = run.real;
    run.write(30);
    run.writer
        .lock_for_tests()
        .execute_batch("UPDATE acme_records SET held = 0")
        .unwrap();
    for row in &mut run.rows {
        row.held = false;
    }
    run.batch();
    run.pass(WEEK - 3_600);
    while run.rows.iter().any(|row| row.stands) {
        assert!(run.real < written + WEEK + 2 * 3_600, "eventual deletion");
        run.pass(60);
        run.batch();
    }
}

/// The margin of the start hold covers a monotonic clock 500 ppm fast. A process with a wall clock
/// 10 days behind stamps rows of the three origins and stops at once. The next one, 30 days ahead,
/// at 1.0005, finds the stamps far below its cutoff, so only its hold keeps the rows: batches every
/// 60 s from an hour before 7 days take none before 7 days of real time, and all before 7 days and
/// 2 hours. Break: the hold of 7 days alone, with no margin.
#[test]
fn the_margin_of_the_hold_covers_a_monotonic_clock_500_ppm_fast() {
    let mut run = Run::new(98);
    run.fixed = Some(1.0005);
    run.rate = 1.0005;
    run.start();
    run.process.as_mut().unwrap().error = -10 * i64::try_from(DAY).unwrap();
    run.batch();
    let written = run.real;
    run.write(30);
    run.writer
        .lock_for_tests()
        .execute_batch("UPDATE acme_records SET held = 0")
        .unwrap();
    for row in &mut run.rows {
        row.held = false;
    }
    assert_eq!(run.batch().0.stamped, 30);
    run.process = None;
    run.start();
    run.process.as_mut().unwrap().error = 30 * i64::try_from(DAY).unwrap();
    run.batch();
    run.pass(WEEK - 3_600);
    while run.rows.iter().any(|row| row.stands) {
        assert!(run.real < written + WEEK + 2 * 3_600, "eventual deletion");
        run.pass(60);
        run.batch();
    }
}
