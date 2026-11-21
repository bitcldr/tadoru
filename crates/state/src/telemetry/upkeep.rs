//! The upkeep of a pass of the writer of the query log: its budget of time, and the clock that
//! decides it (task 23 of `11-console-parity/04-logs-and-stats.md`, ADR-364).
//!
//! The writer takes no row off the queue while it prunes, so the prune and the give-back of free
//! pages share a budget in each pass. The budget is read between operations, so one operation that
//! began runs to its end. The first step of the upkeep that has work always runs, so a spent budget
//! never stops the prune for good, and each later step reads the budget first.
//!
//! The clock is a function of its own, so a test can drive it. Under `cfg(test)` a store whose
//! directory a test controls reads a clock of the test, which moves only by the cost that the test
//! gives each step, and by what it advances, so real time does not enter it. A test can also ask
//! for the real clock with the real budget. A store that no test controls has no budget in the
//! tests, so the tests of a prune on its own keep their whole passes on a loaded machine.

use std::cell::Cell;
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// The target of the events here. It is fixed, so that a move of the module keeps the target that
/// `manual/observability.md` names.
const TARGET: &str = "state::telemetry::upkeep";

/// The most time that one pass of the writer spends on its upkeep: the prune and the give-back.
pub(super) const UPKEEP_BUDGET: Duration = Duration::from_millis(100);

/// A budget that no pass reaches.
const NO_BOUND: Duration = Duration::from_secs(365 * 24 * 3600);

/// A step of the upkeep that the budget counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Step {
    /// A delete chunk of the prune by age.
    AgeChunk,
    /// A delete chunk of the gap records by age, which runs outside the budget.
    DropsByAge,
    /// A delete chunk of the prune by size, with the give-back of its pages.
    SizeChunk,
    /// A chunk of the give-back of free pages.
    GiveBackChunk,
}

/// When the upkeep of this pass ends.
#[derive(Debug)]
pub(super) struct Deadline {
    at: Instant,
    /// Whether a step of the upkeep ran in this pass. The first one runs whatever the budget.
    stepped: Cell<bool>,
    #[cfg(test)]
    directory: PathBuf,
}

impl Deadline {
    /// The upkeep of a pass of the store at `path`, from now, within `budget`.
    pub(super) fn after(budget: Duration, path: &Path) -> Self {
        // In the tests a store that no test controls has no budget, so the tests of a whole pass
        // keep it on a loaded machine.
        #[cfg(test)]
        let budget = match clock::budget(path) {
            None => NO_BOUND,
            Some(given) => given.unwrap_or(budget),
        };
        Self {
            at: now(path) + budget,
            stepped: Cell::new(false),
            #[cfg(test)]
            directory: directory(path).to_path_buf(),
        }
    }

    /// An upkeep with no bound of time: the give-back of a store that the command line opens, and
    /// the tests of a prune on its own.
    pub(super) fn none(path: &Path) -> Self {
        Self {
            at: now(path) + NO_BOUND,
            stepped: Cell::new(false),
            #[cfg(test)]
            directory: directory(path).to_path_buf(),
        }
    }

    /// Whether the budget is spent.
    pub(super) fn passed(&self) -> bool {
        self.now() >= self.at
    }

    fn now(&self) -> Instant {
        #[cfg(test)]
        if let Some(now) = clock::now_in(&self.directory) {
            return now;
        }
        Instant::now()
    }

    /// Whether a step may begin: the first step of the pass, or any step while the budget lasts.
    pub(super) fn may_go(&self) -> bool {
        !self.stepped.get() || !self.passed()
    }

    /// A step ended that runs outside the budget: it uses up no first step of the pass. In the
    /// tests it is kept, and the clock moves by its cost, as for [`Self::stepped`].
    pub(super) fn outside(&self, step: Step) {
        #[cfg(test)]
        clock::stepped(&self.directory, step);
        #[cfg(not(test))]
        let _ = step;
    }

    /// A step ended. In the tests the clock of a controlled store moves by the cost of the step,
    /// and the step is kept for the test to read.
    pub(super) fn stepped(&self, step: Step) {
        self.stepped.set(true);
        #[cfg(test)]
        clock::stepped(&self.directory, step);
        #[cfg(not(test))]
        let _ = step;
    }
}

/// What the clock of the upkeep reads now, for the store at `path`.
pub(super) fn now(path: &Path) -> Instant {
    #[cfg(test)]
    if let Some(now) = clock::now_in(directory(path)) {
        return now;
    }
    let _ = path;
    Instant::now()
}

/// The directory of the store at `path`, which keys the clocks of the tests.
#[cfg(test)]
fn directory(path: &Path) -> &Path {
    path.parent().unwrap_or(path)
}

/// The clock of the tests, by the directory of a store.
#[cfg(test)]
pub(super) mod clock {
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::time::{Duration, Instant};

    use super::{Part, Step};

    #[derive(Debug)]
    struct Clock {
        directory: PathBuf,
        /// `None` reads the real clock.
        now: Option<Instant>,
        /// `None` is the budget of the writer.
        budget: Option<Duration>,
        costs: Vec<(Step, Duration)>,
        part_costs: Vec<(Part, Duration)>,
        steps: Vec<Step>,
    }

    static CLOCKS: Mutex<Vec<Clock>> = Mutex::new(Vec::new());

    fn clocks() -> MutexGuard<'static, Vec<Clock>> {
        CLOCKS.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn with<T>(directory: &Path, read: impl FnOnce(&mut Clock) -> T) -> Option<T> {
        clocks()
            .iter_mut()
            .find(|clock| clock.directory == directory)
            .map(read)
    }

    /// The clock of the store in `directory`, held by the test until it drops.
    #[derive(Debug)]
    pub(crate) struct Controlled {
        directory: PathBuf,
    }

    /// Control the clock of the store in `directory`.
    pub(crate) fn control(directory: &Path) -> Controlled {
        clocks().push(Clock {
            directory: directory.to_path_buf(),
            now: Some(Instant::now()),
            budget: None,
            costs: Vec::new(),
            part_costs: Vec::new(),
            steps: Vec::new(),
        });
        Controlled {
            directory: directory.to_path_buf(),
        }
    }

    impl Controlled {
        /// Each `step` moves the clock by `cost`.
        pub(crate) fn cost(&self, step: Step, cost: Duration) {
            with(&self.directory, |clock| clock.costs.push((step, cost)));
        }

        /// Each lap of `part` of a turn of the writer moves the clock by `cost` first.
        pub(crate) fn cost_part(&self, part: Part, cost: Duration) {
            with(&self.directory, |clock| clock.part_costs.push((part, cost)));
        }

        /// The budget of each pass, in place of the one of the writer.
        pub(crate) fn budget(&self, budget: Duration) {
            with(&self.directory, |clock| clock.budget = Some(budget));
        }

        /// The real clock, with the budget of the writer, for a smoke test.
        pub(crate) fn real(&self) {
            with(&self.directory, |clock| clock.now = None);
        }

        /// Move the clock by `by`.
        pub(crate) fn advance(&self, by: Duration) {
            with(&self.directory, |clock| {
                clock.now = clock.now.map(|now| now + by);
            });
        }

        /// The steps since the last call, in order.
        pub(crate) fn steps(&self) -> Vec<Step> {
            with(&self.directory, |clock| std::mem::take(&mut clock.steps)).unwrap_or_default()
        }
    }

    impl Drop for Controlled {
        fn drop(&mut self) {
            clocks().retain(|clock| clock.directory != self.directory);
        }
    }

    pub(super) fn now_in(directory: &Path) -> Option<Instant> {
        with(directory, |clock| clock.now).flatten()
    }

    /// `None` where no test controls the store, and `Some` of the budget that the test gave.
    pub(super) fn budget(path: &Path) -> Option<Option<Duration>> {
        with(super::directory(path), |clock| clock.budget)
    }

    pub(super) fn lapped(directory: &Path, part: Part) {
        with(directory, |clock| {
            let cost = clock
                .part_costs
                .iter()
                .filter(|(of, _)| *of == part)
                .map(|(_, cost)| *cost)
                .sum::<Duration>();
            clock.now = clock.now.map(|now| now + cost);
        });
    }

    pub(super) fn stepped(directory: &Path, step: Step) {
        with(directory, |clock| {
            let cost = clock
                .costs
                .iter()
                .filter(|(of, _)| *of == step)
                .map(|(_, cost)| *cost)
                .sum::<Duration>();
            clock.now = clock.now.map(|now| now + cost);
            clock.steps.push(step);
        });
    }
}

/// The busy wait of the writer's connection set to nothing for the upkeep, and set back when this
/// drops. A delete of the upkeep that meets the lock of another writer then fails at once, and
/// tries again at its minute, rather than holding every row in the queue for the wait of 5 s.
#[derive(Debug)]
pub(super) struct NoWait<'c> {
    connection: &'c rusqlite::Connection,
    wait: Option<u64>,
}

impl<'c> NoWait<'c> {
    /// Set the wait of `connection` to nothing. A wait that cannot be read is left as it is,
    /// because it cannot be set back.
    pub(super) fn on(connection: &'c rusqlite::Connection) -> Self {
        let wait = connection
            .query_row("PRAGMA busy_timeout", [], |row| row.get::<_, u64>(0))
            .ok();
        if wait.is_some() {
            let _ = connection.busy_timeout(Duration::ZERO);
        }
        Self { connection, wait }
    }
}

impl Drop for NoWait<'_> {
    fn drop(&mut self) {
        if let Some(wait) = self.wait {
            let _ = self.connection.busy_timeout(Duration::from_millis(wait));
        }
    }
}

/// How long a turn of the writer can take, past its wait for rows, before the log says so.
pub(super) const SLOW_TURN: Duration = Duration::from_secs(1);

/// How often at most the log says that turns of the writer are slow.
const SLOW_LINE_EVERY: Duration = Duration::from_secs(60);

/// A part of a turn of the writer, which [`Timing`] times (task 23, review LS-P-003).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Part {
    /// The wait for rows inside `recv_timeout`. The only part that does not count.
    Waited,
    /// The write of a part of a batch before a command of the queue.
    Flush,
    /// A fold that the queue asked for (`fold_now`).
    Fold,
    /// A redaction that the queue asked for.
    Redact,
    /// The write of the batch.
    Write,
    /// The record of the rows that were lost.
    Drops,
    /// The prune and the give-back of free pages.
    Prune,
    /// The turn of the fold, with its publication.
    FoldTurn,
    /// The scrub after a redaction or a start.
    Scrub,
    /// The rest: the bound of the fold, the stall of a store in memory, the look at an old copy.
    Other,
}

impl Part {
    const ALL: [Self; 10] = [
        Self::Waited,
        Self::Flush,
        Self::Fold,
        Self::Redact,
        Self::Write,
        Self::Drops,
        Self::Prune,
        Self::FoldTurn,
        Self::Scrub,
        Self::Other,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::Waited => "wait",
            Self::Flush => "flush",
            Self::Fold => "fold",
            Self::Redact => "redact",
            Self::Write => "write",
            Self::Drops => "drops",
            Self::Prune => "prune",
            Self::FoldTurn => "fold turn",
            Self::Scrub => "scrub",
            Self::Other => "other",
        }
    }

    const fn index(self) -> usize {
        self as usize
    }
}

/// The time of each part of one turn of the writer, on the clock of the upkeep.
#[derive(Debug)]
pub(super) struct Timing {
    began: Instant,
    mark: Instant,
    parts: [Duration; Part::ALL.len()],
    /// The rows that a full queue lost since the start, at the start of the turn.
    lost_before: u64,
    #[cfg(test)]
    directory: PathBuf,
}

impl Timing {
    /// A turn of the writer of the store at `path` begins, with `lost` rows that a full queue lost
    /// since the start.
    pub(super) fn begin(path: &Path, lost: u64) -> Self {
        let now = now(path);
        Self {
            began: now,
            mark: now,
            parts: [Duration::ZERO; Part::ALL.len()],
            lost_before: lost,
            #[cfg(test)]
            directory: directory(path).to_path_buf(),
        }
    }

    fn now(&self) -> Instant {
        #[cfg(test)]
        if let Some(now) = clock::now_in(&self.directory) {
            return now;
        }
        Instant::now()
    }

    /// The time since the last lap goes to `part`.
    pub(super) fn lap(&mut self, part: Part) {
        #[cfg(test)]
        clock::lapped(&self.directory, part);
        let now = self.now();
        let index = part.index();
        self.parts[index] =
            self.parts[index].saturating_add(now.saturating_duration_since(self.mark));
        self.mark = now;
    }

    /// The time of the turn so far, less its wait for rows.
    fn busy(&self) -> Duration {
        self.mark
            .saturating_duration_since(self.began)
            .saturating_sub(self.parts[Part::Waited.index()])
    }
}

/// What the prune of a turn removed, for the line of a slow turn.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Removed {
    pub(super) by_age: i64,
    pub(super) by_size: i64,
}

/// What the line of slow turns says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SlowTurn {
    pub(super) took: Duration,
    /// Each part of 10 ms or more, but the wait, in the order of [`Part::ALL`].
    pub(super) parts: Vec<(Part, Duration)>,
    /// The rows that a full queue lost in the slow turns since the last line.
    pub(super) lost: u64,
    /// The slow turns since the last line, this one with them.
    pub(super) slow_turns: u32,
    pub(super) removed: Removed,
    pub(super) wal_bytes: u64,
}

impl SlowTurn {
    /// The parts as text: `fold 1500 ms, write 20 ms`.
    fn parts_text(&self) -> String {
        self.parts
            .iter()
            .map(|(part, took)| format!("{} {} ms", part.label(), took.as_millis()))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// The slow turns of the writer since the last line: their count, the rows that a full queue lost
/// in them, and when that line was.
#[derive(Debug, Default)]
pub(super) struct SlowTurns {
    slow: u32,
    lost: u64,
    said_at: Option<Instant>,
}

impl SlowTurns {
    /// At the end of a turn: where it took more than [`SLOW_TURN`] past its wait, count it and the
    /// rows that a full queue lost in it, and say them unless a line went within the minute. A line
    /// counts every slow turn since the last one and their losses, so a turn held back by the
    /// minute loses none of them (review LS-A-003). `lost` is the rows that a full queue lost since
    /// the start, now.
    pub(super) fn end(
        &mut self,
        timing: &Timing,
        lost: u64,
        removed: Removed,
        path: &Path,
    ) -> Option<SlowTurn> {
        let took = timing.busy();
        if took <= SLOW_TURN {
            return None;
        }
        self.slow = self.slow.saturating_add(1);
        self.lost = self
            .lost
            .saturating_add(lost.saturating_sub(timing.lost_before));
        let now = timing.mark;
        if self
            .said_at
            .is_some_and(|said| now.saturating_duration_since(said) < SLOW_LINE_EVERY)
        {
            return None;
        }
        let line = SlowTurn {
            took,
            parts: Part::ALL
                .iter()
                .filter(|part| **part != Part::Waited)
                .map(|part| (*part, timing.parts[part.index()]))
                .filter(|(_, took)| *took >= Duration::from_millis(10))
                .collect(),
            lost: self.lost,
            slow_turns: self.slow,
            removed,
            wal_bytes: super::wal_bytes(path),
        };
        let took_ms = u64::try_from(took.as_millis()).unwrap_or(u64::MAX);
        let parts = line.parts_text();
        if line.lost > 0 {
            tracing::warn!(target: TARGET,
                took_ms,
                parts,
                lost = line.lost,
                slow_turns = line.slow_turns,
                rows_by_age = line.removed.by_age,
                rows_by_size = line.removed.by_size,
                wal_bytes = line.wal_bytes,
                "a turn of the query log writer took {took_ms} ms, so rows waited in its queue"
            );
        } else {
            tracing::info!(target: TARGET,
                took_ms,
                parts,
                lost = line.lost,
                slow_turns = line.slow_turns,
                rows_by_age = line.removed.by_age,
                rows_by_size = line.removed.by_size,
                wal_bytes = line.wal_bytes,
                "a turn of the query log writer took {took_ms} ms, so rows waited in its queue"
            );
        }
        #[cfg(test)]
        said::record(&timing.directory, line.clone());
        self.slow = 0;
        self.lost = 0;
        self.said_at = Some(now);
        Some(line)
    }
}

/// The lines of slow turns that the writers said, by the directory of their store, for the tests,
/// which cannot read the log of the writer thread.
#[cfg(test)]
pub(super) mod said {
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, PoisonError};

    use super::SlowTurn;

    static SAID: Mutex<Vec<(PathBuf, SlowTurn)>> = Mutex::new(Vec::new());

    pub(super) fn record(directory: &Path, line: SlowTurn) {
        SAID.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((directory.to_path_buf(), line));
    }

    static READY: Mutex<Vec<(PathBuf, u64)>> = Mutex::new(Vec::new());

    /// The writer of the store at `path` said that it is ready, with `dropped` rows lost.
    pub(in crate::telemetry) fn ready(path: &Path, dropped: u64) {
        READY
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((super::directory(path).to_path_buf(), dropped));
    }

    /// The rows lost while the store in `directory` opened, once it said that it is ready.
    pub(crate) fn ready_in(directory: &Path) -> Option<u64> {
        READY
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|(of, _)| of == directory)
            .map(|(_, dropped)| *dropped)
    }

    /// The lines of the store in `directory` since the last call.
    pub(crate) fn take(directory: &Path) -> Vec<SlowTurn> {
        let mut said = SAID.lock().unwrap_or_else(PoisonError::into_inner);
        let (taken, kept) = said.drain(..).partition(|(of, _)| of == directory);
        *said = kept;
        taken.into_iter().map(|(_, line)| line).collect()
    }
}
