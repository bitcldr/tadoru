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

    use super::Step;

    #[derive(Debug)]
    struct Clock {
        directory: PathBuf,
        /// `None` reads the real clock.
        now: Option<Instant>,
        /// `None` is the budget of the writer.
        budget: Option<Duration>,
        costs: Vec<(Step, Duration)>,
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
