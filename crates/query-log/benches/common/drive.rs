//! The driver of a day: the flow of the segment log on a manual clock, fed a minute at a time.
//!
//! A minute goes in three steps, and the next minute starts only once all three ended:
//!
//! 1. The items of the minute go to the queue in batches of at most 256 rows, each batch with the
//!    counts before its last row. After each batch the driver waits until the newest id of the
//!    snapshot is the id of that last row: the intake took the whole batch, the counts too, as it
//!    takes the queue in its order. Where the rows do not show, the driver steps the clock by a
//!    second, the tick of the publication, up to the 59th second of the minute.
//! 2. The clock steps to the end of the minute, so the timer of the flush runs.
//! 3. The completion, with the clock still: the snapshot says that a sync covers the last row
//!    sent, and the clock says that the writer of the flow waited at the moment of the step with
//!    no turn due. So the whole turn at that moment ended: the close of the hours, the bound roll
//!    and the prune too, and an empty minute as well. At the end of an hour the month file then
//!    holds the seal of that hour, and at the end of a day the daily lists of that day.
//!
//! So each flush takes exactly the rows of one minute, and the writer reads the same clock at each
//! step of its turn, whatever the load. Every wait has a deadline of 120 s of real time, and the
//! run fails with what it waited for once one passes.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use query_log::durable::Tree;
use query_log::durable::counts::{SyncDelay, delay_syncs_for_tests};
use query_log::flow::{Feed, Flow, Manual, Settings};
use query_log::{Hold, KeepBackupsOut, Privacy, Retention};

use super::disk;
use super::measure;
use super::peak;
use super::workload::{DAY, FED, HOUR, Item, MINUTE, Rng};

/// The longest that a wait of the driver takes, in real time.
pub const PATIENCE: Duration = Duration::from_secs(120);

/// The rows of a batch: the rows at which the intake publishes.
const BATCH_ROWS: u64 = query_log::flow::PUBLISH_ROWS as u64;

/// How long the driver looks for a batch in the snapshot before it steps the clock a second.
const SHOW_WAIT: Duration = Duration::from_millis(50);

/// A hold of `prune.lock` that no backup holds.
pub fn free() -> Arc<dyn KeepBackupsOut> {
    Arc::new(|| Ok(Some(Box::new(()) as Hold)))
}

/// The settings of a store on the disk with the defaults of retention.
pub fn settings() -> Settings {
    let retention = Retention::default();
    let mib = retention.max_bytes >> 20;
    Settings {
        privacy: Privacy::STORE_ALL,
        size_bound: query_log::segment::segment_bytes(mib),
        stats_days: u32::try_from(retention.stats_max_age.as_secs() / 86_400).unwrap_or(u32::MAX),
        log_bytes: retention.max_bytes,
        retention_days: u32::try_from(retention.max_age.as_secs() / 86_400).unwrap_or(u32::MAX),
    }
}

/// Wait in real time until `holds`, or fail the run with `what` after [`PATIENCE`].
pub fn until(what: &dyn Fn() -> String, mut holds: impl FnMut() -> bool) {
    let began = Instant::now();
    while !holds() {
        assert!(
            began.elapsed() < PATIENCE,
            "{}: not within {PATIENCE:?}",
            what()
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// How the driver runs: plain, or with the timing of the threads shaken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pace {
    Plain,
    /// The driver steps the clock at random moments of a minute and sleeps between batches, and
    /// each sync of the layer is held back by 20 ms: a slow intake and a slow writer.
    Shaken,
    /// The completion waits for the seconds of the clock that a flush needs, a second at a time:
    /// for the hard cases, whose flushes come before the end of the minute.
    Loose,
}

/// The flow of one store and its clock.
pub struct Drive {
    pub clock: Arc<Manual>,
    flow: Option<Flow>,
    feed: Feed,
    pub telemetry: PathBuf,
    /// The wall clock at the start, and the seconds that the clock moved since.
    start: i64,
    seconds: i64,
    /// The id of the first row, once the probe shows, and the rows sent.
    pub first: Option<u64>,
    pub rows: u64,
    pace: Pace,
    shake: Rng,
    /// False only for the planted break of the completion.
    pub completes: bool,
    pub writer: u32,
    pub intake: u32,
    /// The days that got input, whose daily lists a completion waits for.
    days: BTreeSet<i64>,
    /// The delay of the syncs of the store of a shaken run.
    delay: Option<SyncDelay>,
}

impl Drive {
    /// Start a new store in `root` with the clock at `at`, and wait until the writer gives ids.
    pub fn start(root: &Path, at: i64, pace: Pace) -> Self {
        Self::start_with(root, at, pace, settings())
    }

    /// [`Drive::start`] with the settings `settings`.
    pub fn start_with(root: &Path, at: i64, pace: Pace, settings: Settings) -> Self {
        let delay = (pace == Pace::Shaken).then(|| {
            delay_syncs_for_tests(root, Duration::from_millis(20)).expect("the delay of the syncs")
        });
        let before = measure::threads();
        let tree = Tree::make(root, "telemetry", free()).expect("the tree of the store");
        let clock = Manual::at(at);
        let flow = Flow::start_manual_for_tests(tree, settings, Arc::clone(&clock))
            .expect("the threads of the flow");
        let feed = flow.feed();
        // A new thread takes its name once it runs, so the driver waits until each one shows.
        let new = |name: &str| {
            let mut found = None;
            until(&|| format!("the thread {name} of the flow"), || {
                found = measure::threads()
                    .into_iter()
                    .find(|(tid, comm)| {
                        comm.starts_with(name) && !before.iter().any(|(old, _)| old == tid)
                    })
                    .map(|(tid, _)| tid);
                found.is_some()
            });
            found.expect("the thread of the flow")
        };
        let drive = Self {
            writer: new("query-log-writ"),
            intake: new("query-log-inta"),
            clock,
            flow: Some(flow),
            feed,
            telemetry: root.join("telemetry"),
            start: at,
            seconds: 0,
            first: None,
            rows: 0,
            pace,
            shake: Rng::new(7),
            completes: true,
            days: BTreeSet::new(),
            delay,
        };
        until(&|| "the start of the run".to_owned(), || {
            !drive.flow().health().starting
        });
        assert_eq!(
            drive.flow().health().writes_stopped,
            None,
            "the writes stopped"
        );
        drive
    }

    pub fn flow(&self) -> &Flow {
        self.flow.as_ref().expect("a running flow")
    }

    /// The wall clock.
    pub const fn now(&self) -> i64 {
        self.start + self.seconds * 1_000
    }

    fn step(&mut self, seconds: i64) {
        if seconds > 0 {
            self.clock.step(Duration::from_secs(seconds.unsigned_abs()));
            self.seconds += seconds;
        }
    }

    /// The newest id that the snapshot shows: of the last row that waits, else the synced one.
    pub fn newest(&self) -> Option<u64> {
        let snapshot = self.flow().snapshot();
        let waiting = snapshot
            .waiting()
            .last()
            .map(|held| held.view(Privacy::STORE_ALL).id);
        waiting.or_else(|| snapshot.synced())
    }

    /// The id of the last row sent.
    pub fn last_id(&self) -> Option<u64> {
        self.first.map(|first| first + self.rows - 1)
    }

    /// Wait until the snapshot shows `target`, with a step of the clock where it does not, up to
    /// the second before `end`.
    fn show(&mut self, target: Option<u64>, end: i64) {
        let began = Instant::now();
        loop {
            if self.pace == Pace::Shaken {
                if self.shake.below(4) == 0 && self.now() + 1_000 < end {
                    self.step(1);
                }
                std::thread::sleep(Duration::from_micros(self.shake.below(3_000)));
            }
            let look = Instant::now();
            while look.elapsed() < SHOW_WAIT {
                let newest = self.newest();
                if target.is_none_or(|target| newest == Some(target)) && newest.is_some() {
                    return;
                }
                std::thread::sleep(Duration::from_micros(200));
            }
            if self.now() + 1_000 < end {
                self.step(1);
            }
            let minute = (end - self.start) / MINUTE;
            assert!(
                began.elapsed() < PATIENCE,
                "the rows up to {target:?} of the minute that ends {minute} minutes after the start: \
                 not within {PATIENCE:?}, the newest is {:?}",
                self.newest()
            );
        }
    }

    fn send(&mut self, item: Item) {
        FED.fetch_add(1, Ordering::Relaxed);
        match item {
            Item::Row(row) => {
                self.feed.record(row);
                self.rows += 1;
            }
            Item::Count(count) => self.feed.count(count),
        }
    }

    /// Feed the minute that starts at `at` with `items`, then end it.
    pub fn minute(&mut self, at: i64, items: impl IntoIterator<Item = Item>) {
        let end = at + MINUTE;
        self.step_to(at);
        self.part(items, end);
        self.end_at(end);
    }

    /// Step the clock forward to `at`.
    pub fn step_to(&mut self, at: i64) {
        self.step((at - self.now()) / 1_000);
    }

    /// Feed `items`, part of the minute that ends at `end`, and wait until the intake took them.
    /// The items are taken from `items` as they go, so a lazy `items` holds one batch at most.
    pub fn part(&mut self, items: impl IntoIterator<Item = Item>, end: i64) {
        let mut items = items.into_iter().peekable();
        if items.peek().is_some() {
            self.days.insert(self.now().div_euclid(DAY) * DAY);
        }
        if self.first.is_none()
            && let Some(Item::Row(_)) = items.peek()
        {
            // The probe: the first row of the run, which gives the first id.
            let probe = items.next().expect("the probe");
            self.send(probe);
            self.show(None, end);
            self.first = self.newest();
        }
        let mut in_batch = 0;
        for item in items {
            let row = matches!(item, Item::Row(_));
            self.send(item);
            if row {
                in_batch += 1;
                if in_batch == BATCH_ROWS {
                    self.show(self.last_id(), end);
                    in_batch = 0;
                }
            }
        }
        if in_batch > 0 {
            self.show(self.last_id(), end);
        }
    }

    /// Step the clock to `end`, and wait for the completion of the flush there.
    pub fn end_at(&mut self, end: i64) {
        self.step((end - self.now()) / 1_000);
        if self.completes {
            self.complete();
        }
    }

    /// Step the clock an hour at a time up to `end`, a run with no input, each hour completed.
    pub fn empty_hours_to(&mut self, end: i64) {
        while self.now() < end {
            let next = (self.now() / HOUR + 1) * HOUR;
            self.end_at(next.min(end));
        }
    }

    /// The completion of the flush at the clock: see the module.
    fn complete(&mut self) {
        let now = self.now();
        let last = self.last_id();
        let what = format!("the flush at {} s of the clock", self.seconds);
        let began = Instant::now();
        while last.is_some() && self.flow().snapshot().synced() != last {
            assert!(began.elapsed() < PATIENCE, "{what}: the sync of {last:?}");
            match self.pace {
                Pace::Loose if began.elapsed() > SHOW_WAIT => {
                    self.step(1);
                    std::thread::sleep(SHOW_WAIT);
                }
                _ => std::thread::sleep(Duration::from_micros(200)),
            }
        }
        let (now, telemetry) = (self.now().max(now), self.telemetry.clone());
        let mono = self.clock.mono();
        until(
            &|| format!("{what}: the end of the turn of the writer"),
            || self.clock.writer_waits() >= mono,
        );
        if now % HOUR == 0 {
            let sealed = peak::apart(|| disk::months(&telemetry).sealed_to);
            assert!(sealed >= now, "{what}: the seals end at {sealed}");
        }
        if now % DAY == 0 && self.days.contains(&(now - DAY)) {
            let daily = peak::apart(|| disk::months(&telemetry).daily.contains(&(now - DAY)));
            assert!(daily, "{what}: no daily lists of the day before");
        }
    }

    /// Stop the flow as at SIGTERM, and fail where it did not end. Where a delay held the syncs
    /// back, how many it held.
    pub fn stop(mut self) -> u64 {
        let flow = self.flow.take().expect("a running flow");
        assert!(flow.stop(PATIENCE), "the stop did not end");
        self.delay.take().map_or(0, |delay| delay.held())
    }
}
