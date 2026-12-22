//! The flow while it runs: its two threads, its handle for the query path, its snapshot, its
//! health and its stop.

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

#[cfg(doc)]
use super::FLUSH_EVERY;
use super::clock::Clock;
use super::redact::{Cleared, Outcome, RedactError, Ticket};
#[cfg(any(
    test,
    feature = "bench-internals",
    all(debug_assertions, feature = "test-support")
))]
use super::shared::Snapshot;
use super::shared::{Chunk, Shared};
use super::{Feed, QUEUE_DEPTH, intake, micros, writer};
use crate::durable::Tree;
use crate::frame::Kind;
use crate::index::{Carried, Catalog, Uncounted};
use crate::reads::{
    Ask, Busy, Fault, Lease, PageBody, Published, READ_TIME, ReadError, Reads, Slot, View,
};
use crate::segment::{Aside, Damage, More};
use crate::stats::Stats;
use crate::{BlockedBody, Column, HourlyBody, LatencyBody, Privacy, StatsError, Top, TopBody};
use sqlite_base::write::WriteQueue;

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::flow::running";

/// The age of the oldest item in the queue from which the health says `lag`.
pub const LAG_FROM: Duration = Duration::from_secs(1);

/// The starts of a job of a redaction from step 1 past which the health says that it restarts in
/// a loop.
const RESTARTS_IN_A_LOOP: u32 = 3;

/// How long a stop waits past its limit for the threads to count what is left, where no step on
/// the disk runs. The count is in memory alone, and the waits of the threads end at the limit.
const COUNT_WAIT: Duration = Duration::from_secs(1);

/// How often a stop past its limit looks whether a step on the disk began.
const COUNT_TICK: Duration = Duration::from_millis(2);

/// Where the part of the log stands: the state root whose state file holds it, which in memory
/// mode is not the folder above the tree, and the write queue that its writes wait in.
#[derive(Debug, Clone)]
pub struct PartAt {
    state_root: PathBuf,
    remade: bool,
    queue: &'static WriteQueue,
}

impl PartAt {
    /// The part in the state file of `state_root`, whose writes wait in the write queue of the
    /// process.
    pub fn new(state_root: impl Into<PathBuf>) -> Self {
        Self {
            state_root: state_root.into(),
            remade: false,
            queue: WriteQueue::of_the_process(),
        }
    }

    /// Say whether the step of the start of the server made the part again, empty, from a loss.
    #[must_use]
    pub fn remade(mut self, remade: bool) -> Self {
        self.remade = remade;
        self
    }

    /// The part with its writes in `queue`, a queue of a test.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn on_queue(mut self, queue: &'static WriteQueue) -> Self {
        self.queue = queue;
        self
    }

    /// The state root.
    pub fn state_root(&self) -> &Path {
        &self.state_root
    }

    pub(crate) const fn was_remade(&self) -> bool {
        self.remade
    }

    pub(crate) const fn queue(&self) -> &'static WriteQueue {
        self.queue
    }
}

/// What the flow starts with.
#[derive(Debug, Clone, Copy)]
pub struct Settings {
    /// What a row may hold.
    pub privacy: Privacy,
    /// The size at which a segment seals, in bytes.
    pub size_bound: u64,
    /// The days of the stats: a late question of an hour before them drops.
    pub stats_days: u32,
    /// The bytes that the files of the log take at most: `retention_mib` on the disk, and the
    /// share of the log in memory mode.
    pub log_bytes: u64,
    /// The days of retention: a segment goes once its newest row is older.
    pub retention_days: u32,
    /// The half of the room that the month files of the rollups take in memory mode, in bytes.
    /// None on the disk, where the rollups check no room.
    pub rollups_bytes: Option<u64>,
}

/// What the health says of the flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Health {
    /// The start of the run has not passed yet, as while a backup holds its lock.
    pub starting: bool,
    /// The age of the oldest item that no sync covers, where it is older than twice
    /// [`FLUSH_EVERY`].
    pub writes_behind: Option<Duration>,
    /// Why the writer writes nothing more until a restart.
    pub writes_stopped: Option<String>,
    /// The age of the oldest item in the queue, or more, where it passed [`LAG_FROM`].
    pub lag: Option<Duration>,
    /// The log refuses input for room, the start waits for room, or the last close of the rollups
    /// found no room on the disk for a seal or for daily lists.
    pub full: bool,
    /// The bound of the last delete of retention in the run, none before the first.
    pub retention: Option<crate::retention::Retained>,
    /// Why a seal of the rollups waits, where one does: while it waits, every item drops.
    pub rollups_waits: Option<String>,
    /// The late questions that the rollups dropped in this run.
    pub late_dropped: u64,
    /// The hourly lists that the rollups dropped in this run, as a write of them failed.
    pub lists_dropped: u64,
    /// Why the rollups write nothing in this run, as for a month file of a later version.
    pub rollups_stopped: Option<String>,
    /// The starts of the process that went on with the job of a redaction from step 1, where
    /// they passed 3: the job restarts in a loop, and each start can cost a segment of history.
    pub redaction_restarts: Option<u32>,
    /// Why the job of a redaction stopped in this run, where it did. At its step 1: a folder that
    /// the layer does not trust, or a list of its files, a write of the job file or a delete that
    /// failed in each try. The job never goes past a file that it did not delete. After its seal,
    /// the job stalls: an operation that failed 60 times in a row, as the write of its boundary
    /// or the close of its hour, or an error that no try clears. A stalled job keeps "after step
    /// 2", so a request goes to the next job. The next start goes on from the job file.
    pub redaction_stopped: Option<String>,
    /// Why the job of a redaction waits now, where it does and goes on by itself: the parts of a
    /// segment that one trailer cannot hold wait for the floor of the seals to pass their numbers,
    /// for 6 hours at most, or for room in the log, with no bound.
    pub redaction_waits: Option<String>,
    /// The oldest month file of the rollups that is kept after a prune by room in this run, in
    /// memory mode: how far back the counts reach. None where no prune by room ran.
    pub rollups_from: Option<(i32, u8)>,
    /// The past UTC days whose daily lists are not written yet, where there are any: how many, the
    /// first of them, and whether a purge of a redaction holds them back. A day older than the days
    /// of the stats does not count, as no lists are written for it. Where `held` is true, a purge
    /// holds the lists until step 4 of its job ends. Their hourly lists can still hold a value
    /// that the job clears. If `redaction_stopped` also says that the job stopped or stalled, they
    /// wait for the next start. Where `held` is false, a write that failed or a backup holds them,
    /// and each later close tries them again. While they wait, retention can delete the segments
    /// of their hours, and those hours are then missing from the lists of their day. None also
    /// while the rollups are off: `rollups_stopped` says why, and the owed days come back with the
    /// next start of the rollups.
    pub lists_owed: Option<crate::rollup::ListsOwed>,
    /// Each piece of evidence of damage that the starts and the reads of the run found, once
    /// each, in the order of its record.
    pub damaged: Vec<Damage>,
    /// The count of the evidence past the list of `damaged`, where there is any.
    pub damaged_more: Option<More>,
    /// Each segment and month file that a start of the run set aside, or kept with its reason.
    pub set_aside: Vec<Aside>,
    /// What the start did with `set-aside/` past the charge of its names: a list that failed and
    /// the charge in its place, or the oldest files that it deleted down to the bound.
    pub set_aside_room: Option<crate::retention::AsideRoom>,
    /// The hours that the start of the run left without a count, as retention deleted frames
    /// that only a lost seal covered, with the questions of them that the run took since, and
    /// where the bound of those hours came from. None where the start left no hour so.
    pub uncounted: Option<crate::segment::Uncounted>,
}

/// The queue, the intake and the writer of one run.
pub struct Flow {
    feed: Feed,
    shared: Arc<Shared>,
    /// The reads of the log of the flow, behind its barrier, on a share of its tree.
    reads: Arc<Reads>,
    /// The reads of the stats of the flow, behind its barrier, with the view that its writer
    /// publishes.
    stats: Arc<Stats>,
    /// Each thread says here that it ended, also in a panic. Under a lock, so that the flow is
    /// `Sync` and one stop reads it.
    ended: Mutex<Receiver<()>>,
    /// The one stop of the flow: whether it runs, and its answer once it ended.
    stop: Mutex<Stopping>,
    /// The wake of a caller that waits for the answer of the stop that runs.
    stopped: Condvar,
}

/// Where the one stop of a flow stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stopping {
    /// No stop began.
    Not,
    /// A stop runs: a second caller waits for its answer.
    Running,
    /// The stop ended with this answer: whether both threads ended.
    Ended(bool),
}

// The store holds the flow in an `Arc` that the routes and the blocking threads share.
const _: () = {
    const fn shared<T: Send + Sync>() {}
    shared::<Flow>();
};

/// The first phase of the start of a flow: its queue, its shared state and the handle of the
/// query path, before its tree is known. A send through the feed counts in the epoch of a
/// redaction and in the bounds of the queue from here, as any send does. Nothing takes an item
/// before [`Prepared::start`]. [`Prepared::refuse`] counts each one as lost.
pub(crate) struct Prepared {
    feed: Feed,
    shared: Arc<Shared>,
    taken: Receiver<super::Item>,
}

impl std::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prepared")
            .field("feed", &self.feed)
            .finish_non_exhaustive()
    }
}

/// The `Debug` of the flow holds no row, no snapshot and no request: only its metadata.
impl std::fmt::Debug for Flow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Flow")
            .field("feed", &self.feed)
            .field("shared", &self.shared)
            .finish_non_exhaustive()
    }
}

/// The roots of the trees whose next start fails the spawn of its intake, for a test.
#[cfg(test)]
pub(crate) static INTAKE_FAILS: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

/// The roots of the trees whose next start fails the spawn of its writer, for a test.
#[cfg(test)]
pub(crate) static WRITER_FAILS: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

/// Whether a test fails the spawn of the intake, and of the writer, of a start on `tree`.
#[cfg(test)]
fn spawns_fail(tree: &Tree) -> (bool, bool) {
    let named = |list: &std::sync::Mutex<Vec<PathBuf>>| {
        list.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|path| path == tree.path())
    };
    (named(&INTAKE_FAILS), named(&WRITER_FAILS))
}

#[cfg(not(test))]
const fn spawns_fail(_: &Tree) -> (bool, bool) {
    (false, false)
}

/// The switches of privacy and the admission of one flow, from its first phase: the intake and
/// the writer of the flow read the same ones, so a set or a close through this handle holds in
/// every phase of the start.
#[derive(Clone)]
pub(crate) struct PrivacyOf(Arc<Shared>);

impl PrivacyOf {
    /// Write what `privacy` lets a row hold, from the next item that the intake takes.
    pub(crate) fn set(&self, privacy: Privacy) {
        self.0.switches.set(privacy);
    }

    /// Close the queue of the flow to each later send, whatever phase the start is in: each such
    /// send counts its item as lost. An item that the queue took before stays for the refusal or
    /// the stop of the flow to count or write.
    pub(crate) fn close_admission(&self) {
        self.0.closed.store(true, Ordering::SeqCst);
    }
}

/// Says that its thread ended, as it drops.
struct Ends(std::sync::mpsc::Sender<()>);

impl Drop for Ends {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

impl Prepared {
    /// The shared state of the flow, for a test.
    #[cfg(test)]
    pub(crate) const fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    /// The handle of the query path.
    pub(crate) fn feed(&self) -> Feed {
        self.feed.clone()
    }

    /// Write what `privacy` lets a row hold. The intake and the writer read it from their first
    /// item, so a start never writes with switches older than the last call.
    #[cfg(any(test, feature = "bench-internals"))]
    pub(crate) fn set_privacy(&self, privacy: Privacy) {
        self.shared.switches.set(privacy);
    }

    /// The switches of privacy of the flow, which hold through the second phase and the run.
    pub(crate) fn privacy(&self) -> PrivacyOf {
        PrivacyOf(Arc::clone(&self.shared))
    }

    /// The second phase: claim the root of `tree`, and start the intake and the writer with the
    /// part at `part`. It does not set the switches of privacy, which the caller sets before. Where it
    /// refuses, it gives itself back with the error, so its caller counts each item.
    ///
    /// # Errors
    ///
    /// A thread that could not start, and a root of `tree` that an earlier flow still holds, as
    /// the start of a flow gives them.
    pub(crate) fn start(
        self,
        tree: Tree,
        part: PartAt,
        settings: Settings,
    ) -> Result<Flow, (Self, std::io::Error)> {
        // The barrier is of the root: a job waits for the reads of every flow of the tree.
        match crate::reads::Barrier::claim(&tree) {
            Ok(barrier) => self.shared.set_barrier(barrier),
            Err(error) => return Err((self, error)),
        }
        let Self {
            feed,
            shared,
            taken,
        } = self;
        // The job file of a redaction can exist until the writer looks: no read runs before.
        shared.barrier().shut();
        // The catalog of the segments starts empty, and the writer feeds it with the log of its
        // start before the run has its ids, so no read of the run sees it empty.
        let reads = Arc::new(Reads::with_barrier(
            Arc::new(tree.share()),
            Catalog::default(),
            Arc::clone(shared.barrier()),
            Arc::clone(&shared.damaged),
        ));
        let stats = Arc::new(Stats::of_flow(
            tree.share(),
            settings.stats_days,
            (Arc::clone(shared.barrier()), Arc::clone(&shared.damaged)),
            Arc::clone(&shared.views),
        ));
        let (ends, ended) = std::sync::mpsc::channel();
        let into = Arc::clone(&shared);
        let end = Ends(ends.clone());
        let (intake_fails, writer_fails) = spawns_fail(&tree);
        // The queue goes to the thread of the intake only once both threads run, so a spawn that
        // fails keeps it here: no item has left it, and the refusal counts each one.
        let (hand, handed) = std::sync::mpsc::sync_channel::<Receiver<super::Item>>(1);
        let intake = match intake_fails {
            true => Err(std::io::Error::other(
                "a test fails the spawn of the intake",
            )),
            false => std::thread::Builder::new()
                .name("query-log-intake".to_owned())
                .spawn(move || {
                    let _end = end;
                    if let Ok(items) = handed.recv() {
                        intake::run(into, &items);
                    }
                }),
        };
        if let Err(error) = intake {
            // No thread of this flow runs, so a later start on the root may claim it.
            shared.barrier().release();
            return Err((
                Self {
                    feed,
                    shared,
                    taken,
                },
                error,
            ));
        }
        let into = Arc::clone(&shared);
        let end = Ends(ends);
        let waker = feed.sender();
        let fed = Arc::clone(&reads);
        let writer = match writer_fails {
            true => Err(std::io::Error::other(
                "a test fails the spawn of the writer",
            )),
            false => std::thread::Builder::new()
                .name("query-log-writer".to_owned())
                .spawn(move || {
                    let _end = end;
                    writer::run(into, (tree, part), (&settings, fed), waker);
                }),
        };
        if let Err(error) = writer {
            // The intake waits for its queue, and ends with none as the hand drops. No item left
            // the queue, so the refusal counts each one, and the root is free again.
            drop(hand);
            shared.barrier().release();
            return Err((
                Self {
                    feed,
                    shared,
                    taken,
                },
                error,
            ));
        }
        if let Err(std::sync::mpsc::SendError(taken)) = hand.send(taken) {
            // The intake ended before it took its queue, as in a panic of its first step.
            intake::lose_all(Arc::clone(&shared), &taken);
        }
        Ok(Flow {
            feed,
            shared,
            reads,
            stats,
            ended: Mutex::new(ended),
            stop: Mutex::new(Stopping::Not),
            stopped: Condvar::new(),
        })
    }

    /// Count each item of the queue as lost, and each later send too: the start did not come.
    /// The caller never waits for a send that counted its item and has not handed it to the
    /// queue yet: a thread of its own counts what such a send hands in, once it does.
    pub(crate) fn refuse(self) {
        let Self { shared, taken, .. } = self;
        if intake::lose_now(Arc::clone(&shared), &taken) {
            return;
        }
        let late = std::thread::Builder::new()
            .name("query-log-refuse".to_owned())
            .spawn(move || intake::lose_all(shared, &taken));
        if let Err(error) = late {
            // The queue goes with the thread that did not start: a send that hands its item now
            // finds no queue, and counts its item itself.
            tracing::warn!(target: TARGET, %error, "no thread counts the sends on their way to a queue that a start refused: each counts its own item");
        }
    }
}

impl Flow {
    /// Start the intake and the writer on `tree`, the tree of the store, with the part of the log
    /// at `part`.
    ///
    /// # Errors
    ///
    /// A thread that could not start. [`std::io::ErrorKind::ResourceBusy`] where an earlier flow on
    /// the root of `tree` was not released: its stop did not end, or it dropped with no stop. The
    /// refusal lasts until every thread, feed, lease and body of that flow is gone. For a flow
    /// dropped with no stop, that is a new process.
    #[cfg(feature = "bench-internals")]
    pub fn start(tree: Tree, part: PartAt, settings: Settings) -> std::io::Result<Self> {
        Self::start_on(tree, part, settings, Clock::system())
    }

    /// [`Self::start`] outside the door of the benches: the tree is the inside of the store, so
    /// only the crate starts a flow.
    ///
    /// # Errors
    ///
    /// As the start under the door.
    #[cfg(all(test, not(feature = "bench-internals")))]
    pub(crate) fn start(tree: Tree, part: PartAt, settings: Settings) -> std::io::Result<Self> {
        Self::start_on(tree, part, settings, Clock::system())
    }

    /// [`Self::start`] on `clock`, a manual clock that only its caller moves, for the bench of the
    /// crate. A build without debug assertions holds no such start.
    ///
    /// # Errors
    ///
    /// As [`Self::start`].
    #[cfg(all(feature = "bench-internals", any(test, debug_assertions)))]
    pub fn start_manual_for_tests(
        tree: Tree,
        part: PartAt,
        settings: Settings,
        clock: Arc<super::Manual>,
    ) -> std::io::Result<Self> {
        Self::start_on(tree, part, settings, Clock::Manual(clock))
    }

    #[cfg(any(test, feature = "bench-internals"))]
    pub(crate) fn start_on(
        tree: Tree,
        part: PartAt,
        settings: Settings,
        clock: Clock,
    ) -> std::io::Result<Self> {
        let prepared = Self::prepare(clock);
        prepared.set_privacy(settings.privacy);
        prepared
            .start(tree, part, settings)
            .map_err(|(prepared, error)| {
                prepared.refuse();
                error
            })
    }

    /// The first phase of a start on `clock`: the queue, the shared state and the feed.
    pub(crate) fn prepare(clock: Clock) -> Prepared {
        let shared = Arc::new(Shared::new(clock));
        let (items, taken) = std::sync::mpsc::sync_channel(QUEUE_DEPTH);
        let feed = Feed::new(items, Arc::clone(&shared));
        Prepared {
            feed,
            shared,
            taken,
        }
    }

    /// Whether the run has its ids, so a read can answer.
    pub(crate) fn has_ids(&self) -> bool {
        self.shared.lock().ids.is_some()
    }

    /// Whether the writes of the run stopped, or its writer ended.
    pub(crate) fn has_ended(&self) -> bool {
        ended(&self.shared)
    }

    /// Why the log is off, where the run ended before its ids: its writes stopped, or its writer
    /// ended, in its start. None while the run has its ids, and while its start runs.
    pub(crate) fn off_before_ids(&self) -> Option<crate::mount::Off> {
        // The ids come before any end, so a run that ended and has no ids after it never had them.
        if !self.has_ended() || self.has_ids() {
            return None;
        }
        Some(match self.shared.stopped.get().map(String::as_str) {
            Some(super::panicked::WRITER | super::panicked::INTAKE) => crate::mount::Off::Panicked,
            Some(why) => crate::mount::Off::Unopenable {
                problem: why.to_owned(),
            },
            None => crate::mount::Off::Unopenable {
                problem: String::from("the writer of the query log ended before the log opened"),
            },
        })
    }

    /// The handle of the query path.
    #[must_use]
    pub fn feed(&self) -> Feed {
        self.feed.clone()
    }

    /// The rows that wait and the frames that a sync covered, as the intake and the writer
    /// published them last. For the benches, through their door: it gives rows with no lease.
    #[cfg(feature = "bench-internals")]
    #[must_use]
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.snapshot_now()
    }

    /// The rows that wait and the frames that a sync covered, as the intake and the writer
    /// published them last.
    #[cfg(all(test, not(feature = "bench-internals")))]
    #[must_use]
    pub(crate) fn snapshot(&self) -> Arc<Snapshot> {
        self.snapshot_now()
    }

    #[cfg(any(
        test,
        feature = "bench-internals",
        all(debug_assertions, feature = "test-support")
    ))]
    fn snapshot_now(&self) -> Arc<Snapshot> {
        self.shared.snapshot()
    }

    /// The snapshot that the intake and the writer published last, for the helpers of the tests
    /// of other crates, which count the rows that a read can see.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(crate) fn published_snapshot(&self) -> Arc<Snapshot> {
        self.snapshot_now()
    }

    /// One page of the rows that `ask` names, as the body of the JSON of `GET /api/queries`. The
    /// read runs on a thread of the reads, behind the barrier of the flow. Its body holds a share
    /// of the lease of the read until the body and each of its chunks dropped, so a job of a
    /// redaction waits for them. The rows hold what the privacy of the flow lets a row hold at
    /// the read.
    ///
    /// # Errors
    ///
    /// [`ReadError::Clearing`] while a job of a redaction runs, and from the start of the run
    /// until the writer looked for a job. [`ReadError::Busy`] where no thread of the reads is
    /// free, where the cache of the index has no room, where the page made no progress, while the
    /// run has no ids yet, and where the read gave no answer within twice [`READ_TIME`].
    /// [`ReadError::Refused`] for a cursor of another order. [`ReadError::Fault`] where a file
    /// did not read, where the read ended with no answer, and where the writes of the run stopped,
    /// or its writer ended, while the bit was set or before the run had its ids.
    pub fn page(&self, ask: &Ask<'_>) -> Result<PageBody, ReadError> {
        self.page_holding(ask, ())
    }

    /// [`Self::page`], where the job of the read owns `permit` and drops it as it ends, also
    /// past the wait of the caller: the caller's place among the reads that scan the log.
    ///
    /// # Errors
    ///
    /// As [`Self::page`].
    pub fn page_holding(
        &self,
        ask: &Ask<'_>,
        permit: impl Send + 'static,
    ) -> Result<PageBody, ReadError> {
        let order = ask.order;
        let (page, lease) = self.page_leased(ask, permit, 2 * READ_TIME)?;
        Ok(PageBody::new(page, order, lease))
    }

    /// The page of [`Self::page_holding`], typed, with the share of the lease of its read. The
    /// caller waits up to `wait` for the answer of the read.
    fn page_leased(
        &self,
        ask: &Ask<'_>,
        permit: impl Send + 'static,
        wait: Duration,
    ) -> Result<(crate::Page, Lease), ReadError> {
        let reads = Arc::clone(&self.reads);
        let shared = Arc::clone(&self.shared);
        let filter = ask.filter.clone();
        let (from, to, order, cursor, limit) = (ask.from, ask.to, ask.order, ask.cursor, ask.limit);
        let answer = self
            .reads
            .run(move |slot| {
                let _permit = permit;
                // A run whose writes stopped, or whose writer ended, neither ends a job nor gives
                // ids any more: its page ends, so no caller asks again forever.
                let ended = || {
                    shared.stopped.get().is_some() || shared.writer_ended.load(Ordering::Acquire)
                };
                // While the bit is set, as from the start of a run with a job file, the page
                // refuses as the job does, whether the run has its ids or not.
                if slot.lease().is_none() {
                    return Err(match ended() {
                        true => ReadError::Fault(Fault::ended()),
                        false => ReadError::Clearing,
                    });
                }
                // Until the run has its ids, no `issued` holds the ids of the runs before, and a
                // cursor of one would read as of another log. So the page refuses as busy, and
                // the caller asks again.
                if shared.lock().ids.is_none() {
                    return Err(match ended() {
                        true => ReadError::Fault(Fault::ended()),
                        false => ReadError::Busy(Busy::NoProgress),
                    });
                }
                // A page that shows the client of a row in memory stands only where no off of
                // `store_clients` came since its read of the switches, and a page that shows a
                // name of one only where no off of `store_names` came since, by a read ordered
                // with each set, as a frame of rows is accepted. Else it is walked again, its
                // filters of the client and of the name too. Each walk reads the switches after it
                // takes its snapshot, so no row of the snapshot holds a count of the offs past
                // that read, and a row made after an on keeps its values. The view also runs for
                // the bounds of the chunks, so a page of the disk alone can pay that one ordered
                // read.
                let reading = std::cell::Cell::new(shared.switches.read());
                let clients = std::cell::Cell::new(false);
                let names = std::cell::Cell::new(false);
                let take = || {
                    let snapshot = page_snapshot(&shared);
                    reading.set(shared.switches.read());
                    snapshot
                };
                let view: &View<'_, Arc<Chunk>> = &|chunk: &Arc<Chunk>| {
                    let rows: Vec<_> = chunk
                        .rows()
                        .iter()
                        .map(|held| held.view_at(reading.get()))
                        .collect();
                    if rows.iter().any(crate::frame::Row::holds_client) {
                        clients.set(true);
                    }
                    if rows.iter().any(crate::frame::Row::holds_name) {
                        names.set(true);
                    }
                    rows
                };
                let stands = || {
                    #[cfg(test)]
                    shared.in_page.run();
                    let (shown_clients, shown_names) = (clients.take(), names.take());
                    if !shown_clients && !shown_names {
                        return true;
                    }
                    let (now, then) = (shared.switches.read_in_order(), reading.get());
                    (!shown_clients || now.offs == then.offs)
                        && (!shown_names || now.names_offs == then.names_offs)
                };
                let ask = Ask {
                    from,
                    to,
                    order,
                    cursor,
                    limit,
                    filter: &filter,
                };
                let page = reads.page_standing(slot, &take, view, &ask, &stands)?;
                // The lease of the slot is out until the job returns, so its share is too.
                let lease = slot.lease().ok_or(ReadError::Clearing)?.share();
                Ok((page, lease))
            })
            .map_err(ReadError::Busy)?;
        match answer.recv_timeout(wait) {
            Ok(answer) => answer,
            Err(RecvTimeoutError::Timeout) => Err(ReadError::Busy(Busy::NoProgress)),
            Err(RecvTimeoutError::Disconnected) => Err(ReadError::Fault(Fault::ended())),
        }
    }

    /// [`Self::page`] as the typed page, with no body and no lease past the call, for the fixtures
    /// of the tests (`testing::rows`), which read every field of each row. The read is the read of
    /// [`Self::page`]: on a thread of the reads, behind the barrier, with the rows of the published
    /// snapshot and of the synced frames, each row as the privacy of the read lets it hold.
    ///
    /// # Errors
    ///
    /// As [`Self::page`], and [`ReadError::Busy`] where the read gives no answer within `within`,
    /// or twice [`READ_TIME`] where that is less: the budget that is left to the caller.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn page_of_tests(
        &self,
        ask: &Ask<'_>,
        within: Duration,
    ) -> Result<crate::Page, ReadError> {
        self.page_leased(ask, (), within.min(2 * READ_TIME))
            .map(|(page, _lease)| page)
    }

    /// The hours from `from` to `to` that hold questions, oldest first, as the body of the JSON of
    /// `GET /api/stats/hourly`. The read runs on the thread of the caller, behind the barrier of
    /// the flow, from the month files and the view of the open hour that the writer published
    /// last. Its body holds a share of the lease of the read until the body and each of its chunks
    /// dropped, so a job of a redaction waits for them, and it holds no place of the reads.
    ///
    /// # Errors
    ///
    /// As [`Self::page`]: [`StatsError::Clearing`] while a job of a redaction runs, and
    /// [`StatsError::Busy`] while the run has no ids yet. A [`StatsError::Fault`] of the kind
    /// `Ended` where the writes of the run stopped, or its writer ended, while the bit was set or
    /// before the run had its ids. And as a read of the hours of the stats: a range of too many
    /// hours, no place within the wait, a catalog with no room, or a month file that did not read.
    pub fn hourly(&self, from: i64, to: i64) -> Result<HourlyBody, StatsError> {
        look(&self.shared, self.stats.lease().as_ref())?;
        let now = self.shared.clock.wall_ms();
        let (hours, lease) = self
            .stats
            .hourly_leased(from, to, now)
            .map_err(|error| cleared(&self.shared, error))?;
        Ok(HourlyBody::new(hours, lease))
    }

    /// [`Self::hourly`] as the typed hours, with no body and no lease past the call, for the
    /// fixtures of the tests (`testing::questions`).
    ///
    /// # Errors
    ///
    /// As [`Self::hourly`].
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn hourly_of_tests(
        &self,
        from: i64,
        to: i64,
    ) -> Result<Vec<crate::HourStats>, StatsError> {
        look(&self.shared, self.stats.lease().as_ref())?;
        let now = self.shared.clock.wall_ms();
        let (hours, _lease) = self
            .stats
            .hourly_leased(from, to, now)
            .map_err(|error| cleared(&self.shared, error))?;
        Ok(hours)
    }

    /// The response time of the hours from `from` to `to`, as the body of the JSON of `GET
    /// /api/stats/latency`, read as [`Self::hourly`] reads.
    ///
    /// # Errors
    ///
    /// As [`Self::hourly`], but for the range: a range of any length reads.
    pub fn latency(&self, from: i64, to: i64) -> Result<LatencyBody, StatsError> {
        look(&self.shared, self.stats.lease().as_ref())?;
        let now = self.shared.clock.wall_ms();
        let (latency, lease) = self
            .stats
            .latency_leased(from, to, now)
            .map_err(|error| cleared(&self.shared, error))?;
        Ok(LatencyBody::new(latency, lease))
    }

    /// The busiest names or clients of the range from `from` to `to`, at most `limit`, as the body
    /// of the JSON of `GET /api/stats/top`. The read runs on a thread of the reads, behind the
    /// barrier of the flow, as [`Self::page`] does, and its body holds a share of the lease of the
    /// read, as the body of a page does.
    ///
    /// # Errors
    ///
    /// As [`Self::hourly`]. [`StatsError::Busy`] also where no thread of the reads is free, and
    /// where the read gave no answer within twice [`READ_TIME`]. A [`StatsError::Fault`] where the
    /// read ended with no answer. And as a top read of the stats: a cache or a catalog with no
    /// room, a walk of an index past its time, a file that changed, or a file that did not read.
    pub fn top(&self, which: Top, from: i64, to: i64, limit: usize) -> Result<TopBody, StatsError> {
        self.top_holding(which, (from, to), limit, ())
    }

    /// [`Self::top`] of the range `(from, to)`, where the job of the read owns `permit` and drops
    /// it as it ends, also past the wait of the caller.
    ///
    /// # Errors
    ///
    /// As [`Self::top`].
    pub fn top_holding(
        &self,
        which: Top,
        (from, to): (i64, i64),
        limit: usize,
        permit: impl Send + 'static,
    ) -> Result<TopBody, StatsError> {
        let (found, lease) = self.top_job(permit, move |stats, slot, reads, take, now| {
            stats.top(slot, reads, take, which, (from, to), limit, now)
        })?;
        Ok(TopBody::new(found, lease))
    }

    /// The most blocked names of the range from `from` to `to`, at most `limit`, as the body of
    /// the JSON of `GET /api/stats/top-blocked`, read as [`Self::top`] reads.
    ///
    /// # Errors
    ///
    /// As [`Self::top`].
    pub fn top_blocked(&self, from: i64, to: i64, limit: usize) -> Result<BlockedBody, StatsError> {
        self.top_blocked_holding((from, to), limit, ())
    }

    /// [`Self::top_blocked`] of the range `(from, to)`, where the job of the read owns `permit`
    /// and drops it as it ends, also past the wait of the caller.
    ///
    /// # Errors
    ///
    /// As [`Self::top`].
    pub fn top_blocked_holding(
        &self,
        (from, to): (i64, i64),
        limit: usize,
        permit: impl Send + 'static,
    ) -> Result<BlockedBody, StatsError> {
        let (found, lease) = self.top_job(permit, move |stats, slot, reads, take, now| {
            stats.top_blocked(slot, reads, take, (from, to), limit, now)
        })?;
        Ok(BlockedBody::new(found, lease))
    }

    /// Run `read` on a thread of the reads, after the looks of [`look`], with the snapshot of the
    /// flow, and give its answer with a share of the lease of the job.
    fn top_job<T: Send + 'static>(
        &self,
        permit: impl Send + 'static,
        read: impl FnOnce(
            &Stats,
            &Slot,
            &Reads,
            &dyn Fn() -> Arc<Published<Arc<Chunk>>>,
            i64,
        ) -> Result<T, StatsError>
        + Send
        + 'static,
    ) -> Result<(T, Lease), StatsError> {
        let (reads, shared, stats) = (
            Arc::clone(&self.reads),
            Arc::clone(&self.shared),
            Arc::clone(&self.stats),
        );
        let now = self.shared.clock.wall_ms();
        let answer = self.reads.run(move |slot| {
            let _permit = permit;
            look(&shared, slot.lease())?;
            let take = || published(&shared);
            let found = read(&stats, slot, &reads, &take, now)?;
            // The lease of the slot is out until the job returns, so its share is too.
            let lease = slot.lease().ok_or(StatsError::Clearing)?.share();
            Ok((found, lease))
        })?;
        match answer.recv_timeout(2 * READ_TIME) {
            Ok(answer) => answer,
            Err(RecvTimeoutError::Timeout) => Err(StatsError::Busy),
            Err(RecvTimeoutError::Disconnected) => Err(StatsError::Fault(Fault::ended())),
        }
    }

    /// The reads of the stats of the flow, with the slot of the view that its writer publishes.
    #[cfg(test)]
    pub(crate) fn flow_stats(&self) -> &Stats {
        &self.stats
    }

    /// The shared state of the flow, for the helpers of the tests of other crates.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(crate) const fn shared_of_tests(&self) -> &Arc<Shared> {
        &self.shared
    }

    /// The reads of the pages of the flow, with the catalog that its writer feeds.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(crate) const fn flow_reads(&self) -> &Arc<Reads> {
        &self.reads
    }

    /// How many rows of the log still carry a value of `column`: the rows of the sealed segments,
    /// by their trailers, and the rows of the synced frames of the open segment. The rows that
    /// wait for their frame are not in it: they reach the disk within a flush. It is
    /// [`Carried::AtLeast`] while a file of the log is not counted in full: a file of
    /// `set-aside/`, a segment whose head or frames do not read in full, or one with damaged bytes.
    /// The count takes no lease of the reads, as it gives no value: while a job of a redaction
    /// runs, it can stand between the counts before and after the job.
    ///
    /// # Errors
    ///
    /// As [`Self::page`] before the run has its ids: [`ReadError::Busy`] while the start runs,
    /// and a [`ReadError::Fault`] of the kind `Ended` where the writes of the run stopped, or its
    /// writer ended, before it had them.
    pub fn carrying(&self, column: Column) -> Result<Carried, ReadError> {
        if self.shared.lock().ids.is_none() {
            return Err(match ended(&self.shared) {
                true => ReadError::Fault(Fault::ended()),
                false => ReadError::Busy(Busy::NoProgress),
            });
        }
        // The snapshot first: where a roll comes between the two, the catalog holds the segment
        // that the snapshot names as open, and the count takes it from the snapshot alone.
        let snapshot = self.shared.snapshot();
        #[cfg(test)]
        self.shared.in_carrying.run();
        let (sealed, uncounted) = self.reads.catalog().carrying(column, snapshot.segment());
        let open: u64 = snapshot
            .frames()
            .filter(|entry| entry.kind == Kind::Rows)
            .map(|entry| match column {
                Column::Name => u64::from(entry.with_name),
                Column::Client => u64::from(entry.with_client),
            })
            .sum();
        let rows = sealed.saturating_add(open);
        Ok(match uncounted {
            Uncounted {
                files: 0,
                unlisted: false,
            } => Carried::Exact(rows),
            Uncounted { files, unlisted } => Carried::AtLeast {
                rows,
                files: (!unlisted).then_some(files),
            },
        })
    }

    /// The reads of the log of `tree`, the tree of the store of the flow, whose first level is
    /// `catalog`, behind the barrier of the flow: while the job file of a redaction exists, from
    /// the start of the run, each read refuses with [`crate::reads::ReadError::Clearing`].
    #[cfg(test)]
    pub(crate) fn reads(&self, tree: Arc<Tree>, catalog: Catalog) -> Reads {
        Reads::with_barrier(
            tree,
            catalog,
            Arc::clone(self.shared.barrier()),
            Arc::clone(&self.shared.damaged),
        )
    }

    /// The reads of the stats of `tree`, the tree of the store of the flow, which keeps
    /// `stats_days` days of stats, behind the barrier of the flow, as [`Self::reads`].
    #[cfg(test)]
    pub(crate) fn stats(&self, tree: Tree, stats_days: u32) -> crate::stats::Stats {
        crate::stats::Stats::with_barrier(
            tree,
            stats_days,
            Arc::clone(self.shared.barrier()),
            Arc::clone(&self.shared.damaged),
        )
    }

    /// Write what `privacy` lets a row hold, from the next row on.
    pub fn set_privacy(&self, privacy: Privacy) {
        self.shared.switches.set(privacy);
    }

    /// The health of the flow, from its atomics. It never waits for the writer.
    #[must_use]
    pub fn health(&self) -> Health {
        health_of(&self.shared)
    }

    /// Stop at SIGTERM: the intake drains the queue, and the writer appends and syncs what waits,
    /// with no seal. A start that waits for a backup goes on waiting until `limit` ends, and then
    /// writes what waits. What nothing can write is counted as dropped. Past `limit`, the stop waits
    /// on only for that count, while no step on the disk runs, and for one second at most. Whether
    /// both threads ended: within `limit`, or past it with no step on the disk.
    ///
    /// The reads and the stats of the flow refuse from the start of the stop. Once the threads
    /// ended, or the wait for them did, the stop waits until no read of the flow holds a lease, for
    /// [`crate::reads::READ_TIME`] at most. A read that holds its lease longer is not waited for:
    /// the stop logs a warning and returns, and a job of a later flow on the tree waits for it. A
    /// stop whose threads ended lets a later flow start on the tree.
    pub fn stop(self, limit: Duration) -> bool {
        self.stop_once(limit, crate::reads::READ_TIME, None)
    }

    /// [`Self::stop`] through a shared handle, with all its waits within `deadline`: the wait
    /// for the threads, the count past it, and the drain of the leases. The flow stops once: a
    /// second caller waits for the answer of the first, to `deadline`, and gets `false` where
    /// the deadline comes first. A caller after the end gets the answer at once.
    pub(crate) fn stop_by(&self, deadline: Instant) -> bool {
        let left = deadline.saturating_duration_since(Instant::now());
        self.stop_once(left, crate::reads::READ_TIME, Some(deadline))
    }

    fn stop_once(&self, limit: Duration, drain: Duration, deadline: Option<Instant>) -> bool {
        {
            let mut stop = self.stop.lock().unwrap_or_else(PoisonError::into_inner);
            loop {
                match *stop {
                    Stopping::Ended(ended) => return ended,
                    Stopping::Not => {
                        *stop = Stopping::Running;
                        break;
                    }
                    Stopping::Running => {
                        let Some(deadline) = deadline else {
                            stop = self
                                .stopped
                                .wait(stop)
                                .unwrap_or_else(PoisonError::into_inner);
                            continue;
                        };
                        let left = deadline.saturating_duration_since(Instant::now());
                        if left.is_zero() {
                            return false;
                        }
                        stop = self
                            .stopped
                            .wait_timeout(stop, left)
                            .unwrap_or_else(PoisonError::into_inner)
                            .0;
                    }
                }
            }
        }
        let ended = self.stop_threads(limit, drain, deadline);
        *self.stop.lock().unwrap_or_else(PoisonError::into_inner) = Stopping::Ended(ended);
        self.stopped.notify_all();
        ended
    }

    /// The stop itself. With `hard`, no wait passes it: the count past `limit` and the drain of
    /// the leases each take what is left of it.
    fn stop_threads(&self, limit: Duration, drain: Duration, hard: Option<Instant>) -> bool {
        let shared = &self.shared;
        let by = micros(shared.clock.mono().saturating_add(limit));
        shared.stop_by.store(by, Ordering::Release);
        shared.stopping.store(true, Ordering::Release);
        // The reads of a flow that stops refuse, also where its writer ended before: a later flow
        // on the tree can run a job. A writer that still runs shuts the bit again as it ends.
        shared.barrier().stop_reads();
        // The wake goes under the lock of the state, so no thread misses it, but the stop never
        // waits for that lock past its deadline: a writer that holds it past it gets the wakes
        // with no lock, and looks at the stop at its next turn.
        let woken_by = hard.unwrap_or_else(|| Instant::now() + limit);
        loop {
            if let Some(_state) = shared.try_lock() {
                shared.turned.notify_all();
                break;
            }
            shared.turned.notify_all();
            if Instant::now() >= woken_by {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        self.feed.wake();
        let ended = self.ends(limit, hard);
        if ended {
            shared.barrier().release();
        }
        let drain = match hard {
            Some(hard) => drain.min(hard.saturating_duration_since(Instant::now())),
            None => drain,
        };
        self.drain(drain);
        ended
    }

    /// Wait for the end of the two threads, as [`Self::stop`] says, and never past `hard`.
    fn ends(&self, limit: Duration, hard: Option<Instant>) -> bool {
        let shared = &self.shared;
        let deadline = hard.unwrap_or_else(|| Instant::now() + limit);
        let counted_by = hard.unwrap_or(deadline + COUNT_WAIT);
        let mut running = 2;
        let mut past = false;
        while running > 0 {
            let now = Instant::now();
            let wait = match deadline.checked_duration_since(now) {
                Some(left) if !left.is_zero() => {
                    #[cfg(test)]
                    shared.within_wait.run();
                    left
                }
                // Past the limit, a step on the disk that runs, or that ran past the limit, ends
                // the wait. A thread that only counts what is left gets its moment.
                _ => {
                    past = true;
                    let late = shared.late();
                    #[cfg(test)]
                    shared.past_looks.fetch_add(1, Ordering::AcqRel);
                    #[cfg(test)]
                    shared.past_look.run();
                    if late || now >= counted_by {
                        return false;
                    }
                    COUNT_TICK.min(counted_by.saturating_duration_since(now))
                }
            };
            let ends = self.ended.lock().unwrap_or_else(PoisonError::into_inner);
            match ends.recv_timeout(wait) {
                Ok(()) => running -= 1,
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
        // A step that began and ended within the last wait past the limit makes the stop late too,
        // also where that wait began before the limit.
        let past = past || Instant::now() >= deadline;
        !(past && shared.late())
    }

    /// Wait until no read of the flow holds a lease, for [`crate::reads::READ_TIME`] at most.
    fn drain(&self, limit: Duration) {
        #[cfg(test)]
        let limit = limit.min(
            *self
                .shared
                .drain_limit
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        if !self.shared.barrier().drain(limit) {
            tracing::warn!(
                target: TARGET,
                waited_ms = limit.as_millis(),
                "a read of the log still holds its lease after the stop waited: a later job on the tree waits for it"
            );
        }
    }

    /// Ask the writer to clear `column` from every row sent before this call, and with `purge`
    /// from the rollups too, for `who` at `at`. The request waits for its turn of the writer up to
    /// `limit`, and is written into the job file before its ticket comes back. A request of the
    /// same asker and column that is pending gives its ticket back.
    ///
    /// # Errors
    ///
    /// [`RedactError`]: nothing was written for the request, except for
    /// [`RedactError::Unsettled`], whose outcome is not known.
    pub fn redact(
        &self,
        column: Column,
        purge: bool,
        who: &str,
        at: i64,
        limit: Duration,
    ) -> Result<Ticket, RedactError> {
        super::redact::ask(&self.shared, (column, purge), (who, at), limit)
    }

    /// The rows that the job of `ticket` cleared in the column of its request, as its record holds
    /// them. None where the job did not end, or where the flow no longer keeps its result and no
    /// record of it reads.
    #[must_use]
    pub fn cleared_rows(&self, ticket: Ticket) -> Option<u64> {
        super::redact::cleared_rows(&self.shared, ticket)
    }

    /// Wait up to `limit` for the job of `ticket` to end.
    #[must_use]
    pub fn wait_redaction(&self, ticket: Ticket, limit: Duration) -> Outcome {
        super::redact::wait(&self.shared, ticket, limit)
    }

    /// Wait up to `limit` for the job of `ticket` to end, and give its result with the rows that
    /// it cleared in the column of its request, read with that end: from the result that the flow
    /// keeps, or the record that says that the job ended.
    ///
    /// # Errors
    ///
    /// The outcome where the job did not end: pending past `limit`, or not known.
    pub fn wait_redaction_done(
        &self,
        ticket: Ticket,
        limit: Duration,
    ) -> Result<(Cleared, u64), Outcome> {
        super::redact::wait_done(&self.shared, ticket, limit)
    }

    /// The state that the threads share, for the tests.
    #[cfg(test)]
    pub(crate) fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }
}

/// Whether the writes of the run of `shared` stopped, or its writer ended: such a run neither
/// ends a job nor gives ids any more.
fn ended(shared: &Shared) -> bool {
    shared.stopped.get().is_some() || shared.writer_ended.load(Ordering::Acquire)
}

/// The looks of a read of the stats before it reads, in the order of a page: the bit, then the
/// ids. `lease` is a lease of the barrier of the read, none where the bit is set. A run that
/// ended gives a fault of the kind `Ended` for either, so no caller asks again forever.
fn look(shared: &Shared, lease: Option<&Lease>) -> Result<(), StatsError> {
    if lease.is_none() {
        return Err(cleared(shared, StatsError::Clearing));
    }
    if shared.lock().ids.is_none() {
        return Err(match ended(shared) {
            true => StatsError::Fault(Fault::ended()),
            false => StatsError::Busy,
        });
    }
    Ok(())
}

/// `error`, or a fault of the kind `Ended` in place of a [`StatsError::Clearing`] of a run that
/// ended, as where the bit was set while the read waited for its place.
fn cleared(shared: &Shared, error: StatsError) -> StatsError {
    match error {
        StatsError::Clearing if ended(shared) => StatsError::Fault(Fault::ended()),
        error => error,
    }
}

/// The health of the flow of `shared`, from its atomics and the reason of a wait.
pub(crate) fn health_of(shared: &Shared) -> Health {
    let behind = shared.behind.load(Ordering::Acquire);
    let lag = match shared.queued.load(Ordering::Acquire) {
        0 => None,
        _ => {
            let head = shared.head.load(Ordering::Acquire);
            let age = micros(shared.clock.mono()).saturating_sub(head);
            Some(Duration::from_micros(age)).filter(|age| *age >= LAG_FROM)
        }
    };
    Health {
        starting: shared.starting.load(Ordering::Acquire),
        writes_behind: (behind > 0).then(|| Duration::from_micros(behind)),
        writes_stopped: shared.stopped.get().cloned(),
        lag,
        full: shared.no_room.load(Ordering::Acquire)
            || shared.appends_short.load(Ordering::Acquire),
        retention: *shared
            .retained
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        rollups_waits: shared.rollups_waits(),
        late_dropped: shared.late_dropped.load(Ordering::Acquire),
        lists_dropped: shared.lists_dropped.load(Ordering::Acquire),
        rollups_stopped: shared.rollups_stopped(),
        redaction_restarts: Some(shared.redaction_starts.load(Ordering::Acquire))
            .filter(|starts| *starts > RESTARTS_IN_A_LOOP),
        redaction_stopped: shared.redaction_stopped(),
        redaction_waits: shared.redaction_waits(),
        rollups_from: shared.rollups_from(),
        lists_owed: shared.lists_owed(),
        damaged: shared.damaged.listed(),
        damaged_more: shared.damaged.more(),
        set_aside: shared.damaged.asides(),
        set_aside_room: shared.damaged.room(),
        uncounted: shared.damaged.uncounted(),
    }
}

/// A build without debug assertions holds no start on a manual clock. A twin of its name makes such
/// a build fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
impl Flow {
    #[allow(dead_code)]
    fn start_manual_for_tests() {}
}

/// [`published`] for a walk of a page, which reads the switches after it. A test build runs the
/// hook `before_snapshot` first, so a read of the switches above the snapshot comes before it.
fn page_snapshot(shared: &Shared) -> Arc<Published<Arc<Chunk>>> {
    #[cfg(test)]
    shared.before_snapshot.run();
    published(shared)
}

/// What the reads of a page see of the flow: the snapshot, with `issued`, the last id of the ids
/// that the run reserved. `issued` never falls, in the run or across a start, and each id that the
/// log gave is at or below it, so each cursor that a page gave before is too. A cursor past it
/// starts its read again, so a lower value gives rows twice. A row that the intake numbers between
/// the two loads can be past `issued`, but the walk raises `issued` to the ceiling of the
/// snapshot, so no cursor that a page gives is past the `issued` of a later page, in either order
/// of the loads. The synced id is the last that a sync covered in the run, or the last of the
/// frames that the run took up again with its open segment.
fn published(shared: &Shared) -> Arc<Published<Arc<Chunk>>> {
    let snapshot = shared.snapshot();
    let issued = shared
        .lock()
        .ids
        .as_ref()
        .map_or(0, |ids| ids.end().saturating_sub(1));
    let framed = snapshot
        .frames()
        .filter(|entry| entry.kind == Kind::Rows)
        .map(|entry| entry.last_id)
        .max();
    Arc::new(Published {
        open: snapshot.segment(),
        frames: snapshot.frames.clone(),
        names: snapshot.names.clone(),
        synced: snapshot.synced().max(framed),
        chunks: snapshot.chunks.clone(),
        issued,
    })
}
