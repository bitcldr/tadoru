//! The writer of the query log: the handle that the query path holds, and the turns of the writer
//! thread, which write the rows, run the folds and the prune, and do the work that the handle sends.

use std::path::Path;
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dns_proto::RecordType;
use rusqlite::{Connection, params};
use tadoru_core::{ClientName, GroupName, Transport, UnixMillis, Validation};

use crate::admit::Full;
use crate::checks::Checks;
use crate::counted::QueryCount;
use crate::error::StoreError;
use crate::fold::{FoldRoom, Folded, aggregate_within};
use crate::keep_out::KeepBackupsOut;
use crate::live::Live;
use crate::mount::{Asked, Off};
use crate::row::{NameFacts, QueryRow};
use crate::writer::redaction::{Column, redact_column};
use crate::{
    BATCH, BATCH_MOST, BATCH_WAIT, BlockOrigin, FILE, Gone, HOUR_MS, Lifecycle, Limits,
    OPENING_STOP_WAIT, QUEUE_DEPTH, Stage, Switches, address, admit, checkpoint_without_waiting,
    codes_text, counted, folding, gate, guard, keep_out, live_bytes, mount, prune, room, row, runs,
    scrub, telemetry, upkeep,
};

#[cfg(doc)]
use crate::TelemetryStore;
#[cfg(test)]
use crate::{folding_tests, row_tests};

pub(super) mod opening;
pub(super) mod redaction;

/// The target of the events here: the target of `lib.rs`, which these events had before they moved
/// out of it, so that the lines keep the target that `manual/server/observability.md` names.
const TARGET: &str = "state::telemetry";

/// The bounded handle the query path holds.
///
/// `record` takes `&self` and never waits, so it can be called from the answer
/// path without changing how that path is written.
#[derive(Debug, Clone)]
pub struct QueryLog {
    pub(crate) rows: std::sync::mpsc::SyncSender<Work>,
    pub(crate) dropped: Arc<Dropped>,
    pub(crate) stage: Arc<Stage>,
    /// The live state of the store, whose count a redaction voids.
    pub(crate) live: Arc<Live>,
    /// The questions that [`QueryLog::keeps`] was asked about, shared by every clone.
    pub(crate) seen: Arc<AtomicU64>,
    /// The feed of the log of segments, where the store that runs is that log: each row and each
    /// count goes there, and nothing goes to the queue of the database.
    pub(crate) feed: Option<crate::flow::Feed>,
}

/// One piece of work for the writer thread.
///
/// A redaction goes through the same queue as a row, because the writer thread is
/// the only thing that writes this database. A second
/// connection writing rows would be a second writer, whatever SQLite allows.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "a row is nearly every message, so a box would add an allocation per query and save nothing"
)]
pub(crate) enum Work {
    Row(QueryRow),
    /// A question that the log keeps no row of.
    Count(QueryCount),
    /// Fold the rows into buckets, and say what the pass did.
    Fold {
        done: std::sync::mpsc::Sender<Result<Folded, StoreError>>,
    },
    /// Clear a column in every row that has it, and say how many changed.
    Redact {
        column: Column,
        /// Also drop the aggregates built from that column. Clearing the rows and
        /// leaving the top list would leave the value readable in the list, which
        /// is not what somebody asking for it to go means.
        purge: bool,
        who: String,
        at: i64,
        /// The live state of the store, whose count the redaction voids before it answers.
        live: Arc<Live>,
        /// Where the answer goes. The caller waits on this, on a blocking thread.
        done: std::sync::mpsc::Sender<Result<usize, StoreError>>,
    },
}

impl QueryLog {
    /// The handle of the query path of the log of segments, whose items go to `feed`. The ways of
    /// the database answer that the log is off: no fold and no redaction runs through it.
    pub(crate) fn of_feed(feed: crate::flow::Feed) -> Self {
        let (rows, _) = std::sync::mpsc::sync_channel(0);
        let stage = Arc::new(Stage::new(crate::Lifecycle::Failed));
        Self {
            rows,
            dropped: Arc::default(),
            stage,
            live: Arc::default(),
            seen: Arc::default(),
            feed: Some(feed),
        }
    }
}

impl QueryLog {
    /// Record one answered query, or count it as dropped.
    ///
    /// Never waits. This is the most important sentence in this file: the log
    /// exists to explain the server, not to stop it.
    pub fn record(&self, row: QueryRow) {
        if let Some(feed) = &self.feed {
            return feed.record(row);
        }
        // The queue bounds rows, and the bounds of the texts that `QueryRow::new` cuts make it
        // bound memory as well.
        let at = row.at();
        self.send_or_lose(Work::Row(row), at);
    }

    /// How many rows have been dropped and not yet written down.
    pub fn dropped(&self) -> u64 {
        self.dropped.total()
    }

    /// Every row dropped since the start, written down or not.
    #[cfg(test)]
    pub(crate) fn dropped_ever(&self) -> u64 {
        self.dropped.ever()
    }

    /// Fold the rows into buckets, and say what the pass did.
    ///
    /// Through the writer's queue, so the writer thread stays the only writer. It
    /// waits, and it is called from a blocking thread.
    pub fn fold(&self) -> Result<Folded, StoreError> {
        // Nothing goes to the queue while the database opens, or after it did not: the pass
        // would wait behind a migration, or meet a writer that only counts.
        self.stage.usable()?;
        let (done, answer) = std::sync::mpsc::channel();
        self.rows
            .send(Work::Fold { done })
            .map_err(|_| StoreError::failed("asking for a folding pass", &Gone))?;
        answer
            .recv()
            .map_err(|_| StoreError::failed("waiting for a folding pass", &Gone))?
    }

    /// Clear a column in every row that carries it, and say how many changed.
    ///
    /// This **waits**, unlike `record`, and it is called from a blocking thread. It
    /// goes through the writer's own queue, so there is still one thing writing
    /// this database. Turning a privacy setting off stops new rows carrying a
    /// value; this is what an operator asks for when they want the old ones gone
    /// too.
    ///
    /// `who` goes into the record of the redaction, because clearing a column is a
    /// thing somebody did.
    ///
    /// A redaction of `client` before the first [`TelemetryStore::reload`] answers
    /// [`StoreError::PrivacyNotRead`], and clears and records nothing.
    ///
    /// `at` is the time of the redaction. A bare number is not one:
    ///
    /// ```compile_fail,E0308
    /// fn f(log: &query_log::QueryLog, column: query_log::Column) {
    ///     let _ = log.redact(column, false, "a", 1_i64);
    /// }
    /// ```
    ///
    /// The same call with `UnixMillis` builds:
    ///
    /// ```
    /// fn f(log: &query_log::QueryLog, column: query_log::Column) {
    ///     let _ = log.redact(column, false, "a", tadoru_core::UnixMillis::new(1));
    /// }
    /// ```
    pub fn redact(
        &self,
        column: Column,
        purge: bool,
        who: &str,
        at: UnixMillis,
    ) -> Result<usize, StoreError> {
        // The same check as `fold`, so a redaction never waits behind a migration and never
        // runs later behind the caller's back.
        self.stage.usable()?;
        let (done, answer) = std::sync::mpsc::channel();
        let sent = self.rows.send(Work::Redact {
            column,
            purge,
            who: who.to_string(),
            at: at.value(),
            live: Arc::clone(&self.live),
            done,
        });
        let answered = match sent {
            Ok(()) => answer
                .recv()
                .map_err(|_| StoreError::failed("waiting for a redaction", &Gone))
                .and_then(|answered| answered),
            Err(_) => Err(StoreError::failed("asking for a redaction", &Gone)),
        };
        // The writer voids the count before it answers. A writer that ended without an answer may
        // have committed first, so the count is voided here too, whatever the answer was.
        self.live.void();
        answered
    }
}

/// Why a row was lost, the label `reason` of [`telemetry::DROPPED`].
///
/// The cause decides what an operator does: a full queue is load, a failed write is the disk, and
/// a writer that has ended is a log that records nothing more.
///
/// The counter is looked up at each drop rather than held. The server installs its recorder at
/// the first commit, which can come before or after the query log opens, and a later revision can
/// install it then, so a handle taken at the open would count into nothing for the life of the
/// process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Loss {
    /// The queue was full.
    QueueFull,
    /// The query log is not running: its database did not open, or its writer has ended.
    LogOff,
    /// A batch did not commit.
    WriteFailed,
    /// A store in memory had no room for the batch.
    StoreFull,
    /// A store in memory could not measure its room.
    StoreUnmeasured,
}

impl Loss {
    const fn label(self) -> &'static str {
        match self {
            Self::QueueFull => telemetry::QUEUE_FULL,
            Self::LogOff => telemetry::LOG_OFF,
            Self::WriteFailed => telemetry::WRITE_FAILED,
            Self::StoreFull => telemetry::STORE_FULL,
            Self::StoreUnmeasured => telemetry::STORE_UNMEASURED,
        }
    }

    pub(crate) fn count(self, rows: u64) {
        metrics::counter!(telemetry::DROPPED, telemetry::REASON => self.label()).increment(rows);
    }
}

/// What the query path lost, and when.
///
/// The when matters as much as the how many: a gap has to be recorded against the
/// interval it fell in, or a range query over that interval says it is complete.
///
/// The count and the two ends of the interval are one fact, and three atomics alone let a take
/// read a count before its record set the times, so the gap says the wrong interval and the real
/// one is lost. So a record goes into one of two slots, the one that `live` names, with no lock:
/// this runs on the query path, when the queue is full, which is exactly when the server is under
/// the most pressure. A take turns `live` to the other slot, and waits for the records that are
/// still in the old one, each a few atomic steps, before it reads the old slot whole. Found by
/// review.
#[derive(Debug, Default)]
pub(crate) struct Dropped {
    slots: [Slot; 2],
    /// The slot that takes the records, 0 or 1.
    live: AtomicUsize,
    /// One take at a time.
    taking: Mutex<()>,
    /// Every row lost since the start, which only goes up, so a test sees a loss that the writer
    /// already wrote down.
    #[cfg(test)]
    pub(crate) ever: AtomicU64,
    /// What a record runs between its times and its count, and whether a take waited for a
    /// record, for the tests.
    #[cfg(test)]
    pub(crate) mid_record: Pause,
    #[cfg(test)]
    pub(crate) take_waited: AtomicBool,
    /// Every row that a full queue lost since the start, which only goes up: the line of a slow
    /// turn and of the open say how many rows waited past the queue. A batch that did not commit is
    /// not one of them.
    queue_full: AtomicU64,
}

/// The count of the lost rows of a slot, the smallest and the largest moment among them as
/// milliseconds, the records that stored their times, and the records that are writing to it now.
/// The times hold meaning only where a record stored them: every time, 0 and those before 1970
/// too, is a time of a drop, and none stands for no time.
#[derive(Debug)]
struct Slot {
    lost: AtomicU64,
    first_at: AtomicI64,
    last_at: AtomicI64,
    timed: AtomicU64,
    writers: AtomicUsize,
}

impl Default for Slot {
    fn default() -> Self {
        Self {
            lost: AtomicU64::new(0),
            first_at: AtomicI64::new(EMPTY.0),
            last_at: AtomicI64::new(EMPTY.1),
            timed: AtomicU64::new(0),
            writers: AtomicUsize::new(0),
        }
    }
}

/// The times of a slot that no record stored times in: the least and the largest of an empty
/// set, which give way to the first time of each end.
const EMPTY: (i64, i64) = (i64::MAX, i64::MIN);

/// A record inside a slot: it counts in the writers of the slot until it drops, also in a panic,
/// so a take never waits for a record that ended.
struct InSlot<'a>(&'a AtomicUsize);

impl<'a> InSlot<'a> {
    fn enter(slot: &'a Slot) -> Self {
        slot.writers.fetch_add(1, Ordering::SeqCst);
        Self(&slot.writers)
    }
}

impl Drop for InSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A step that a test runs in the middle of a record.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Pause(Mutex<Option<Box<dyn FnMut() + Send>>>, AtomicBool);

#[cfg(test)]
impl Pause {
    /// Run `step` in each record from now on.
    pub(crate) fn set(&self, step: impl FnMut() + Send + 'static) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(step));
        self.1.store(true, Ordering::Release);
    }

    fn run(&self) {
        if !self.1.load(Ordering::Acquire) {
            return;
        }
        let taken = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(mut step) = taken {
            step();
            let mut slot = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slot.get_or_insert(step);
        }
    }
}

#[cfg(test)]
impl std::fmt::Debug for Pause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pause")
    }
}

/// How many rows were lost, and the interval they were about.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Window {
    pub(crate) lost: u64,
    pub(crate) first_at: i64,
    pub(crate) last_at: i64,
}

impl Dropped {
    /// Count a lost row, without taking a lock.
    pub(crate) fn record(&self, at: i64) {
        #[cfg(test)]
        self.ever.fetch_add(1, Ordering::Relaxed);
        self.add(1, at, at);
    }

    /// Add `lost` rows over `first_at` to `last_at` to the live slot: the times first, and then
    /// the count. A take that turns the slot meanwhile sends the record to the other one.
    pub(crate) fn add(&self, lost: u64, first_at: i64, last_at: i64) {
        loop {
            let at = self.live.load(Ordering::SeqCst);
            let slot = &self.slots[at];
            let _in = InSlot::enter(slot);
            if self.live.load(Ordering::SeqCst) != at {
                continue;
            }
            slot.first_at.fetch_min(first_at, Ordering::SeqCst);
            slot.last_at.fetch_max(last_at, Ordering::SeqCst);
            slot.timed.fetch_add(1, Ordering::SeqCst);
            #[cfg(test)]
            self.mid_record.run();
            slot.lost.fetch_add(lost, Ordering::SeqCst);
            return;
        }
    }

    /// What has been lost since this was last asked, or `None` when nothing has. Each count comes
    /// with the times of its records.
    pub(crate) fn take(&self) -> Option<Window> {
        let _one = self
            .taking
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let old = self.live.load(Ordering::SeqCst);
        self.live.store(1 - old, Ordering::SeqCst);
        let slot = &self.slots[old];
        while slot.writers.load(Ordering::SeqCst) != 0 {
            #[cfg(test)]
            self.take_waited.store(true, Ordering::Release);
            std::thread::yield_now();
        }
        // No record is in the slot now, so each count in it came after the times of its record.
        let first_at = slot.first_at.swap(EMPTY.0, Ordering::SeqCst);
        let last_at = slot.last_at.swap(EMPTY.1, Ordering::SeqCst);
        slot.timed.store(0, Ordering::SeqCst);
        let lost = slot.lost.swap(0, Ordering::SeqCst);
        (lost > 0).then_some(Window {
            lost,
            first_at,
            last_at,
        })
    }

    /// Put back what could not be written down, so the next pass tries again.
    pub(crate) fn put_back(&self, unwritten: Window) {
        self.add(unwritten.lost, unwritten.first_at, unwritten.last_at);
    }

    /// The least and the largest time of the drops that the slots hold, read with no take, so
    /// the slots stay as they are. A slot where no record stored its times yet adds none, and a
    /// record that stored its times adds them before its count.
    pub(crate) fn span(&self) -> Option<(i64, i64)> {
        self.slots
            .iter()
            .filter(|slot| slot.timed.load(Ordering::SeqCst) > 0)
            .map(|slot| {
                (
                    slot.first_at.load(Ordering::SeqCst),
                    slot.last_at.load(Ordering::SeqCst),
                )
            })
            // A take that empties the slot between the reads leaves its ends crossed.
            .filter(|(first, last)| first <= last)
            .reduce(|(first, last), (one, two)| (first.min(one), last.max(two)))
    }

    pub(crate) fn total(&self) -> u64 {
        self.slots
            .iter()
            .map(|slot| slot.lost.load(Ordering::Relaxed))
            .sum()
    }

    /// Every row lost since the start.
    #[cfg(test)]
    pub(crate) fn ever(&self) -> u64 {
        self.ever.load(Ordering::Relaxed)
    }

    /// A row that a full queue lost, which [`Self::record`] counts too.
    pub(crate) fn queue_was_full(&self) {
        self.queue_full.fetch_add(1, Ordering::Relaxed);
    }

    /// Every row that a full queue lost since the start.
    pub(crate) fn lost_to_a_full_queue(&self) -> u64 {
        self.queue_full.load(Ordering::Relaxed)
    }
}

/// The writer thread's handle.
///
/// Dropping it closes the queue, which is what tells the thread to write what it
/// holds and stop.
#[derive(Debug)]
pub struct Writer {
    pub(crate) thread: Option<std::thread::JoinHandle<()>>,
    /// Set when this is dropped, so the thread stops even while somebody still
    /// holds a [`QueryLog`]. Waiting for the queue to close instead meant one
    /// surviving handle held the join for ever. Found by review.
    pub(crate) stopping: Arc<std::sync::atomic::AtomicBool>,
    pub(crate) stage: Arc<Stage>,
    /// Where the place of the store goes, once. Dropped at the stop, so a writer that waits for
    /// its place ends at once.
    pub(crate) places: Option<std::sync::mpsc::SyncSender<keep_out::Placing>>,
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.stop_within(OPENING_STOP_WAIT);
    }
}

impl Writer {
    /// Stop the writer once it has written what it holds.
    ///
    /// A database that still opens gets `limit`. Past it, the stop gives up and does not join: the
    /// step of the migration that runs then rolls back, or the give-back of free pages after it
    /// ends at its next chunk, the writer writes no row, and it counts what is on the queue as
    /// `log_off` and ends. A join would hold the stop for as long as the migration takes.
    pub(crate) fn stop_within(&mut self, limit: Duration) {
        self.stopping.store(true, Ordering::Relaxed);
        // First, so a writer that still waits for its place ends now, and not after `limit`.
        self.places = None;
        if let Some(thread) = self.thread.take() {
            if self.stage.give_up_after(limit) == Lifecycle::Opening {
                #[cfg(test)]
                gave_up::record();
                tracing::warn!(target: TARGET,
                    "the query log was still opening at the stop. A step of its upgrade that had \
                     not committed runs again at the next start, a give-back of free space that \
                     had not ended goes on at the next start, and the rows of this start are \
                     counted as lost"
                );
                return;
            }
            let _ = thread.join();
        }
    }
}

impl Writer {
    /// Settle the place of the store on the writer thread, and open it there: `asked` is read
    /// from the running revision. The start never waits for it, and a place that does not settle
    /// turns telemetry off with its reason, while DNS runs. Only the first call counts.
    pub fn place(&mut self, asked: Asked) {
        self.placing(asked, None);
    }

    /// [`Writer::place`], with the hold that keeps a backup out while a start moves a damaged file
    /// aside. The server gives it. A start with none leaves a damaged file where it is.
    pub fn place_keeping(&mut self, asked: Asked, keep_out: Arc<dyn KeepBackupsOut>) {
        self.placing(asked, Some(keep_out));
    }

    fn placing(&mut self, asked: Asked, keep_out: Option<Arc<dyn KeepBackupsOut>>) {
        if let Some(places) = self.places.take() {
            let _ = places.send(keep_out::Placing { asked, keep_out });
        }
    }
}

/// Whether a stop took the path that gives up on an open, for the tests of a stop.
#[cfg(test)]
pub(crate) mod gave_up {
    use std::cell::Cell;

    thread_local! {
        static GAVE_UP: Cell<bool> = const { Cell::new(false) };
    }

    pub(crate) fn record() {
        GAVE_UP.with(|gave_up| gave_up.set(true));
    }

    /// Whether a stop on this thread gave up since the last call.
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "its test runs on Linux")
    )]
    pub(crate) fn take() -> bool {
        GAVE_UP.with(|gave_up| gave_up.replace(false))
    }
}

/// What a pass of the writer keeps from one pass to the next, for [`close_pass`].
pub(crate) struct PassState<'a> {
    pub(crate) pruning: &'a mut prune::Pruning,
    pub(crate) folding: &'a mut folding::Folding,
    pub(crate) scrub: &'a mut scrub::Scrub,
    pub(crate) slow: &'a mut upkeep::SlowTurns,
}

/// Whether the end of a pass turns the fold. The test helper `Turns` of `admit_tests.rs` leaves it
/// out: the pass of the fold on a snapshot is out of scope there.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FoldTurnIn {
    Runs,
    #[cfg(test)]
    LeftOut,
}

/// How the end of a pass left the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub(crate) enum Pass {
    /// The writer goes on.
    On,
    /// The counts of a store in memory do not fit its room any more: the store turned off, and
    /// the pass did nothing after the read of its bounds.
    Off,
}

/// The end of a pass of the writer, after its batch is written: the record of drops, the read of
/// its bounds, the bound of the fold, the prune where it is due, the turn of the fold, the scrub, the
/// checkpoint of a stall, the look at an old copy and the line of a slow turn. `write_rows` and the
/// test helper `Turns` of `admit_tests.rs` both call it, so that helper cannot drift from the order
/// of the writer. `wrote` is the rows of the batch, for a test that asks for a prune.
///
/// The bounds are read once, after the record of drops, and the prune of the pass takes the same
/// read. Where the counts of a store in memory no longer fit its room, the store
/// turns off there, and nothing else of the pass runs: a reload after the read
/// does not undo it, and one before the read is judged.
pub(crate) fn close_pass(
    sink: &Sink<'_>,
    retention: &Arc<Limits>,
    path: &Path,
    state: &mut PassState<'_>,
    timing: &mut upkeep::Timing,
    #[cfg(test)] wrote: usize,
    fold_turn: FoldTurnIn,
) -> Pass {
    let PassState {
        pruning,
        folding,
        scrub,
        slow,
    } = state;
    let connection = &*sink.connection;
    let dropped = sink.dropped;
    // Whatever the query path dropped since the last pass, written down once
    // rather than per row: the row that was dropped is gone, and what a reader
    // needs is that this interval has a hole in it and how big. In memory it waits while the
    // store has no room for a write that grows.
    if let Some(window) = dropped.take() {
        match sink.admits(admit::batch_bound()) {
            Err(_) => dropped.put_back(window),
            Ok(()) => {
                if let Err(error) = record_drops(connection, window) {
                    // Put it back, so the next pass tries again rather than losing the
                    // fact that rows were lost.
                    tracing::warn!(target: TARGET, %error, lost = window.lost, "could not record dropped rows");
                    dropped.put_back(window);
                }
            }
        }
    }

    timing.lap(upkeep::Part::Drops);

    // The bounds of the pass, read once, after the record of the drops of the pass, so a store
    // that turns off here keeps the record of the rows that it lost.
    let bounds = retention.judged_for_a_pass();
    if sink.memory.is_some() {
        gate::reach(gate::Point::AfterBounds, path);
    }
    let bounds = match bounds {
        Some(Err(unfit)) => {
            if sink.stage.turn_off_running(Off::Unfit(unfit), path) {
                tracing::error!(target: TARGET,
                    reason = %unfit,
                    "telemetry is off from this pass until a restart, so no query and no statistic \
                     is recorded. The rows of the store stay. DNS answers"
                );
            }
            return Pass::Off;
        }
        Some(Ok(bounds)) => Some(bounds),
        None => None,
    };

    // A pass that holds its snapshot past its allowance is cancelled before the prune, so the prune
    // counts none of its log.
    folding.bound(connection);

    // Every pass while there is still too much, rather than once a minute.
    // One pass removes a bounded number of rows, so a busy server that is over
    // the limit needs several, and waiting a minute between them means never
    // catching up. Found by review.
    #[cfg(test)]
    let asked = folding_tests::prune_now::take(path, wrote);
    #[cfg(test)]
    let due = pruning.due() || asked.is_some();
    #[cfg(not(test))]
    let due = pruning.due();
    // In memory the prune is due at each pass where the data passes its bound, not once a
    // minute: a minute of rows can fill a small room.
    let max_bytes = bounds.map_or_else(|| retention.get().max_bytes, |bounds| bounds.max_bytes);
    let due = due
        || (sink.memory.is_some()
            && live_bytes(connection, path)
                > admit::writer::data_aim().map_or(max_bytes, |aim| aim.min(max_bytes)));
    let pruned = due && sink.may_give_room_back(path);
    timing.lap(upkeep::Part::Other);
    if pruned {
        // On the disk, a fold that reads makes the prune by size wait within a margin, so the
        // deletes do not cancel it with their own log. In memory the room comes first.
        let fold_reads = folding.reads_on_its_snapshot() && sink.memory.is_none();
        pruning.run_with(connection, bounds, path, folding.held_log(), fold_reads);
    }
    timing.lap(upkeep::Part::Prune);
    // A test that asked for a prune hears of the pass that ran it. In memory a pass that had
    // no room for it leaves the ask to the next.
    #[cfg(test)]
    if let Some(done) = asked {
        if pruned || sink.memory.is_none() {
            let _ = done.send(());
        } else {
            folding_tests::prune_now::put_back(path, done);
        }
    }

    // The folding: every five minutes, so a dashboard is at most that far behind. A thread
    // of its own reads the pass on a snapshot, and the writer writes what it read.
    if fold_turn == FoldTurnIn::Runs
        && folding.turn_if(
            connection,
            sink.privacy,
            !scrub.holds_the_fold() && !sink.stage.stalled(),
        )
    {
        pruning.lists_changed();
    }
    timing.lap(upkeep::Part::FoldTurn);

    // After the answer of a redaction, never before it: the answer says that the values are
    // cleared, and the scrub of the file follows.
    if sink.may_give_room_back(path) {
        scrub.run(connection, path);
    }
    timing.lap(upkeep::Part::Scrub);
    after_a_stall(sink, folding, path);
    // An old copy that a change left, once a minute while it is there.
    sink.stage.look_again_at_old_copy();
    timing.lap(upkeep::Part::Other);
    slow.end(
        timing,
        dropped.lost_to_a_full_queue(),
        if pruned {
            pruning.removed()
        } else {
            upkeep::Removed::default()
        },
        path,
    );
    Pass::On
}

/// How the writer of an open store ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ended {
    /// A stop, or a queue that closed: everything owed is written.
    Stopped,
    /// The store turned off at a pass, and its connection is let go: the queue is counted from
    /// here until the stop.
    Off,
}

/// The writer thread: batch, write, prune, repeat.
///
/// It owns the connection for its whole life, which is what makes "one writer"
/// true by construction rather than by agreement. Where a pass turns the store off, the writer
/// ends the pass there, stops the fold and drops what it read, leaves a scrub that is owed to the
/// next start, lets go of its room, its held directory, the guard of its memory and its connection, and answers
/// [`Ended::Off`], so its thread counts the queue. A reader that was given a connection before the move
/// finishes on its snapshot. Each read after it answers `Off`.
// One more than the lint allows: the live read needs the rows that the writer writes, and each
// argument is a part of the store of its own.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_rows(
    mut connection: Connection,
    waiting: &std::sync::mpsc::Receiver<Work>,
    dropped: &Arc<Dropped>,
    retention: &Arc<Limits>,
    privacy: &Arc<Switches>,
    live: &Live,
    file: &mount::StoreFile,
    stopping: &Arc<std::sync::atomic::AtomicBool>,
    stage: &Stage,
) -> Ended {
    let path = file.path();
    admit::steps::hold(file.held_shared());
    let mut sink = Sink {
        connection: &mut connection,
        dropped,
        privacy,
        live,
        memory: file.held(),
        stage,
        refused: std::cell::Cell::new(false),
        counts: std::cell::RefCell::default(),
    };
    let mut batch = Vec::with_capacity(BATCH);
    // A give-back that the budget of the open paused goes on at the first pass.
    let mut pruning = prune::Pruning::new()
        .holding(file.clone())
        .giving_back(room::take_paused_at_open());
    // Due at once, so a restart catches up whatever the last run left, and a dashboard opened a
    // minute after a start has something to draw. A pass that stops at its bound is followed at
    // once, so a server catching up on a month of rows does not take days to do it.
    let mut folding = folding::Folding::of(file.clone(), Arc::clone(retention));
    // Owed at the start, so a crash between a redaction and the end of its scrub, or a stop
    // while a reader held the log, is scrubbed now.
    let mut scrub = scrub::Scrub::owed_at_start();
    // A turn that takes more than a second past its wait for rows says what took the time.
    let mut slow = upkeep::SlowTurns::default();

    loop {
        let deadline = Instant::now() + BATCH_WAIT;
        let mut open = true;
        let mut timing = upkeep::Timing::begin(path, dropped.lost_to_a_full_queue());
        // The guard of the memory of the writer's statements counts from here, in memory.
        guard::writer::rebase();

        // Fill the batch until it holds `BATCH` rows or the wait is spent. `recv_timeout`
        // rather than `recv`, so a quiet server still writes what it has. Then, on the disk, take
        // the rows that already wait, with no wait, up to `BATCH_MOST`: a turn that took long,
        // such as one whose prune waited for the disk, writes the rows behind it in one
        // transaction, not 256 a turn.
        let most = if sink.memory.is_none() {
            BATCH_MOST
        } else {
            BATCH
        };
        while batch.len() < most {
            let received = if batch.len() < BATCH {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                timing.lap(upkeep::Part::Other);
                let received = waiting.recv_timeout(left);
                timing.lap(upkeep::Part::Waited);
                received
            } else {
                match waiting.try_recv() {
                    Ok(work) => Ok(work),
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
                    }
                }
            };
            match received {
                Ok(Work::Row(row)) => batch.push(row),
                Ok(Work::Count(count)) => {
                    sink.count(&count);
                    // A map past its bound flushes at once, not at the end of the turn.
                    sink.flush_counts(counted::When::Due);
                }
                // The batch first, so a redaction never runs before rows that were
                // recorded ahead of it and would then keep the value. The counts too, so the
                // fold reads them and the redaction of `client` keeps their transports.
                Ok(work @ (Work::Redact { .. } | Work::Fold { .. })) => {
                    sink.write(&mut batch);
                    sink.flush_counts(counted::When::Now);
                    timing.lap(upkeep::Part::Flush);
                    let part = match work {
                        Work::Redact { .. } => upkeep::Part::Redact,
                        _ => upkeep::Part::Fold,
                    };
                    do_work_within(&mut sink, work, &mut scrub, &mut folding, path);
                    if off_unguarded(sink.stage, path) {
                        // The log writes no more, so the counts that wait are lost, and counted.
                        sink.lose_counts(Loss::LogOff);
                        folding.stop();
                        scrub.leave_at_off(path);
                        let_go_of_the_room();
                        drop(connection);
                        return Ended::Off;
                    }
                    timing.lap(part);
                    pruning.lists_changed();
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => break,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    open = false;
                    break;
                }
            }
        }

        #[cfg(test)]
        let wrote = batch.len();
        #[cfg(test)]
        written_batches::took(path, wrote);
        timing.lap(upkeep::Part::Other);
        sink.write(&mut batch);
        sink.flush_counts(counted::When::Due);
        timing.lap(upkeep::Part::Write);

        let passed = close_pass(
            &sink,
            retention,
            path,
            &mut PassState {
                pruning: &mut pruning,
                folding: &mut folding,
                scrub: &mut scrub,
                slow: &mut slow,
            },
            &mut timing,
            #[cfg(test)]
            wrote,
            FoldTurnIn::Runs,
        );
        if passed == Pass::Off {
            sink.lose_counts(Loss::LogOff);
            folding.stop();
            // A scrub that is owed waits for the next start, and its gauge goes to 0.
            scrub.leave_at_off(path);
            let_go_of_the_room();
            drop(connection);
            return Ended::Off;
        }

        if stopping.load(Ordering::Relaxed) {
            // Told to stop. Whatever is already on the queue is written first, in
            // batches, until the queue is empty. The first version wrote one batch
            // and left the rest: a queue holding a thousand rows lost seven hundred
            // of them at every shutdown. Found by review.
            //
            // Only what is there now. A sender that keeps sending is not waited
            // for, because a shutdown that waits for the query path is a shutdown
            // that never finishes.
            //
            // The pass that reads ends first, so no thread of this writer outlives it.
            folding.stop();
            drain(&mut sink, waiting, &mut scrub, &mut folding, path);
            return Ended::Stopped;
        }

        if !open {
            // The queue is closed and drained, and the rows of this turn are written. The counts
            // that wait are flushed now: the handle can close before the stop is set, and the
            // flush of the turn waits for its 5 s.
            sink.flush_counts(counted::When::Now);
            sink.lose_held_back();
            #[cfg(test)]
            counted::ended_at_close::record(path);
            return Ended::Stopped;
        }
    }
}

/// Whether the log turned off because the guard of the memory of a store in memory could not be
/// put back on the writer after a piece of work. Then the writer runs no more statement on its
/// connection: only telemetry pays, and DNS answers. Since the guard went, the piece of work ran
/// only the `ROLLBACK` of its redaction and the setting back of `secure_delete` and `synchronous`,
/// which sort nothing.
pub(crate) fn off_unguarded(stage: &Stage, path: &Path) -> bool {
    let Some(problem) = guard::writer::take_lost() else {
        return false;
    };
    let off = Off::StoreFile {
        path: path.to_path_buf(),
        problem,
    };
    tracing::error!(target: TARGET,
        reason = %off,
        "telemetry is off from this pass until a restart, so no query and no statistic is \
         recorded. The rows of the store stay. DNS answers"
    );
    stage.turn_off_running(off, path);
    true
}

/// Empty what the writer's thread keeps of a store in memory: its room, its held directory and the
/// watch of the guard of its memory, once the store turned off.
fn let_go_of_the_room() {
    admit::steps::hold(None);
    admit::writer::let_go();
    guard::writer::let_go();
}

/// Once the query log is open, say how many rows were lost while it opened, because its queue
/// filled before the writer took any, and how long that took since the writer began. The
/// line `the query log is open` says the rest.
pub(crate) fn said_ready(began: Instant, dropped: &Dropped, path: &Path) {
    let took_ms = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX);
    let dropped = dropped.lost_to_a_full_queue();
    if dropped > 0 {
        tracing::warn!(target: TARGET,
            took_ms,
            dropped,
            "the query log lost {dropped} rows while it opened, because its queue was full"
        );
    }
    #[cfg(test)]
    upkeep::said::ready(path, dropped);
    #[cfg(not(test))]
    let _ = path;
}

/// Write a batch and empty it, whatever the outcome.
///
/// The rows are gone either way, and the log says how many. A failure to write must
/// not stop the writer: the next batch can succeed, and the alternative is a thread
/// that dies quietly and a log that stops without saying so.
pub(crate) fn write_and_clear(
    connection: &Connection,
    batch: &mut Vec<QueryRow>,
    dropped: &Arc<Dropped>,
    privacy: &Switches,
    live: &Live,
) {
    write_and_clear_as(connection, batch, dropped, privacy, live, false);
}

/// [`write_and_clear`], and whether SQLite found the mount full. In memory such rows count as
/// `store_full`, and on the disk as `write_failed`, as before.
fn write_and_clear_as(
    connection: &Connection,
    batch: &mut Vec<QueryRow>,
    dropped: &Arc<Dropped>,
    privacy: &Switches,
    live: &Live,
    in_memory: bool,
) -> bool {
    if batch.is_empty() {
        return false;
    }
    let count = batch.len();
    let mut full = false;
    match write_batch(connection, batch, privacy, live) {
        Ok(()) => {
            #[cfg(test)]
            written_batches::record(connection, count);
            metrics::counter!(telemetry::ROWS).increment(count as u64);
        }
        Err(error) => {
            full = in_memory && batch_was_full(&error);
            match full {
                true => Loss::StoreFull.count(count as u64),
                false => {
                    tracing::error!(target: TARGET, %error, rows = count, "could not write query log rows");
                    Loss::WriteFailed.count(count as u64);
                }
            }
            // Recorded against the interval the rows were about, which is what a
            // reader asking about that interval needs to know.
            for row in batch.iter() {
                dropped.record(row.at());
            }
        }
    }
    batch.clear();
    full
}

/// The rows of each batch that a writer wrote, and of each turn that it took, by the file of its
/// store, for the tests: the size of a transaction is not in the file.
#[cfg(test)]
pub(crate) mod written_batches {
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, PoisonError};

    use rusqlite::Connection;

    static BATCHES: Mutex<Vec<(PathBuf, usize)>> = Mutex::new(Vec::new());
    static TURNS: Mutex<Vec<(PathBuf, usize)>> = Mutex::new(Vec::new());

    fn file_of(path: &Path) -> PathBuf {
        path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
    }

    pub(super) fn record(connection: &Connection, rows: usize) {
        if let Some(path) = connection.path() {
            let file = file_of(Path::new(path));
            BATCHES
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((file, rows));
        }
    }

    /// A turn of the writer of the store at `file` took `rows` rows off the queue, with none, for
    /// the tests of a store in memory, which writes a turn in pieces.
    pub(super) fn took(file: &Path, rows: usize) {
        if rows > 0 {
            TURNS
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((file_of(file), rows));
        }
    }

    /// The rows that each turn of the writer of the store at `file` took, in order.
    pub(crate) fn turns_of(file: &Path) -> Vec<usize> {
        let file = file_of(file);
        TURNS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(of, _)| *of == file)
            .map(|(_, rows)| *rows)
            .collect()
    }

    /// The rows of each batch written to the store at `file`, in order.
    pub(crate) fn of(file: &Path) -> Vec<usize> {
        let file = file_of(file);
        BATCHES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(of, _)| *of == file)
            .map(|(_, rows)| *rows)
            .collect()
    }
}

/// Where the writer writes its rows: its connection, what it counts, and in memory the held
/// directory and the stage that keeps why it writes no row (`telemetry::admit`). The connection is
/// borrowed mutably, as the measure of a redaction puts a handler on it.
pub(crate) struct Sink<'a> {
    pub(crate) connection: &'a mut Connection,
    pub(crate) dropped: &'a Arc<Dropped>,
    pub(crate) privacy: &'a Switches,
    pub(crate) live: &'a Live,
    pub(crate) memory: Option<&'a mount::Held>,
    pub(crate) stage: &'a Stage,
    /// Whether a write of this pass was refused, so the stall stays to the end of the pass.
    pub(crate) refused: std::cell::Cell<bool>,
    /// The questions that wait for a flush of their counts.
    pub(crate) counts: std::cell::RefCell<counted::Counts>,
}

impl Sink<'_> {
    /// At the end of a pass of the writer: a stall ends only where no write of the pass was refused
    /// and a measure finds the room, so `full` does not flip within a pass.
    pub(crate) fn end_pass(&self) {
        let refused = self.refused.replace(false);
        if let Some(held) = self.memory
            && !refused
            && self.stage.stalled()
            && admit::check(
                held,
                self.connection,
                admit::batch_bound(),
                admit::Kind::Grows,
            ) == admit::Admission::Admitted
        {
            self.stage.stall(None);
        }
    }

    /// Write the batch, and empty it. In memory it goes in pieces whose bound fits the reserve,
    /// each one admitted before it is written, and each refused one lost and counted.
    pub(crate) fn write(&self, batch: &mut Vec<QueryRow>) {
        let Some(held) = self.memory else {
            write_and_clear(
                self.connection,
                batch,
                self.dropped,
                self.privacy,
                self.live,
            );
            return;
        };
        let reserve = admit::reserve(held.room());
        let mut piece = Vec::with_capacity(batch.len());
        let mut bound = admit::batch_bound();
        for row in batch.drain(..) {
            let row_bound = admit::row_bound(&row);
            if !piece.is_empty() && bound.saturating_add(row_bound) > reserve {
                self.write_piece(held, &mut piece, bound);
                bound = admit::batch_bound();
            }
            bound = bound.saturating_add(row_bound);
            piece.push(row);
        }
        self.write_piece(held, &mut piece, bound);
    }

    fn write_piece(&self, held: &mount::Held, piece: &mut Vec<QueryRow>, bound: u64) {
        if piece.is_empty() {
            return;
        }
        if let Err(loss) = self.admits(bound) {
            let loss = loss.map_or(Loss::StoreFull, |_| Loss::StoreUnmeasured);
            loss.count(piece.len() as u64);
            for row in piece.iter() {
                self.dropped.record(row.at());
            }
            piece.clear();
            return;
        }
        let full = write_and_clear_as(
            self.connection,
            piece,
            self.dropped,
            self.privacy,
            self.live,
            true,
        );
        if full {
            self.refused.set(true);
            self.stage.stall(Some(admit::Stall::Full(Full::Sqlite)));
            checkpoint_without_waiting(self.connection, &held.path().join(FILE));
        }
    }

    /// Whether a write that grows the store by `bound` may go now ([`Checks::admits`]).
    pub(crate) fn admits(&self, bound: u64) -> Result<(), Option<StoreError>> {
        self.checks().admits(self.connection, bound)
    }

    /// What the checks of the room read, apart from the connection.
    pub(crate) fn checks(&self) -> Checks<'_> {
        Checks {
            memory: self.memory,
            stage: self.stage,
            refused: &self.refused,
        }
    }

    /// Whether a write that gives room back may go now: the prune, the give-back of free pages and
    /// the scrub. In memory only where no reader holds the log, so its frames go back at its
    /// checkpoint, and where the measure leaves it one reserve. On the disk always.
    pub(crate) fn may_give_room_back(&self, path: &Path) -> bool {
        let Some(held) = self.memory else {
            return true;
        };
        !room::held_now(self.connection, path)
            && admit::check(
                held,
                self.connection,
                admit::reserve(held.room()),
                admit::Kind::Frees,
            ) == admit::Admission::Admitted
    }
}

/// While the writer of a store in memory writes no row: a checkpoint with no wait each pass, so
/// the log goes back once no reader holds it, and no pass of the fold, whose snapshot would pin it.
fn after_a_stall(sink: &Sink<'_>, folding: &mut folding::Folding, path: &Path) {
    sink.end_pass();
    if sink.memory.is_some() && sink.stage.stalled() {
        // A checkpoint that fails, as on a full mount, leaves the log that the measure counts.
        // The stall then says so, and the next pass tries again.
        if let room::Checkpointed::Failed { wal_bytes } =
            room::checkpoint_now(sink.connection, path)
        {
            tracing::debug!(target: TARGET,
                wal_bytes,
                "could not fold in the query log's write-ahead log"
            );
            sink.stage
                .stall(Some(admit::Stall::Full(admit::Full::Checkpoint {
                    wal_bytes,
                })));
        }
        folding.cancel_for_room();
    }
}

/// Ask the writer behind `rows` for a fold, and wait for its answer until `deadline` has passed:
/// `None` where the queue took no work or the writer gave no answer by then.
#[cfg(test)]
pub(crate) fn fold_by(
    rows: &std::sync::mpsc::SyncSender<Work>,
    deadline: Duration,
) -> Option<Result<Folded, StoreError>> {
    let began = Instant::now();
    let (done, answer) = std::sync::mpsc::channel();
    let mut work = Work::Fold { done };
    loop {
        match rows.try_send(work) {
            Ok(()) => break,
            Err(std::sync::mpsc::TrySendError::Full(back)) if began.elapsed() < deadline => {
                work = back;
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(_) => return None,
        }
    }
    answer
        .recv_timeout(deadline.saturating_sub(began.elapsed()))
        .ok()
}

/// The operation of a batch that SQLite refused for a full mount.
const FULL_BATCH: &str = "writing a query log batch to a full mount";

/// Whether a batch failed because SQLite found the mount full.
fn batch_was_full(error: &StoreError) -> bool {
    matches!(error, StoreError::Failed { operation, .. } if *operation == FULL_BATCH)
}

/// Do one piece of work that is not a row.
///
/// A redaction runs under [`scrub::Redacting`], and owes a scrub whether it committed or not.
/// Both move the generation of the fold, so no pass that a thread read before them writes.
#[cfg(test)]
pub(crate) fn do_work(
    connection: &mut Connection,
    work: Work,
    privacy: &Switches,
    scrub: &mut scrub::Scrub,
    folding: &mut folding::Folding,
    path: &Path,
) {
    do_work_checked(connection, work, privacy, scrub, folding, path, &|_, _| {
        Ok(())
    });
}

/// [`do_work`] with the checks of `sink`: in memory, a fold of the writer is published only where
/// the store has room for it.
pub(crate) fn do_work_within(
    sink: &mut Sink<'_>,
    work: Work,
    scrub: &mut scrub::Scrub,
    folding: &mut folding::Folding,
    path: &Path,
) {
    let checks = Checks {
        memory: sink.memory,
        stage: sink.stage,
        refused: &sink.refused,
    };
    do_work_checked(
        sink.connection,
        work,
        sink.privacy,
        scrub,
        folding,
        path,
        &|connection, folds| checks.fold_room(connection, folds),
    );
}

#[allow(clippy::too_many_arguments)]
fn do_work_checked(
    connection: &mut Connection,
    work: Work,
    privacy: &Switches,
    scrub: &mut scrub::Scrub,
    folding: &mut folding::Folding,
    path: &Path,
    fold_room: FoldRoom<'_>,
) {
    folding.moved(match work {
        Work::Fold { .. } => folding::Cancel::Fold,
        _ => folding::Cancel::Redaction,
    });
    let (column, purge, who, at, live, done) = match work {
        Work::Fold { done } => {
            let folded = aggregate_within(connection, privacy, fold_room);
            if let Ok(folded) = &folded {
                folding.folded_now(folded.more);
            }
            // As after a pass on a snapshot, so the log of the fold does not wait for the prune.
            checkpoint_without_waiting(connection, path);
            let _ = done.send(folded);
            return;
        }
        Work::Redact {
            column,
            purge,
            who,
            at,
            live,
            done,
        } => (column, purge, who, at, live, done),
        Work::Row(_) | Work::Count(_) => return,
    };
    // A redaction of `client` folds the rows that wait before it clears them, and the fold needs
    // the switches. Before the first reload it refuses, ahead of every write and of the measure
    // of its room, so it owes no scrub. The switches never go back to not known, so a redaction
    // that passes here folds. A redaction of `name` folds nothing.
    if column == Column::Client && !privacy.known() {
        tracing::warn!(target: TARGET,
            column = column.label(),
            %who,
            "refused to clear a column before the privacy settings are read"
        );
        let _ = done.send(Err(StoreError::PrivacyNotRead));
        return;
    }
    let answer = scrub::Redacting::begin(connection).and_then(|mut redacting| {
        redact_column(
            redacting.connection(),
            path,
            column,
            purge,
            &who,
            at,
            privacy,
        )
    });
    scrub.owe();
    // Before the answer, whether the redaction committed or not, so no read that starts after the
    // caller hears back reuses a count of the rows as they were.
    live.void();
    match &answer {
        Ok(rows) => tracing::warn!(target: TARGET,
            column = column.label(),
            rows,
            %who,
            "cleared a column in the query log"
        ),
        Err(error) => {
            tracing::error!(target: TARGET, %error, column = column.label(), "could not clear a column")
        }
    }
    gate::reach(gate::Point::Redacted, path);
    // A caller that gave up is not an error: the work is done either way, and the
    // record of it is in the database.
    #[cfg(test)]
    before_answer::run(&live);
    let _ = done.send(answer);
}

/// A hook of the tests just before a redaction answers its caller, so a test can read the epoch
/// at that point.
#[cfg(test)]
pub(crate) mod before_answer {
    use std::cell::RefCell;

    use super::Live;

    /// What the hook does with the live state of the store.
    type Hook = Box<dyn Fn(&Live)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = RefCell::new(None);
    }

    pub(crate) fn set(hook: impl Fn(&Live) + 'static) {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    pub(super) fn run(live: &Live) {
        HOOK.with(|slot| {
            if let Some(hook) = slot.borrow().as_ref() {
                hook(live);
            }
        });
    }
}

/// Write what is on the queue now, and stop when it is empty.
///
/// For the shutdown path. A bounded number of passes, because a sender that keeps
/// sending must not be able to hold the process open: past that, what is left is
/// counted as dropped, which is what the counter is for.
#[allow(clippy::too_many_arguments)]
pub(crate) fn drain(
    sink: &mut Sink<'_>,
    waiting: &std::sync::mpsc::Receiver<Work>,
    scrub: &mut scrub::Scrub,
    folding: &mut folding::Folding,
    path: &Path,
) {
    let (dropped, privacy, live) = (sink.dropped, sink.privacy, sink.live);
    for _ in 0..DRAIN_PASSES {
        let mut batch = Vec::with_capacity(BATCH);
        // Counted by what this took off the queue, not by what went into the batch.
        // A redaction adds nothing to the batch, so counting the batch let a stream
        // of them hold this loop open and the shutdown with it. Found by review.
        let mut handled = 0;
        let mut empty = true;
        while handled < BATCH {
            handled += 1;
            match waiting.try_recv() {
                Ok(Work::Row(row)) => {
                    batch.push(row);
                    empty = false;
                }
                Ok(Work::Count(count)) => {
                    sink.count(&count);
                    empty = false;
                }
                // A redaction asked for as the server stops is still done, because
                // somebody asking for a value to go does not mean "unless you are
                // busy".
                // The rows before it go through the checks of the sink, as in a pass, and a fold
                // through the check of its room.
                Ok(work @ (Work::Redact { .. } | Work::Fold { .. })) => {
                    sink.write(&mut batch);
                    sink.flush_counts(counted::When::Now);
                    do_work_within(sink, work, scrub, folding, path);
                    if off_unguarded(sink.stage, path) {
                        sink.lose_counts(Loss::LogOff);
                        return;
                    }
                    empty = false;
                }
                Err(_) => break,
            }
        }
        // Whether the **queue** was empty, not whether the batch was. A pass that
        // handled a fold and nothing else left the batch empty, and stopping there
        // left the rows behind it unwritten. Found by review.
        if empty {
            sink.flush_counts(counted::When::Now);
            sink.lose_held_back();
            return;
        }

        // In memory, each piece admitted as in a pass. A piece with no room is lost: the stop
        // does not wait for room.
        if sink.memory.is_some() {
            sink.write(&mut batch);
            continue;
        }
        let count = batch.len();
        let connection = &*sink.connection;
        match write_batch(connection, &batch, privacy, live) {
            Ok(()) => {
                #[cfg(test)]
                written_batches::record(connection, count);
                metrics::counter!(telemetry::ROWS).increment(count as u64);
            }
            Err(error) => {
                tracing::error!(target: TARGET, %error, rows = count, "could not write query log rows at shutdown");
                Loss::WriteFailed.count(count as u64);
                for row in &batch {
                    dropped.record(row.at());
                }
            }
        }
    }
    sink.flush_counts(counted::When::Now);
    sink.lose_held_back();
}

/// How many batches a shutdown writes at most.
///
/// The queue holds `QUEUE_DEPTH` rows, so this is room for all of them and a few
/// that arrive while it is being emptied.
const DRAIN_PASSES: usize = QUEUE_DEPTH / BATCH + 4;

/// One batch, in one transaction.
///
/// Each row is written down in `live` before the commit, so a reader whose snapshot holds the row
/// finds it there, and the work of a live read stays bounded. A batch that does not commit puts
/// back what was written down before it, as the next batch takes its ids again.
pub(crate) fn write_batch(
    connection: &Connection,
    rows: &[QueryRow],
    privacy: &Switches,
    live: &Live,
) -> Result<(), StoreError> {
    let write = |connection: &Connection| -> rusqlite::Result<()> {
        let mut statement = connection.prepare_cached(
            "INSERT INTO queries
                 (at, client, name, qtype, rcode, answers, elapsed_us, source,
                  upstream, dnssec, block_group, block_list, block_rule, block_name, chain,
                  policy, client_name, block_origin, extended_errors, via, kind, client_group,
                  path, transport, authoritative)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                     ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25)",
        )?;
        // The text of the name of each row in turn, so a batch grows one buffer.
        let mut text = String::new();
        // The runs of N, and the hours that this batch marks as sampled.
        let mut runs = runs::Writing::default();
        for row in rows {
            // One read of the switches for each row, just before its insert, rather than one a
            // batch or one a column. A switch covers several columns, and a change that lands
            // between two reads of it wrote a row that held the address and not the name of the
            // same client. One row answers from one reading, and the next row sees the change.
            // Found by review.
            //
            // The last point before the disk. A query that read the old settings and finished
            // after the change reaches here with a group the operator has turned off, and this is
            // where it goes. Found by review. Which switch covers which column is the shape of
            // the row (`row.rs`), so this names no field.
            let (names, clients) = row.covered(privacy.reading());
            let named = |field: fn(&NameFacts) -> Option<&str>| names.and_then(field);
            let name = names
                .and_then(|names| names.name.as_ref())
                .map(|name| row::name_text(name, &mut text));
            statement.execute(params![
                row.at(),
                // The bytes of the address, which the row holds from version 20.
                clients
                    .and_then(|clients| clients.address)
                    .map(address::Packed::of),
                // In lower case, as migration 10 wrote the older rows, so a name compares with
                // `=`. Formatted here from its wire bytes, rather than on the query path.
                name,
                // 0 for a query with no question, as before the type was an `Option`.
                row.qtype.map_or(0, RecordType::value),
                row.rcode.value(),
                row.answers,
                // A microsecond count past what SQLite holds is not a real
                // measurement, and saturating keeps the row rather than losing it.
                i64::try_from(row.elapsed.as_micros()).unwrap_or(i64::MAX),
                row.source.label(),
                // Formatted here, on the writer thread, rather than on the query path.
                names
                    .and_then(|names| names.upstream.as_ref())
                    .map(ToString::to_string),
                row.dnssec.map(Validation::word),
                clients
                    .and_then(|clients| clients.block_group.as_ref())
                    .map(GroupName::as_str),
                row.block_list,
                named(|names| names.block_rule.as_deref()),
                named(|names| names.block_name.as_deref()),
                named(|names| names.chain.as_deref()),
                row.policy.label(),
                // Who asked, by name. A name is a client fact and not a question fact, which is
                // why it is `Column::Client` rather than `Column::Name`.
                clients
                    .and_then(|clients| clients.name.as_ref())
                    .map(ClientName::as_str),
                // Under neither switch: a kind of rule, neither the machine that asked nor the
                // name it asked for. With `store_names` off, `block_rule` is empty and this still
                // says what matched.
                row.block_origin.map(BlockOrigin::label),
                // Under neither switch, like the origin: a code is a number.
                row.extended_errors.as_deref().map(codes_text),
                clients
                    .and_then(|clients| clients.via)
                    .map(address::Packed::of),
                // Under neither switch: a kind of request, and neither a machine nor a name.
                row.kind.label(),
                clients
                    .and_then(|clients| clients.group.as_ref())
                    .map(GroupName::as_str),
                named(|names| names.path.as_deref()),
                // The transport follows the address: on a network with one client of DNS over
                // HTTPS, `https` names that machine. The maintainer chose this on 2026-11-02. The
                // AA bit is under neither switch: it says where the answer came from, and neither
                // the machine nor the name.
                clients
                    .and_then(|clients| clients.transport)
                    .map(Transport::label),
                row.authoritative,
            ])?;
            #[cfg(test)]
            row_tests::hook::after_a_row(connection);
            live.wrote(
                row.at().div_euclid(HOUR_MS).saturating_mul(HOUR_MS),
                connection.last_insert_rowid(),
            );
            runs.after(connection, row)?;
        }
        Ok(())
    };

    let noted = live.noted();
    connection
        .execute_batch("BEGIN")
        .map_err(|error| StoreError::failed("starting a query log batch", &error))?;
    #[cfg(test)]
    admit::hook::before_a_batch(connection);
    let failed = |error: rusqlite::Error| {
        let operation = match error.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DiskFull) => FULL_BATCH,
            _ => "writing a query log batch",
        };
        StoreError::failed(operation, &error)
    };
    let written = match write(connection) {
        Ok(()) => connection.execute_batch("COMMIT").map_err(|error| {
            let _ = connection.execute_batch("ROLLBACK");
            failed(error)
        }),
        Err(error) => {
            let _ = connection.execute_batch("ROLLBACK");
            Err(failed(error))
        }
    };
    if written.is_err() {
        live.put_back(noted);
    }
    written
}

/// Write down that rows were lost, how many, and the interval they fell in.
fn record_drops(connection: &Connection, window: Window) -> Result<(), StoreError> {
    connection
        .execute(
            "INSERT INTO drops (first_at, last_at, lost) VALUES (?1, ?2, ?3)",
            params![
                window.first_at,
                window.last_at.max(window.first_at),
                i64::try_from(window.lost).unwrap_or(i64::MAX)
            ],
        )
        .map_err(|error| StoreError::failed("recording dropped rows", &error))?;
    Ok(())
}
