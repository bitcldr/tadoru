//! The handle of the query path: the rows and the counts that it hands to the log, the sample of
//! one question in N, and the rows that it loses.

#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::count::Span;
use crate::row::QueryRow;
use crate::{OneIn, QueryCount, telemetry};

/// The bounded handle the query path holds.
///
/// `record` takes `&self` and never waits, so it can be called from the answer
/// path without changing how that path is written.
#[derive(Debug, Clone)]
pub struct QueryLog {
    /// The questions that [`QueryLog::keeps`] was asked about, shared by every clone.
    pub(crate) seen: Arc<AtomicU64>,
    /// The feed of the log of segments: each row and each count goes there.
    pub(crate) feed: crate::flow::Feed,
}

impl QueryLog {
    /// The handle of the query path of the log of segments, whose items go to `feed`.
    pub(crate) fn of_feed(feed: crate::flow::Feed) -> Self {
        Self {
            seen: Arc::default(),
            feed,
        }
    }
}

impl QueryLog {
    /// Record one answered query, or count it as dropped.
    ///
    /// Never waits. This is the most important sentence in this file: the log
    /// exists to explain the server, not to stop it.
    pub fn record(&self, row: QueryRow) {
        self.feed.record(row);
    }
}

impl QueryLog {
    /// Whether the next question is kept as a row, one in `one_in`. The first question is kept. At
    /// one in 1 every question is, and no counter is read.
    ///
    /// The counter is shared by every clone of the handle, so two query paths together keep
    /// exactly one in N.
    pub fn keeps(&self, one_in: OneIn) -> bool {
        match one_in.get() {
            1 => true,
            n => self
                .seen
                .fetch_add(1, Ordering::Relaxed)
                .is_multiple_of(u64::from(n)),
        }
    }

    /// The count of the question that `facts` describe, holding only what `privacy` and the
    /// switches of the log at this moment let the store hold, with the proof of the log. The query
    /// path makes each count here, so a count that waits through a change of `store_clients` from
    /// on to off loses its transport. Never waits.
    #[must_use]
    pub fn count_of(&self, facts: &crate::QueryFacts<'_>, privacy: crate::Privacy) -> QueryCount {
        self.feed.count_of(facts, privacy)
    }

    /// The row of the query that `facts` describe, with the proof of the log. Its client needs
    /// `store_clients` both in `privacy` and in the switches of the log at this moment, and its
    /// names need `store_names` in both. The query path makes each row here, so a row that waits
    /// through a change of `store_clients` from on to off loses its client, and one that waits
    /// through a change of `store_names` from on to off loses its names. A row of
    /// [`QueryRow::new`] has no proof, and the store keeps no client and no name of it. Never
    /// waits.
    #[must_use]
    pub fn row_of(&self, facts: crate::QueryFacts<'_>, privacy: crate::Privacy) -> QueryRow {
        self.feed.row_of(facts, privacy)
    }

    /// [`QueryLog::record`] for a row of [`QueryRow::new`] that a test made: the row takes the
    /// proof of the log at this moment first, so the store keeps its client and its names where the
    /// switches let them now. A row that holds a proof keeps it. A proof at the send hides each off
    /// between the making of the row and the send, so only a fixture may send a row so, in a build
    /// of the tests or with `test-support`.
    #[cfg(any(test, feature = "test-support"))]
    pub fn record_stamped(&self, row: QueryRow) {
        self.feed.record_stamped(row);
    }

    /// Count one question that is not kept as a row, or count it as dropped. Never waits, as
    /// [`QueryLog::record`] does not.
    pub fn count(&self, count: QueryCount) {
        self.feed.count(count);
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
    /// The query log is not running: its start refused or did not run, its intake ended in a
    /// panic, or the row came after the log stopped.
    LogOff,
    /// A write of the row failed, or the row came after the writes stopped.
    WriteFailed,
    /// The log had no room for the row, on the disk or in memory.
    StoreFull,
}

impl Loss {
    const fn label(self) -> &'static str {
        match self {
            Self::QueueFull => telemetry::QUEUE_FULL,
            Self::LogOff => telemetry::LOG_OFF,
            Self::WriteFailed => telemetry::WRITE_FAILED,
            Self::StoreFull => telemetry::STORE_FULL,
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
    /// Every row that a full queue of the flow lost since the start, which only goes up. Only the
    /// tests read it, to tell a loss to a full queue from the other losses of [`Self::record`].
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
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(crate) fn lost_to_a_full_queue(&self) -> u64 {
        self.queue_full.load(Ordering::Relaxed)
    }
}

impl Dropped {
    /// Count `span.questions` lost questions over the times of `span`, as [`Self::record`] counts
    /// one.
    pub(crate) fn record_many(&self, span: &Span) {
        if span.questions == 0 {
            return;
        }
        #[cfg(test)]
        self.ever.fetch_add(span.questions, Ordering::Relaxed);
        self.add(span.questions, span.first_at, span.last_at);
    }
}
