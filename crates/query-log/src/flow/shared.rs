//! What the intake and the writer share: the rows that wait in their chunks, the count groups, the
//! ids, and the snapshot that they publish for the readers.
//!
//! The intake and the writer each take the lock of [`State`] for a short change in memory, and
//! never across a write, a sync, a reservation or a start. A reader takes only the lock of the
//! snapshot, for the clone of an `Arc`. No query thread takes either: it only counts its item in
//! the atomics of the queue.

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use super::clock::Clock;
use super::counts::Counts;
use super::held::Held;
use crate::Switches;
use crate::count::Span;
use crate::frame::IndexEntry;
use crate::handle::{Dropped, Loss};
use crate::index::OpenNames;
use crate::part::Ids;

/// The barrier of a flow whose start has not claimed its root yet: shut for good.
static CLOSED: std::sync::LazyLock<Arc<crate::reads::Barrier>> =
    std::sync::LazyLock::new(|| Arc::new(crate::reads::Barrier::closed()));

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::flow::shared";

/// Rows that wait, published together: at most 256, their ids rising with no hole.
pub struct Chunk {
    pub(crate) rows: Vec<Held>,
    /// The bytes of the rows in memory.
    pub(crate) bytes: usize,
    /// When the intake took the first of them, by the monotonic clock.
    pub(crate) taken: Duration,
}

/// The `Debug` of a chunk holds no row: only its counts and its ids.
impl std::fmt::Debug for Chunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Chunk")
            .field("rows", &self.rows.len())
            .field("bytes", &self.bytes)
            .field("first_id", &self.rows.first().map(Held::id))
            .field("last_id", &self.rows.last().map(Held::id))
            .finish_non_exhaustive()
    }
}

impl Chunk {
    #[must_use]
    pub fn rows(&self) -> &[Held] {
        &self.rows
    }

    pub(crate) fn last_id(&self) -> u64 {
        self.rows.last().map_or(0, Held::id)
    }

    /// The rows past `id`, as a new chunk, where the chunk holds rows at `id` or before it.
    pub(crate) fn after(&self, id: u64) -> Option<Self> {
        let at = self.rows.partition_point(|row| row.id() <= id);
        (at > 0 && at < self.rows.len()).then(|| {
            let rows = self.rows[at..].to_vec();
            Self {
                bytes: rows.iter().map(Held::bytes).sum(),
                rows,
                taken: self.taken,
            }
        })
    }
}

/// What a reader sees of the rows that no sync covers and of the frames that a sync covered, in
/// one swap. Each id that the run gave is at or below [`Snapshot::synced`], in a frame on the
/// disk, or past it and in exactly one chunk, or counted as dropped: a frame that cannot be
/// encoded takes its rows out of the chunks.
#[derive(Default, Clone)]
pub struct Snapshot {
    pub(crate) chunks: Vec<Arc<Chunk>>,
    pub(crate) synced: Option<u64>,
    pub(crate) segment: Option<u64>,
    pub(crate) frames: Vec<Arc<[IndexEntry]>>,
    /// The dictionary of the names of that segment, where it holds the names of each of its
    /// frames of the snapshot.
    pub(crate) names: Option<OpenNames>,
}

/// The `Debug` of a snapshot holds no row and no frame: only its counts and its ids.
impl std::fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Snapshot")
            .field("chunks", &self.chunks.len())
            .field("rows", &self.waiting().count())
            .field("synced", &self.synced)
            .field("segment", &self.segment)
            .field("frames", &self.frames().count())
            .field("names", &self.names.as_ref().map(OpenNames::len))
            .finish()
    }
}

impl Snapshot {
    /// The rows that wait, their ids rising.
    pub fn waiting(&self) -> impl Iterator<Item = &Held> {
        self.chunks.iter().flat_map(|chunk| chunk.rows.iter())
    }

    /// The last id of the rows that a sync covered in this run. Before the first sync of the run,
    /// once it has its ids, the id before its first id: every row on the disk is at or below it.
    #[must_use]
    pub const fn synced(&self) -> Option<u64> {
        self.synced
    }

    /// The number of the segment whose frames the snapshot holds: the open segment, or the one
    /// that a seal just closed until the next one opens.
    #[must_use]
    pub const fn segment(&self) -> Option<u64> {
        self.segment
    }

    /// The frames of that segment that a sync covered, in their order. A row that left the
    /// chunks is in one of them, or in a sealed segment before it, or counted as dropped.
    pub fn frames(&self) -> impl Iterator<Item = &IndexEntry> {
        self.frames.iter().flat_map(|frames| frames.iter())
    }
}

/// The state behind the lock that the intake and the writer share.
#[derive(Default)]
pub(crate) struct State {
    /// The ids of the run, once its start frame is on the disk.
    pub(crate) ids: Option<Ids>,
    /// The rows that the intake took before the ids of the run were there, in their order, with
    /// when it took the first of them.
    pub(crate) unnumbered: Vec<Held>,
    pub(crate) unnumbered_since: Option<Duration>,
    /// The rows that wait, published, their ids rising.
    pub(crate) chunks: Vec<Arc<Chunk>>,
    /// The rows of `chunks` that the writer has not written yet, and their bytes in a frame.
    pub(crate) fresh_rows: usize,
    pub(crate) fresh_bytes: usize,
    /// The count groups that the writer has not taken yet.
    pub(crate) counts: Counts,
    /// When the intake took the oldest item that the writer holds and no sync covers yet.
    pub(crate) in_flight: Option<Duration>,
    /// What the writer published: the last synced id, the open segment and its synced frames.
    pub(crate) synced: Option<u64>,
    pub(crate) segment: Option<u64>,
    pub(crate) frames: Vec<Arc<[IndexEntry]>>,
    /// The dictionary of the names of the open segment, which the writer changes with `frames`.
    pub(crate) names: OpenNames,
    /// The intake drained the queue at a stop, and takes no more items.
    pub(crate) drained: bool,
    /// The pause of a redaction: the writer asks for it, and the intake acks it.
    pub(crate) pause: Pause,
    /// The requests and the tickets of the redaction.
    pub(crate) redaction: super::redact::Board,
}

/// The pause of a redaction, behind the lock of [`State`]. The writer sets `asked`, and the
/// intake publishes its open rows, sets `acked` and waits until `asked` is false again.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Pause {
    pub(crate) asked: bool,
    pub(crate) acked: bool,
}

/// The `Debug` of the state holds no row, no frame and no request: only its counts and its ids.
impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State")
            .field("unnumbered", &self.unnumbered.len())
            .field("chunks", &self.chunks.len())
            .field("fresh_rows", &self.fresh_rows)
            .field("fresh_bytes", &self.fresh_bytes)
            .field("synced", &self.synced)
            .field("segment", &self.segment)
            .field("frames", &self.frames.len())
            .field("names", &self.names.len())
            .field("drained", &self.drained)
            .field("pause", &self.pause)
            .field("redaction", &self.redaction)
            .finish_non_exhaustive()
    }
}

impl State {
    /// When the intake took the oldest item that no sync covers, of those that `State` holds.
    pub(crate) fn oldest(&self) -> Option<Duration> {
        [
            self.unnumbered_since,
            self.chunks.first().map(|chunk| chunk.taken),
            self.counts.oldest(),
            self.in_flight,
        ]
        .into_iter()
        .flatten()
        .min()
    }
}

/// A range of times in atomics, which a panic never leaves half changed. A flag of its own says
/// whether it holds a range, so every time is a valid one: none stands for the empty range.
#[derive(Debug, Default)]
pub(crate) struct Marks {
    held: AtomicBool,
    least: AtomicI64,
    most: AtomicI64,
}

impl Marks {
    /// Hold `range`, or no range. The times go first, so a read that sees the flag sees them.
    pub(crate) fn set(&self, range: Option<(i64, i64)>) {
        match range {
            Some((least, most)) => {
                self.least.store(least, Ordering::SeqCst);
                self.most.store(most, Ordering::SeqCst);
                self.held.store(true, Ordering::SeqCst);
            }
            None => self.held.store(false, Ordering::SeqCst),
        }
    }

    /// Widen the range to take `least` and `most`, or hold them where it held none.
    pub(crate) fn widen(&self, least: i64, most: i64) {
        if !self.held.load(Ordering::SeqCst) {
            self.set(Some((least, most)));
            return;
        }
        self.least.fetch_min(least, Ordering::SeqCst);
        self.most.fetch_max(most, Ordering::SeqCst);
    }

    /// The range, where it holds one.
    pub(crate) fn get(&self) -> Option<(i64, i64)> {
        self.held.load(Ordering::SeqCst).then(|| {
            (
                self.least.load(Ordering::SeqCst),
                self.most.load(Ordering::SeqCst),
            )
        })
    }
}

/// The flows made in the process, which give each its serial.
static FLOWS: AtomicU64 = AtomicU64::new(0);

/// What the query path, the intake, the writer and the readers share.
pub(crate) struct Shared {
    pub(crate) state: Mutex<State>,
    /// The writer waits here for rows, and the intake for room.
    pub(crate) turned: Condvar,
    snapshot: Mutex<Arc<Snapshot>>,
    pub(crate) clock: Clock,
    pub(crate) switches: Switches,
    /// The serial of the flow in the process, which the stamp of a count names: a count that
    /// another flow made carries no proof here.
    pub(crate) serial: std::num::NonZeroU64,
    /// The bytes of all that waits for a sync: the rows, the count groups and the frames of a
    /// retry. The intake takes no item past `PENDING_BYTES` less the room of the frames.
    pub(crate) pending: AtomicUsize,
    /// The items in the queue, and their bytes.
    pub(crate) queued: AtomicUsize,
    pub(crate) queued_bytes: AtomicUsize,
    /// The stamp of the oldest item in the queue, or of one before it, in microseconds of the
    /// monotonic clock.
    pub(crate) head: AtomicU64,
    /// The age of the oldest item that no sync covers, in microseconds, where it passed twice
    /// `FLUSH_EVERY`, and 0 else.
    pub(crate) behind: AtomicU64,
    /// The items that dropped, and their times, for the gap frames of the writer.
    pub(crate) dropped: Dropped,
    pub(crate) stopping: AtomicBool,
    /// The queue takes no more items: a send after this counts its item as `log_off`. The intake
    /// sets it at a stop, and then takes each item that a send counted in `queued` before it.
    pub(crate) closed: AtomicBool,
    /// The end of the limit of a stop, in microseconds of the monotonic clock, or `u64::MAX`
    /// before a stop. A start that waits for a backup waits until then.
    pub(crate) stop_by: AtomicU64,
    /// The writer thread ended: nothing frees room any more.
    pub(crate) writer_ended: AtomicBool,
    /// The writer is in a step on the disk. A stop past its limit waits on for the count at the
    /// end of the threads, never for such a step.
    pub(crate) in_step: AtomicBool,
    /// When the last step on the disk ended, in microseconds of the monotonic clock.
    step_ended: AtomicU64,
    /// The threads of the flow that run. The last one to end counts what nobody wrote.
    threads: AtomicUsize,
    /// Why the writer writes nothing more until a restart.
    pub(crate) stopped: OnceLock<String>,
    /// When a thread of the flow panicked, by the wall clock of the flow: the first panic alone.
    pub(crate) panicked: OnceLock<i64>,
    /// The least and the largest time of what the writer took out of the shared state and no
    /// sync covers yet: the first gap of a panic begins at the least at the latest, and the second
    /// ends at the largest at the earliest.
    pub(crate) taken: Marks,
    /// The time of the item that the intake took off the queue, until the shared state or the
    /// open rows of the intake hold it. A panic in between leaves it there.
    pub(crate) in_hand: Marks,
    /// The least and the largest time of the open rows of the intake, until the shared state holds
    /// them: a panic of the writer finds them there.
    pub(crate) in_open: Marks,
    /// The writer has not passed the start of its run yet.
    pub(crate) starting: AtomicBool,
    /// A seal of the rollups waits: the intake drops each item as the store is full.
    pub(crate) seal_waits: AtomicBool,
    /// The last close of the rollups found no room on the disk for a seal or for daily lists, for
    /// the health.
    pub(crate) no_room: AtomicBool,
    /// The last flush refused input for room in the log, or the start waits for room: apart from
    /// the room of the rollups, so a close that works does not clear it.
    pub(crate) appends_short: AtomicBool,
    /// The bound of the last delete of retention in the run, and the least time of a row that the
    /// log still holds.
    pub(crate) retained: Mutex<Option<crate::retention::Retained>>,
    /// The questions that the rollups dropped in this run, as `late_dropped`.
    pub(crate) late_dropped: AtomicU64,
    /// The hourly lists that the rollups dropped in this run, as `lists_dropped`.
    pub(crate) lists_dropped: AtomicU64,
    /// Why a seal of the rollups waits, where one does.
    rollups_waits: Mutex<Option<String>>,
    /// Why the rollups write nothing in this run.
    rollups_stopped: Mutex<Option<String>>,
    /// The oldest month file of the rollups that a prune by room kept in this run, in memory mode.
    rollups_from: Mutex<Option<(i32, u8)>>,
    /// The past days that owe their daily lists, as the writer last published them.
    lists_owed: Mutex<Option<crate::rollup::ListsOwed>>,
    /// The epoch of the redaction. A job adds 1 to it at its step 2, so that each send of the
    /// epoch before it is kept or counted before the line of the job.
    epoch: AtomicU64,
    /// The sends of each of the last two epochs that the intake has not kept or counted yet.
    inflight: [AtomicU64; 2],
    /// The barrier of the reads of the flow: set from the start of a run while the job file of a
    /// redaction can exist, and while the job writes. The second phase of the start claims it,
    /// once ([`Self::barrier`]).
    barrier: OnceLock<Arc<crate::reads::Barrier>>,
    /// The sink of damage of the run: each start, each try again of a start, the start of the
    /// rollups and each read record into it, so the health lists each piece of evidence once.
    pub(crate) damaged: Arc<crate::segment::Damaged>,
    /// The slot of the view of the open hour, which the writer publishes into and the stats of
    /// the flow read.
    pub(crate) views: Arc<crate::stats::ViewSlot>,
    /// The starts of the process that went on with the job of a redaction from step 1.
    pub(crate) redaction_starts: AtomicU32,
    /// Why the job of a redaction stopped in this run at its step 1.
    redaction_stopped: Mutex<Option<String>>,
    /// Why the job of a redaction waits now, where it does and no stall stands.
    redaction_waits: Mutex<Option<String>>,
    /// The most that `pending` held.
    #[cfg(test)]
    pub(crate) peak: AtomicUsize,
    /// What a test runs on the writer, once, in its next wait for a turn.
    #[cfg(test)]
    pub(crate) on_writer: Mutex<Option<OnWriter>>,
    /// The items that the queue took, and those that the intake has kept or dropped.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(crate) sent: AtomicUsize,
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(crate) handled: AtomicUsize,
    /// The rows that the intake took and holds open, which no snapshot shows yet.
    #[cfg(test)]
    pub(crate) open_rows: AtomicUsize,
    /// The kinds of the next frames that the writer finds it cannot encode, each once.
    #[cfg(test)]
    pub(crate) unencodable: Mutex<Vec<crate::frame::Kind>>,
    /// The kinds of the next frames before which the writer seals its open segment by the rule of
    /// its size, each once.
    #[cfg(test)]
    pub(crate) seal_before: Mutex<Vec<crate::frame::Kind>>,
    /// What the writer runs out of the lock of the state where it waits with nothing due at the
    /// time of the clock: in a turn of the run, and between two tries of the start.
    #[cfg(test)]
    pub(crate) idle: Hook,
    /// What the intake runs once its drain at a stop ended, before it tells the writer.
    #[cfg(test)]
    pub(crate) after_drain: Hook,
    /// What the intake runs before each read of the queue at a stop.
    #[cfg(test)]
    pub(crate) each_read: Hook,
    /// What a send runs once it counted its item in `queued`, before its second look at `closed`.
    #[cfg(test)]
    pub(crate) admitted: Hook,
    /// What a send runs once its second look at `closed` let it in, before it hands its item to the
    /// queue.
    #[cfg(test)]
    pub(crate) let_in: Hook,
    /// What a send runs before it counts an item that the queue refused.
    #[cfg(test)]
    pub(crate) refused: Hook,
    /// What the writer runs in a flush before its sync.
    #[cfg(test)]
    pub(crate) before_sync: Hook,
    /// What the writer runs at the end of the limit, after the sync of what it wrote.
    #[cfg(test)]
    pub(crate) end_turn: Hook,
    /// What the writer and the intake run in each publish of a snapshot, after its swap and
    /// inside the lock of the state.
    #[cfg(test)]
    pub(crate) on_publish: Hook,
    /// What the writer runs in a roll once the seal is on the disk, before the catalog takes it.
    #[cfg(test)]
    pub(crate) before_seal_feed: Hook,
    /// What the writer runs in a roll once the catalog took the seal, before the next segment
    /// opens.
    #[cfg(test)]
    pub(crate) after_seal_feed: Hook,
    /// What a count of the rows that carry a value runs between its read of the snapshot and its
    /// read of the catalog.
    #[cfg(test)]
    pub(crate) in_carrying: Hook,
    /// How many times a stop past its limit looked whether the writer is late.
    #[cfg(test)]
    pub(crate) past_looks: AtomicUsize,
    /// What a stop past its limit runs after each look, before it waits again.
    #[cfg(test)]
    pub(crate) past_look: Hook,
    /// What a stop within its limit runs before each wait.
    #[cfg(test)]
    pub(crate) within_wait: Hook,
    /// The bound of the drain of the leases of the reads at a stop, which a test can make short.
    #[cfg(test)]
    pub(crate) drain_limit: std::sync::Mutex<Duration>,
    /// What the writer runs in a flush for each counts frame, before its append.
    #[cfg(test)]
    pub(crate) in_counts: Hook,
    /// What a page of the reads runs once its walk is built, before the check that it stands.
    #[cfg(test)]
    pub(crate) in_page: Hook,
    /// What a page of the reads runs before each walk takes its snapshot.
    #[cfg(test)]
    pub(crate) before_snapshot: Hook,
    /// What the intake runs in a run before each wait for the queue.
    #[cfg(test)]
    pub(crate) before_wait: Hook,
    /// What the writer runs in its take, once it set its marks and before it takes the drops.
    #[cfg(test)]
    pub(crate) before_drops: Hook,
    /// What the intake runs in a panic once it marked the panic, before it counts the queue.
    #[cfg(test)]
    pub(crate) after_mark: Hook,
    /// What the intake runs once it took an item off the queue, before the shared state holds it.
    #[cfg(test)]
    pub(crate) in_take: Hook,
    /// Right after the encode of a frame in the open segment, before its check, on the writer.
    #[cfg(test)]
    pub(crate) after_encode: Hook,
    /// What the writer runs after a panic, in the step on the disk that writes the first gap.
    #[cfg(test)]
    pub(crate) in_recovery: Hook,
    /// The writer wrote the first gap of a panic, or failed to.
    #[cfg(test)]
    pub(crate) recovered: AtomicBool,
    /// The turns of the writer that left a frame for the next turn, for want of the room of a retry.
    #[cfg(test)]
    pub(crate) splits: AtomicUsize,
    /// The last thread of the flow counted what no sync covers.
    #[cfg(test)]
    counted_at_end: AtomicBool,
    /// What the writer runs in the steps of a redaction.
    #[cfg(test)]
    pub(crate) redaction_hooks: RedactionHooks,
}

/// What the writer runs in the steps of a redaction, for the tests.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct RedactionHooks {
    /// After the turn of the requests took the hold, before the choice of the first request.
    pub(crate) after_hold: Hook,
    /// After a request is set written, before its write.
    pub(crate) before_write: Hook,
    /// Just before the replace of the job file of a request, once the barrier is set for a new
    /// job.
    pub(crate) before_replace: Hook,
    /// After the refusal of a replace of the job file that failed, before the answer.
    pub(crate) after_failed_replace: Hook,
    /// Where a step of the job waits, as a lease of the reads is out.
    pub(crate) lease_waits: Hook,
    /// Once the results of a job that ended are published and the waits woken.
    pub(crate) after_publish: Hook,
    /// Where the writer looked at what a job waits for, and before it waits.
    pub(crate) before_wait: Hook,
    /// In a send, once it counted in its epoch, before it reads the epoch again.
    pub(crate) in_enter: Hook,
    /// After the job wrote its boundary, before the close of its hour.
    pub(crate) after_boundary: Hook,
    /// In step 3.3, under the hold and with the intake paused, before its flushes.
    pub(crate) in_step_three: Hook,
    /// In step 4, after the `.new` of a segment, before the check of its path.
    pub(crate) before_check: Hook,
    /// In step 4, before the check of the path of a file that this build cannot clear and its
    /// delete: a segment of a later version or damaged, or a damaged month file.
    pub(crate) before_remove: Hook,
    /// In step 4, before the roll of the reserve of a split.
    pub(crate) before_roll: Hook,
    /// In step 4, after the write of the reserve of a split into the job.
    pub(crate) after_reserve: Hook,
    /// In step 4, once the places of the parts of a split are in the job, before the first part.
    pub(crate) before_parts: Hook,
    /// In step 4, after the rename of each part of a split past the first.
    pub(crate) after_part: Hook,
    /// In step 4, after the rename of the first part of a split, before the write of the cursor.
    pub(crate) after_first: Hook,
    /// The reads of a segment that step 4 began.
    pub(crate) segment_reads: std::sync::atomic::AtomicUsize,
    /// In step 4, under the hold, before the read of a month file for its rewrite.
    pub(crate) before_month: Hook,
    /// After step 4, before a pass of the daily lists that a job owes reads what the rollups owe:
    /// the day that ended is closed by then.
    pub(crate) before_lists: Hook,
    /// For each pass over the daily lists that a job owes after its step 4: whether it wrote every
    /// day that was owed.
    pub(crate) lists_paid: Mutex<Vec<bool>>,
    /// In step 3.6, after the seal and its open of the next segment, before the boundary.
    pub(crate) after_seal: Hook,
    /// The numbers of the segments that the rollups knew before and after the last delete of a
    /// numbered segment by step 1 while they ran.
    pub(crate) step_one_forgot: Mutex<Option<(Vec<u64>, Vec<u64>)>>,
    /// For each start of the rollups that step 1 owed: whether the health still gave the reason
    /// of their stop as it began.
    pub(crate) owed_starts: Mutex<Vec<bool>>,
    /// The operation of each failed try of a job after its seal, in order.
    pub(crate) tries: Mutex<Vec<String>>,
    /// The segment of each warning of a wait for room of step 4, in order.
    pub(crate) room_warnings: Mutex<Vec<u64>>,
    /// The words of the health of each wait for room of step 4, in order.
    pub(crate) room_reasons: Mutex<Vec<String>>,
    /// In step 4, after the check of room of one trailer passed, before the write of its `.new`.
    pub(crate) before_new: Hook,
    /// The bytes of the need of the last check of room of one trailer that passed.
    pub(crate) last_need: std::sync::atomic::AtomicU64,
    /// The gate of step 5: shut by default, so a job waits after step 4 with no turn but its
    /// debts, until a test lets it finish.
    pub(crate) let_finish: AtomicBool,
    /// In step 6, after the change-over write, before the results and the tickets are published.
    pub(crate) before_publish: Hook,
    /// In step 6, once its debts are paid, before the take of its hold.
    pub(crate) before_finish: Hook,
    /// The times that a wait for a ticket went to sleep until a wake of the state.
    pub(crate) waits: std::sync::atomic::AtomicUsize,
}

/// A step that a test runs on the writer, with the writer.
#[cfg(test)]
pub(crate) type OnWriter = Box<dyn FnOnce(&mut super::writer::Writer) + Send>;

/// A step that a test runs on a thread of the flow: once, or at each turn until the test clears it.
/// A hook with no step costs one atomic read, so a hook on the query path does not slow it.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Hook(Mutex<Option<Step>>, AtomicBool);

#[cfg(test)]
enum Step {
    Once(Box<dyn FnOnce() + Send>),
    Every(Box<dyn FnMut() + Send>),
}

#[cfg(test)]
impl Hook {
    /// Run `step` at the next turn alone.
    pub(crate) fn set(&self, step: impl FnOnce() + Send + 'static) {
        let mut slot = self.slot();
        *slot = Some(Step::Once(Box::new(step)));
        self.1.store(true, Ordering::Release);
    }

    /// Run `step` at each turn until [`Self::clear`].
    pub(crate) fn every(&self, step: impl FnMut() + Send + 'static) {
        let mut slot = self.slot();
        *slot = Some(Step::Every(Box::new(step)));
        self.1.store(true, Ordering::Release);
    }

    /// Run no step any more. A step holds what the test gave it, such as a feed, until then.
    pub(crate) fn clear(&self) {
        let mut slot = self.slot();
        *slot = None;
        self.1.store(false, Ordering::Release);
    }

    /// Whether a step waits to run.
    pub(crate) fn armed(&self) -> bool {
        self.1.load(Ordering::Acquire)
    }

    /// Run the step, if one waits. A step of one turn leaves the hook disarmed, under the lock of
    /// its slot, so a [`Self::set`] that comes meanwhile keeps its step and its flag.
    pub(crate) fn run(&self) {
        if !self.1.load(Ordering::Acquire) {
            return;
        }
        let step = {
            let mut slot = self.slot();
            let step = slot.take();
            if !matches!(step, Some(Step::Every(_))) {
                self.1.store(false, Ordering::Release);
            }
            step
        };
        match step {
            Some(Step::Once(step)) => step(),
            Some(Step::Every(mut step)) => {
                step();
                self.slot().get_or_insert(Step::Every(step));
            }
            None => {}
        }
    }

    fn slot(&self) -> MutexGuard<'_, Option<Step>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
impl std::fmt::Debug for Hook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hook")
    }
}

/// The `Debug` of the shared state holds no row and no snapshot: only its counts and its states.
impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared")
            .field("queued", &self.queued.load(Ordering::Acquire))
            .field("queued_bytes", &self.queued_bytes.load(Ordering::Acquire))
            .field("stopping", &self.stopping.load(Ordering::Acquire))
            .field("stopped", &self.stopped.get().is_some())
            .field("epoch", &self.epoch.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl Shared {
    /// The step that a test set to run on the writer, taken once.
    #[cfg(test)]
    pub(crate) fn take_on_writer(&self) -> Option<OnWriter> {
        self.on_writer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    pub(crate) fn new(clock: Clock) -> Self {
        Self {
            state: Mutex::new(State::default()),
            turned: Condvar::new(),
            snapshot: Mutex::new(Arc::new(Snapshot::default())),
            clock,
            switches: Switches::default(),
            serial: std::num::NonZeroU64::MIN.saturating_add(FLOWS.fetch_add(1, Ordering::Relaxed)),
            pending: AtomicUsize::new(0),
            queued: AtomicUsize::new(0),
            queued_bytes: AtomicUsize::new(0),
            head: AtomicU64::new(0),
            behind: AtomicU64::new(0),
            dropped: Dropped::default(),
            stopping: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            stop_by: AtomicU64::new(u64::MAX),
            writer_ended: AtomicBool::new(false),
            in_step: AtomicBool::new(false),
            step_ended: AtomicU64::new(0),
            threads: AtomicUsize::new(2),
            stopped: OnceLock::new(),
            panicked: OnceLock::new(),
            taken: Marks::default(),
            in_hand: Marks::default(),
            in_open: Marks::default(),
            starting: AtomicBool::new(true),
            seal_waits: AtomicBool::new(false),
            no_room: AtomicBool::new(false),
            appends_short: AtomicBool::new(false),
            retained: Mutex::new(None),
            late_dropped: AtomicU64::new(0),
            lists_dropped: AtomicU64::new(0),
            rollups_waits: Mutex::new(None),
            rollups_stopped: Mutex::new(None),
            rollups_from: Mutex::new(None),
            lists_owed: Mutex::new(None),
            epoch: AtomicU64::new(0),
            inflight: [AtomicU64::new(0), AtomicU64::new(0)],
            barrier: OnceLock::new(),
            damaged: Arc::new(crate::segment::Damaged::new()),
            views: Arc::default(),
            redaction_starts: AtomicU32::new(0),
            redaction_stopped: Mutex::new(None),
            redaction_waits: Mutex::new(None),
            #[cfg(test)]
            peak: AtomicUsize::new(0),
            #[cfg(test)]
            on_writer: Mutex::new(None),
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            sent: AtomicUsize::new(0),
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            handled: AtomicUsize::new(0),
            #[cfg(test)]
            open_rows: AtomicUsize::new(0),
            #[cfg(test)]
            unencodable: Mutex::new(Vec::new()),
            #[cfg(test)]
            seal_before: Mutex::new(Vec::new()),
            #[cfg(test)]
            idle: Hook::default(),
            #[cfg(test)]
            after_drain: Hook::default(),
            #[cfg(test)]
            each_read: Hook::default(),
            #[cfg(test)]
            admitted: Hook::default(),
            #[cfg(test)]
            let_in: Hook::default(),
            #[cfg(test)]
            refused: Hook::default(),
            #[cfg(test)]
            before_sync: Hook::default(),
            #[cfg(test)]
            end_turn: Hook::default(),
            #[cfg(test)]
            on_publish: Hook::default(),
            #[cfg(test)]
            before_seal_feed: Hook::default(),
            #[cfg(test)]
            after_seal_feed: Hook::default(),
            #[cfg(test)]
            in_carrying: Hook::default(),
            #[cfg(test)]
            redaction_hooks: RedactionHooks::default(),
            #[cfg(test)]
            past_looks: AtomicUsize::new(0),
            #[cfg(test)]
            past_look: Hook::default(),
            #[cfg(test)]
            within_wait: Hook::default(),
            #[cfg(test)]
            drain_limit: std::sync::Mutex::new(crate::reads::READ_TIME),
            #[cfg(test)]
            in_counts: Hook::default(),
            #[cfg(test)]
            in_page: Hook::default(),
            #[cfg(test)]
            before_snapshot: Hook::default(),
            #[cfg(test)]
            before_wait: Hook::default(),
            #[cfg(test)]
            before_drops: Hook::default(),
            #[cfg(test)]
            after_mark: Hook::default(),
            #[cfg(test)]
            in_take: Hook::default(),
            #[cfg(test)]
            after_encode: Hook::default(),
            #[cfg(test)]
            in_recovery: Hook::default(),
            #[cfg(test)]
            recovered: AtomicBool::new(false),
            #[cfg(test)]
            splits: AtomicUsize::new(0),
            #[cfg(test)]
            counted_at_end: AtomicBool::new(false),
        }
    }

    /// Count a send in the epoch of now, and give that epoch: the send carries it in its item, and
    /// gives it back by [`Self::leave_epoch`] once the intake kept the item or counted it lost.
    /// A send that finds that the epoch changed between its two reads takes its count back and
    /// tries again, so its count is never in an epoch that a job already bumped past.
    pub(crate) fn enter_epoch(&self) -> u64 {
        loop {
            let epoch = self.epoch.load(Ordering::SeqCst);
            let count = &self.inflight[slot(epoch)];
            count.fetch_add(1, Ordering::SeqCst);
            #[cfg(test)]
            self.redaction_hooks.in_enter.run();
            if self.epoch.load(Ordering::SeqCst) == epoch {
                return epoch;
            }
            // The count goes back as any count does, so a job that waits for this epoch wakes.
            self.leave_epoch(epoch);
        }
    }

    /// Give back the count of a send of `epoch`. The send that takes the count of an epoch that a
    /// job bumped past to 0 wakes the writer. It takes no lock, so a writer that holds the state
    /// never holds a query: a wake that the writer misses costs it one tick of its drain.
    pub(crate) fn leave_epoch(&self, epoch: u64) {
        let was = self.inflight[slot(epoch)].fetch_sub(1, Ordering::SeqCst);
        if was == 1 && self.epoch.load(Ordering::SeqCst) != epoch {
            // With no lock: the query path never waits for the state. A wake that comes before
            // the writer waits is lost, and the writer looks at the drain again at its next look.
            self.turned.notify_all();
        }
    }

    /// The epoch of the sends now, for a test.
    #[cfg(test)]
    pub(crate) fn epoch_now(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    /// Add 1 to the epoch, and give the epoch before it, whose sends the job waits for.
    pub(crate) fn bump_epoch(&self) -> u64 {
        self.epoch.fetch_add(1, Ordering::SeqCst)
    }

    /// Whether each send of `epoch` was kept or counted.
    pub(crate) fn epoch_drained(&self, epoch: u64) -> bool {
        self.inflight[slot(epoch)].load(Ordering::SeqCst) == 0
    }

    /// Why the job of a redaction stopped in this run, where it did.
    pub(crate) fn redaction_stopped(&self) -> Option<String> {
        self.redaction_stopped
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The job of a redaction stops in this run for `why`. The first reason stays.
    pub(crate) fn stop_redaction(&self, why: String) {
        self.redaction_stopped
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert(why);
    }

    /// Why the job of a redaction waits now, where it does.
    pub(crate) fn redaction_waits(&self) -> Option<String> {
        self.redaction_waits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The job of a redaction waits for `why`, or waits no more.
    pub(crate) fn set_redaction_waits(&self, why: Option<String>) {
        *self
            .redaction_waits
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = why;
    }

    /// The oldest month file of the rollups that a prune by room kept in this run, where one ran.
    pub(crate) fn rollups_from(&self) -> Option<(i32, u8)> {
        *self
            .rollups_from
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The past days that owe their daily lists, as the writer last published them.
    pub(crate) fn lists_owed(&self) -> Option<crate::rollup::ListsOwed> {
        *self
            .lists_owed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The writer publishes what the daily lists owe now.
    pub(crate) fn set_lists_owed(&self, owed: Option<crate::rollup::ListsOwed>) {
        *self
            .lists_owed
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = owed;
    }

    /// A prune by room kept the month files from `month` on.
    pub(crate) fn set_rollups_from(&self, month: Option<(i32, u8)>) {
        if month.is_some() {
            *self
                .rollups_from
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = month;
        }
    }

    /// Why the rollups write nothing in this run, where they do not.
    pub(crate) fn rollups_stopped(&self) -> Option<String> {
        self.rollups_stopped
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The rollups write nothing more in this run, for `why`, unless they start again: the first
    /// reason stays.
    pub(crate) fn stop_rollups(&self, why: String) {
        self.rollups_stopped
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert(why);
    }

    /// The rollups write nothing in this run, for `why` in place of the reason before it, in one
    /// take of the lock: so the health never reads them as running between the two.
    pub(crate) fn restop_rollups(&self, why: String) {
        *self
            .rollups_stopped
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(why);
    }

    /// The rollups start again, as step 1 of a redaction deleted the segment that stopped them.
    pub(crate) fn rollups_again(&self) {
        *self
            .rollups_stopped
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// The barrier of the reads of the flow. Before the second phase of the start claims the
    /// root, it is a barrier that is shut for good and owns no root, so a read then fails closed.
    pub(crate) fn barrier(&self) -> &Arc<crate::reads::Barrier> {
        self.barrier.get().unwrap_or(&CLOSED)
    }

    /// Set the barrier that the start claimed. It is set once: a second set keeps the first.
    pub(crate) fn set_barrier(&self, barrier: crate::reads::Barrier) {
        let _ = self.barrier.set(Arc::new(barrier));
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The lock of the state, where no thread holds it now.
    pub(crate) fn try_lock(&self) -> Option<MutexGuard<'_, State>> {
        match self.state.try_lock() {
            Ok(state) => Some(state),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }

    /// Wait on `turned` for `limit` at most.
    pub(crate) fn wait<'s>(
        &'s self,
        state: MutexGuard<'s, State>,
        limit: Duration,
    ) -> MutexGuard<'s, State> {
        self.turned
            .wait_timeout(state, limit)
            .unwrap_or_else(PoisonError::into_inner)
            .0
    }

    /// Set the snapshot of `state`, inside its lock, so a chunk and the frame of its rows change
    /// places in one swap. The dictionary of the names goes with it only where it holds the names
    /// of the last frame of the snapshot: a step that sets the frames alone, as the read of the
    /// disk after a panic, leaves the reads to the blooms of the frames.
    pub(crate) fn publish(&self, state: &State) {
        let snapshot = Arc::new(Snapshot {
            chunks: state.chunks.clone(),
            synced: state.synced,
            segment: state.segment,
            frames: state.frames.clone(),
            names: state.names.covering(state.segment, &state.frames),
        });
        *self.snapshot.lock().unwrap_or_else(PoisonError::into_inner) = snapshot;
        #[cfg(test)]
        self.on_publish.run();
    }

    /// The snapshot that the intake or the writer published last.
    pub(crate) fn snapshot(&self) -> Arc<Snapshot> {
        Arc::clone(&self.snapshot.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub(crate) fn add_pending(&self, bytes: usize) {
        let held = self.pending.fetch_add(bytes, Ordering::AcqRel);
        #[cfg(test)]
        self.peak.fetch_max(held + bytes, Ordering::AcqRel);
        #[cfg(not(test))]
        let _ = held;
    }

    /// Free `bytes` of what waits, and wake the intake that waits for room.
    pub(crate) fn free_pending(&self, bytes: usize) {
        let _ = self
            .pending
            .try_update(Ordering::AcqRel, Ordering::Acquire, |pending| {
                Some(pending.saturating_sub(bytes))
            });
        self.turned.notify_all();
    }

    pub(crate) fn rollups_waits(&self) -> Option<String> {
        self.rollups_waits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Why a seal of the rollups waits, or none where none does.
    pub(crate) fn set_rollups_waits(&self, why: Option<String>) {
        *self
            .rollups_waits
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = why;
    }

    pub(crate) fn pending(&self) -> usize {
        self.pending.load(Ordering::Acquire)
    }

    pub(crate) fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }

    /// Whether both threads of the flow ended, and the last one counted what no sync covers.
    #[cfg(test)]
    pub(crate) fn threads_ended(&self) -> bool {
        self.counted_at_end.load(Ordering::Acquire)
    }

    /// Whether a test asked the writer to seal its open segment before the next frame of `kind`.
    #[cfg(test)]
    pub(crate) fn seals_before(&self, kind: crate::frame::Kind) -> bool {
        let mut kinds = self
            .seal_before
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match kinds.iter().position(|one| *one == kind) {
            Some(at) => {
                kinds.remove(at);
                true
            }
            None => false,
        }
    }

    /// Whether the next frame of `kind` is one that a test made the writer unable to encode.
    #[cfg(test)]
    pub(crate) fn unencodable(&self, kind: crate::frame::Kind) -> bool {
        let mut kinds = self
            .unencodable
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match kinds.iter().position(|one| *one == kind) {
            Some(at) => {
                kinds.remove(at);
                true
            }
            None => false,
        }
    }

    /// Run `step` on the disk: a stop past its limit does not wait for it.
    pub(crate) fn on_disk<T>(&self, step: impl FnOnce() -> T) -> T {
        /// Ends the step as it drops, also in a panic.
        struct OnDisk<'s>(&'s Shared);
        impl Drop for OnDisk<'_> {
            fn drop(&mut self) {
                let ended = super::micros(self.0.clock.mono());
                self.0.step_ended.fetch_max(ended, Ordering::AcqRel);
                self.0.in_step.store(false, Ordering::Release);
            }
        }
        self.in_step.store(true, Ordering::Release);
        let _step = OnDisk(self);
        step()
    }

    /// Whether a step on the disk runs, or ran past the limit of the stop: a stop that waits past
    /// its limit then ends late.
    pub(crate) fn late(&self) -> bool {
        self.in_step.load(Ordering::Acquire)
            || self.step_ended.load(Ordering::Acquire) > self.stop_by.load(Ordering::Acquire)
    }

    /// `at`, or the end of the limit of a stop where it comes first: a wait that a stop began
    /// ends with its limit.
    pub(crate) fn within_stop(&self, at: Duration) -> Duration {
        match self.is_stopping() {
            true => at.min(Duration::from_micros(self.stop_by.load(Ordering::Acquire))),
            false => at,
        }
    }

    /// Whether a stop came and its limit passed.
    pub(crate) fn past_stop(&self) -> bool {
        self.is_stopping()
            && super::micros(self.clock.mono()) >= self.stop_by.load(Ordering::Acquire)
    }

    /// Count `item` of `at` as lost, as `loss`: in the drops of the health and in the metric.
    pub(crate) fn lose(&self, at: i64, count: u64, loss: Loss) {
        self.dropped.record_many(&Span {
            questions: count,
            first_at: at,
            last_at: at,
        });
        loss.count(count);
    }

    /// The end of a thread of the flow. The last one counts each row and count that it holds and
    /// that no sync covers as lost, so no item goes with no count.
    pub(crate) fn end_thread(&self) {
        if self.threads.fetch_sub(1, Ordering::AcqRel) != 1 {
            return;
        }
        let loss = match self.stopped.get() {
            Some(_) => Loss::WriteFailed,
            None => Loss::LogOff,
        };
        let mut state = self.lock();
        let synced = state.synced.unwrap_or(0);
        let chunks = std::mem::take(&mut state.chunks);
        let unsynced = chunks.iter().flat_map(|chunk| chunk.rows.iter());
        let mut lost = 0;
        for row in state
            .unnumbered
            .iter()
            .chain(unsynced.filter(|row| row.id() > synced))
        {
            self.dropped.record(row.at());
            lost += 1;
        }
        state.unnumbered.clear();
        loss.count(lost);
        let counts = std::mem::take(&mut state.counts);
        for (hour, queries) in counts.queries() {
            self.lose(hour, queries, loss);
        }
        if lost > 0 || !counts.is_empty() {
            tracing::warn!(target: TARGET, rows = lost, "the query log ended with items that no sync covers, and counts them as dropped");
        }
        #[cfg(test)]
        self.counted_at_end.store(true, Ordering::Release);
    }
}

/// The count of `inflight` that the sends of `epoch` take.
const fn slot(epoch: u64) -> usize {
    match epoch % 2 {
        0 => 0,
        _ => 1,
    }
}
