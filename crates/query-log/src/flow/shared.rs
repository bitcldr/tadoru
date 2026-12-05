//! What the intake and the writer share: the rows that wait in their chunks, the count groups, the
//! ids, and the snapshot that they publish for the readers.
//!
//! The intake and the writer each take the lock of [`State`] for a short change in memory, and
//! never across a write, a sync, a reservation or a start. A reader takes only the lock of the
//! snapshot, for the clone of an `Arc`. No query thread takes either: it only counts its item in
//! the atomics of the queue.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use super::clock::Clock;
use super::counts::Counts;
use super::held::Held;
use crate::Switches;
use crate::frame::IndexEntry;
use crate::part::Ids;
use crate::writer::Dropped;

/// Rows that wait, published together: at most 256, their ids rising with no hole.
#[derive(Debug)]
pub struct Chunk {
    pub(crate) rows: Vec<Held>,
    /// The bytes of the rows in memory.
    pub(crate) bytes: usize,
    /// When the intake took the first of them, by the monotonic clock.
    pub(crate) taken: Duration,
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
/// disk, or past it and in exactly one chunk.
#[derive(Debug, Default, Clone)]
pub struct Snapshot {
    pub(crate) chunks: Vec<Arc<Chunk>>,
    pub(crate) synced: Option<u64>,
    pub(crate) segment: Option<u64>,
    pub(crate) frames: Vec<Arc<[IndexEntry]>>,
}

impl Snapshot {
    /// The rows that wait, their ids rising.
    pub fn waiting(&self) -> impl Iterator<Item = &Held> {
        self.chunks.iter().flat_map(|chunk| chunk.rows.iter())
    }

    /// The last id of the rows that a sync covered in this run.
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
    /// chunks is in one of them, or in a sealed segment before it.
    pub fn frames(&self) -> impl Iterator<Item = &IndexEntry> {
        self.frames.iter().flat_map(|frames| frames.iter())
    }
}

/// The state behind the lock that the intake and the writer share.
#[derive(Debug, Default)]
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
    /// The intake drained the queue at a stop, and takes no more items.
    pub(crate) drained: bool,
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

/// What the query path, the intake, the writer and the readers share.
#[derive(Debug)]
pub(crate) struct Shared {
    pub(crate) state: Mutex<State>,
    /// The writer waits here for rows, and the intake for room.
    pub(crate) turned: Condvar,
    snapshot: Mutex<Arc<Snapshot>>,
    pub(crate) clock: Clock,
    pub(crate) switches: Switches,
    /// The bytes of all that waits for a sync: the rows and the count groups.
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
    /// Why the writer writes nothing more until a restart.
    pub(crate) stopped: OnceLock<String>,
    /// The writer has not passed the start of its run yet.
    pub(crate) starting: AtomicBool,
    /// The most that `pending` held.
    #[cfg(test)]
    pub(crate) peak: AtomicUsize,
}

impl Shared {
    pub(crate) fn new(clock: Clock) -> Self {
        Self {
            state: Mutex::new(State::default()),
            turned: Condvar::new(),
            snapshot: Mutex::new(Arc::new(Snapshot::default())),
            clock,
            switches: Switches::default(),
            pending: AtomicUsize::new(0),
            queued: AtomicUsize::new(0),
            queued_bytes: AtomicUsize::new(0),
            head: AtomicU64::new(0),
            behind: AtomicU64::new(0),
            dropped: Dropped::default(),
            stopping: AtomicBool::new(false),
            stopped: OnceLock::new(),
            starting: AtomicBool::new(true),
            #[cfg(test)]
            peak: AtomicUsize::new(0),
        }
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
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
    /// places in one swap.
    pub(crate) fn publish(&self, state: &State) {
        let snapshot = Arc::new(Snapshot {
            chunks: state.chunks.clone(),
            synced: state.synced,
            segment: state.segment,
            frames: state.frames.clone(),
        });
        *self.snapshot.lock().unwrap_or_else(PoisonError::into_inner) = snapshot;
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

    pub(crate) fn pending(&self) -> usize {
        self.pending.load(Ordering::Acquire)
    }

    pub(crate) fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }
}
