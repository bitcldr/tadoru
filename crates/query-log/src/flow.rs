//! The way of an item from the query path to the disk: the bounded queue, the intake thread and
//! the writer thread of the segment log.
//!
//! The query path never waits for the log. A query thread hands its row, or the count of a
//! question that the log keeps no row of, to a bounded queue with `try_send`, and goes on. It
//! takes no lock that the intake or the writer holds: it counts its item in atomics alone. A full
//! queue drops the item and counts it.
//!
//! The intake takes the items off the queue, in memory alone, and touches no file. It gives each
//! row its id, groups the counts by their hour, and publishes the rows that wait as a snapshot for
//! the readers, each second and at each 256 rows. The writer is the one writer of the files of the
//! log: it encodes, appends and syncs the rows and the counts that wait. All that waits for a sync
//! has one bound, [`PENDING_BYTES`]: past it the intake takes no more items, the queue fills, and
//! items drop. So a disk that stalls never grows the memory, and never holds a query.

#[expect(
    dead_code,
    reason = "the flow of the next commit starts on the clock of the system"
)]
mod clock;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the writer of the next commit takes the groups")
)]
mod counts;
mod held;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the flow of the next commit starts the intake")
)]
mod intake;
#[expect(dead_code, reason = "the writer of the next commit reads the state")]
mod shared;

#[cfg(test)]
mod counts_tests;
#[cfg(test)]
mod held_tests;
#[cfg(test)]
mod intake_tests;
#[cfg(test)]
pub(crate) mod testing;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{SyncSender, TrySendError};
use std::time::Duration;

pub use held::Held;
pub use shared::{Chunk, Snapshot};

use crate::counted::QueryCount;
use crate::row::QueryRow;
use crate::writer::Loss;
use shared::Shared;

/// The items that the queue holds: the depth of the queue of today.
pub const QUEUE_DEPTH: usize = crate::QUEUE_DEPTH;

/// The bytes that the items of the queue hold, by an upper bound of each.
pub const QUEUE_BYTES: usize = 16 << 20;

/// The bound of all that waits for a sync, by its size in memory: the rows that wait, the count
/// groups that wait, and the frames of a retry.
pub const PENDING_BYTES: usize = 8 << 20;

/// How often the writer appends a frame of the rows that wait and a counts frame.
pub const FLUSH_EVERY: Duration = Duration::from_secs(60);

/// The rows that make the writer flush before [`FLUSH_EVERY`], and the most rows of a frame.
pub const FLUSH_ROWS: usize = 4096;

/// The bytes of the rows in their encoded form that make the writer flush before
/// [`FLUSH_EVERY`], and the most of a frame.
pub const FLUSH_BYTES: usize = 4 << 20;

/// The rows at which the intake publishes the rows that wait, before [`PUBLISH_EVERY`].
pub const PUBLISH_ROWS: usize = 256;

/// How often the intake publishes the rows that wait.
pub const PUBLISH_EVERY: Duration = Duration::from_secs(1);

/// What a query thread hands to the queue.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "a row is nearly every item, so a box would add an allocation per query and save nothing"
)]
pub(crate) enum What {
    Row(QueryRow),
    Count(QueryCount),
    /// Nothing: it wakes the intake at a stop.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the flow of the next commit stops the intake")
    )]
    Wake,
}

/// An item of the queue: what it holds, when the query thread sent it by the monotonic clock of
/// the flow, in microseconds, and its bytes for [`QUEUE_BYTES`].
#[derive(Debug)]
pub(crate) struct Item {
    pub(crate) what: What,
    pub(crate) stamp: u64,
    pub(crate) bytes: usize,
}

/// The handle of the query path. It never waits.
#[derive(Debug, Clone)]
pub struct Feed {
    items: SyncSender<Item>,
    shared: Arc<Shared>,
}

impl Feed {
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the flow of the next commit makes the feed")
    )]
    pub(crate) const fn new(items: SyncSender<Item>, shared: Arc<Shared>) -> Self {
        Self { items, shared }
    }

    /// Hand one answered query to the log, or drop it and count it.
    pub fn record(&self, row: QueryRow) {
        let (at, bytes) = (row.at(), row.queue_bytes());
        self.send(What::Row(row), at, bytes);
    }

    /// Hand the count of a question that the log keeps no row of, or drop it and count it.
    pub fn count(&self, count: QueryCount) {
        let bytes = std::mem::size_of::<QueryCount>();
        self.send(What::Count(count), count.at(), bytes);
    }

    /// Wake the intake, where the queue has room.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the flow of the next commit stops the intake")
    )]
    pub(crate) fn wake(&self) {
        let _ = self.items.try_send(Item {
            what: What::Wake,
            stamp: 0,
            bytes: 0,
        });
    }

    fn send(&self, what: What, at: i64, bytes: usize) {
        let shared = &self.shared;
        let held = shared.queued_bytes.fetch_add(bytes, Ordering::AcqRel);
        if held.saturating_add(bytes) > QUEUE_BYTES {
            shared.queued_bytes.fetch_sub(bytes, Ordering::AcqRel);
            return self.lose(Loss::QueueFull, at);
        }
        let stamp = micros(shared.clock.mono());
        if shared.queued.fetch_add(1, Ordering::AcqRel) == 0 {
            shared.head.fetch_max(stamp, Ordering::AcqRel);
        }
        let lost = match self.items.try_send(Item { what, stamp, bytes }) {
            Ok(()) => return,
            Err(TrySendError::Full(_)) => Loss::QueueFull,
            Err(TrySendError::Disconnected(_)) => Loss::LogOff,
        };
        shared.queued.fetch_sub(1, Ordering::AcqRel);
        shared.queued_bytes.fetch_sub(bytes, Ordering::AcqRel);
        self.lose(lost, at);
    }

    /// Count an item of `at` that the log lost by `loss`.
    fn lose(&self, loss: Loss, at: i64) {
        self.shared.dropped.record(at);
        if loss == Loss::QueueFull {
            self.shared.dropped.queue_was_full();
        }
        loss.count(1);
    }
}

/// `duration` in whole microseconds.
pub(crate) fn micros(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}
