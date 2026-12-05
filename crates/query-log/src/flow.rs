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
    reason = "the intake of the next commit counts the questions"
)]
mod counts;
#[expect(
    dead_code,
    reason = "the intake of the next commit makes the rows that wait"
)]
mod held;

#[cfg(test)]
mod counts_tests;
#[cfg(test)]
mod held_tests;
#[cfg(test)]
pub(crate) mod testing;

use std::time::Duration;

pub use held::Held;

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
