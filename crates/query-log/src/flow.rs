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

mod begin;
mod clock;
mod counts;
mod held;
mod intake;
mod panicked;
mod redact;
mod running;
mod shared;
mod writer;

#[cfg(test)]
mod aside_room_tests;
#[cfg(test)]
mod bound_tests;
#[cfg(test)]
mod client_tests;
#[cfg(test)]
mod counts_tests;
#[cfg(test)]
mod damage_tests;
#[cfg(test)]
mod feed_tests;
#[cfg(test)]
mod held_tests;
#[cfg(test)]
mod intake_tests;
#[cfg(test)]
mod names_tests;
#[cfg(test)]
mod panic_tests;
#[cfg(test)]
mod part_at_tests;
#[cfg(test)]
mod prepare_tests;
#[cfg(test)]
mod redact_tests;
#[cfg(test)]
mod restart_tests;
#[cfg(test)]
mod rollup_tests;
#[cfg(test)]
mod start_bound_tests;
#[cfg(test)]
mod stop_tests;
#[cfg(test)]
mod stored_bands_tests;
#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod transport_tests;
#[cfg(test)]
mod writer_tests;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{SyncSender, TrySendError};
use std::time::Duration;

pub use begin::START_AGAIN;
pub(crate) use clock::Clock;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use clock::Manual;
pub(crate) use running::Prepared;
pub(crate) use running::PrivacyOf;
// The bench door alone names the held rows, the chunks and the snapshot of a flow: outside it, no
// way leads from the crate to the rows that a read has not yet redacted.
#[cfg(feature = "bench-internals")]
pub use held::Held;
#[cfg(all(test, not(feature = "bench-internals")))]
pub(crate) use held::Held;
pub use redact::{Cleared, Outcome, RedactError, Ticket};
pub use running::{Flow, Health, LAG_FROM, PartAt, Settings};
#[cfg(feature = "bench-internals")]
pub use shared::{Chunk, Snapshot};
pub use writer::{CLOSE_AGAIN, SYNC_GAP};
// What the health of a flow holds: data with no reader, named here so that a caller of
// [`Flow::health`] names each field.
pub use crate::retention::{AsideRoom, Bound, Retained};
pub use crate::rollup::ListsOwed;
pub use crate::segment::{Aside, Damage, DarkBound, Evidence, More, Stayed, Uncounted};

use crate::QueryCount;
use crate::handle::Loss;
use crate::row::QueryRow;
use shared::Shared;

/// The items that the queue holds: the depth of the queue of today.
pub const QUEUE_DEPTH: usize = crate::QUEUE_DEPTH;

/// The bytes that the items of the queue hold, by an upper bound of each.
pub const QUEUE_BYTES: usize = 16 << 20;

/// The bound of all that waits for a sync, by its size in memory: the rows that wait, the count
/// groups that wait, and the frames of a retry.
pub const PENDING_BYTES: usize = 8 << 20;

/// The room of [`PENDING_BYTES`] that the frames since the last sync keep, which the open segment
/// holds for a repair: a frame of rows of [`FLUSH_BYTES`] and its header fit in it. The writer
/// appends no frame past it before a sync, and the intake takes no item past the rest.
pub const RETRY_ROOM: usize = FLUSH_BYTES + (64 << 10);

/// The bytes of all that waits past which the intake takes no item.
pub(crate) const TAKE_BOUND: usize = PENDING_BYTES - RETRY_ROOM;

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
#[expect(
    clippy::large_enum_variant,
    reason = "a row is nearly every item, so a box would add an allocation per query and save nothing"
)]
pub(crate) enum What {
    Row(QueryRow),
    Count(QueryCount),
    /// Nothing: it wakes the intake at a stop, or for the pause of a redaction.
    Wake,
}

/// The `Debug` of an item of the queue holds no name and no client: only its kind.
impl std::fmt::Debug for What {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Row(_) => "Row",
            Self::Count(_) => "Count",
            Self::Wake => "Wake",
        })
    }
}

/// An item of the queue: what it holds, when the query thread sent it by the monotonic clock of
/// the flow, in microseconds, its bytes for [`QUEUE_BYTES`], and the epoch of the redaction that
/// its send counts in. A `Wake` counts in no epoch.
#[derive(Debug)]
pub(crate) struct Item {
    pub(crate) what: What,
    pub(crate) stamp: u64,
    pub(crate) bytes: usize,
    pub(crate) epoch: u64,
}

impl Item {
    /// Give back the count of the send of this item in its epoch, as the intake kept it or
    /// counted it lost.
    pub(crate) fn done(&self, shared: &Shared) {
        if !matches!(self.what, What::Wake) {
            shared.leave_epoch(self.epoch);
        }
    }
}

/// The handle of the query path. It never waits.
#[derive(Clone)]
pub struct Feed {
    items: SyncSender<Item>,
    shared: Arc<Shared>,
}

/// The `Debug` of the handle holds no row: only the counts of the queue.
impl std::fmt::Debug for Feed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Feed")
            .field("queued", &self.shared.queued.load(Ordering::Acquire))
            .field(
                "queued_bytes",
                &self.shared.queued_bytes.load(Ordering::Acquire),
            )
            .finish_non_exhaustive()
    }
}

impl Feed {
    pub(crate) const fn new(items: SyncSender<Item>, shared: Arc<Shared>) -> Self {
        Self { items, shared }
    }

    /// Hand one answered query to the log, or drop it and count it.
    pub fn record(&self, row: QueryRow) {
        let (at, bytes) = (row.at(), row.queue_bytes());
        self.send(What::Row(row), at, bytes);
    }

    /// The count of the question that `facts` describe, under `privacy` and under the switches of
    /// the flow at this moment, with the stamp of the flow. It keeps its transport only where both
    /// let it, and the intake keeps it only where no off of `store_clients` came since.
    pub(crate) fn count_of(
        &self,
        facts: &crate::QueryFacts<'_>,
        privacy: crate::Privacy,
    ) -> QueryCount {
        self.stamped(QueryCount::new(facts, privacy))
    }

    /// [`Self::count_of`] for a count that a bench made with [`QueryCount::new`] ahead of its
    /// run: the stamp of the flow at the moment of the drive, so the bench measures the transports.
    /// A count that holds a stamp keeps it.
    #[must_use]
    #[cfg(feature = "bench-internals")]
    pub fn stamp(&self, count: QueryCount) -> QueryCount {
        self.stamped(count)
    }

    /// `count` under the switches of the flow at this moment, with the stamp of the flow. A count
    /// that holds a stamp keeps it: a new stamp would hide an off that it waited through.
    pub(crate) fn stamped(&self, count: QueryCount) -> QueryCount {
        if count.stamp.is_some() {
            return count;
        }
        let (stamp, keeps) = self.proof();
        let count = match keeps.store_clients {
            true => count,
            false => count.without_transport(),
        };
        QueryCount {
            stamp: Some(stamp),
            ..count
        }
    }

    /// The row of the query that `facts` describe, with the stamp of the flow. It holds its names
    /// and its client only where `privacy` and the switches of the flow at this moment both let
    /// each, so a row of a flow or of a caller that is off never copies the facts of its client or
    /// its names. The intake and the frame keep each group only where no off of its switch came
    /// since.
    pub(crate) fn row_of(&self, facts: crate::QueryFacts<'_>, privacy: crate::Privacy) -> QueryRow {
        let (stamp, keeps) = self.proof();
        let privacy = crate::Privacy {
            store_names: privacy.store_names && keeps.store_names,
            store_clients: privacy.store_clients && keeps.store_clients,
        };
        QueryRow {
            stamp: Some(stamp),
            ..QueryRow::new(facts, privacy)
        }
    }

    /// The proof of the flow at this moment, for a count or a row made now: its stamp, and what
    /// the flow keeps now, a client and the names. One read of the switches gives both.
    fn proof(&self) -> (crate::count::Stamp, crate::Privacy) {
        let reading = self.shared.switches.read();
        let stamp = crate::count::Stamp::of(self.shared.serial, reading);
        let keeps = crate::Privacy {
            store_names: reading.keeps_names_of(reading.names_offs),
            store_clients: reading.keeps_transport_of(reading.offs),
        };
        (stamp, keeps)
    }

    /// [`Self::record`] for a row of [`QueryRow::new`], which a test or a bench made: it takes the
    /// stamp of the flow at this moment first, so the store keeps its client and its names where
    /// the switches let them now. Each group goes where the flow keeps none of it at this moment.
    /// A row that holds a stamp keeps it.
    ///
    /// A stamp at the send hides each off that came between the making of the row and the send:
    /// a row made before an off and sent after an on keeps its client and its names. So only a fixture may send
    /// a row so, in a build of the tests or with `test-support`. The query path makes its rows
    /// with [`Self::row_of`], and [`Self::record`] does not call this.
    #[cfg(any(test, feature = "test-support"))]
    pub fn record_stamped(&self, row: QueryRow) {
        let row = match row.stamp {
            Some(_) => row,
            None => {
                let (stamp, keeps) = self.proof();
                QueryRow {
                    names: row.names.filter(|_| keeps.store_names),
                    clients: row.clients.filter(|_| keeps.store_clients),
                    stamp: Some(stamp),
                    ..row
                }
            }
        };
        self.record(row);
    }

    /// Hand the count of a question that the log keeps no row of, or drop it and count it.
    pub fn count(&self, count: QueryCount) {
        let bytes = std::mem::size_of::<QueryCount>();
        self.send(What::Count(count), count.at(), bytes);
    }

    /// The sender of the queue, for the writer to wake the intake for a pause.
    pub(crate) fn sender(&self) -> SyncSender<Item> {
        self.items.clone()
    }

    /// Wake the intake, where the queue has room.
    pub(crate) fn wake(&self) {
        let _ = self.items.try_send(Item {
            what: What::Wake,
            stamp: 0,
            bytes: 0,
            epoch: 0,
        });
    }

    fn send(&self, what: What, at: i64, bytes: usize) {
        let shared = &self.shared;
        // A send that finds the queue closed touches no count of the queue, so that the intake,
        // once it closed the queue, waits only for the sends that looked before the close.
        if shared.closed.load(Ordering::SeqCst) {
            return Self::after_the_end(shared);
        }
        // The send counts in the epoch of the redaction before it reaches the queue, so a job
        // that bumps the epoch waits for it to be kept or counted.
        let epoch = shared.enter_epoch();
        let stamp = micros(shared.clock.mono());
        if shared.queued.fetch_add(1, Ordering::SeqCst) == 0 {
            shared.head.fetch_max(stamp, Ordering::AcqRel);
        }
        #[cfg(test)]
        shared.admitted.run();
        // The item counts in `queued` before the look at `closed`: the intake closes the queue and
        // then takes items until `queued` is empty, so it takes each item that this lets in, and
        // waits for the count of each item that the queue refuses.
        if shared.closed.load(Ordering::SeqCst) {
            shared.queued.fetch_sub(1, Ordering::AcqRel);
            shared.leave_epoch(epoch);
            return Self::after_the_end(shared);
        }
        #[cfg(test)]
        shared.let_in.run();
        let held = shared.queued_bytes.fetch_add(bytes, Ordering::AcqRel);
        let lost = match held.saturating_add(bytes) > QUEUE_BYTES {
            true => Loss::QueueFull,
            false => match self.items.try_send(Item {
                what,
                stamp,
                bytes,
                epoch,
            }) {
                Ok(()) => {
                    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
                    shared.sent.fetch_add(1, Ordering::AcqRel);
                    return;
                }
                Err(TrySendError::Full(_)) => Loss::QueueFull,
                Err(TrySendError::Disconnected(_)) => Loss::LogOff,
            },
        };
        shared.queued_bytes.fetch_sub(bytes, Ordering::AcqRel);
        #[cfg(test)]
        shared.refused.run();
        // The count of the drop comes before the item leaves `queued`, so a drain that waits for
        // `queued` to empty finds the drop and writes its gap frame.
        self.lose(lost, at);
        shared.leave_epoch(epoch);
        shared.queued.fetch_sub(1, Ordering::AcqRel);
    }

    /// Count an item that came after the queue closed. The run ended: the item counts in the
    /// metric and in no gap frame, so the drain of the stop does not wait for the sends that go on
    /// after it.
    fn after_the_end(shared: &Shared) {
        #[cfg(test)]
        shared.dropped.ever.fetch_add(1, Ordering::Relaxed);
        #[cfg(not(test))]
        let _ = shared;
        Loss::LogOff.count(1);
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
