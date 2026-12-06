//! The reads of the segment log: the pages of `GET /api/queries`, on threads of their own.
//!
//! A read runs on one of [`READ_THREADS`] threads, and a read that finds no thread free is busy.
//! It takes a snapshot that the writer and the intake publish ([`Published`]): the synced frames of
//! the open segment and the rows that wait. It copies the entries of the segments of its range from
//! the first level of the index, and holds one descriptor of a segment at a time. Where a segment
//! of its copy went before the read opened it, the read starts again once with a new snapshot:
//! the rows of that segment went by retention.
//!
//! The order of a page is newest first by `at`, and by `id` among rows of the same `at`, or the
//! other way round. A frame holds its rows in the order of their ids, and `at` is near that order
//! but not always in it, so a read sorts the rows of each frame that it decodes, and merges the
//! frames and the chunks of rows that wait with a heap. A row is given only where no frame that the
//! read did not decode can hold a row before it: the certified prefix. Each page has a bound of rows
//! ([`MAX_EXAMINED`]), of time ([`READ_TIME`]), checked between frames, and of the entries of
//! frames that it holds ([`READ_ENTRIES`]). A page that a bound ends gives its certified rows, and a
//! cursor that never passes a row that it did not see.

mod merge;
mod newer;
mod owned;
mod threads;
mod trailer;
mod walk;

#[cfg(test)]
mod cursor_tests;
#[cfg(test)]
mod hold_tests;
#[cfg(test)]
mod snapshot_tests;
#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod trailer_tests;

use std::sync::Arc;
use std::time::Duration;

pub use threads::Slot;

use crate::durable::Tree;
use crate::frame::{IndexEntry, Row};
use crate::index::{Cache, CacheFull, Catalog, INDEX_CACHE};
use crate::page::{Cursor, MAX_EXAMINED, MAX_PAGE, Order, Page, Sort};
use crate::segment::SegmentError;
use threads::Threads;

/// The threads that run the reads of the log: so the store holds at most this many descriptors of
/// segments.
pub const READ_THREADS: usize = 4;

/// The most time of one page, checked between frames.
pub const READ_TIME: Duration = Duration::from_secs(10);

/// The most frames and chunks that a page holds decoded at once.
pub const READ_FRAMES: usize = 2;

/// The most entries of frames that a page holds from the segments that it opened.
pub const READ_ENTRIES: usize = 16_384;

/// What the writer and the intake publish for the readers, in one swap.
///
/// Every row of the log with an id at or below `synced` is in a frame on the disk: a sealed
/// segment, or a frame of `frames`. Every row of the snapshot past it is in exactly one chunk.
/// The writer changes the first level of the index before it publishes the snapshot that goes
/// with the change.
///
/// The last id of a snapshot can fall: a frame that a write lost takes its rows out of the
/// chunks, and a stop loses the rows that wait. `issued` never falls, so a cursor is checked
/// against it, and a cursor up to it goes on with no row twice.
#[derive(Debug)]
pub struct Published<C> {
    /// The number of the segment whose synced frames `frames` holds, where one holds rows.
    pub open: Option<u64>,
    /// The entries of the synced frames of that segment, in their order.
    pub frames: Vec<Arc<[IndexEntry]>>,
    /// The last id that a sync covered, of this run or of the log at its start.
    pub synced: Option<u64>,
    /// The rows that wait, in chunks, their ids rising.
    pub chunks: Vec<C>,
    /// The largest id that the log gave a row or holds for its next rows, of this run or before
    /// it. It never falls, and a new row has an id past it.
    pub issued: u64,
}

/// The rows of a chunk, as a frame would hold them.
pub type View<'v, C> = dyn for<'c> Fn(&'c C) -> Vec<Row<'c>> + 'v;

/// One page that a caller asks for.
pub struct Ask<'k> {
    pub from: i64,
    pub to: i64,
    pub order: Order,
    pub cursor: Cursor,
    /// Read as 1 to [`MAX_PAGE`].
    pub limit: usize,
    /// Whether a row matches the filters of the page.
    pub keep: &'k (dyn Fn(&Row<'_>) -> bool + 'k),
}

impl std::fmt::Debug for Ask<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ask")
            .field("from", &self.from)
            .field("to", &self.to)
            .field("order", &self.order)
            .field("cursor", &self.cursor)
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

/// Why a read answers 429 `busy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Busy {
    /// No thread of the reads is free.
    Threads,
    /// The cache of the index has no room for the index that the read needs.
    Cache,
    /// The page certified no row within its bounds, and its cursor cannot move.
    NoProgress,
}

/// Why a page gave no answer.
#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    #[error("the read is busy: {0:?}")]
    Busy(Busy),
    /// The request cannot be read, such as a cursor of another order.
    #[error("{0}")]
    Refused(String),
    #[error(transparent)]
    Segment(#[from] SegmentError),
}

impl From<CacheFull> for ReadError {
    fn from(_: CacheFull) -> Self {
        Self::Busy(Busy::Cache)
    }
}

/// The bounds of one page.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Bounds {
    pub(crate) examined: usize,
    pub(crate) time: Duration,
    pub(crate) frames: usize,
    pub(crate) entries: usize,
}

impl Bounds {
    pub(crate) const PAGE: Self = Self {
        examined: MAX_EXAMINED,
        time: READ_TIME,
        frames: READ_FRAMES,
        entries: READ_ENTRIES,
    };
}

/// The reads of the log: the two levels of the index and the threads.
#[derive(Debug)]
pub struct Reads {
    tree: Arc<Tree>,
    catalog: Catalog,
    cache: Cache,
    threads: Threads,
}

impl Reads {
    /// The reads of the log of `tree`, whose first level is `catalog`.
    #[must_use]
    pub fn new(tree: Arc<Tree>, catalog: Catalog) -> Self {
        Self::with_cache(tree, catalog, INDEX_CACHE)
    }

    pub(crate) fn with_cache(tree: Arc<Tree>, catalog: Catalog, cache: usize) -> Self {
        Self {
            tree,
            catalog,
            cache: Cache::new(cache),
            threads: Threads::new(READ_THREADS),
        }
    }

    /// The first level of the index, which the writer changes at each open, seal and delete.
    #[must_use]
    pub const fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    /// The cache of the second level.
    #[must_use]
    pub const fn cache(&self) -> &Cache {
        &self.cache
    }

    /// The segment `number` was deleted: its entry and its index go.
    pub fn forget(&self, number: u64) {
        self.catalog.forget(number);
        self.cache.forget(number);
    }

    /// Run `job` on a free thread of the reads. Its answer comes on the receiver; a job that
    /// panicked drops it with no answer.
    ///
    /// # Errors
    ///
    /// [`Busy::Threads`] where no thread is free.
    pub fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce(&Slot) -> T + Send + 'static,
    ) -> Result<std::sync::mpsc::Receiver<T>, Busy> {
        self.threads.run(job)
    }

    /// One page of the rows of `ask`, from the snapshots that `take` gives. A read runs on a
    /// thread of the reads alone, which `slot` proves.
    ///
    /// # Errors
    ///
    /// A cursor of another order, or a sort by the time taken, which this read does not give yet.
    /// [`ReadError::Busy`] where the cache has no room, or where the page certified no row and
    /// cannot move its cursor. A read of a file that failed.
    pub fn page<C>(
        &self,
        slot: &Slot,
        take: &dyn Fn() -> Arc<Published<C>>,
        view: &View<'_, C>,
        ask: &Ask<'_>,
    ) -> Result<Page, ReadError> {
        self.page_within(slot, take, view, ask, Bounds::PAGE)
    }

    pub(crate) fn page_within<C>(
        &self,
        _slot: &Slot,
        take: &dyn Fn() -> Arc<Published<C>>,
        view: &View<'_, C>,
        ask: &Ask<'_>,
        bounds: Bounds,
    ) -> Result<Page, ReadError> {
        if ask.order.sort == Sort::Duration {
            return Err(ReadError::Refused(String::from(
                "the sort by the time taken is not read from the segment log yet",
            )));
        }
        if let Cursor::Before(position) = ask.cursor
            && position.order != ask.order
        {
            return Err(ReadError::Refused(String::from(
                "the cursor is of another order: start again without it",
            )));
        }
        let limit = ask.limit.clamp(1, MAX_PAGE);
        let mut pass_gone = false;
        // The second walk, after a segment went, goes on from the rows and the time of the first.
        let mut spent = walk::Spent::new();
        loop {
            let published = take();
            let walk = walk::Walk::new(self, &published, view, ask, bounds, pass_gone, &mut spent);
            let answer = match ask.cursor {
                Cursor::After(after) => walk.newer(after, limit),
                Cursor::Newest | Cursor::Before(_) => walk.older(limit),
            };
            match answer {
                Err(walk::Fault::Gone) if !pass_gone => pass_gone = true,
                Err(walk::Fault::Read(error)) => return Err(error),
                // A walk that passes gone segments over, counts a segment with no head as
                // unreadable and ends its page where a walk of frames stopped gives none of these.
                Err(walk::Fault::Gone | walk::Fault::Headless | walk::Fault::Interrupted) => {
                    debug_assert!(false, "a walk gave an internal fault");
                    return Err(ReadError::Busy(Busy::NoProgress));
                }
                Ok(page) => return Ok(page),
            }
        }
    }
}
