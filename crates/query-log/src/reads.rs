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
//! other way round, or by the time taken and then the same. The filters of the page pass over the
//! segments and the frames that their blooms and dictionaries say hold no row of them. A frame holds its rows in the order of their ids, and `at` is near that order
//! but not always in it, so a read sorts the rows of each frame that it decodes, and merges the
//! frames and the chunks of rows that wait with a heap. A row is given only where no frame that the
//! read did not decode can hold a row before it: the certified prefix. Each page has a bound of rows
//! ([`MAX_EXAMINED`]), of time ([`READ_TIME`]), checked between frames, and of the entries of
//! frames that it holds ([`READ_ENTRIES`]). A page that a bound ends gives its certified rows, and a
//! cursor that never passes a row that it did not see.

mod barrier;
pub(crate) mod body;
mod fault;
mod hooks;
mod merge;
mod newer;
mod owned;
mod page_json;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
mod page_seeds;
mod rank;
mod threads;
mod trailer;
mod walk;

#[cfg(test)]
mod barrier_tests;
#[cfg(test)]
mod body_tests;
#[cfg(test)]
mod cursor_tests;
#[cfg(test)]
mod filter_tests;
#[cfg(test)]
mod flow_tests;
#[cfg(test)]
mod hold_tests;
#[cfg(test)]
mod names_tests;
#[cfg(test)]
mod rank_tests;
#[cfg(test)]
mod retry_tests;
#[cfg(test)]
mod snapshot_tests;
#[cfg(test)]
mod split_tests;
#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod time_tests;
#[cfg(test)]
mod trailer_tests;

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

#[cfg(test)]
pub(crate) use barrier::Point as BarrierPoint;
pub(crate) use barrier::{Barrier, Lease};
pub(crate) use body::{Body, Write};
pub use body::{BodyChunk, BodyHold, CHUNK_BYTES, PageBody};
pub use fault::{Fault, FaultKind};
#[cfg(all(debug_assertions, feature = "test-support"))]
pub use page_json::page_json;
#[cfg(all(debug_assertions, feature = "test-support"))]
pub use page_seeds::seeded_page;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub(crate) use threads::Point as ThreadPoint;
pub use threads::Slot;

use crate::Filter;
use crate::cursor::{Cursor, MAX_EXAMINED, MAX_PAGE, Order, Page};
use crate::durable::Tree;
use crate::frame::{IndexEntry, Position, Row};
use crate::index::{
    Cache, CacheFull, Catalog, INDEX_CACHE, INDEX_HELD, OpenNames, SegmentEntry, Uncounted,
};
use crate::segment::{Damaged, First, Place, Reading, SegmentError, first};
use threads::Threads;

/// The threads that run the reads of the log: so the store holds at most this many descriptors of
/// segments.
pub const READ_THREADS: usize = 4;

// Each read holds one index at a time, so the reads never find the cache full by their holds alone.
const _: () = assert!(READ_THREADS * INDEX_HELD <= INDEX_CACHE);

/// The most time of one page, checked between frames.
pub const READ_TIME: Duration = Duration::from_secs(10);

/// The tries of one page at most: a page that showed the client of a row in memory after an off of
/// `store_clients` came is walked once more, on the rest of the bounds of the first walk. Both
/// tries together stay within [`READ_TIME`] and the rows that a page may examine.
pub(crate) const PAGE_TRIES: usize = 2;

/// The walks of the snapshots of one page at most, over its tries: a walk that meets a segment
/// that went starts again once, passing gone segments over, and each walk after it passes them over
/// too.
pub(crate) const PAGE_WALKS: usize = PAGE_TRIES + 1;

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
pub struct Published<C> {
    /// The number of the segment whose synced frames `frames` holds, where one holds rows.
    pub open: Option<u64>,
    /// The entries of the synced frames of that segment, in their order.
    pub frames: Vec<Arc<[IndexEntry]>>,
    /// The dictionary of the names of that segment, where it holds the names of each frame of
    /// `frames`. With none, the reads pass over the frames of that segment by their blooms alone.
    pub names: Option<OpenNames>,
    /// The last id that a sync covered, of this run or of the log at its start.
    pub synced: Option<u64>,
    /// The rows that wait, in chunks, their ids rising.
    pub chunks: Vec<C>,
    /// The largest id that the log gave a row or holds for its next rows, of this run or before
    /// it. It never falls, and a new row has an id past it.
    pub issued: u64,
}

/// The `Debug` of what the flow published holds no row and no frame: only its counts and its ids.
impl<C> std::fmt::Debug for Published<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Published")
            .field("open", &self.open)
            .field("frames", &self.frames.len())
            .field("names", &self.names.as_ref().map(OpenNames::len))
            .field("synced", &self.synced)
            .field("chunks", &self.chunks.len())
            .field("issued", &self.issued)
            .finish()
    }
}

/// The rows of a chunk, as a frame would hold them.
pub type View<'v, C> = dyn for<'c> Fn(&'c C) -> Vec<Row<'c>> + 'v;

/// One page that a caller asks for.
#[derive(Debug)]
pub struct Ask<'k> {
    pub from: i64,
    pub to: i64,
    pub order: Order,
    pub cursor: Cursor,
    /// Read as 1 to [`MAX_PAGE`].
    pub limit: usize,
    /// The filters of the page.
    pub filter: &'k Filter,
}

/// Why a read answers 429 `busy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Busy {
    /// No thread of the reads is free.
    Threads,
    /// The cache of the index has no room for the index that the read needs.
    Cache,
    /// The page certified no row within its bounds, and its cursor cannot move. A page of the
    /// time taken that a bound ends with no row is always this.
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
    /// A file of the log did not read, or the read ended with no answer.
    #[error(transparent)]
    Fault(Fault),
    /// A redaction runs: the log answers again once its job ends.
    #[error("a redaction runs: the log answers again once its job ends")]
    Clearing,
}

impl From<SegmentError> for ReadError {
    fn from(error: SegmentError) -> Self {
        Self::Fault(Fault::from(error))
    }
}

impl From<CacheFull> for ReadError {
    fn from(_: CacheFull) -> Self {
        Self::Busy(Busy::Cache)
    }
}

/// What a read of frames by their places holds between its frames: the segment that it opened
/// last, and the segments that went.
#[derive(Debug, Default)]
pub(crate) struct Held {
    last: Option<HeldSegment>,
    gone: Vec<u64>,
}

#[cfg(test)]
impl Held {
    /// The number of the segment that the read holds open.
    pub(crate) fn last(&self) -> Option<u64> {
        self.last.as_ref().map(|last| last.number)
    }

    /// The segments that went.
    pub(crate) fn gone(&self) -> &[u64] {
        &self.gone
    }
}

#[derive(Debug)]
struct HeldSegment {
    number: u64,
    sealed: bool,
    head: First,
    reading: Reading,
}

/// A read that failed, or none where the file ended before the bytes: the frame then went.
fn ended(error: ReadError) -> Result<Option<Vec<u8>>, ReadError> {
    match &error {
        ReadError::Fault(fault)
            if matches!(fault.inner(), fault::Inner::Segment(SegmentError::Read { source, .. })
                if source.kind() == std::io::ErrorKind::UnexpectedEof) =>
        {
            Ok(None)
        }
        _ => Err(error),
    }
}

/// The walks of the snapshots of one page so far, and whether a segment went in one of them, so
/// each walk after it passes gone segments over.
#[derive(Debug, Default)]
struct Walks {
    count: usize,
    pass_gone: bool,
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

/// The reads of the log: the two levels of the index, the threads, and the barrier that a job of a
/// redaction sets.
pub struct Reads {
    tree: Arc<Tree>,
    catalog: Catalog,
    cache: Mutex<Cached>,
    threads: Threads,
    barrier: Arc<Barrier>,
    /// The sink of damage of the store: each frame that an index names and that does not read.
    damaged: Arc<Damaged>,
}

/// The cache of the second level, and the generation of the barrier that it is of.
struct Cached {
    generation: u64,
    cache: Arc<Cache>,
    bound: usize,
}

/// The `Debug` of the reads holds no entry of the cache and no row: nothing but its name.
impl std::fmt::Debug for Reads {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reads").finish_non_exhaustive()
    }
}

impl Reads {
    /// The reads of the log of `tree`, whose first level is `catalog`, behind the barrier that no
    /// flow holds. For the tests and the benches alone: every other read is behind a flow.
    #[cfg(any(test, feature = "bench-internals"))]
    #[must_use]
    pub fn new(tree: Arc<Tree>, catalog: Catalog) -> Self {
        Self::with_cache(tree, catalog, INDEX_CACHE)
    }

    #[cfg(any(test, feature = "bench-internals"))]
    pub(crate) fn with_cache(tree: Arc<Tree>, catalog: Catalog, cache: usize) -> Self {
        Self::behind(tree, catalog, cache, Barrier::unbound())
    }

    /// The reads of the log of `tree`, whose first level is `catalog`, behind `barrier`, which
    /// record the damage that they find into `damaged`.
    pub(crate) fn with_barrier(
        tree: Arc<Tree>,
        catalog: Catalog,
        barrier: Arc<Barrier>,
        damaged: Arc<Damaged>,
    ) -> Self {
        Self::behind_into(tree, catalog, INDEX_CACHE, barrier, damaged)
    }

    /// [`Self::behind_into`], with a sink of its own.
    #[cfg(any(test, feature = "bench-internals"))]
    pub(crate) fn behind(
        tree: Arc<Tree>,
        catalog: Catalog,
        cache: usize,
        barrier: Arc<Barrier>,
    ) -> Self {
        Self::behind_into(tree, catalog, cache, barrier, Arc::new(Damaged::new()))
    }

    /// The reads of the log of `tree`, whose first level is `catalog`, with a cache of `cache`
    /// octets, behind `barrier`, into the sink `damaged`.
    pub(crate) fn behind_into(
        tree: Arc<Tree>,
        catalog: Catalog,
        cache: usize,
        barrier: Arc<Barrier>,
        damaged: Arc<Damaged>,
    ) -> Self {
        Self {
            tree,
            catalog,
            cache: Mutex::new(Cached {
                generation: barrier.generation(),
                cache: Arc::new(Cache::new(cache)),
                bound: cache,
            }),
            threads: Threads::new(READ_THREADS),
            barrier,
            damaged,
        }
    }

    /// The sink of damage that the reads record into.
    pub(crate) fn damaged(&self) -> &Damaged {
        &self.damaged
    }

    /// What a test runs at the points of each job of the threads.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(crate) const fn thread_hooks(&self) -> &threads::Hooks {
        &self.threads.hooks
    }

    fn cached(&self) -> std::sync::MutexGuard<'_, Cached> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A read of `slot` may go on: its lease is of this barrier. Where the generation of the
    /// barrier moved since the cache was made, a new cache takes its place, so no index of before
    /// a job serves a read after it.
    ///
    /// # Errors
    ///
    /// [`ReadError::Clearing`] where the slot holds no lease, as a job of a redaction runs, and
    /// [`ReadError::Refused`] where its lease is of another barrier.
    pub(crate) fn admit(&self, slot: &Slot) -> Result<(), ReadError> {
        admits(slot, &self.barrier)?;
        let generation = self.barrier.generation();
        let mut cached = self.cached();
        if cached.generation != generation {
            let bound = cached.bound;
            cached.cache = Arc::new(Cache::new(bound));
            cached.generation = generation;
        }
        Ok(())
    }

    /// The first level of the index, which the writer changes at each open, seal and delete.
    #[must_use]
    pub const fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    /// The cache of the second level.
    #[must_use]
    pub fn cache(&self) -> Arc<Cache> {
        Arc::clone(&self.cached().cache)
    }

    /// The segment `number` was deleted: its entry and its index go.
    pub fn forget(&self, number: u64) {
        self.catalog.forget(number);
        self.cache().forget(number);
    }

    /// The segment of `entry` was written again at its place: its entry takes the place of the old
    /// one in one change of the catalog, and the index of the old file goes.
    pub(crate) fn replace(&self, entry: SegmentEntry) {
        let number = entry.number;
        self.catalog.put(entry);
        self.cache().forget(number);
    }

    /// A segment was written again as parts: the entry of each part takes the place of one of its
    /// number, all in one change of the catalog, and the index of each of their numbers goes.
    pub(crate) fn replace_all(&self, entries: Vec<SegmentEntry>) {
        let numbers: Vec<u64> = entries.iter().map(|entry| entry.number).collect();
        self.catalog.put_all(entries);
        let cache = self.cache();
        for number in numbers {
            cache.forget(number);
        }
    }

    /// The log as a read of the disk found it again, after a panic of the writer: `segments`, the
    /// open segment `open` and the files `uncounted` in place of the whole catalog. The cache of indexes starts again
    /// too, as that read can seal a segment again at its path.
    pub(crate) fn restart(
        &self,
        segments: impl IntoIterator<Item = SegmentEntry>,
        open: (u64, Place),
        uncounted: Uncounted,
    ) {
        self.catalog.restart(segments, open, uncounted);
        let mut cached = self.cached();
        let bound = cached.bound;
        cached.cache = Arc::new(Cache::new(bound));
    }

    /// Run `job` on a free thread of the reads. Its answer comes on the receiver; a job that
    /// panicked drops it with no answer. The job holds a lease of the barrier, taken here, until it
    /// ends. Where a job of a redaction set the barrier, it runs with no lease, and its reads
    /// refuse with [`ReadError::Clearing`].
    ///
    /// # Errors
    ///
    /// [`Busy::Threads`] where no thread is free.
    pub fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce(&Slot) -> T + Send + 'static,
    ) -> Result<std::sync::mpsc::Receiver<T>, Busy> {
        self.threads.run(self.barrier.lease(), job)
    }

    /// One page of the rows of `ask`, from the snapshots that `take` gives. A read runs on a
    /// thread of the reads alone, which `slot` proves.
    ///
    /// # Errors
    ///
    /// A cursor of another order. [`ReadError::Busy`] where the cache has no room, or where the page certified no row and
    /// cannot move its cursor. A read of a file that failed.
    #[cfg(any(test, feature = "bench-internals"))]
    pub fn page<C>(
        &self,
        slot: &Slot,
        take: &dyn Fn() -> Arc<Published<C>>,
        view: &View<'_, C>,
        ask: &Ask<'_>,
    ) -> Result<Page, ReadError> {
        self.page_within(slot, take, view, ask, Bounds::PAGE, &|| true)
    }

    /// [`Self::page`], where `stands` says whether a page that the walk built may be given. Where
    /// it says no, the walk runs once more, on the rest of the bounds of the first walk: its rows
    /// examined and its time. Where it says no again, or where the first walk left no bound for a
    /// second, the read is busy, and the caller asks again.
    ///
    /// # Errors
    ///
    /// As [`Self::page`], and [`Busy::NoProgress`] where no page stands.
    pub(crate) fn page_standing<C>(
        &self,
        slot: &Slot,
        take: &dyn Fn() -> Arc<Published<C>>,
        view: &View<'_, C>,
        ask: &Ask<'_>,
        stands: &dyn Fn() -> bool,
    ) -> Result<Page, ReadError> {
        self.page_within(slot, take, view, ask, Bounds::PAGE, stands)
    }

    /// The bytes of the frame at `position` of the log, for a read of the stats on a thread of
    /// the reads, which `slot` proves. The place of the segment comes from the catalog. The entry
    /// of the frame comes from the snapshot for its open segment, and else from the index that the
    /// cache holds, or loads as a page does. None where the segment, its head or the entry went,
    /// or where the file ends before the frame. `held` keeps the segment that the read opened
    /// last, and the segments that went, across the frames of one read.
    ///
    /// # Errors
    ///
    /// [`Busy::Cache`] where the cache has no room for the index, [`Busy::NoProgress`] where the
    /// walk of the index ran out of the time of a page, or a read that failed.
    pub(crate) fn frame_at<C>(
        &self,
        slot: &Slot,
        published: &Published<C>,
        held: &mut Held,
        position: Position,
    ) -> Result<Option<Vec<u8>>, ReadError> {
        self.frame_within(slot, published, held, position, &Bounds::PAGE)
    }

    /// [`Self::frame_at`] within `bounds`, so a test can end the walk of an index.
    pub(crate) fn frame_within<C>(
        &self,
        slot: &Slot,
        published: &Published<C>,
        held: &mut Held,
        position: Position,
        bounds: &Bounds,
    ) -> Result<Option<Vec<u8>>, ReadError> {
        self.admit(slot)?;
        let number = position.segment;
        if held.gone.contains(&number) {
            return Ok(None);
        }
        if held.last.as_ref().is_none_or(|last| last.number != number) {
            held.last = None;
            match self.segment_of(number) {
                Ok(Some(last)) => held.last = Some(last),
                Ok(None) => {
                    held.gone.push(number);
                    return Ok(None);
                }
                Err(error) => return ended(error),
            }
        }
        let Some(last) = &held.last else {
            return Ok(None);
        };
        let found = |entries: &[IndexEntry]| {
            entries
                .iter()
                .find(|entry| entry.number == position.frame)
                .map(|entry| (entry.offset, entry.length))
        };
        let at = if published.open == Some(number) {
            published.frames.iter().find_map(|frames| found(frames))
        } else {
            let loaded = self.cache().get(number, || {
                walk::index_of(
                    &last.reading,
                    last.head,
                    last.sealed,
                    &mut walk::Spent::new(),
                    bounds,
                )
            });
            match loaded {
                Ok(index) => found(index.entries()),
                Err(walk::Fault::Read(error)) => return ended(error),
                // The walk ran out of its time: the frame can still be there.
                Err(walk::Fault::Interrupted) => return Err(ReadError::Busy(Busy::NoProgress)),
                Err(walk::Fault::Gone | walk::Fault::Headless { .. } | walk::Fault::Later) => {
                    held.gone.push(number);
                    None
                }
            }
        };
        match at {
            Some((offset, length)) => match last.reading.read(offset, length as usize) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(error) => ended(error.into()),
            },
            None => Ok(None),
        }
    }

    /// The segment `number` opened, where the catalog holds its place and its head names it.
    fn segment_of(&self, number: u64) -> Result<Option<HeldSegment>, ReadError> {
        // A sealed segment with lists and no rows has its place too.
        let Some((place, sealed)) = self.catalog.place_of(number) else {
            return Ok(None);
        };
        let Some(reading) = Reading::open(&self.tree, &place.path()).map_err(SegmentError::from)?
        else {
            return Ok(None);
        };
        let head = first(&reading)?;
        if !matches!(head, First::Head(found, _) if found.segment == number) {
            return Ok(None);
        }
        Ok(Some(HeldSegment {
            number,
            sealed,
            head,
            reading,
        }))
    }

    pub(crate) fn page_within<C>(
        &self,
        slot: &Slot,
        take: &dyn Fn() -> Arc<Published<C>>,
        view: &View<'_, C>,
        ask: &Ask<'_>,
        bounds: Bounds,
        stands: &dyn Fn() -> bool,
    ) -> Result<Page, ReadError> {
        self.admit(slot)?;
        if let Cursor::Before(position) = ask.cursor
            && position.order != ask.order
        {
            return Err(ReadError::Refused(String::from(
                "the cursor is of another order: start again without it",
            )));
        }
        let limit = ask.limit.clamp(1, MAX_PAGE);
        // The second try, after a page that did not stand, goes on from the rows, the time and the
        // walks of the first, so one page never spends the bounds twice, and it passes over the
        // segments that the first found gone.
        let mut spent = walk::Spent::new();
        let mut walks = Walks::default();
        for _ in 0..PAGE_TRIES {
            let page = self.walk_page(take, view, ask, bounds, limit, &mut spent, &mut walks)?;
            if stands() {
                return Ok(page);
            }
        }
        Err(ReadError::Busy(Busy::NoProgress))
    }

    /// The walk of one page of [`Self::page_within`], with what it spent so far in `spent`, and
    /// the walks of its snapshots so far in `walks`.
    #[allow(clippy::too_many_arguments)]
    fn walk_page<C>(
        &self,
        take: &dyn Fn() -> Arc<Published<C>>,
        view: &View<'_, C>,
        ask: &Ask<'_>,
        bounds: Bounds,
        limit: usize,
        spent: &mut walk::Spent,
        walks: &mut Walks,
    ) -> Result<Page, ReadError> {
        // A walk after the first, after a segment went or a page that did not stand, goes on from
        // the rows and the time of the walks before it. It starts only within both, whatever they
        // did, and its time counts at each step of its work, a decode or not. The first walk keeps
        // its grace: its time counts once it did some work, so a page makes progress.
        loop {
            if walks.count > 0 {
                if walks.count == PAGE_WALKS || spent.reached(&bounds) || spent.time_up(&bounds) {
                    return Err(ReadError::Busy(Busy::NoProgress));
                }
                spent.again();
            }
            walks.count += 1;
            let pass_gone = walks.pass_gone;
            let published = take();
            let walk = walk::Walk::new(self, &published, view, ask, bounds, pass_gone, spent);
            let answer = match ask.cursor {
                Cursor::After(after) => walk.newer(after, limit),
                Cursor::Newest | Cursor::Before(_) => walk.older(limit),
            };
            match answer {
                Err(walk::Fault::Gone) if !pass_gone => walks.pass_gone = true,
                Err(walk::Fault::Read(error)) => return Err(error),
                // A walk that passes gone segments over, counts a segment with no head as
                // unreadable and ends its page where a walk of frames stopped gives none of these.
                Err(
                    walk::Fault::Gone
                    | walk::Fault::Headless { .. }
                    | walk::Fault::Later
                    | walk::Fault::Interrupted,
                ) => {
                    debug_assert!(false, "a walk gave an internal fault");
                    return Err(ReadError::Busy(Busy::NoProgress));
                }
                Ok(page) => return Ok(page),
            }
        }
    }
}

/// Whether a read of `slot` may go on behind `barrier`.
///
/// # Errors
///
/// [`ReadError::Clearing`] where the slot holds no lease, and [`ReadError::Refused`] where its
/// lease is of another barrier.
pub(crate) fn admits(slot: &Slot, barrier: &Arc<Barrier>) -> Result<(), ReadError> {
    match slot.lease() {
        None => Err(ReadError::Clearing),
        Some(lease) if !lease.of(barrier) => Err(ReadError::Refused(String::from(
            "the read runs on a slot of another store",
        ))),
        Some(_) => Ok(()),
    }
}
