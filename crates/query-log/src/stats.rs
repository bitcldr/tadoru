//! The stats of the console from the rollups: the hours of a range with their figures, and the
//! response time of a range.
//!
//! A read takes the view of the open hour first, then brings the catalog of the month files up
//! to date. It uses the seals up to the last seal of the view, in the order of the log, each key
//! once, and the open hour, the next hour and the corrections that wait from the view. So a seal
//! written after the view counts nothing twice.
//!
//! An hour of the read is outside before the floor of the stats, and before or after the
//! coverage of the store where it holds nothing. Inside the coverage, an hour with no seal and no
//! correction is missing. An hour is whole only where a seal that is not early covers it, and the
//! early seals of the hour that are there number the early parts that the seal names. Else it is
//! missing a part, whatever month file held the part that went, and its figures are estimates.
//!
//! [`STATS_AT_ONCE`] reads run at once. One more waits up to [`STATS_WAIT`], and is then busy.

mod body;
mod catalog;
mod hourly;
mod json;
mod merge;
mod partition;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
mod seeds;
mod span;
mod top;
mod view;

#[cfg(test)]
mod body_tests;
#[cfg(test)]
mod catalog_tests;
#[cfg(test)]
mod hourly_tests;
#[cfg(test)]
pub(crate) mod peak_tests;
#[cfg(test)]
mod top_day_tests;
#[cfg(test)]
mod top_read_tests;
#[cfg(test)]
mod top_tests;
#[cfg(test)]
mod view_tests;

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::durable::Tree;
use crate::reads::{Barrier, Lease};

pub use body::{BlockedBody, HourlyBody, LatencyBody, TopBody};
// The fixtures of the shapes of the answers, for the tests of the routes in `api`. A debug build
// alone holds them, as it holds every hook of `test-support`.
#[cfg(all(debug_assertions, feature = "test-support"))]
pub use json::{blocked_json, hours_json, latency_json, top_json};
#[cfg(all(debug_assertions, feature = "test-support"))]
pub use seeds::{seeded_blocked, seeded_hours, seeded_latency, seeded_top};
// The bounds of the reads of the stats, for the tests and for the benches that measure them.
#[cfg(any(test, feature = "bench-internals"))]
pub use catalog::{CATALOG_BYTES, LISTS_UNPACKED_BYTES, SEAL_READ_BYTES};
#[cfg(feature = "bench-internals")]
pub use catalog::{DAILY_READ_BYTES, SEAL_BASE_BYTES, SEALS_A_DAY};
pub use hourly::{HOURLY_HOURS, HourStats};
#[cfg(any(test, feature = "bench-internals"))]
pub use top::MERGE_BYTES;
pub use top::Rounded;
pub use view::View;

/// The reads of `hourly` and `latency` that run at once.
pub const STATS_AT_ONCE: usize = 4;

/// How long a read waits for its place, before it is busy: as long as a read that scans the log.
pub const STATS_WAIT: Duration = Duration::from_secs(1);

/// The least time between two views that the writer publishes after the counts of a flush.
pub const VIEW_EVERY: Duration = Duration::from_secs(5);

/// Why a read of the stats gave no answer.
#[derive(Debug, thiserror::Error)]
pub enum StatsError {
    /// The read found no place, a month file changed during each of its scans, or the catalog
    /// had no room: the read can go again.
    #[error("the stats are busy")]
    Busy,
    /// The range holds more hours than one answer holds.
    #[error("a range of more than {HOURLY_HOURS} hours")]
    Range,
    /// A month file or a segment of the log did not read, a month file did not open, or the
    /// month files did not list.
    #[error("a file of the stats did not read: {0}")]
    Fault(crate::reads::Fault),
    /// The reads of the log refused the read.
    #[error("the reads refused the read: {0}")]
    Refused(String),
    /// A redaction runs: the stats answer again once its job ends.
    #[error("a redaction runs: the stats answer again once its job ends")]
    Clearing,
}

impl From<crate::segment::SegmentError> for StatsError {
    fn from(error: crate::segment::SegmentError) -> Self {
        Self::Fault(error.into())
    }
}

impl From<crate::durable::DurableError> for StatsError {
    fn from(error: crate::durable::DurableError) -> Self {
        Self::Fault(error.into())
    }
}

impl From<crate::rollup::MonthError> for StatsError {
    fn from(error: crate::rollup::MonthError) -> Self {
        Self::Fault(error.into())
    }
}

/// The reads of the stats: the catalog of the month files and the slot of the view.
pub struct Stats {
    tree: Tree,
    stats_days: u32,
    catalog: Mutex<catalog::Catalog>,
    view: Mutex<Option<View>>,
    places: Places,
    /// The barrier that a job of a redaction sets: each read holds a lease of it.
    barrier: Arc<Barrier>,
    /// The count of the views of the slot and of the one built, for a test.
    #[cfg(test)]
    views: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The `Debug` of the reads of the stats holds no view and no list: only its days.
impl std::fmt::Debug for Stats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stats")
            .field("stats_days", &self.stats_days)
            .finish_non_exhaustive()
    }
}

impl Stats {
    /// The reads of the store whose root is `tree`, which keeps `stats_days` days of stats,
    /// behind the barrier that no flow holds. For the tests and the benches alone: every other read
    /// is behind a flow.
    #[cfg(any(test, feature = "bench-internals"))]
    #[must_use]
    pub fn new(tree: Tree, stats_days: u32) -> Self {
        Self::with_barrier(tree, stats_days, Barrier::unbound(), Arc::default())
    }

    /// The reads of the stats behind `barrier`, whose scans tell `damaged` of each frame of a
    /// month file that does not read.
    pub(crate) fn with_barrier(
        tree: Tree,
        stats_days: u32,
        barrier: Arc<Barrier>,
        damaged: Arc<crate::segment::Damaged>,
    ) -> Self {
        Self {
            tree,
            stats_days,
            catalog: Mutex::new(catalog::Catalog::new_into(stats_days, damaged)),
            view: Mutex::new(None),
            places: Places::new(STATS_WAIT),
            barrier,
            #[cfg(test)]
            views: std::sync::Arc::default(),
        }
    }

    /// Swap `view` in for the view that the reads see. The old one goes after the lock.
    pub fn publish(&self, view: View) {
        #[cfg(test)]
        let view = {
            let mut view = view;
            if view.alive.is_none() {
                self.views.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                view.alive = Some(std::sync::Arc::clone(&self.views));
            }
            view
        };
        let old = lock(&self.view).replace(view);
        drop(old);
    }

    /// A place of the reads, within the wait, with a lease of the barrier that the place holds
    /// until it drops.
    ///
    /// # Errors
    ///
    /// [`StatsError::Busy`] where no place came within the wait, and [`StatsError::Clearing`]
    /// where a job of a redaction set the barrier.
    pub(crate) fn place(&self) -> Result<Place<'_>, StatsError> {
        let mut place = self.places.take()?;
        place.1 = Some(self.barrier.lease().ok_or(StatsError::Clearing)?);
        Ok(place)
    }
}

/// The places of the reads that run at once.
#[derive(Debug)]
struct Places {
    held: Mutex<usize>,
    freed: Condvar,
    wait: Duration,
}

/// A place that a read holds until it ends, with its lease of the barrier.
#[derive(Debug)]
pub(crate) struct Place<'p>(&'p Places, Option<Lease>);

impl Places {
    fn new(wait: Duration) -> Self {
        Self {
            held: Mutex::new(0),
            freed: Condvar::new(),
            wait,
        }
    }

    fn take(&self) -> Result<Place<'_>, StatsError> {
        let held = lock(&self.held);
        let (mut held, _) = self
            .freed
            .wait_timeout_while(held, self.wait, |held| *held >= STATS_AT_ONCE)
            .unwrap_or_else(PoisonError::into_inner);
        if *held >= STATS_AT_ONCE {
            return Err(StatsError::Busy);
        }
        *held += 1;
        Ok(Place(self, None))
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        *lock(&self.0.held) -= 1;
        self.0.freed.notify_one();
    }
}
