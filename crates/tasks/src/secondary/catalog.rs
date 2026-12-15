//! The secondary catalog zones of the refresh task: the bounds of the transfer of a catalog zone
//! and of its copy.
//!
//! A catalog zone lists members, not answers, so its copy is far smaller than a zone can be. A try
//! of a catalog zone reads each transfer under [`catalog_limits`], in place of the bounds of a
//! secondary, whose bound of records stops a whole copy past [`CATALOG_RECORDS`] records, and it
//! refuses an applied copy past that bound before its load. A transfer past a bound of an IXFR
//! asks AXFR once, and the copy that it builds holds to the bound too. So a hostile primary that
//! sends a huge catalog, or that grows one by small IXFR, costs one failed try, and the copy that
//! serves stays. A copy that came another way, from the disk or with a zone that turned into a
//! catalog zone, meets the bound in the plan, which reads it as broken.

#[cfg(test)]
use std::sync::{Arc, Mutex};

use dns_proto::transfer::Limits;

// The task of the next commit runs the round, which reads the pace.
#[allow(dead_code)]
mod pace;
#[allow(dead_code)]
mod round;

pub use pace::{SYNC_DAY, SYNC_GAP};

pub use zone::catalog::CATALOG_RECORDS;

/// The octets of one transfer of a catalog zone.
pub const CATALOG_OCTETS: usize = 8 * 1024 * 1024;

/// The messages of one transfer of a catalog zone.
pub const CATALOG_MESSAGES: usize = 2_048;

/// The bounds of the reader of a transfer of a catalog zone: both SOA records count among its
/// records, as for a secondary.
pub(super) fn catalog_limits() -> Limits {
    Limits {
        records: CATALOG_RECORDS + 1,
        messages: CATALOG_MESSAGES,
        octets: CATALOG_OCTETS,
    }
}

/// The words of a copy of a catalog zone of `records` records, past [`CATALOG_RECORDS`], or `None`
/// where it holds to the bound.
pub(super) fn oversized(records: usize) -> Option<String> {
    (records > CATALOG_RECORDS).then(|| {
        format!(
            "the catalog zone holds {records} records, and a catalog zone holds at most \
             {CATALOG_RECORDS}"
        )
    })
}

/// A step of a test that runs once with the manager.
#[cfg(test)]
pub(super) type Step = Box<dyn FnOnce(&config::ConfigManager) + Send>;

/// The three readings of the clocks that ask the clock gate: the monotonic clock before, the wall
/// clock, and the monotonic clock after.
#[cfg(test)]
pub(super) type Readings = (
    tokio::time::Instant,
    std::time::SystemTime,
    tokio::time::Instant,
);

/// A change of the readings that ask the clock gate, which a test sets.
#[cfg(test)]
pub(super) type Sample = Box<dyn FnOnce(Readings) -> Readings + Send>;

/// A step of a test that runs each time with the manager.
#[cfg(test)]
pub(super) type EachStep = Arc<dyn Fn(&config::ConfigManager) + Send + Sync>;

/// The hooks of the tests of the sync of the catalog zones.
#[cfg(test)]
#[derive(Default)]
pub(super) struct CatalogHooks {
    pub(super) rounds_started: std::sync::atomic::AtomicUsize,
    pub(super) rounds_ended: std::sync::atomic::AtomicUsize,
    /// The ends of the rounds that the loop took, an abnormal end included. The tests of the next
    /// commit read it.
    #[allow(dead_code)]
    pub(super) rounds_joined: std::sync::atomic::AtomicUsize,
    pub(super) plans: std::sync::atomic::AtomicUsize,
    pub(super) submits: std::sync::atomic::AtomicUsize,
    /// The answers `AlreadyFailed` that a round took.
    pub(super) repeats: std::sync::atomic::AtomicUsize,
    /// The looks of a catalog zone that changed, each a trigger. The tests of the next commit read
    /// it.
    #[allow(dead_code)]
    pub(super) looks_changed: std::sync::atomic::AtomicUsize,
    /// A step that the next submit runs right before it, after its plan.
    pub(super) between: Mutex<Option<Step>>,
    /// A step that each plan and each submit of a round runs right before it.
    pub(super) each_plan: Mutex<Option<EachStep>>,
    /// A step that the next read of the ledger runs right after its query, before the pace maps
    /// its rows.
    pub(super) read: Mutex<Option<Step>>,
    /// A step that the next read of a start runs right before its query.
    pub(super) query: Mutex<Option<Step>>,
    /// A change of the next three readings of the clocks that ask the clock gate: the monotonic
    /// clock before, the wall clock, and the monotonic clock after. The task of the next commit
    /// reads it.
    #[allow(dead_code)]
    pub(super) sample: Mutex<Option<Sample>>,
    /// The round panics right after the submit of this count returned, before the pace counts it,
    /// where it is not 0.
    pub(super) panic_after: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
impl std::fmt::Debug for CatalogHooks {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("CatalogHooks").finish_non_exhaustive()
    }
}

#[cfg(test)]
impl CatalogHooks {
    /// Run the step that a test set before the next submit.
    pub(super) fn between_plan_and_submit(&self, manager: &config::ConfigManager) {
        let step = self
            .between
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(step) = step {
            step(manager);
        }
    }

    /// Run the step that a test set before the next query of a start.
    pub(super) fn before_read(&self, manager: &config::ConfigManager) {
        let step = self
            .query
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(step) = step {
            step(manager);
        }
    }

    /// The readings of the clocks that ask the clock gate, as the change that a test set gives
    /// them.
    #[allow(dead_code)]
    pub(super) fn sampled(&self, readings: Readings) -> Readings {
        let sample = self
            .sample
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        sample.map_or(readings, |sample| sample(readings))
    }

    /// Run the step that a test set after the next query of the ledger.
    pub(super) fn after_read(&self, manager: &config::ConfigManager) {
        let step = self
            .read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(step) = step {
            step(manager);
        }
    }

    /// Run the step that a test set before each plan and each submit.
    pub(super) fn before_plan(&self, manager: &config::ConfigManager) {
        let step = self
            .each_plan
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(step) = step {
            step(manager);
        }
    }

    /// Panic where the submit that returned is the one that the test named.
    pub(super) fn after_submit(&self) {
        let at = self.panic_after.load(std::sync::atomic::Ordering::SeqCst);
        if at != 0 && self.submits.load(std::sync::atomic::Ordering::SeqCst) == at {
            self.panic_after
                .store(0, std::sync::atomic::Ordering::SeqCst);
            panic!("the round panics after a submit, as a test asks");
        }
    }
}
