//! The stats of the console from the rollups.
//!
//! The catalog of the month files keeps, for each file, where each of its seals and daily lists
//! frames is, so a read of the stats decodes only the frames that it needs, one at a time.

#[allow(dead_code, reason = "the reads of hourly and latency take the catalog")]
mod catalog;

#[cfg(test)]
mod catalog_tests;

pub use catalog::{
    CATALOG_BYTES, DAILY_READ_BYTES, LISTS_UNPACKED_BYTES, SEAL_BASE_BYTES, SEAL_READ_BYTES,
    SEALS_A_DAY,
};

/// Why a read of the stats gave no answer.
#[derive(Debug, thiserror::Error)]
pub enum StatsError {
    /// A month file changed during each of its scans, or the catalog had no room: the read can
    /// go again.
    #[error("the stats are busy")]
    Busy,
    /// A month file did not read.
    #[error("a month file did not read: {0}")]
    File(#[from] crate::segment::SegmentError),
    /// A month file did not open.
    #[error("a month file did not open: {0}")]
    Open(#[from] crate::durable::DurableError),
    /// The month files did not list.
    #[error("the month files did not list: {0}")]
    List(#[from] crate::rollup::MonthError),
}
