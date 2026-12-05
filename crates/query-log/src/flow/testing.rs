//! The helpers of the tests of the flow: rows and counts to send, and the waits for a condition with
//! a deadline.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::counted::QueryCount;
use crate::keep_out::{Hold, KeepBackupsOut};
use crate::testing::facts;
use crate::{Privacy, QueryRow, Source};

/// 2026-12-03 10:00 UTC, in milliseconds.
pub(crate) const NOW: i64 = 1_796_256_000_000 + 10 * 3_600_000;

/// An hour, in milliseconds.
pub(crate) const HOUR: i64 = 3_600_000;

/// The longest that a test waits for a condition: far past any turn of the threads.
pub(crate) const PATIENCE: Duration = Duration::from_secs(120);

/// A hold of `prune.lock` that no backup holds.
pub(crate) fn free() -> Arc<dyn KeepBackupsOut> {
    Arc::new(|| Ok(Some(Box::new(()) as Hold)))
}

/// Wait, for real, until `holds`, or fail the test after [`PATIENCE`].
pub(crate) fn until(what: &str, holds: impl Fn() -> bool) {
    let began = Instant::now();
    while !holds() {
        assert!(
            began.elapsed() < PATIENCE,
            "{what}: not within {PATIENCE:?}"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// A row of `at`, for the name `host-<n>.example.`.
pub(crate) fn row(at: i64, n: u64) -> QueryRow {
    let mut facts = facts(at, 1, 0, Source::Cache);
    facts.name = Some(crate::testing::name(&format!("host-{n}.example.")));
    QueryRow::new(facts, Privacy::STORE_ALL)
}

/// The count of a question of `at` of the type `qtype`.
pub(crate) fn count(at: i64, qtype: u16) -> QueryCount {
    QueryCount::new(&facts(at, qtype, 0, Source::Forwarded), Privacy::STORE_ALL)
}
