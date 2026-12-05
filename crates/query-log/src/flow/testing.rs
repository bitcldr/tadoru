//! The helpers of the tests of the flow: the times of a test, and counts to send.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::counted::QueryCount;
use crate::testing::facts;
use crate::{Privacy, Source};

/// 2026-12-03 10:00 UTC, in milliseconds.
pub(crate) const NOW: i64 = 1_796_256_000_000 + 10 * 3_600_000;

/// An hour, in milliseconds.
pub(crate) const HOUR: i64 = 3_600_000;

/// The count of a question of `at` of the type `qtype`.
pub(crate) fn count(at: i64, qtype: u16) -> QueryCount {
    QueryCount::new(&facts(at, qtype, 0, Source::Forwarded), Privacy::STORE_ALL)
}
