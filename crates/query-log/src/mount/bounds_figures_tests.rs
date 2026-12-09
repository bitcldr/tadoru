//! The bounds of the memory of the store whose own tests press them at a small bound, or through
//! the constant itself, each held to its figure as a literal where the code takes it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::retention::Policy;

/// The bounds that the code takes at their figures of the table of memory, each as a literal. The
/// tests of the bytes of a merge of the top lists, of the catalog of the stats and of the count of
/// the segment files press them at small bounds, and pressing them at their real figures takes
/// far more than a few seconds: the count takes over a minute for its 32,768 files. The tests of
/// the others press them through the constant itself. The count of the segment files comes from
/// the policy that the production path makes, at the least room. Break: any of them moved.
#[test]
fn the_bounds_of_memory_hold_their_figures() {
    assert_eq!(
        Policy::of(64 << 20, 8 << 20).max_segments,
        32_768,
        "the segment files of the log"
    );
    assert_eq!(
        crate::stats::MERGE_BYTES,
        16 << 20,
        "a merge of the top lists"
    );
    assert_eq!(
        crate::stats::CATALOG_BYTES,
        16 << 20,
        "the catalog of the stats"
    );
    assert_eq!(
        crate::rollup::MAX_CORRECTIONS,
        1_024,
        "the waiting corrections"
    );
    assert_eq!(crate::rollup::HOURLY_KEPT, 48, "the kept hourly lists");
    assert_eq!(crate::reads::READ_THREADS, 4, "the threads of the reads");
    assert_eq!(crate::stats::STATS_AT_ONCE, 4, "the places of the stats");
    assert_eq!(
        crate::index::INDEX_CACHE,
        32 << 20,
        "the cache of the index"
    );
}
