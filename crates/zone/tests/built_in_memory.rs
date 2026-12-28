//! The memory of the built-in zones that the process keeps after its first set of zones, by the
//! heap profiler of `dhat`, which replaces the global allocator of this test binary. One test
//! alone, so no other test of this binary allocates while it counts.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use zone::{Served, Zones};

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// The first set leaves the built-in zones in memory, about as much as the set itself held, and no
/// later set leaves anything.
/// Breaks: each set keeps a list of its own. Nothing is kept.
#[test]
fn the_built_in_zones_are_kept_once() {
    let _profiler = dhat::Profiler::builder().testing().build();
    let held = || dhat::HeapStats::get().curr_bytes;
    let start = held();
    drop(Zones::new(Vec::new(), Served::Locally).unwrap());
    let kept = held() - start;
    let set = Zones::new(Vec::new(), Served::Locally).unwrap();
    let live = held() - start - kept;
    drop(set);
    let after = held() - start;
    // Printed after the last count: a line that the harness captures takes memory of its own.
    println!("kept {kept} bytes beside a set of {live} bytes");
    assert_eq!(after, kept);
    assert!(kept > 100_000, "{kept} bytes are kept");
    assert!(kept < 400_000, "{kept} bytes are kept");
    assert!(kept < live * 2, "{kept} bytes beside a set of {live} bytes");
}
