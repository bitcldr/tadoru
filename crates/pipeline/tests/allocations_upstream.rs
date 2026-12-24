//! The allocations of one attempt against an upstream, as `UpstreamHealth` records it.
//!
//! Each exchange with an upstream records one attempt. The labels of its two metrics allocate, and
//! the counts of the last hour allocate nothing. A ring made at the first attempt, or one more
//! `to_string`, shows as a block more.
//!
//! `dhat` replaces the global allocator of this test binary, so the binary holds this one test, for
//! the reason `tests/allocations.rs` gives.

// A test panics where a program would answer.
#![allow(clippy::expect_used)]

use std::net::SocketAddr;
use std::time::Duration;

use resolver::{Upstream, UpstreamHealth};
use tadoru_core::Destination;

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// The blocks of one answered attempt: the labels of the histogram and of the counter. No commit
/// raises it without saying why.
const ANSWERED: u64 = 6;

/// The blocks of one attempt with no answer: the labels of the counter.
const UNANSWERED: u64 = 3;

/// The blocks that `work` allocates.
fn blocks(work: impl FnOnce()) -> u64 {
    let before = dhat::HeapStats::get();
    work();
    dhat::HeapStats::get().total_blocks - before.total_blocks
}

#[test]
fn an_attempt_allocates_its_labels_alone() {
    let socket = SocketAddr::from(([192, 0, 2, 1], 53));
    let peer = Destination::Address(socket);
    let health = UpstreamHealth::new(&[Upstream::udp([socket])]);
    let rtt = Duration::from_millis(15);
    let _profiler = dhat::Profiler::builder().testing().build();
    // The first attempt of all, then one more in the same 5 minutes.
    for attempt in ["first", "second"] {
        let answered = blocks(|| health.record(0, 0, &peer, "udp", rtt));
        let unanswered = blocks(|| health.record_unanswered(0, 0, &peer, "udp", rtt));
        assert_eq!(
            (answered, unanswered),
            (ANSWERED, UNANSWERED),
            "the {attempt} attempt: a rise is a regression, and a fall is a gain that lowers these"
        );
    }
}
