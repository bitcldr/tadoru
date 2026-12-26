//! The allocations of a lookup that finds nothing, in the two tables that every miss of the cache
//! asks: the suppression table of failures held for a prefix, and the single flight.
//!
//! Each looks up with a key that borrows the name of the question, so a lookup that finds nothing
//! copies nothing. This test holds the tables themselves to no block at all, with the name borrowed
//! from the bytes of a packet, as a query carries it. It counts the calls of the tables alone, not
//! the path of a query: the pipeline still copies its request before it joins the single flight.
//! The control in the same test is a hold of a failure, which keeps a copy of the name, so the
//! counter is seen to count.
//!
//! `dhat` replaces the global allocator of this test binary, so the binary holds this one test, for
//! the reason `tests/allocations.rs` gives. No recorder of metrics is installed, so the counter that
//! a refused question writes counts nothing. That is the cost of the metric and not of the table:
//! the Prometheus recorder allocates a block for each `counter!` call, a bare one too.

// A test panics where a program would answer.
#![allow(clippy::expect_used)]

#[path = "support/least.rs"]
mod least;

use least::least;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Instant;

use dns_proto::{Class, Name, Question, RecordType};
use pipeline::rate::Suppressed;
use resolver::{InFlight, Joined, Request};
use tadoru_core::Generation;

/// The cache generation of a table that no policy regrouped: the first of a service.
const FIRST: Generation = Generation::new(1);

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// The question of `wire`, whose name borrows those bytes.
fn question(wire: &[u8]) -> Question<'_> {
    Question {
        name: Name::parse(wire, 0).expect("a name").0,
        qtype: RecordType::A,
        qclass: Class::IN,
    }
}

/// The blocks that `work` allocates.
fn blocks(work: impl FnOnce()) -> u64 {
    let before = dhat::HeapStats::get();
    work();
    dhat::HeapStats::get().total_blocks - before.total_blocks
}

#[test]
fn a_lookup_that_finds_nothing_allocates_nothing() {
    let client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let now = Instant::now();
    let held = b"\x04held\x07example\x00";
    let missed = b"\x06missed\x07example\x00";

    let suppressed = Suppressed::default();
    suppressed.hold(client, &question(held), FIRST, now);
    let flight: Arc<InFlight<u32>> = Arc::new(InFlight::new(1));
    let Joined::Leader(_leader) = flight.join(&Request::new(question(held))) else {
        panic!("the first question leads");
    };
    // Once each before the count, so a table that grows on its first use shows here and not in it.
    assert!(!suppressed.holds(client, &question(missed), FIRST, now));
    assert!(matches!(
        flight.join(&Request::new(question(missed))),
        Joined::Refused
    ));

    let _profiler = dhat::Profiler::builder().testing().build();
    let asked = question(missed);
    let request = Request::new(question(missed));
    let suppression = least(|| blocks(|| assert!(!suppressed.holds(client, &asked, FIRST, now))));
    let single_flight = least(|| {
        blocks(|| {
            assert!(matches!(flight.join(&request), Joined::Refused));
        })
    });
    let hold = blocks(|| suppressed.hold(client, &asked, FIRST, now));
    println!(
        "blocks of a miss: suppression {suppression}, single flight {single_flight}; of a hold: {hold}"
    );
    assert_eq!(suppression, 0, "a miss of the suppression table allocated");
    assert_eq!(single_flight, 0, "a miss of the single flight allocated");
    assert!(hold > 0, "control: a hold keeps a copy of the name");
}
