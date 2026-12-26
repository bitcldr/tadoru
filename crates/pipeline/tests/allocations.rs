//! The allocation budget of a cached A answer over UDP.
//!
//! A hit on a warm cache is the path of most queries, and each allocation on it costs time at
//! every rate. This test counts the allocations of one query with the heap profiler of `dhat`, in
//! its testing mode, which counts and writes no file. It fails above `BUDGET`. The budget is the
//! count of the day that the test landed, not a target: each task that lowers the count lowers
//! `BUDGET` in the same commit and says the new number in its body. A budget that is above the
//! count by a margin would let one more clone in unseen, so the test also fails below it, and the
//! two equal numbers are the point.
//!
//! `dhat` replaces the global allocator of this test binary, so the binary holds this one test:
//! another test on another thread would add its allocations to the count. The query runs on the
//! thread of the test, in a runtime of one thread, so the count holds the work of that query only.
//! The first query is a warm-up and is not counted, because it grows the buffers and the tables
//! that every later one finds ready. The main thread of the test harness makes a few blocks of its
//! own just after it starts the test, so the test counts many queries and holds the least count to
//! the budget. `tests/support/least.rs` says why that is the count of the query.
//!
//! The service has the settings of a server in the two places that this path reads: prefetch is on
//! with the default of `server.toml`, and a Prometheus recorder is installed, so the counters and
//! histograms that the path writes cost what they cost in a server. The sender of the query log is
//! not attached, so the rows it would build are not in the count. The future of the query is boxed
//! before the count starts, so the box of the test is not in it either.
//!
//! To read the count, run `cargo test -p pipeline --test allocations -- --nocapture`.

// A test panics where a program would answer.
#![allow(clippy::expect_used)]

#[path = "support/least.rs"]
mod least;

use least::least;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use cache::{Cache, StaleLimits, TtlLimits};
use dns_proto::{Class, Name, RData, Record, Ttl};
use pipeline::{
    DnsService, Forwarding, PeerAddress, QueryContext, Relays, Response, Transport, Upstream,
};
use tadoru_core::{Kept, Prefetch, RecordSet};

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// The allocations that one cached A answer over UDP makes today. A task that lowers the count
/// lowers this number, and no commit raises it without saying why. A hit shares the record set the
/// cache holds, and copies none of it. It reads the cache through keys that borrow the name of the
/// question.
const BUDGET: u64 = 9;

/// `host.example.test.` type A, class IN, with the RD bit and no EDNS.
fn query() -> Vec<u8> {
    let mut bytes = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["host", "example", "test"] {
        bytes.push(u8::try_from(label.len()).expect("a short label"));
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.extend_from_slice(&[0, 0, 1, 0, 1]);
    bytes
}

fn context() -> QueryContext {
    QueryContext::new(
        PeerAddress::new(SocketAddr::from(([192, 168, 0, 1], 53535))).expect("not mapped"),
        SocketAddr::from(([192, 0, 2, 53], 53)),
        Transport::Udp,
        1232,
        Relays::PLAIN,
    )
}

#[test]
fn a_cached_a_answer_over_udp_stays_within_its_budget() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    metrics::set_global_recorder(recorder).expect("no recorder is installed yet");
    let cache = Arc::new(Cache::new(
        TtlLimits::default(),
        StaleLimits::OFF,
        Cache::DEFAULT_BYTES,
    ));
    let service = DnsService::new()
        .with_cache(Arc::clone(&cache))
        .with_forwarding(Forwarding::to(vec![Upstream::udp([SocketAddr::from((
            [192, 0, 2, 1],
            53,
        ))])]));
    let mut settings = service.settings();
    settings.prefetch = Prefetch::new(10, Ttl::new(10).expect("a ttl"));
    service.reload(tadoru_core::Revision::new(1), settings);
    let record = Record::new(
        Name::from_text("host.example.test.").expect("a name"),
        Class::IN,
        Ttl::new(3_600).expect("a ttl"),
        RData::A(Ipv4Addr::new(192, 0, 2, 1)),
    );
    let set = RecordSet::new(vec![record]).expect("a set");
    assert!(cache.insert(
        service.cache_generation(),
        set,
        Kept::UNCHECKED,
        Instant::now()
    ));

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a runtime");
    let query = query();
    let mut out = Vec::with_capacity(1232);
    let _profiler = dhat::Profiler::builder().testing().build();

    // The warm-up: the first query grows what every later one finds ready.
    let response = runtime.block_on(service.handle(&query, context(), &mut out));
    assert!(matches!(response, Response::Answered));

    let (blocks, bytes) = least(|| {
        out.clear();
        let ctx = context();
        let future = Box::pin(service.handle(&query, ctx, &mut out));
        let before = dhat::HeapStats::get();
        let response = runtime.block_on(future);
        let after = dhat::HeapStats::get();
        assert!(matches!(response, Response::Answered));
        (
            after.total_blocks - before.total_blocks,
            after.total_bytes - before.total_bytes,
        )
    });
    // The answer is read after the count, so the parse is not in it.
    let message = dns_proto::Message::parse(&out).expect("the answer parses");
    assert_eq!(message.rcode(), dns_proto::Rcode::NOERROR);
    assert_eq!(message.answers.len(), 1, "the answer holds the one record");
    let answer = &message.answers[0];
    assert_eq!(
        answer.name,
        Name::from_text("host.example.test.").expect("a name")
    );
    assert_eq!(answer.class, Class::IN);
    assert_eq!(answer.rdata, RData::A(Ipv4Addr::new(192, 0, 2, 1)));

    println!("allocations of one cached A answer over UDP: {blocks} blocks, {bytes} bytes");
    assert_eq!(
        blocks, BUDGET,
        "the count moved: a rise is a regression, and a fall is a gain that lowers BUDGET"
    );
}
