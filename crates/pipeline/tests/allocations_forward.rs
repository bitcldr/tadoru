//! The allocations of a cached A answer over UDP under a `[[forward]]`, with the outbound
//! direction of ECS on and off.
//!
//! The part of the cache of a forward names its suffix. The part and the key of each lookup borrow
//! that name, so a copy of the suffix shows as one block more. A query with ECS on reads the network-aware store before the plain cache, and an empty store must
//! cost that query nothing: no lock, no part and no read of the clock. So the two counts are equal.
//! A copy of the suffix for a store that holds nothing shows as one block more with ECS on. The
//! count itself is held to `BUDGET` too, so a copy that both paths make shows as well.
//!
//! `dhat` replaces the global allocator of this test binary, so the binary holds this one test, for
//! the reason `tests/allocations.rs` gives. Each count is of the second query of its service, after
//! a warm-up, on the thread of the test, in a runtime of one thread.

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
use pipeline::{DnsService, PeerAddress, QueryContext, Relays, Response, Transport};
use tadoru_core::{
    Dnssec, Forward, Forwarder, Forwards, Kept, Partition, Prefetch, RecordSet, SendBits,
    SubnetPolicy,
};

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// The allocations that one cached A answer under a forward makes today, with ECS on or off. A
/// task that lowers the count lowers this number, and no commit raises it without saying why. A
/// hit shares the record set the cache holds, and copies none of it. It reads the cache through
/// keys that borrow the name of the question and the suffix of the forward.
const BUDGET: u64 = 9;

/// `host.corp.test.` type A, class IN, with the RD bit and no EDNS.
fn query() -> Vec<u8> {
    let mut bytes = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["host", "corp", "test"] {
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

/// A service that sends `corp.test` to a router, with ECS on where `ecs` says, and the answer of
/// `host.corp.test` in the part of the forward. Prefetch is on, as a server runs it, so a hit
/// also claims and marks what a client's hit claims and marks.
fn serving(ecs: bool) -> DnsService {
    let cache = Arc::new(Cache::new(
        TtlLimits::default(),
        StaleLimits::OFF,
        Cache::DEFAULT_BYTES,
    ));
    let service = DnsService::new().with_cache(Arc::clone(&cache));
    let suffix = Name::from_text("corp.test.").expect("a name");
    let mut settings = service.settings();
    settings.forwards = Forwards::of(vec![Forward::new(
        suffix.clone(),
        Forwarder::Plain(SocketAddr::from(([192, 0, 2, 1], 53))),
        Vec::new(),
        Dnssec::Insecure { note: None },
        true,
    )]);
    settings.prefetch = Prefetch::new(10, Ttl::new(10).expect("a ttl"));
    if ecs {
        settings.subnets = SubnetPolicy::new(Some(SendBits { v4: 24, v6: 56 }), false, Vec::new());
    }
    service.reload(tadoru_core::Revision::new(1), settings);
    let record = Record::new(
        Name::from_text("host.corp.test.").expect("a name"),
        Class::IN,
        Ttl::new(3_600).expect("a ttl"),
        RData::A(Ipv4Addr::new(192, 0, 2, 7)),
    );
    let set = RecordSet::new(vec![record]).expect("a set");
    assert!(cache.insert(
        Partition::in_forward(service.cache_generation(), suffix),
        set,
        Kept::UNCHECKED,
        Instant::now()
    ));
    service
}

/// The blocks that a cached answer of `service` allocates after the first.
fn counted(service: &DnsService, runtime: &tokio::runtime::Runtime) -> u64 {
    let query = query();
    let mut out = Vec::with_capacity(1232);
    let response = runtime.block_on(service.handle(&query, context(), &mut out));
    assert!(matches!(response, Response::Answered));
    let blocks = least(|| {
        out.clear();
        let future = Box::pin(service.handle(&query, context(), &mut out));
        let before = dhat::HeapStats::get();
        let response = runtime.block_on(future);
        let after = dhat::HeapStats::get();
        assert!(matches!(response, Response::Answered));
        after.total_blocks - before.total_blocks
    });
    let message = dns_proto::Message::parse(&out).expect("the answer parses");
    assert_eq!(message.rcode(), dns_proto::Rcode::NOERROR);
    assert_eq!(
        message.answers.first().map(|answer| answer.rdata.clone()),
        Some(RData::A(Ipv4Addr::new(192, 0, 2, 7))),
        "the cached answer of the forward"
    );
    blocks
}

#[test]
fn an_empty_network_store_costs_a_forward_no_allocation() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a runtime");
    let off = serving(false);
    let on = serving(true);
    let _profiler = dhat::Profiler::builder().testing().build();
    let blocks_off = counted(&off, &runtime);
    let blocks_on = counted(&on, &runtime);
    println!("a cached answer under a forward: {blocks_off} blocks with ECS off, {blocks_on} on");
    assert_eq!(
        blocks_on, blocks_off,
        "with ECS on and nothing tailored, a query allocated more"
    );
    assert_eq!(
        blocks_off, BUDGET,
        "the count moved: a rise is a regression, and a fall is a gain that lowers BUDGET"
    );
}
