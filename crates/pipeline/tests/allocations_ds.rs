//! The allocation budget of a DS question with DO set for `home.arpa`, with RD clear.
//!
//! RFC 8375 section 4 sends the DS question of `home.arpa` with DO set to the resolver, so the
//! route reads that name on each such question. RD is clear here, so the query ends at the cache
//! rule of the upstream path and asks nobody: this server does not validate, so a question with DO
//! set reads no cache, and the answer is REFUSED with code 20. That keeps the count to the work of
//! this server, with no socket in it.
//!
//! The count comes from the heap profiler of `dhat` in its testing mode. It fails above and below
//! `BUDGET`, as `tests/allocations.rs` does, for the same reasons: the two equal numbers are the
//! point. The binary holds this one test, and the query runs on the thread of the test.
//!
//! To read the count, run `cargo test -p pipeline --test allocations_ds -- --nocapture`.

// A test panics where a program would answer.
#![allow(clippy::expect_used)]

#[path = "support/least.rs"]
mod least;

use least::least;
use std::net::SocketAddr;

use pipeline::{
    DnsService, Forwarding, PeerAddress, QueryContext, Relays, Response, Transport, Upstream,
};

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// The allocations of one such query today. A task that lowers the count lowers this number, and
/// no commit raises it without saying why. The rule of the DS question compares the labels of the
/// name in place, where it once parsed `home.arpa` again for each question, at two blocks.
const BUDGET: u64 = 11;

/// `HOME.Arpa.` type DS, class IN, with RD clear and an OPT record with DO set. The case of the
/// name is mixed, as a client can send it.
fn query() -> Vec<u8> {
    let mut bytes = vec![0x12, 0x34, 0x00, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
    bytes.extend_from_slice(b"\x04HOME\x04Arpa\x00");
    bytes.extend_from_slice(&[0, 43, 0, 1]);
    // The OPT record: the root, type 41, a payload of 1232, version 0 and the DO bit.
    bytes.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0]);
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
fn a_ds_question_with_do_for_home_arpa_stays_within_its_budget() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    metrics::set_global_recorder(recorder).expect("no recorder is installed yet");
    let service =
        DnsService::new().with_forwarding(Forwarding::to(vec![Upstream::udp([SocketAddr::from(
            ([192, 0, 2, 1], 53),
        )])]));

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
    assert_eq!(message.rcode(), dns_proto::Rcode::REFUSED);
    assert!(message.answers.is_empty());

    println!(
        "allocations of one DS question with DO for home.arpa: {blocks} blocks, {bytes} bytes"
    );
    assert_eq!(
        blocks, BUDGET,
        "the count moved: a rise is a regression, and a fall is a gain that lowers BUDGET"
    );
}
