//! The size of the future of one query.
//!
//! The server spawns one task for each datagram, and that task holds the future of
//! `DnsService::handle` until the query is answered. Everything the future keeps across an await
//! is in its size, so a plain query reserves, and zeroes, the room that the rare arms need. The
//! chase of a name across routes is boxed, so it costs its room only when it runs. An update waits
//! inline for the applier: boxing it gained nothing. The forward of an update is boxed. A zone
//! transfer has no await here: it comes back as a stream. This test measures the future and fails
//! above `BUDGET`, so a
//! large local kept across an await in the common path shows up here before it shows up as memory
//! of a busy server.
//!
//! To read the sizes, run `cargo test -p pipeline --test future_size -- --nocapture`.

// A test panics where a program would answer.
#![allow(clippy::expect_used)]

use std::net::SocketAddr;

use pipeline::{DnsService, PeerAddress, QueryContext, Relays, Transport};

/// The bytes that each future may take. `handle` and `handle_stream` measure 3,376 bytes each, with
/// the TSIG step, the slot of the signer of a signed answer, the `Arc` of the TLS session of a
/// context and the boxes of the forward of an update and of a question past a zone here. The question past
/// a cut was inline before, and this test
/// gave 3,408 at the commit before that box. Before the boxes they measured 6,928 and 6,920. The budget is about 2 percent
/// above the measure: room for a field, and none for a value of a kilobyte kept across an await. A change that lowers the size lowers this number in the same
/// commit.
const BUDGET: usize = 3_416;

fn context() -> QueryContext {
    QueryContext::new(
        PeerAddress::new(SocketAddr::from(([192, 168, 0, 1], 53535))).expect("not mapped"),
        SocketAddr::from(([192, 0, 2, 53], 53)),
        Transport::Udp,
        1232,
        Relays::PLAIN,
    )
}

/// The size of the future of `handle` and of `handle_stream`.
fn sizes() -> (usize, usize) {
    let service = DnsService::new();
    let query = [0u8; 12];
    let mut out = Vec::new();
    let handle = std::mem::size_of_val(&service.handle(&query, context(), &mut out));
    let mut out = Vec::new();
    let stream = std::mem::size_of_val(&service.handle_stream(&query, context(), &mut out));
    (handle, stream)
}

#[test]
fn the_future_of_a_query_stays_within_its_budget() {
    let (handle, stream) = sizes();
    println!("future of handle: {handle} bytes, of handle_stream: {stream} bytes, budget {BUDGET}");
    assert!(
        handle <= BUDGET,
        "the future of handle is {handle} bytes, over its budget of {BUDGET}: a large value now \
         lives across an await in the path of every query, or an arm that should be boxed is not"
    );
    assert!(
        stream <= BUDGET,
        "the future of handle_stream is {stream} bytes, over its budget of {BUDGET}: a large \
         value now lives across an await in the path of every query, or an arm that should be \
         boxed is not"
    );
}
