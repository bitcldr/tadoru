//! Fuzz the request pipeline: garbage in, silence out.
//!
//! `DnsService::handle` is the first code that sees bytes from the network with
//! nothing in front of it but a length check. Everything the other targets cover
//! is reachable from here, in the combination an attacker controls: a query, a
//! transport, and the budget the answer has to fit.
//!
//! The rules it must keep are all about what leaves the machine:
//!
//! - A packet we could not read gets no reply. A reply to a forged source
//!   address makes this server an amplifier.
//! - A reply is a response, echoes the query's identifier, and echoes its
//!   questions. A client matches answers on those, so getting them wrong is
//!   worse than silence.
//! - A reply on a datagram transport fits the budget the query negotiated.
//! - A response is never answered, whatever it contains, because answering one
//!   starts a loop between two servers.

#![no_main]

use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::Instant;

use dns_proto::{Message, MessageKind};
use libfuzzer_sys::fuzz_target;
use pipeline::{DnsService, QueryContext, Response, Transport};
use tokio::runtime::Runtime;

/// One runtime for the whole run. Building one per input would measure tokio
/// rather than the pipeline.
fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("a current-thread runtime")
    })
}

fuzz_target!(|data: &[u8]| {
    // Three control bytes, then the query. The transport decides whether a
    // budget applies at all, and the payload size is half of what the budget is
    // made from, so both come from the input.
    if data.len() < 3 {
        return;
    }
    let transport = if data[0] & 1 == 0 {
        Transport::Udp
    } else {
        Transport::Tcp
    };
    let server_limit = u16::from_be_bytes([data[1], data[2]]);
    let query = &data[3..];

    let ctx = QueryContext {
        // A client the default `allow_recursion` holds. The documentation address `192.0.2.1` is
        // outside it, so every well-formed query stopped at the access list and the target fuzzed
        // the refusal rather than the pipeline. Found by review
        // (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
        client: SocketAddr::from(([192, 168, 0, 1], 53535)),
        arrived_on: SocketAddr::from(([192, 0, 2, 53], 53)),
        transport,
        max_udp_payload: server_limit,
        received_at: Instant::now(),
        client_address: None,
    };

    // `handle` writes into an empty buffer. The transports give it a fresh one,
    // and the SERVFAIL path clears what it is given, so anything already there
    // would be lost rather than kept.
    let mut out = Vec::new();
    let outcome = runtime().block_on(async { DnsService::new().handle(query, ctx, &mut out).await });

    let parsed = Message::parse(query);

    if outcome == Response::Drop {
        assert!(out.is_empty(), "a dropped query must leave nothing to send");
        return;
    }

    // Anything we send has to be readable, or the client cannot use it.
    let answer = Message::parse(&out).expect("an answer we wrote must parse");
    let request = parsed.expect("a query we answered must have parsed");

    assert_eq!(
        request.flags.kind(),
        MessageKind::Query,
        "answering a response starts a loop between two servers"
    );
    assert_eq!(
        answer.flags.kind(),
        MessageKind::Response,
        "an answer must carry the QR bit"
    );
    assert_eq!(answer.id, request.id, "the client matches answers on the id");
    assert_eq!(
        answer.questions, request.questions,
        "the client matches answers on the question"
    );

    if transport.is_datagram() {
        let budget = usize::from(request.effective_payload_size(server_limit));
        assert!(
            out.len() <= budget,
            "wrote {} bytes into a budget of {budget}",
            out.len()
        );
    }
});
