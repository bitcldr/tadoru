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
//! - Only an answer over DoT, DoH or DoQ to a query with an OPT record carries
//!   padding: one option, last, and to a block of 468 or the ceiling. Where it
//!   carries none, it had no room for the option, or it took an exit of step 5
//!   of the padded writer (`08-encrypted-transports/05-padding.md`).

#![no_main]

use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::Instant;

use dns_proto::{MAX_MESSAGE_LEN, Message, MessageKind, PADDING, Padding};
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
    // budget applies at all and whether the answer is padded, and the payload
    // size is half of what the budget is made from, so both come from the input.
    // The first byte modulo 5 picks the transport, so the seeds of 0 and 1 kept
    // UDP and TCP when the encrypted transports joined.
    if data.len() < 3 {
        return;
    }
    let transport = match data[0] % 5 {
        0 => Transport::Udp,
        1 => Transport::Tcp,
        2 => Transport::Tls,
        3 => Transport::Https,
        _ => Transport::Quic,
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
        relays: pipeline::Relays::PLAIN,
        gate: None,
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

    check_padding(&answer, &request, transport, out.len());
});

/// The padding rules of the module documentation.
fn check_padding(answer: &Message<'_>, request: &Message<'_>, transport: Transport, len: usize) {
    let options: Vec<u16> = answer
        .edns
        .iter()
        .flat_map(|edns| edns.options())
        .map(|(code, _)| code)
        .collect();
    let paddings: Vec<usize> = options
        .iter()
        .enumerate()
        .filter(|(_, code)| **code == PADDING)
        .map(|(index, _)| index)
        .collect();
    assert!(paddings.len() <= 1, "two padding options");
    if let Some(&index) = paddings.first() {
        assert_eq!(index + 1, options.len(), "the padding option is not last");
    }
    let padded = !paddings.is_empty();
    let ceiling = match (transport, &request.edns) {
        (Transport::Udp | Transport::Tcp, _) | (_, None) => {
            assert!(!padded, "padding over {transport:?} or without an OPT record");
            return;
        }
        (Transport::Tls, Some(edns)) => usize::from(edns.effective_payload_size(u16::MAX)),
        (Transport::Https | Transport::Quic, Some(_)) => MAX_MESSAGE_LEN,
    };
    let block = usize::from(Padding::RESPONSE_BLOCK);
    if padded {
        assert!(len <= ceiling, "padded to {len} past a ceiling of {ceiling}");
        assert!(
            len % block == 0 || len == ceiling,
            "padded to {len}, neither a block nor the ceiling of {ceiling}"
        );
    } else {
        // No room for the option, or an exit of step 5, which needs a padded
        // length past offset 16383.
        let target = (len + 4).div_ceil(block).saturating_mul(block).min(ceiling);
        assert!(
            len + 4 > ceiling || target > 16383,
            "an answer of {len} over {transport:?} went out unpadded under a ceiling of {ceiling}"
        );
    }
}
