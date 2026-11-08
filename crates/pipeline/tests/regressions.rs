//! Every input the `pipeline` fuzz target crashed on, replayed under
//! `cargo test`.
//!
//! Two layers, for the reason given in `crates/dns-proto/tests/regressions.rs`:
//! a named test per fixture stating what it must do, and a generic replay so a
//! new crash file joins by being copied in.

// Tests panic on purpose: a fixture that will not load, or an assertion that
// does not hold, is a failure and not something to recover from. The workspace
// warns on `expect` for production code, where it would be a crash on network
// input.
#![allow(clippy::expect_used)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Instant;

use dns_proto::{Message, MessageKind};
use pipeline::{DnsService, QueryContext, Response, Transport};

fn regressions_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join("regressions")
        .join("pipeline")
}

/// Every file, in a stable order, with every failure loud. See the note in the
/// `dns-proto` file: a directory that quietly reads nothing tests nothing.
fn inputs() -> Vec<(String, Vec<u8>)> {
    let dir = regressions_dir();
    let entries = std::fs::read_dir(&dir)
        .unwrap_or_else(|error| panic!("reading {}: {error}", dir.display()));

    let mut found = Vec::new();
    for entry in entries {
        let path = entry
            .unwrap_or_else(|error| panic!("reading an entry of {}: {error}", dir.display()))
            .path();
        if !path.is_file() {
            continue;
        }
        let bytes = std::fs::read(&path)
            .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
        assert!(!bytes.is_empty(), "{} is empty", path.display());
        found.push((file_name(&path), bytes));
    }

    assert!(
        !found.is_empty(),
        "no regression inputs in {}; an empty directory tests nothing",
        dir.display()
    );
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .unwrap_or_else(|| panic!("{} has no file name", path.display()))
        .to_string_lossy()
        .into_owned()
}

/// The transport and the server's own UDP limit, as the fuzz target reads them.
fn context(control: &[u8]) -> QueryContext {
    QueryContext {
        // A client the default `allow_recursion` holds, the same as the fuzz target. A client
        // outside it is refused before the pipeline runs, and every replay would then prove
        // nothing. Found by review.
        client: pipeline::PeerAddress::new(SocketAddr::from(([192, 168, 0, 1], 53535)))
            .expect("not mapped"),
        arrived_on: SocketAddr::from(([192, 0, 2, 53], 53)),
        transport: match control[0] % 5 {
            0 => Transport::Udp,
            1 => Transport::Tcp,
            2 => Transport::Tls,
            3 => Transport::Https,
            _ => Transport::Quic,
        },
        max_udp_payload: u16::from_be_bytes([control[1], control[2]]),
        received_at: Instant::now(),
        client_address: None,
        relays: pipeline::Relays::PLAIN,
        gate: None,
    }
}

/// A query with more questions than fit the budget must not produce a datagram
/// larger than the client asked for.
///
/// The failure answer echoes the question section, and this fixture's question
/// section is larger than the budget. Writing it unbounded made the server
/// amplify by the size of the questions it was sent.
///
/// The budget here is the literal 512 from RFC 6891 section 6.2.5, not
/// `effective_payload_size`. Asking the implementation what the budget is would
/// let a change move both the answer and the expectation together.
#[tokio::test]
async fn a_failure_answer_stays_inside_the_udp_budget() {
    let bytes = std::fs::read(regressions_dir().join("failure-answer-over-udp-budget"))
        .expect("the fixture is committed");

    let ctx = context(&bytes[..3]);
    assert_eq!(ctx.transport, Transport::Udp, "the fixture is a datagram");

    let mut out = Vec::new();
    // No ceiling of the policy, so the limit of the fixture alone decides, as in the target.
    let outcome = DnsService::new()
        .with_answer_payload(u16::MAX)
        .handle(&bytes[3..], ctx, &mut out)
        .await;

    match outcome {
        Response::Drop => assert!(out.is_empty(), "silence means no bytes"),
        // The query carries no OPT record, so it is held to the 512 bytes
        // RFC 6891 section 6.2.5 sets as the floor.
        Response::Answered => assert!(out.len() <= 512, "wrote {} bytes into 512", out.len()),
        Response::AnsweredThenClose => unreachable!("a datagram never ends a connection"),
        Response::Close => unreachable!("a plain datagram carries no claim"),
    }
}

/// Nothing leaves the machine that the client did not ask for.
#[tokio::test]
async fn every_pipeline_regression_answers_or_stays_silent() {
    for (file, bytes) in inputs() {
        if bytes.len() < 3 {
            continue;
        }
        let ctx = context(&bytes[..3]);
        let transport = ctx.transport;
        let server_limit = ctx.max_udp_payload;
        let query = &bytes[3..];

        let mut out = Vec::new();
        let outcome = DnsService::new()
            .with_answer_payload(u16::MAX)
            .handle(query, ctx, &mut out)
            .await;

        if outcome == Response::Drop {
            assert!(out.is_empty(), "{file}: a dropped query must send nothing");
            continue;
        }

        let answer = Message::parse(&out)
            .unwrap_or_else(|error| panic!("{file}: an answer must parse: {error:?}"));
        let request = Message::parse(query)
            .unwrap_or_else(|error| panic!("{file}: we answered it, so it parsed: {error:?}"));

        assert_eq!(request.flags.kind(), MessageKind::Query, "{file}");
        assert_eq!(answer.flags.kind(), MessageKind::Response, "{file}");
        assert_eq!(answer.id, request.id, "{file}");
        assert_eq!(answer.questions, request.questions, "{file}");

        if transport.is_datagram() {
            // 512 is the floor from RFC 6891 section 6.2.5, and 65535 is what a
            // datagram can express. Both are literals: asking the pipeline for
            // its own budget would let one change move the answer and the
            // expectation together.
            let ceiling = usize::from(server_limit.max(512));
            assert!(
                out.len() <= ceiling,
                "{file}: wrote {} bytes, over the {ceiling} a datagram allows here",
                out.len()
            );
        }
    }
}
