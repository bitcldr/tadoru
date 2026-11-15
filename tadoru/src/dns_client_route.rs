//! The task that answers the DNS client of the API (`11-console-parity/03-dns-client.md`,
//! ADR-338).
//!
//! This part holds the shape of what the task hands back: the query that it asks, and the server
//! and the attempts of its answer, from what `resolver::dns_client::ask` gave. `api` does not depend
//! on `resolver`, so the handler converts the octets of the reply. The task itself comes with task
//! 14c.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the task of task 14c calls these")
)]

use std::time::Duration;

use api::dns_client::{
    DnsClientAttempt, DnsClientAttemptOutcome, DnsClientRequest, DnsClientServer, Unanswered,
    Unconverted,
};
use resolver::Recursion;
use resolver::dns_client::{
    AfterTruncation, Attempt, AttemptOutcome, ClientEdns, ClientProtocol, ClientQuery, ClientReply,
    ClientServer,
};
use tadoru_core::{ClientTarget, ClientTransport, Encryption, Transport};

/// The query of `request`, to `server`.
fn client_query(request: &DnsClientRequest, server: ClientServer) -> ClientQuery {
    ClientQuery {
        question: request.question.clone(),
        server,
        recursion: match request.recursion {
            true => Recursion::Desired,
            false => Recursion::Clear,
        },
        checking_disabled: request.checking_disabled,
        edns: request.edns.map(|edns| ClientEdns {
            payload_size: edns.payload_size,
            dnssec_ok: edns.dnssec,
        }),
        after_truncation: match request.tcp_after_truncation {
            true => AfterTruncation::AskOverTcp,
            false => AfterTruncation::Keep,
        },
        attempt_time: request.attempt_time,
    }
}

/// The server of the answer, pinned to its address.
fn server_of(server: &ClientServer) -> DnsClientServer {
    let (certificate_name, path) = match server.protocol() {
        ClientProtocol::Plain(_) => (None, None),
        ClientProtocol::Encrypted { name, protocol } => (Some(name.to_string()), path_of(protocol)),
    };
    DnsClientServer {
        address: Some(server.address().ip()),
        port: server.address().port(),
        certificate_name,
        path,
        host_name: None,
        resolved: Vec::new(),
    }
}

/// The server of the answer to a host name that was not looked up: no address, and the name,
/// the port and the path that the request named.
fn named_server(target: &ClientTarget) -> DnsClientServer {
    let (host_name, certificate_name) = match target {
        ClientTarget::Named(named) => {
            let name = named.name().as_str().to_owned();
            let certificate = match named.protocol() {
                ClientTransport::Plain(_) => None,
                ClientTransport::Encrypted(_) => Some(name.clone()),
            };
            (Some(name), certificate)
        }
        ClientTarget::Plain(_) | ClientTarget::Encrypted(_) => (None, None),
    };
    DnsClientServer {
        address: None,
        port: target.port(),
        certificate_name,
        path: target.path().map(|path| path.as_str().to_owned()),
        host_name,
        resolved: Vec::new(),
    }
}

/// The path of a DoH server.
fn path_of(protocol: &Encryption) -> Option<String> {
    match protocol {
        Encryption::Https { path } => Some(path.as_str().to_owned()),
        Encryption::Tls | Encryption::Quic => None,
    }
}

/// What the attempts gave, as the handler converts it.
fn unconverted(server: &ClientServer, reply: &ClientReply) -> Unconverted {
    let shown = server_of(server);
    let attempts = reply.attempts().map(attempt_of).collect();
    if let Some(answer) = reply.message() {
        return Unconverted::answered(shown, attempts, answer.octets().to_vec());
    }
    let (outcome, problem) = match reply.outcome() {
        AttemptOutcome::Timeout(_) => (Unanswered::Timeout, None),
        AttemptOutcome::Unreachable(_) => (Unanswered::Unreachable, None),
        AttemptOutcome::Refused { .. } => (Unanswered::Refused, None),
        AttemptOutcome::Tls(_) => (Unanswered::Tls, None),
        AttemptOutcome::Http { .. } => (Unanswered::Http, None),
        AttemptOutcome::Malformed(_) => (Unanswered::Malformed, None),
        AttemptOutcome::Local(_) => (Unanswered::Local, None),
        // `ClientReply` gives a message wherever its outcome answered, so this does not come.
        AttemptOutcome::Answered(_) => (
            Unanswered::Malformed,
            Some(String::from("the reply was lost")),
        ),
    };
    Unconverted::unanswered(shown, attempts, outcome, problem)
}

/// One attempt, as the answer shows it.
fn attempt_of(attempt: &Attempt) -> DnsClientAttempt {
    let outcome = attempt.outcome();
    let (status, content_type) = match outcome {
        AttemptOutcome::Http {
            status,
            content_type,
        } => (Some(*status), content_type.clone()),
        // Only `200` with `application/dns-message` answers over DoH. The type that the server
        // wrote is not kept, so it is not shown.
        AttemptOutcome::Answered(_) if attempt.transport() == Transport::Https => (Some(200), None),
        _ => (None, None),
    };
    let size = match outcome {
        AttemptOutcome::Answered(answer) => {
            Some(u32::try_from(answer.octets().len()).unwrap_or(u32::MAX))
        }
        _ => None,
    };
    DnsClientAttempt {
        transport: attempt.transport().into(),
        outcome: outcome_of(outcome),
        problem: match outcome {
            AttemptOutcome::Answered(_) => None,
            other => Some(other.to_string()),
        },
        handshake_us: attempt.handshake().map(micros),
        elapsed_us: micros(attempt.elapsed()),
        size,
        status,
        content_type,
        dropped_datagrams: (attempt.transport() == Transport::Udp)
            .then(|| attempt.dropped_datagrams()),
        age: attempt.age(),
    }
}

/// The word of an attempt's outcome in the answer.
fn outcome_of(outcome: &AttemptOutcome) -> DnsClientAttemptOutcome {
    match outcome {
        AttemptOutcome::Answered(_) => DnsClientAttemptOutcome::Answered,
        AttemptOutcome::Timeout(_) => DnsClientAttemptOutcome::Timeout,
        AttemptOutcome::Unreachable(_) => DnsClientAttemptOutcome::Unreachable,
        AttemptOutcome::Refused { .. } => DnsClientAttemptOutcome::Refused,
        AttemptOutcome::Tls(_) => DnsClientAttemptOutcome::Tls,
        AttemptOutcome::Http { .. } => DnsClientAttemptOutcome::Http,
        AttemptOutcome::Malformed(_) => DnsClientAttemptOutcome::Malformed,
        AttemptOutcome::Local(_) => DnsClientAttemptOutcome::Local,
    }
}

/// Whole microseconds, saturating.
fn micros(time: Duration) -> u64 {
    u64::try_from(time.as_micros()).unwrap_or(u64::MAX)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
