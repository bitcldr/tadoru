//! The shape of the answer, from what the attempts gave.

use super::*;

use api::dns_client::{DnsClientOutcome, DnsClientQuery};
use resolver::dns_client::Timeout;
use serde_json::json;
use tadoru_core::destination::{Refusal, Unsendable};
use tokio::time::Instant;

/// The request of `body`, checked as the route checks it.
fn request(body: serde_json::Value) -> DnsClientRequest {
    serde_json::from_value::<DnsClientQuery>(body)
        .unwrap()
        .check()
        .unwrap()
}

/// A question of `name` to `server`, over UDP.
fn to(server: &str, name: &str) -> DnsClientRequest {
    request(json!({"server": server, "name": name}))
}

/// The reply of `query` to its first attempt: the query with QR set, which answers it.
fn reply_of(query: &ClientQuery, transport: Transport) -> ClientReply {
    let sent = query.first().unwrap();
    let mut octets = sent.octets().to_vec();
    octets[2] |= 0x80;
    let answer = sent.judge(&octets).unwrap();
    ClientReply::single(Attempt::new(
        transport,
        AttemptOutcome::Answered(answer),
        Duration::from_micros(900),
    ))
}

/// The attempts as the answer shows them, for each outcome. Break: map `Tls` to `http`, lose
/// `dropped_datagrams`, or give a DoH answer no status.
#[tokio::test]
async fn each_attempt_keeps_its_fields() {
    let target = ClientTarget::parse("192.0.2.53", None).unwrap();
    let server = ClientServer::pinned(&target, "192.0.2.53".parse().unwrap()).unwrap();
    let one = |outcome: AttemptOutcome, transport: Transport| {
        let reply = ClientReply::single(
            Attempt::new(transport, outcome, Duration::from_micros(1500))
                .with_handshake(Duration::from_micros(700))
                .with_dropped_datagrams(2)
                .with_age(30),
        );
        serde_json::to_value(attempt_of(reply.attempts().next().unwrap())).unwrap()
    };
    assert_eq!(
        one(
            AttemptOutcome::Tls(String::from("bad certificate")),
            Transport::Tls
        ),
        json!({"transport": "tls", "outcome": "tls", "problem": "TLS failed: bad certificate",
               "handshake_us": 700, "elapsed_us": 1500, "age": 30})
    );
    assert_eq!(
        one(
            AttemptOutcome::Http {
                status: 302,
                content_type: Some(String::from("text/html")),
            },
            Transport::Https,
        ),
        json!({"transport": "https", "outcome": "http",
               "problem": "the HTTP reply has the status 302 and the type text/html, not 200 with application/dns-message",
               "handshake_us": 700, "elapsed_us": 1500, "status": 302, "content_type": "text/html", "age": 30})
    );
    assert_eq!(
        one(AttemptOutcome::Timeout(Timeout::Silent), Transport::Udp),
        json!({"transport": "udp", "outcome": "timeout", "problem": "no reply came back in time",
               "handshake_us": 700, "elapsed_us": 1500, "dropped_datagrams": 2, "age": 30})
    );
    let query = client_query(&to("192.0.2.53", "a.test"), server.clone());
    let doh = reply_of(&query, Transport::Https);
    let shown = serde_json::to_value(attempt_of(doh.attempts().next().unwrap())).unwrap();
    assert_eq!(shown["status"], 200);
    assert!(shown.get("content_type").is_none(), "{shown}");
    assert!(shown.get("problem").is_none(), "{shown}");
    let size = query.first().unwrap().octets().len();
    assert_eq!(shown["size"], size);
    // A query that did not answer keeps the outcome of its attempt.
    let refused = ClientReply::single(Attempt::new(
        Transport::Tcp,
        AttemptOutcome::Refused {
            address: "192.0.2.53".parse().unwrap(),
            refusal: Refusal::Address(Unsendable::Loopback),
        },
        Duration::ZERO,
    ));
    let permit = ();
    let shown = unconverted(&server, &refused)
        .convert(Instant::now() + Duration::from_secs(1), permit)
        .await
        .unwrap();
    assert_eq!(shown.outcome, DnsClientOutcome::Refused);
    assert!(shown.message.is_none());
}

/// The server of a host name that was not looked up: no address, the name, the port and the path
/// of the target. Break: give it an address, or drop the path.
#[test]
fn a_host_name_shows_its_name_and_no_address() {
    let target = ClientTarget::parse("https://dns.example/dns-query", None).unwrap();
    let shown = serde_json::to_value(named_server(&target)).unwrap();
    assert_eq!(
        shown,
        json!({"port": 443, "certificate_name": "dns.example", "path": "/dns-query",
               "host_name": "dns.example", "resolved": []})
    );
    let plain = ClientTarget::parse("dns.example", None).unwrap();
    let shown = serde_json::to_value(named_server(&plain)).unwrap();
    assert_eq!(
        shown,
        json!({"port": 53, "host_name": "dns.example", "resolved": []})
    );
}

/// The answer of `query` with the flag bits of `flags` set beside QR, over UDP.
fn answered_with(query: &ClientQuery, flags: u8) -> Attempt {
    let sent = query.first().unwrap();
    let mut octets = sent.octets().to_vec();
    octets[2] |= 0x80 | flags;
    let answer = sent.judge(&octets).unwrap();
    Attempt::new(
        Transport::Udp,
        AttemptOutcome::Answered(answer),
        Duration::from_micros(1),
    )
}

/// Each outcome of an attempt through `attempt_of`, and through `unconverted` and `convert`, as
/// the route answers it, and the retried pair of a UDP answer with TC and a TCP timeout (review
/// CT-A-004). Break: map one `Unanswered` arm or one `outcome_of` arm to another word, or take the
/// message of the retry in place of the UDP answer that it did not replace.
#[tokio::test]
async fn each_outcome_reaches_the_answer_as_its_word() {
    let target = ClientTarget::parse("192.0.2.53", None).unwrap();
    let server = ClientServer::pinned(&target, "192.0.2.53".parse().unwrap()).unwrap();
    let query = client_query(&to("192.0.2.53", "a.test"), server.clone());
    let attempt = |outcome| Attempt::new(Transport::Tcp, outcome, Duration::from_micros(5));
    let rows = [
        (
            answered_with(&query, 0),
            "answered",
            DnsClientOutcome::Answered,
        ),
        (
            attempt(AttemptOutcome::Timeout(Timeout::Silent)),
            "timeout",
            DnsClientOutcome::Timeout,
        ),
        (
            attempt(AttemptOutcome::Unreachable(
                std::io::ErrorKind::ConnectionRefused,
            )),
            "unreachable",
            DnsClientOutcome::Unreachable,
        ),
        (
            attempt(AttemptOutcome::Refused {
                address: "192.0.2.53".parse().unwrap(),
                refusal: Refusal::Address(Unsendable::Loopback),
            }),
            "refused",
            DnsClientOutcome::Refused,
        ),
        (
            attempt(AttemptOutcome::Tls(String::from("a reason"))),
            "tls",
            DnsClientOutcome::Tls,
        ),
        (
            attempt(AttemptOutcome::Http {
                status: 404,
                content_type: None,
            }),
            "http",
            DnsClientOutcome::Http,
        ),
        (
            attempt(AttemptOutcome::Malformed(
                resolver::dns_client::Broken::NotResponse,
            )),
            "malformed",
            DnsClientOutcome::Malformed,
        ),
        (
            attempt(AttemptOutcome::Local(
                resolver::dns_client::Local::NoSocketsLeft { limit: 1 },
            )),
            "local",
            DnsClientOutcome::Local,
        ),
    ];
    for (attempt, word, outcome) in rows {
        let shown = serde_json::to_value(attempt_of(&attempt)).unwrap();
        assert_eq!(shown["outcome"], word, "{shown}");
        let answered = outcome == DnsClientOutcome::Answered;
        assert_eq!(shown.get("problem").is_none(), answered, "{shown}");
        let reply = unconverted(&server, &ClientReply::single(attempt))
            .convert(Instant::now() + Duration::from_secs(5), ())
            .await
            .unwrap();
        assert_eq!(reply.outcome, outcome, "{word}");
        assert_eq!(reply.message.is_some(), answered, "{word}");
        assert!(reply.problem.is_none(), "{word}: {:?}", reply.problem);
        assert_eq!(reply.attempts.len(), 1);
    }
    // A UDP answer with TC, and a retry over TCP that timed out: the answer is the UDP one.
    let retried = ClientReply::retried(
        answered_with(&query, 0x02),
        attempt(AttemptOutcome::Timeout(Timeout::Silent)),
    )
    .unwrap();
    let reply = unconverted(&server, &retried)
        .convert(Instant::now() + Duration::from_secs(5), ())
        .await
        .unwrap();
    assert_eq!(reply.outcome, DnsClientOutcome::Answered);
    let words: Vec<_> = reply
        .attempts
        .iter()
        .map(|attempt| serde_json::to_value(attempt.outcome).unwrap())
        .collect();
    assert_eq!(words, vec![json!("answered"), json!("timeout")]);
    let transports: Vec<_> = reply
        .attempts
        .iter()
        .map(|attempt| serde_json::to_value(attempt.transport).unwrap())
        .collect();
    assert_eq!(transports, vec![json!("udp"), json!("tcp")]);
    let message = reply.message.expect("the UDP answer with TC");
    assert!(message.flags.tc, "the message is the UDP answer with TC");
}
