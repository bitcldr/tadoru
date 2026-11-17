//! The tests of the attempt over HTTP/3, against the servers of `crate::http3_quic::tests`: a server
//! of `h3` where the test needs a server that keeps the rules, and a raw server that writes the
//! octets of HTTP/3 by hand where it must break one. Each test waits on its own steps, each under
//! `LIMIT`, and sleeps for no step.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;

use quinn::{TransportConfig, VarInt};
use tadoru_core::{ClientEntry, ClientTarget, Forwarder};

use h3::ConnectionState;

use super::*;
use crate::dns_client::udp::tests::{answer, answer_of_length, other_id};
use crate::dns_client::{AfterTruncation, ClientEdns, ClientServer, Recursion, Sent};
use crate::http3_quic::tests::{
    LIMIT, NAME, Raw, control, frame, ok_headers, raw, ready_now, serve_h3, varint,
};
use crate::{SocketBudget, TlsClients};

/// The code of a request that the client gave up (RFC 9114 section 8.1).
const H3_REQUEST_CANCELLED: u64 = 0x10c;

/// The code of a request that the server did not process (RFC 9114 section 8.1).
const H3_REQUEST_REJECTED: u64 = 0x10b;

/// A query of `www.Example.com` A with EDNS, to the server of HTTP/3 at `address`, by its name and
/// the path `/dns-query`: a target that code builds, as the text of `h3://` is refused until task
/// 21c.
fn h3_query(address: SocketAddr) -> ClientQuery {
    let text = format!(
        "h3://{NAME}:{}/dns-query ({})",
        address.port(),
        address.ip()
    );
    let Ok(Forwarder::Encrypted(entry)) = Forwarder::parse(&text) else {
        panic!("{text} reads as an encrypted entry");
    };
    let target = ClientTarget::Encrypted(ClientEntry::from(entry));
    ClientQuery {
        question: tadoru_core::ClientQuestion::new(
            dns_proto::Name::from_text("www.Example.com").unwrap(),
            dns_proto::RecordType::A,
            dns_proto::Class::IN,
        )
        .unwrap(),
        server: ClientServer::pinned(&target, address.ip()).unwrap(),
        recursion: Recursion::Desired,
        checking_disabled: false,
        edns: Some(ClientEdns {
            payload_size: tadoru_core::PayloadSize::DEFAULT,
            dnssec_ok: false,
        }),
        after_truncation: AfterTruncation::AskOverTcp,
        attempt_time: tadoru_core::AttemptTime::DEFAULT,
    }
}

/// The transports of a test, which trust the root of `server`, with a budget of `places`.
fn transports_of(server: &Raw, places: usize) -> Transports {
    Transports::new(SocketBudget::new(places))
        .with_tls(&TlsClients::new(server.roots.clone()).unwrap())
}

/// The query that the attempt of `query` sends: ID 0 and its padding, the same octets each time.
fn sent_of(query: &ClientQuery) -> Sent {
    query.first().unwrap()
}

/// A reply of 192.0.2.7 to the question of [`h3_query`] with the ID 0, written after the query
/// with no OPT record, so the record of the answer stands before any other.
fn reply() -> Vec<u8> {
    let plain = ClientQuery {
        edns: None,
        ..h3_query(SocketAddr::from(([127, 0, 0, 1], 443)))
    };
    answer(sent_of(&plain).octets(), [192, 0, 2, 7])
}

/// The same reply, `length` octets long.
fn reply_of_length(length: usize) -> Vec<u8> {
    let plain = ClientQuery {
        edns: None,
        ..h3_query(SocketAddr::from(([127, 0, 0, 1], 443)))
    };
    answer_of_length(sent_of(&plain).octets(), length, [192, 0, 2, 7])
}

/// Ask `query` with no rule of the target, `lingering` its register, by the deadline of a test.
async fn ask(query: &ClientQuery, transports: &Transports, lingering: &Lingering) -> Attempt {
    over_h3(
        query,
        Gate::Local,
        transports,
        lingering,
        Instant::now() + LIMIT,
    )
    .await
}

/// A head of `status` and `content_type`, with an `Age` of 30.
fn head(status: u16, content_type: &str) -> http::Response<()> {
    http::Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, content_type)
        .header(http::header::AGE, "30")
        .body(())
        .unwrap()
}

/// Serve the next connection of `server` with `h3` and `answer`, in a task.
fn serving(
    mut server: Raw,
    answer: impl Fn(Vec<u8>) -> (http::Response<()>, Vec<u8>) + Send + Sync + 'static,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if let Some(connection) = server.connections.recv().await {
            serve_h3(connection, answer).await;
        }
    })
}

/// The next connection of `server`, under `LIMIT`.
async fn next(server: &mut Raw) -> quinn::Connection {
    tokio::time::timeout(LIMIT, server.connections.recv())
        .await
        .unwrap()
        .unwrap()
}

/// Wait under `LIMIT` until `lingering` has no socket open, and the budget its place back.
async fn closed(lingering: &Lingering, transports: &Transports) {
    assert!(
        tokio::time::timeout(LIMIT, lingering.closed())
            .await
            .is_ok(),
        "the socket of the attempt never closed"
    );
    assert!(
        transports.budget().acquire().is_ok(),
        "the one place of the budget went back"
    );
}

/// H1. An answer over HTTP/3: the query goes with ID 0, padded to a block of 128 octets because it
/// has an OPT record, the answer comes back with the time of the handshake and the `Age` of its
/// head, and the socket goes back. Break: send the ID of TCP, or leave the `Age` out.
#[tokio::test]
async fn an_answer_comes_back_over_http3() {
    let server = raw(&[b"h3"], TransportConfig::default());
    let query = h3_query(server.socket);
    let transports = transports_of(&server, 1);
    let (seen, mut asked) = tokio::sync::mpsc::unbounded_channel();
    serving(server, move |body| {
        let _ = seen.send(body.clone());
        (head(200, "application/dns-message"), reply())
    });
    let lingering = Lingering::default();
    let attempt = ask(&query, &transports, &lingering).await;
    let AttemptOutcome::Answered(answered) = attempt.outcome() else {
        panic!("{:?}", attempt.outcome());
    };
    let body = asked.recv().await.unwrap();
    assert_eq!(&body[..2], [0, 0], "the ID of DoH");
    assert_eq!(body.len() % 128, 0, "padded to a block: {}", body.len());
    assert_eq!(body, sent_of(&query).octets());
    assert_eq!(answered.octets(), reply());
    assert_eq!(attempt.transport(), Transport::Http3);
    assert!(attempt.handshake().is_some());
    assert_eq!(attempt.age(), Some(30));
    closed(&lingering, &transports).await;
}

/// H2. A server that offers `doq` alone, and one that offers no protocol: the attempt is `tls`,
/// and no request reaches the server. Break: take a server that chose no protocol.
#[tokio::test]
async fn a_server_without_h3_fails_with_tls() {
    for alpn in [&[b"doq".as_slice()][..], &[]] {
        let server = raw(alpn, TransportConfig::default());
        let query = h3_query(server.socket);
        let transports = transports_of(&server, 4);
        let accepted = std::sync::Arc::clone(&server.accepted);
        let attempt = ask(&query, &transports, &Lingering::default()).await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Tls(_)),
            "{alpn:?}: {:?}",
            attempt.outcome()
        );
        assert_eq!(accepted.load(Ordering::SeqCst), 0, "{alpn:?}");
    }
}

/// H3. A status that is not 200, and a 200 of another media type, are `http` with the status, and
/// the body is never read: it is a body of 70 000 octets, which a read would refuse as too long.
/// Break: read the body before the head is judged.
#[tokio::test]
async fn a_head_that_is_not_a_dns_answer_is_http() {
    for (status, content_type) in [(503, "application/dns-message"), (200, "text/plain")] {
        let server = raw(&[b"h3"], TransportConfig::default());
        let query = h3_query(server.socket);
        let transports = transports_of(&server, 4);
        serving(server, move |_| {
            (head(status, content_type), vec![0; 70_000])
        });
        let attempt = ask(&query, &transports, &Lingering::default()).await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Http {
                status,
                content_type: Some(content_type.to_owned()),
            }
        );
    }
}

/// H4. A body of exactly 65535 octets, a whole DNS message, answers, and one octet more is too
/// long. A body of 200 000 octets stops at the bound of the read, before the bound of 128 KiB of
/// the stream that the glue holds, so the reads stop past 65535 octets. Breaks: a bound of 65534;
/// no bound of the read, and the stream fails at the bound of the glue.
#[tokio::test]
async fn the_body_takes_65535_octets_and_no_more() {
    for length in [65_535, 65_536, 200_000] {
        let server = raw(&[b"h3"], TransportConfig::default());
        let query = h3_query(server.socket);
        let transports = transports_of(&server, 4);
        serving(server, move |_| {
            let mut reply = reply_of_length(65_535);
            reply.resize(length, 0);
            (head(200, "application/dns-message"), reply)
        });
        let attempt = ask(&query, &transports, &Lingering::default()).await;
        match (length, attempt.outcome()) {
            (65_535, AttemptOutcome::Answered(answer)) => {
                assert_eq!(answer.octets().len(), 65_535);
            }
            (
                65_536 | 200_000,
                AttemptOutcome::Malformed(Broken::TooLong {
                    length: read,
                    most: 65_535,
                }),
            ) => assert!(*read > 65_535 && *read <= length, "{length}: {read}"),
            (length, outcome) => panic!("{length}: {outcome:?}"),
        }
    }
}

/// CH-P-010. The judge of a reply holds over HTTP/3 as over every stream: a reply with the ID 1
/// to the query of ID 0, and a reply to another name, are `malformed`. Break: skip the judge.
#[tokio::test]
async fn the_judge_of_a_reply_holds_over_http3() {
    let renamed = || {
        let mut octets = reply();
        // `www` becomes `wwx`, so the question names another name.
        octets[15] = b'x';
        octets
    };
    type Reply = fn() -> Vec<u8>;
    let cases: [(Reply, Broken); 2] = [
        (|| other_id(&reply()), Broken::Id { sent: 0, got: 0xff }),
        (renamed, Broken::QuestionName),
    ];
    for (make, broken) in cases {
        let server = raw(&[b"h3"], TransportConfig::default());
        let query = h3_query(server.socket);
        let transports = transports_of(&server, 4);
        serving(server, move |_| {
            (head(200, "application/dns-message"), make())
        });
        let attempt = ask(&query, &transports, &Lingering::default()).await;
        assert_eq!(attempt.outcome(), &AttemptOutcome::Malformed(broken));
    }
}

/// The next request stream that the client opens on `connection`, read to its end.
async fn request_of(connection: &quinn::Connection) -> (quinn::SendStream, quinn::RecvStream) {
    let (send, mut recv) = tokio::time::timeout(LIMIT, connection.accept_bi())
        .await
        .unwrap()
        .unwrap();
    let _ = tokio::time::timeout(LIMIT, recv.read_to_end(4096)).await;
    (send, recv)
}

/// H5a. The credit of the peer: the client lets the server open three unidirectional streams, the
/// control stream and the two of QPACK, and no fourth, and no bidirectional stream. A fourth open
/// and a bidirectional one wait for credit, which does not fail the attempt, so the request then
/// answers. Break: a client configuration that grants more.
#[tokio::test]
async fn the_server_gets_three_streams_of_its_own_and_no_request() {
    let mut server = raw(&[b"h3"], TransportConfig::default());
    let query = h3_query(server.socket);
    let transports = transports_of(&server, 4);
    let asking = tokio::spawn(async move {
        over_h3(
            &query,
            Gate::Local,
            &transports,
            &Lingering::default(),
            Instant::now() + LIMIT,
        )
        .await
    });
    let connection = next(&mut server).await;
    let (mut send, _recv) = request_of(&connection).await;
    let mut control_stream = connection.open_uni().await.unwrap();
    control_stream.write_all(&control()).await.unwrap();
    let _encoder = connection.open_uni().await.unwrap();
    let _decoder = connection.open_uni().await.unwrap();
    assert!(
        ready_now(connection.open_uni()).is_none(),
        "a fourth stream opened"
    );
    assert!(
        ready_now(connection.open_bi()).is_none(),
        "a request of the server opened"
    );
    let mut octets = ok_headers();
    octets.extend(frame(0x00, &reply()));
    send.write_all(&octets).await.unwrap();
    send.finish().unwrap();
    let attempt = tokio::time::timeout(LIMIT, asking).await.unwrap().unwrap();
    assert!(
        matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
        "{:?}",
        attempt.outcome()
    );
}

/// H5b. A server that opens a second control stream breaks HTTP/3 (RFC 9114 section 6.2.1): the
/// attempt is `malformed` with a fixed reason. Break: read the error of the connection as a close
/// of the peer, and it is `unreachable`.
#[tokio::test]
async fn a_second_control_stream_is_malformed() {
    let mut server = raw(&[b"h3"], TransportConfig::default());
    let query = h3_query(server.socket);
    let transports = transports_of(&server, 4);
    let asking = tokio::spawn(async move {
        over_h3(
            &query,
            Gate::Local,
            &transports,
            &Lingering::default(),
            Instant::now() + LIMIT,
        )
        .await
    });
    let connection = next(&mut server).await;
    let (_send, _recv) = request_of(&connection).await;
    for _ in 0..2 {
        let mut stream = connection.open_uni().await.unwrap();
        stream.write_all(&control()).await.unwrap();
    }
    let attempt = tokio::time::timeout(LIMIT, asking).await.unwrap().unwrap();
    assert!(
        matches!(
            attempt.outcome(),
            AttemptOutcome::Malformed(Broken::Http3(_))
        ),
        "{:?}",
        attempt.outcome()
    );
}

/// H6a. A request that the server rejects with `H3_REQUEST_REJECTED` is `unreachable`. Break: read
/// a reset as a rule broken.
#[tokio::test]
async fn a_rejected_request_is_unreachable() {
    let mut server = raw(&[b"h3"], TransportConfig::default());
    let query = h3_query(server.socket);
    let transports = transports_of(&server, 4);
    let asking = tokio::spawn(async move {
        over_h3(
            &query,
            Gate::Local,
            &transports,
            &Lingering::default(),
            Instant::now() + LIMIT,
        )
        .await
    });
    let connection = next(&mut server).await;
    let (mut send, _recv) = request_of(&connection).await;
    send.reset(VarInt::from_u64(H3_REQUEST_REJECTED).unwrap())
        .unwrap();
    let attempt = tokio::time::timeout(LIMIT, asking).await.unwrap().unwrap();
    assert!(
        matches!(attempt.outcome(), AttemptOutcome::Unreachable(_)),
        "{:?}",
        attempt.outcome()
    );
}

/// Forget what an earlier attempt of this thread marked.
fn unmarked() {
    STEP.with(|step| step.set(None));
    CANCEL_WAITS.with(|waits| waits.set(0));
    GOAWAYS.with(|seen| seen.set(0));
    TAKEN.with(|taken| taken.set(0));
}

/// Wait, under `LIMIT`, until `ready` holds, looking each millisecond. The attempt runs on the
/// thread of the test, so each wait lets it go on; the step it waits for comes by the order of the
/// attempt, not by the time.
async fn until(ready: impl Fn() -> bool) {
    tokio::time::timeout(LIMIT, async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the step never came"));
}

/// Wait until the attempt of this thread reached `step`.
async fn at(step: Step) {
    until(|| STEP.with(std::cell::Cell::get) == Some(step)).await;
}

/// The attempt of `query`, in a task of its own, with `lingering` its register and `deadline`.
fn spawned(
    query: ClientQuery,
    transports: std::sync::Arc<Transports>,
    lingering: Lingering,
    deadline: Instant,
) -> tokio::task::JoinHandle<Attempt> {
    tokio::spawn(
        async move { over_h3(&query, Gate::Local, &transports, &lingering, deadline).await },
    )
}

/// A server that holds each stream of the client to 32 octets of credit, which the SETTINGS of the
/// client fit and the HEADERS of a request do not, so those wait for the server to read them.
fn holding() -> Raw {
    let mut transport = TransportConfig::default();
    transport.stream_receive_window(VarInt::from_u32(32));
    raw(&[b"h3"], transport)
}

/// H6b. A server that grants no request stream, sends a GOAWAY, and grants credit at once: the
/// attempt ends `unreachable`, and no request stream ever reaches the server, which the end of the
/// connection shows with no wait of time (review CH-A-005). Break: leave the race of the open
/// against the GOAWAY out, and the request opens on the new credit.
#[tokio::test]
async fn a_goaway_before_the_open_opens_no_request() {
    let mut transport = TransportConfig::default();
    transport.max_concurrent_bidi_streams(VarInt::from_u32(0));
    let mut server = raw(&[b"h3"], transport);
    let query = h3_query(server.socket);
    let transports = std::sync::Arc::new(transports_of(&server, 4));
    let asking = spawned(
        query,
        transports,
        Lingering::default(),
        Instant::now() + LIMIT,
    );
    let connection = next(&mut server).await;
    let mut control_stream = connection.open_uni().await.unwrap();
    let mut octets = control();
    octets.extend(frame(0x07, &varint(0)));
    control_stream.write_all(&octets).await.unwrap();
    connection.set_max_concurrent_bi_streams(VarInt::from_u32(16));
    let attempt = tokio::time::timeout(LIMIT, asking).await.unwrap().unwrap();
    assert_eq!(
        attempt.outcome(),
        &AttemptOutcome::Unreachable(ErrorKind::ConnectionAborted)
    );
    let accepted = tokio::time::timeout(LIMIT, connection.accept_bi())
        .await
        .unwrap();
    assert!(accepted.is_err(), "a request opened after the GOAWAY");
}

/// H6c. A GOAWAY while the open waits for credit, which the driver read and the watch has not
/// seen, and then credit: the flag of `h3`, read before each poll of the open, opens nothing (review
/// CH-A-005). The test holds the driver and a watch of its own, so the watch stays `Open`. Break:
/// read the watch alone, and the open takes the credit.
#[tokio::test]
async fn a_goaway_that_the_watch_has_not_seen_opens_no_request() {
    let mut transport = TransportConfig::default();
    transport.max_concurrent_bidi_streams(VarInt::from_u32(0));
    let mut server = raw(&[b"h3"], transport);
    let clients = TlsClients::new(server.roots.clone()).unwrap();
    let endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let client = endpoint
        .connect_with(
            http3_quic::client_config(std::sync::Arc::clone(clients.quic_http3())),
            server.socket,
            NAME,
        )
        .unwrap()
        .await
        .unwrap();
    let connection = next(&mut server).await;
    let (mut driver, mut sender) = http3_quic::builder()
        .build::<_, _, Bytes>(http3_quic::Connection::new(client.clone()))
        .await
        .unwrap();
    let (_going, driven) = watch::channel(Driven::Open);
    let watcher = sender.clone();
    let opened = http3_quic::Opened::default();
    let mut opening = std::pin::pin!(open(&mut sender, &watcher, driven, &opened, post()));
    assert!(
        ready_now(opening.as_mut()).is_none(),
        "the open waits for credit"
    );
    let mut control_stream = connection.open_uni().await.unwrap();
    let mut octets = control();
    octets.extend(frame(0x07, &varint(0)));
    control_stream.write_all(&octets).await.unwrap();
    // The driver reads the GOAWAY, and nothing tells the watch.
    tokio::time::timeout(
        LIMIT,
        std::future::poll_fn(|cx| {
            let _ = driver.poll_close(cx);
            match driver.is_closing() {
                true => std::task::Poll::Ready(()),
                false => std::task::Poll::Pending,
            }
        }),
    )
    .await
    .unwrap();
    connection.set_max_concurrent_bi_streams(VarInt::from_u32(16));
    let opened_now = tokio::time::timeout(LIMIT, opening).await.unwrap();
    assert!(
        matches!(opened_now, Opening::GoingAway),
        "the open took the credit"
    );
    client.close(VarInt::from_u32(0x100), b"");
    let accepted = tokio::time::timeout(LIMIT, connection.accept_bi())
        .await
        .unwrap();
    assert!(accepted.is_err(), "a request opened after the GOAWAY");
}

/// CH-X-004. A GOAWAY of ID 4 that comes while the HEADERS of stream 0 wait for credit of flow
/// control stops nothing: the request is below the ID, goes on, and answers. The test waits until
/// the driver of the attempt has seen the GOAWAY before it gives the credit. Break: race the whole
/// open against the GOAWAY, and the attempt is `unreachable`.
#[tokio::test]
async fn a_goaway_above_an_open_request_lets_it_answer() {
    unmarked();
    let mut server = holding();
    let query = h3_query(server.socket);
    let transports = std::sync::Arc::new(transports_of(&server, 4));
    let asking = spawned(
        query,
        transports,
        Lingering::default(),
        Instant::now() + LIMIT,
    );
    let connection = next(&mut server).await;
    let (mut send, mut recv) = tokio::time::timeout(LIMIT, connection.accept_bi())
        .await
        .unwrap()
        .unwrap();
    let mut control_stream = connection.open_uni().await.unwrap();
    let mut octets = control();
    octets.extend(frame(0x07, &varint(4)));
    control_stream.write_all(&octets).await.unwrap();
    until(|| GOAWAYS.with(std::cell::Cell::get) > 0).await;
    let _ = tokio::time::timeout(LIMIT, recv.read_to_end(4096)).await;
    let mut answer = ok_headers();
    answer.extend(frame(0x00, &reply()));
    send.write_all(&answer).await.unwrap();
    send.finish().unwrap();
    let attempt = tokio::time::timeout(LIMIT, asking).await.unwrap().unwrap();
    assert!(
        matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
        "{:?}",
        attempt.outcome()
    );
}

/// CH-X-003. A GOAWAY that names stream 1, which is no stream of a client request, breaks HTTP/3
/// (RFC 9114 section 5.2, `H3_ID_ERROR`). It comes while the open waits for credit, and the
/// attempt is `malformed`, as a broken rule after the open is. Break: read every end of the
/// connection before the open as `unreachable`.
#[tokio::test]
async fn a_goaway_that_breaks_http3_before_the_open_is_malformed() {
    let mut transport = TransportConfig::default();
    transport.max_concurrent_bidi_streams(VarInt::from_u32(0));
    let mut server = raw(&[b"h3"], transport);
    let query = h3_query(server.socket);
    let transports = std::sync::Arc::new(transports_of(&server, 4));
    let asking = spawned(
        query,
        transports,
        Lingering::default(),
        Instant::now() + LIMIT,
    );
    let connection = next(&mut server).await;
    let mut control_stream = connection.open_uni().await.unwrap();
    let mut octets = control();
    octets.extend(frame(0x07, &varint(1)));
    control_stream.write_all(&octets).await.unwrap();
    let attempt = tokio::time::timeout(LIMIT, asking).await.unwrap().unwrap();
    assert!(
        matches!(
            attempt.outcome(),
            AttemptOutcome::Malformed(Broken::Http3(_))
        ),
        "{:?}",
        attempt.outcome()
    );
}

/// A POST of a DNS query to the name of the test servers.
fn post() -> Request<()> {
    crate::http3_quic::tests::post()
}

/// H7. A server that takes the request and never answers: the attempt reaches the read of the head,
/// and is a timeout at its deadline of 2 s, well within an outer bound of 8 s and far below the idle
/// timeout of QUIC of 30 s, so a read with no deadline fails here (reviews CH-X-005, CH-Y-002). The
/// test requires the request to arrive and the attempt to wait for the head before it waits for the
/// timeout. Break: a read of the head with no deadline.
#[tokio::test]
async fn a_server_that_never_answers_is_a_timeout() {
    unmarked();
    let mut server = raw(&[b"h3"], TransportConfig::default());
    let query = h3_query(server.socket);
    let transports = std::sync::Arc::new(transports_of(&server, 1));
    let lingering = Lingering::default();
    let asking = spawned(
        query,
        std::sync::Arc::clone(&transports),
        lingering.clone(),
        Instant::now() + Duration::from_secs(2),
    );
    let connection = next(&mut server).await;
    let (_send, mut recv) = tokio::time::timeout(LIMIT, connection.accept_bi())
        .await
        .unwrap()
        .unwrap();
    let _ = tokio::time::timeout(LIMIT, recv.read_to_end(4096)).await;
    at(Step::Head).await;
    let attempt = tokio::time::timeout(Duration::from_secs(8), asking)
        .await
        .unwrap_or_else(|_| panic!("the attempt passed its deadline"))
        .unwrap();
    assert!(
        matches!(attempt.outcome(), AttemptOutcome::Timeout(_)),
        "{:?}",
        attempt.outcome()
    );
    closed(&lingering, &transports).await;
}

/// Where the attempt stands when a test cancels it (reviews CH-P-001, CH-X-002, CH-A-004).
#[derive(Debug, Clone, Copy)]
enum Phase {
    /// The request stream is open and its HEADERS wait for credit of flow control.
    Headers,
    /// The server read the whole request, and the attempt waits for the head.
    Head,
    /// The server wrote the HEADERS and a part of the DATA, and the attempt reads the body.
    Body,
    /// The server wrote the whole response with its trailers and holds back the end of the stream,
    /// so the read of the trailers waits for it (review CH-Y-001).
    Trailers,
}

/// H8. A cancel of the attempt in each phase, which the test reaches before it cancels: the server
/// reads a stop of its response with `H3_REQUEST_CANCELLED`, and where the request had not ended,
/// a reset of it with the same code. The close waits for the cancel to leave once, and the socket
/// then closes and the budget takes its place back. Breaks: take the count of the stops after the open, and
/// the close of the HEADERS phase does not wait; set the mark of a whole response at any return.
#[tokio::test]
async fn a_cancel_stops_the_request_in_each_phase() {
    for phase in [Phase::Headers, Phase::Head, Phase::Body, Phase::Trailers] {
        unmarked();
        let mut server = match phase {
            Phase::Headers => holding(),
            Phase::Head | Phase::Body | Phase::Trailers => {
                raw(&[b"h3"], TransportConfig::default())
            }
        };
        let query = h3_query(server.socket);
        let transports = std::sync::Arc::new(transports_of(&server, 1));
        let lingering = Lingering::default();
        let asking = spawned(
            query,
            std::sync::Arc::clone(&transports),
            lingering.clone(),
            Instant::now() + LIMIT,
        );
        let connection = next(&mut server).await;
        let (mut send, mut recv) = tokio::time::timeout(LIMIT, connection.accept_bi())
            .await
            .unwrap()
            .unwrap();
        match phase {
            Phase::Headers => at(Step::Opening).await,
            Phase::Head => {
                let _ = tokio::time::timeout(LIMIT, recv.read_to_end(4096)).await;
                at(Step::Head).await;
            }
            Phase::Body => {
                let _ = tokio::time::timeout(LIMIT, recv.read_to_end(4096)).await;
                let mut part = ok_headers();
                // A DATA frame of 100 octets, of which 10 come.
                part.extend(varint(0x00));
                part.extend(varint(100));
                part.extend([0; 10]);
                send.write_all(&part).await.unwrap();
                at(Step::Body).await;
            }
            Phase::Trailers => {
                let _ = tokio::time::timeout(LIMIT, recv.read_to_end(4096)).await;
                let mut whole = ok_headers();
                whole.extend(frame(0x00, &reply()));
                whole.extend(crate::http3_quic::tests::headers(&[(b"x-trailer", b"1")]));
                send.write_all(&whole).await.unwrap();
                at(Step::Trailers).await;
            }
        }
        asking.abort();
        let stopped = tokio::time::timeout(LIMIT, send.stopped()).await.unwrap();
        assert_eq!(
            stopped.ok().flatten().map(VarInt::into_inner),
            Some(H3_REQUEST_CANCELLED),
            "{phase:?}"
        );
        if let Phase::Headers = phase {
            let mut rest = [0u8; 4096];
            let read = loop {
                match tokio::time::timeout(LIMIT, recv.read(&mut rest))
                    .await
                    .unwrap()
                {
                    Ok(Some(_)) => continue,
                    other => break other,
                }
            };
            assert!(
                matches!(read, Err(quinn::ReadError::Reset(code)) if code.into_inner() == H3_REQUEST_CANCELLED),
                "{phase:?}: {read:?}"
            );
        }
        tokio::time::timeout(LIMIT, lingering.closed())
            .await
            .unwrap_or_else(|_| panic!("{phase:?}: the socket never closed"));
        assert!(transports.budget().acquire().is_ok(), "{phase:?}");
        assert_eq!(CANCEL_WAITS.with(std::cell::Cell::get), 1, "{phase:?}");
    }
}

/// CH-X-001. The deadline of the attempt in the read of the head cancels the request as a cancel
/// does: the server reads the stop, and the close waits once for it to leave. Break: mark the
/// response whole at every return of the exchange, and the close does not wait.
#[tokio::test]
async fn the_deadline_cancels_the_request_and_waits_for_the_stop() {
    unmarked();
    let mut server = raw(&[b"h3"], TransportConfig::default());
    let query = h3_query(server.socket);
    let transports = std::sync::Arc::new(transports_of(&server, 1));
    let lingering = Lingering::default();
    let asking = spawned(
        query,
        std::sync::Arc::clone(&transports),
        lingering.clone(),
        Instant::now() + Duration::from_secs(2),
    );
    let connection = next(&mut server).await;
    let (send, mut recv) = tokio::time::timeout(LIMIT, connection.accept_bi())
        .await
        .unwrap()
        .unwrap();
    let _ = tokio::time::timeout(LIMIT, recv.read_to_end(4096)).await;
    let attempt = tokio::time::timeout(LIMIT, asking).await.unwrap().unwrap();
    assert!(
        matches!(attempt.outcome(), AttemptOutcome::Timeout(_)),
        "{:?}",
        attempt.outcome()
    );
    let stopped = tokio::time::timeout(LIMIT, send.stopped()).await.unwrap();
    assert_eq!(
        stopped.ok().flatten().map(VarInt::into_inner),
        Some(H3_REQUEST_CANCELLED)
    );
    tokio::time::timeout(LIMIT, lingering.closed())
        .await
        .unwrap();
    assert_eq!(CANCEL_WAITS.with(std::cell::Cell::get), 1);
}

/// A response with trailers answers, and a whole response waits for no cancel when the attempt
/// closes. Break: never mark the response whole, and the close waits.
#[tokio::test]
async fn a_whole_response_with_trailers_answers_and_cancels_nothing() {
    unmarked();
    let mut server = raw(&[b"h3"], TransportConfig::default());
    let query = h3_query(server.socket);
    let transports = std::sync::Arc::new(transports_of(&server, 1));
    let lingering = Lingering::default();
    let asking = spawned(
        query,
        std::sync::Arc::clone(&transports),
        lingering.clone(),
        Instant::now() + LIMIT,
    );
    let connection = next(&mut server).await;
    let (mut send, _recv) = request_of(&connection).await;
    let mut octets = ok_headers();
    octets.extend(frame(0x00, &reply()));
    octets.extend(crate::http3_quic::tests::headers(&[(b"x-trailer", b"1")]));
    send.write_all(&octets).await.unwrap();
    send.finish().unwrap();
    let attempt = tokio::time::timeout(LIMIT, asking).await.unwrap().unwrap();
    assert!(
        matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
        "{:?}",
        attempt.outcome()
    );
    tokio::time::timeout(LIMIT, lingering.closed())
        .await
        .unwrap();
    assert_eq!(CANCEL_WAITS.with(std::cell::Cell::get), 0);
}

/// CH-A-001 (decision 685). A server that sends a DATA frame of 100 octets with 10 of them, and ends
/// its stream only after the attempt took the 10, in a later read: `h3` 0.0.8 reads the body as
/// whole and panics in the read of the trailers. The attempt is `malformed`, with the fixed reason
/// of `http3_cut`, its task does not panic, and the connection closes with `H3_FRAME_ERROR`. The
/// test finishes the stream once the attempt counts the 10 octets taken, so the end comes in a
/// later read with no wait of time. Break: read the trailers with no guard, and the task panics.
#[tokio::test]
async fn a_data_frame_cut_by_a_later_end_is_malformed() {
    unmarked();
    let mut server = raw(&[b"h3"], TransportConfig::default());
    let query = h3_query(server.socket);
    let transports = std::sync::Arc::new(transports_of(&server, 1));
    let lingering = Lingering::default();
    let asking = spawned(
        query,
        std::sync::Arc::clone(&transports),
        lingering.clone(),
        Instant::now() + LIMIT,
    );
    let connection = next(&mut server).await;
    let (mut send, _recv) = request_of(&connection).await;
    let mut part = ok_headers();
    part.extend(varint(0x00));
    part.extend(varint(100));
    part.extend([0; 10]);
    send.write_all(&part).await.unwrap();
    until(|| TAKEN.with(std::cell::Cell::get) == 10).await;
    send.finish().unwrap();
    let attempt = tokio::time::timeout(LIMIT, asking)
        .await
        .unwrap()
        .unwrap_or_else(|error| panic!("the task of the attempt ended with {error}"));
    assert_eq!(
        attempt.outcome(),
        &AttemptOutcome::Malformed(Broken::Http3(crate::http3_cut::CutFrame::REASON))
    );
    let closed = tokio::time::timeout(LIMIT, connection.closed())
        .await
        .unwrap();
    assert!(
        matches!(&closed, quinn::ConnectionError::ApplicationClosed(close) if close.error_code.into_inner() == 0x106),
        "{closed:?}"
    );
    tokio::time::timeout(LIMIT, lingering.closed())
        .await
        .unwrap();
    assert_eq!(CANCEL_WAITS.with(std::cell::Cell::get), 0);
}

/// CH-X-006. A header section past its bound, in either direction, is `malformed` with words that
/// hold for both: the 16 KiB of a response, or the bound that a server announced for a request.
/// Break: the words of 16 KiB alone.
#[test]
fn a_header_section_past_its_bound_names_no_one_size() {
    let error = StreamError::HeaderTooBig {
        actual_size: 200,
        max_size: 100,
    };
    assert_eq!(broken_rule(&error), Some("a header section past its bound"));
    assert_eq!(broken_rule(&StreamError::RemoteClosing), None);
}

/// CH-A-009. The client of HTTP/3 of the DNS client resumes no session (decision 516). The client
/// of the forwarders connects twice to a server whose store counts the lookups of resumption, and
/// its second handshake asks the store, the control. Two attempts of the DNS client then answer,
/// and the store is not asked again. Break: keep the resumption of the client of HTTP/3 in
/// `Transports::with_tls`.
#[tokio::test]
async fn the_dns_client_resumes_no_session_over_http3() {
    let side = crate::dns_client::doq::tests::side(&[NAME], b"h3");
    let sessions = std::sync::Arc::clone(&side.sessions);
    let endpoint =
        quinn::Endpoint::server(side.config, SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let address = endpoint.local_addr().unwrap();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            if let Ok(connection) = incoming.await {
                tokio::spawn(serve_h3(connection, |_| {
                    (head(200, "application/dns-message"), reply())
                }));
            }
        }
    });
    let quic = std::sync::Arc::clone(side.clients.quic_http3());
    for _ in 0..2 {
        let mut client = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        client.set_default_client_config(http3_quic::client_config(std::sync::Arc::clone(&quic)));
        let connection = tokio::time::timeout(LIMIT, client.connect(address, NAME).unwrap())
            .await
            .unwrap()
            .unwrap();
        // Wait for the tickets that TLS 1.3 sends after the handshake.
        tokio::time::sleep(Duration::from_millis(100)).await;
        connection.close(VarInt::from_u32(0x100), b"");
        tokio::time::timeout(LIMIT, client.wait_idle())
            .await
            .unwrap();
    }
    let warm = sessions.lookups.load(Ordering::SeqCst);
    assert!(warm > 0, "the client of the forwarders resumed");
    let transports = Transports::new(SocketBudget::new(4)).with_tls(&side.clients);
    for round in 0..2 {
        let attempt = ask(&h3_query(address), &transports, &Lingering::default()).await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
            "{round}: {:?}",
            attempt.outcome()
        );
    }
    assert_eq!(sessions.lookups.load(Ordering::SeqCst), warm);
}

/// H9. The steps before the socket: a gate that refuses the target, a machine with no trust store,
/// and a budget with no place left each end the attempt with no socket. Break: take the place of
/// the budget before the gate.
#[tokio::test]
async fn the_attempt_meets_the_gate_the_trust_store_and_the_budget_first() {
    let server = raw(&[b"h3"], TransportConfig::default());
    let query = h3_query(server.socket);
    let transports = transports_of(&server, 1);
    let (_listeners, none) =
        watch::channel(std::sync::Arc::<[tadoru_core::destination::DnsListener]>::from([]));
    let gate = Gate::Route {
        listeners: &none,
        nat64: &[],
    };
    let attempt = over_h3(
        &query,
        gate,
        &transports,
        &Lingering::default(),
        Instant::now() + LIMIT,
    )
    .await;
    assert!(
        matches!(attempt.outcome(), AttemptOutcome::Refused { .. }),
        "{:?}",
        attempt.outcome()
    );
    assert!(transports.budget().acquire().is_ok());

    let bare = Transports::new(SocketBudget::new(4));
    let attempt = ask(&query, &bare, &Lingering::default()).await;
    assert!(
        matches!(attempt.outcome(), AttemptOutcome::Tls(_)),
        "{:?}",
        attempt.outcome()
    );

    let full = transports_of(&server, 0);
    let attempt = ask(&query, &full, &Lingering::default()).await;
    assert!(
        matches!(
            attempt.outcome(),
            AttemptOutcome::Local(Local::NoSocketsLeft { .. })
        ),
        "{:?}",
        attempt.outcome()
    );
    assert_eq!(server.accepted.load(Ordering::SeqCst), 0);
}

/// A server of another transport is not asked here, and nothing opens.
#[tokio::test]
async fn a_server_of_another_transport_is_not_asked() {
    let server = raw(&[b"h3"], TransportConfig::default());
    let transports = transports_of(&server, 4);
    let query = crate::dns_client::udp::tests::query_to(server.socket);
    let attempt = ask(&query, &transports, &Lingering::default()).await;
    assert_eq!(
        attempt.outcome(),
        &AttemptOutcome::Local(Local::Unsent(Unsent::NotHttp3))
    );
}
