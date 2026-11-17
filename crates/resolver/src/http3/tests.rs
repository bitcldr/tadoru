//! The tests of the client of HTTP/3, against a server of `h3` or a raw server
//! (`crate::http3_quic::tests`).

use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use quinn::{TransportConfig, VarInt};
use tokio::sync::oneshot;

use super::*;
use crate::TlsClients;
use crate::http3_quic::tests::{
    LIMIT, NAME, Raw, control, frame, headers, ok_headers, raw, ready_now, serve_h3, varint,
};
use crate::upstream::Upstream;

tokio::task_local! {
    /// The octets of the body that the query of a test took so far.
    static TAKEN: watch::Sender<usize>;
}

/// The hook of the body loop of `H3Connection::ask`: the body holds `octets` now. Outside a scope
/// of [`TAKEN`], it does nothing.
pub(super) fn took(octets: usize) {
    let _ = TAKEN.try_with(|taken| taken.send_replace(octets));
}

/// A count of its own for each query of a test, so no test spends from another's allowance.
/// Leaked, because a query can outlive the statement that asked it, and a test is short.
fn sent() -> &'static Sends {
    Box::leak(Box::new(Sends::default()))
}

/// The client of HTTP/3 that trusts the root of `server`, on endpoints of its own.
fn http3(server: &Raw) -> Http3 {
    Http3::new(
        Arc::clone(TlsClients::new(server.roots.clone()).unwrap().quic_http3()),
        Endpoints::default(),
    )
}

/// The address of `server`, with the name of its certificate and the path `/dns-query`.
fn address_of(server: &Raw) -> UpstreamAddress {
    Upstream::http3(
        ServerName::try_from(NAME).unwrap(),
        tadoru_core::UrlPath::parse("/dns-query").unwrap(),
        [server.socket],
    )
    .addresses()[0]
        .clone()
}

/// The deadline of a query of a test.
fn soon() -> Instant {
    Instant::now() + LIMIT
}

/// `Http3::ask` on arguments it owns, with its own count.
async fn ask(
    http3: &Http3,
    address: &UpstreamAddress,
    query: &[u8],
) -> Result<Answer, UpstreamError> {
    http3
        .ask(address, query, soon(), &SocketBudget::default(), sent())
        .await
}

/// A head of the media type of DNS with `status`.
fn typed(status: u16) -> http::Response<()> {
    http::Response::builder()
        .status(status)
        .header(CONTENT_TYPE, MEDIA_TYPE)
        .body(())
        .unwrap()
}

/// Serve each connection of `server` with `h3` and `answer`, in a task.
fn serving(
    mut server: Raw,
    answer: impl Fn(Vec<u8>) -> (http::Response<()>, Vec<u8>) + Clone + Send + Sync + 'static,
) -> Arc<AtomicUsize> {
    let accepted = Arc::clone(&server.accepted);
    tokio::spawn(async move {
        while let Some(connection) = server.connections.recv().await {
            tokio::spawn(serve_h3(connection, answer.clone()));
        }
    });
    accepted
}

/// An answer over HTTP/3 comes back as the body of a POST, and a second query takes the same
/// connection. Break: forget the connection after each query.
#[tokio::test]
async fn an_answer_comes_back_and_a_second_query_takes_the_same_connection() {
    let server = raw(&[b"h3"], TransportConfig::default());
    let client = http3(&server);
    let address = address_of(&server);
    let accepted = serving(server, |body| (typed(200), body));
    for query in [b"first".as_slice(), b"second"] {
        let answer = ask(&client, &address, query).await.unwrap();
        assert_eq!(answer.bytes, query);
        assert_eq!(answer.age, 0);
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    assert!(client.is_open(&address));
}

/// A server that offers `doq` alone, and one that offers no protocol: the attempt fails as a
/// handshake, nothing goes out, and nothing falls back. rustls refuses both in the handshake of
/// QUIC, so the check of the chosen protocol in `open` is a second guard that no test reaches: this
/// test holds the outcome, not that check.
#[tokio::test]
async fn a_server_without_h3_fails_the_handshake() {
    for alpn in [&[b"doq".as_slice()][..], &[]] {
        let server = raw(alpn, TransportConfig::default());
        let client = http3(&server);
        let address = address_of(&server);
        let sends = sent();
        let asked = client
            .ask(&address, b"query", soon(), &SocketBudget::default(), sends)
            .await;
        assert!(
            matches!(asked, Err(UpstreamError::Handshake { .. })),
            "{alpn:?}: {asked:?}"
        );
        assert_eq!(sends.left().total(), 0, "{alpn:?}: a query left");
        assert!(!client.is_open(&address));
    }
}

/// The head of DoH holds: a 404 and a wrong media type fail as `http`, and a 204 with a body
/// answers (decision 659, Q2). Break: take 200 alone in `doh::head`.
#[tokio::test]
async fn the_head_of_doh_holds() {
    for (head, ok) in [
        (typed(404), false),
        (
            http::Response::builder()
                .header(CONTENT_TYPE, "text/plain")
                .body(())
                .unwrap(),
            false,
        ),
        (typed(204), true),
    ] {
        let status = head.status().as_u16();
        let server = raw(&[b"h3"], TransportConfig::default());
        let client = http3(&server);
        let address = address_of(&server);
        serving(server, move |body| (head.clone(), body));
        let asked = ask(&client, &address, b"query").await;
        match ok {
            true => assert_eq!(asked.unwrap().bytes, b"query"),
            false => assert!(
                matches!(asked, Err(UpstreamError::Http { status: got, .. }) if got == status),
                "{asked:?}"
            ),
        }
    }
}

/// The `Age` of the answer comes with it, for the caller to take off the lifetimes.
#[tokio::test]
async fn the_age_comes_with_the_answer() {
    let server = raw(&[b"h3"], TransportConfig::default());
    let client = http3(&server);
    let address = address_of(&server);
    serving(server, |body| {
        (
            http::Response::builder()
                .header(CONTENT_TYPE, MEDIA_TYPE)
                .header(http::header::AGE, "100")
                .body(())
                .unwrap(),
            body,
        )
    });
    assert_eq!(ask(&client, &address, b"query").await.unwrap().age, 100);
}

/// A body of exactly 65535 octets answers, and one of 65536 fails as `unparsable`. The sizes are
/// literals, so a change of `MOST_BODY` fails here (review H3C-X-003). Break: take one octet more
/// in `Body::take`, or move `MOST_BODY`.
#[tokio::test]
async fn a_body_of_exactly_65535_octets_answers() {
    for size in [65_535, 65_536] {
        let server = raw(&[b"h3"], TransportConfig::default());
        let client = http3(&server);
        let address = address_of(&server);
        serving(server, move |_| (typed(200), vec![7; size]));
        let asked = ask(&client, &address, b"query").await;
        match size {
            65_535 => assert_eq!(asked.unwrap().bytes.len(), 65_535),
            _ => assert!(
                matches!(
                    asked,
                    Err(UpstreamError::Unparsable {
                        source: ProtoError::MessageTooLong { .. },
                        ..
                    })
                ),
                "{asked:?}"
            ),
        }
    }
}

/// Answer the first request stream of each connection of `server` with `octets`, written by hand,
/// and finish it where `finish` says so. Answers the connections, so a test can keep them open.
fn raw_answers(mut server: Raw, octets: Vec<u8>, finish: bool) {
    tokio::spawn(async move {
        while let Some(connection) = server.connections.recv().await {
            let octets = octets.clone();
            tokio::spawn(async move {
                let mut control_stream = connection.open_uni().await.unwrap();
                control_stream.write_all(&control()).await.unwrap();
                let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                let _ = recv.read_to_end(4096).await;
                let _ = send.write_all(&octets).await;
                if finish {
                    let _ = send.finish();
                }
                let _ = send.stopped().await;
                let _ = connection.closed().await;
                drop(control_stream);
            });
        }
    });
}

/// The fields of a section whose decoded size is `size`: a status, the media type, and padding.
fn of_size(size: usize, status: bool) -> Vec<u8> {
    // Each field counts its name, its value and 32 (RFC 9114 section 4.2.2).
    let mut fields: Vec<(&[u8], Vec<u8>)> = Vec::new();
    if status {
        fields.push((b":status", b"200".to_vec()));
        fields.push((b"content-type", MEDIA_TYPE.as_bytes().to_vec()));
    }
    let used: usize = fields
        .iter()
        .map(|(name, value)| name.len() + value.len() + 32)
        .sum();
    fields.push((b"x-pad", vec![b'a'; size - used - b"x-pad".len() - 32]));
    let borrowed: Vec<(&[u8], &[u8])> = fields
        .iter()
        .map(|(name, value)| (*name, value.as_slice()))
        .collect();
    headers(&borrowed)
}

/// A header section of exactly 16384 octets, decoded, answers, and one of 16385 fails as
/// `protocol`. The same holds for the trailers (review H3C-P-004). The sizes are literals, so a
/// change of `HEADER_SECTION_MOST` fails here (review H3C-X-003). Break: move
/// `HEADER_SECTION_MOST`, or leave out the read of the trailers.
#[tokio::test]
async fn a_header_section_of_exactly_16_kib_answers() {
    let most = 16_384;
    for (trailers, size) in [
        (false, most),
        (false, most + 1),
        (true, most),
        (true, most + 1),
    ] {
        let octets = match trailers {
            false => {
                let mut octets = of_size(size, true);
                octets.extend(frame(0x00, b"answer"));
                octets
            }
            true => {
                let mut octets = ok_headers();
                octets.extend(frame(0x00, b"answer"));
                octets.extend(of_size(size, false));
                octets
            }
        };
        let server = raw(&[b"h3"], TransportConfig::default());
        let client = http3(&server);
        let address = address_of(&server);
        raw_answers(server, octets, true);
        let asked = ask(&client, &address, b"query").await;
        match size == most {
            true => assert_eq!(asked.unwrap().bytes, b"answer", "trailers: {trailers}"),
            false => assert!(
                matches!(
                    asked,
                    Err(UpstreamError::Protocol {
                        protocol: PROTOCOL,
                        ..
                    })
                ),
                "trailers: {trailers}: {asked:?}"
            ),
        }
    }
}

/// A known frame after the trailers fails as `protocol`, and trailers with no end of the stream
/// wait to the deadline, which stops the response with `H3_REQUEST_CANCELLED`. Break: take the
/// answer at `recv_data() == None`.
#[tokio::test]
async fn the_stream_ends_after_its_trailers() {
    let mut after = ok_headers();
    after.extend(frame(0x00, b"answer"));
    after.extend(headers(&[(b"x-trailer", b"1")]));
    after.extend(frame(0x00, b"more"));
    let server = raw(&[b"h3"], TransportConfig::default());
    let client = http3(&server);
    let address = address_of(&server);
    raw_answers(server, after, true);
    let asked = ask(&client, &address, b"query").await;
    assert!(
        matches!(
            asked,
            Err(UpstreamError::Protocol {
                protocol: PROTOCOL,
                ..
            })
        ),
        "{asked:?}"
    );

    let mut open = ok_headers();
    open.extend(frame(0x00, b"answer"));
    open.extend(headers(&[(b"x-trailer", b"1")]));
    let mut server = raw(&[b"h3"], TransportConfig::default());
    let client = http3(&server);
    let address = address_of(&server);
    let accepted = server.connections.recv();
    let budget = SocketBudget::default();
    let asking = client.ask(
        &address,
        b"query",
        Instant::now() + Duration::from_millis(500),
        &budget,
        sent(),
    );
    let serving = async {
        let connection = accepted.await.unwrap();
        let mut control_stream = connection.open_uni().await.unwrap();
        control_stream.write_all(&control()).await.unwrap();
        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
        let _ = recv.read_to_end(4096).await;
        send.write_all(&open).await.unwrap();
        let stopped = send.stopped().await;
        (stopped, connection, control_stream)
    };
    let (asked, (stopped, _connection, _control)) =
        tokio::time::timeout(LIMIT, async { tokio::join!(asking, serving) })
            .await
            .unwrap();
    assert!(
        matches!(asked, Err(UpstreamError::TimedOut { .. })),
        "{asked:?}"
    );
    assert_eq!(
        stopped.unwrap().map(VarInt::into_inner),
        Some(Code::H3_REQUEST_CANCELLED.value())
    );
}

/// Accept the next request stream of `connection`, and read its request to the end.
async fn next_request(connection: &quinn::Connection) -> (quinn::SendStream, quinn::RecvStream) {
    let (send, mut recv) = tokio::time::timeout(LIMIT, connection.accept_bi())
        .await
        .unwrap()
        .unwrap();
    let _ = recv.read_to_end(4096).await;
    (send, recv)
}

/// Answer the request of `send` with `body`.
async fn answer(send: &mut quinn::SendStream, body: &[u8]) {
    let mut octets = ok_headers();
    octets.extend(frame(0x00, body));
    send.write_all(&octets).await.unwrap();
    send.finish().unwrap();
}

/// Wait until the driver of the open connection of `address` saw a GOAWAY or the end.
async fn closing(client: &Http3, address: &UpstreamAddress) {
    let mut driven = client.pooled(address).unwrap().driven();
    tokio::time::timeout(LIMIT, driven.wait_for(|driven| *driven != Driven::Open))
        .await
        .unwrap()
        .unwrap();
}

/// A GOAWAY on a connection that answered before, with the ID of the third request: the second,
/// below it, answers, and the third, which the server resets with `H3_REQUEST_REJECTED`, fails
/// with no resend, though the connection served (review H3C-A-006). The next query opens a new
/// connection. Break: resend a rejected request where the connection served.
#[tokio::test]
async fn a_goaway_answers_below_its_id_and_fails_above_it() {
    let mut server = raw(&[b"h3"], TransportConfig::default());
    let client = http3(&server);
    let address = address_of(&server);
    let accepted = Arc::clone(&server.accepted);
    let served = tokio::spawn({
        let (client, address) = (client.clone(), address.clone());
        async move { ask(&client, &address, b"served").await }
    });
    let connection = tokio::time::timeout(LIMIT, server.connections.recv())
        .await
        .unwrap()
        .unwrap();
    let mut control_stream = connection.open_uni().await.unwrap();
    control_stream.write_all(&control()).await.unwrap();
    let (mut zeroth, _) = next_request(&connection).await;
    answer(&mut zeroth, b"served").await;
    assert_eq!(
        tokio::time::timeout(LIMIT, served)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .bytes,
        b"served"
    );
    let below = tokio::spawn({
        let (client, address) = (client.clone(), address.clone());
        async move { ask(&client, &address, b"below").await }
    });
    let (mut first, _) = next_request(&connection).await;
    let above = tokio::spawn({
        let (client, address) = (client.clone(), address.clone());
        async move { ask(&client, &address, b"above").await }
    });
    let (mut second, mut second_recv) = next_request(&connection).await;
    // The streams are 0, 4 and 8, and the GOAWAY lets 4 through.
    control_stream
        .write_all(&frame(0x07, &varint(8)))
        .await
        .unwrap();
    second
        .reset(VarInt::from_u64(Code::H3_REQUEST_REJECTED.value()).unwrap())
        .unwrap();
    let _ = second_recv.stop(VarInt::from_u64(Code::H3_REQUEST_REJECTED.value()).unwrap());
    answer(&mut first, b"below").await;
    let below = tokio::time::timeout(LIMIT, below).await.unwrap().unwrap();
    assert_eq!(below.unwrap().bytes, b"below");
    let above = tokio::time::timeout(LIMIT, above).await.unwrap().unwrap();
    assert!(
        matches!(above, Err(UpstreamError::ConnectionLost { .. })),
        "{above:?}"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "the rejected request went again"
    );

    closing(&client, &address).await;
    let next = tokio::spawn({
        let (client, address) = (client.clone(), address.clone());
        async move { ask(&client, &address, b"next").await }
    });
    let second_connection = tokio::time::timeout(LIMIT, server.connections.recv())
        .await
        .unwrap()
        .unwrap();
    let (mut send, _) = next_request(&second_connection).await;
    answer(&mut send, b"next").await;
    assert_eq!(
        tokio::time::timeout(LIMIT, next)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .bytes,
        b"next"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}

/// A request that waits for the credit of a stream when a GOAWAY comes opens none on that
/// connection, though credit comes after, and answers from a new one (review H3C-P-005). Break:
/// leave out the race against the GOAWAY in `H3Connection::ask`.
#[tokio::test]
async fn a_request_waiting_for_credit_at_a_goaway_moves_to_a_new_connection() {
    let mut transport = TransportConfig::default();
    transport.max_concurrent_bidi_streams(VarInt::from_u32(1));
    let mut server = raw(&[b"h3"], transport);
    let client = http3(&server);
    let address = address_of(&server);
    let held = tokio::spawn({
        let (client, address) = (client.clone(), address.clone());
        async move { ask(&client, &address, b"held").await }
    });
    let connection = tokio::time::timeout(LIMIT, server.connections.recv())
        .await
        .unwrap()
        .unwrap();
    let mut control_stream = connection.open_uni().await.unwrap();
    control_stream.write_all(&control()).await.unwrap();
    let (mut first, _) = next_request(&connection).await;
    let waiting = tokio::spawn({
        let (client, address) = (client.clone(), address.clone());
        async move { ask(&client, &address, b"waiting").await }
    });
    control_stream
        .write_all(&frame(0x07, &varint(4)))
        .await
        .unwrap();
    closing(&client, &address).await;
    // The credit of a stream comes back once the held request ends.
    answer(&mut first, b"one").await;
    assert_eq!(
        tokio::time::timeout(LIMIT, held)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .bytes,
        b"one"
    );
    let second_connection = tokio::time::timeout(LIMIT, server.connections.recv())
        .await
        .unwrap()
        .unwrap();
    let (mut send, _) = next_request(&second_connection).await;
    answer(&mut send, b"two").await;
    assert_eq!(
        tokio::time::timeout(LIMIT, waiting)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .bytes,
        b"two"
    );
    // The answer of the waiting one came from the second connection. That no stream opened on
    // the first is the test that follows.
    drop(connection);
}

/// Poll `future` once, with a waker that does nothing.
fn poll_once<F: Future>(future: std::pin::Pin<&mut F>) -> std::task::Poll<F::Output> {
    future.poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
}

/// Wait under the deadline until `ready` holds.
async fn until(ready: impl Fn() -> bool) {
    tokio::time::timeout(LIMIT, async {
        while !ready() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("a state that the test waits for did not come");
}

/// A request in the wait for credit, and then a GOAWAY and new credit, both ready before the next
/// poll of the request: the GOAWAY wins, and no stream opens on the old connection (review
/// H3C-X-001). The test polls the request by hand, so both are ready at that poll, and reads the
/// count of the query, which a stream that opened marks. Break: poll the start before the GOAWAY
/// in the `select!` of `H3Connection::ask`.
#[tokio::test]
async fn a_goaway_wins_over_credit_that_comes_with_it() {
    let mut transport = TransportConfig::default();
    transport.max_concurrent_bidi_streams(VarInt::from_u32(1));
    let mut server = raw(&[b"h3"], transport);
    let client = http3(&server);
    let address = address_of(&server);
    let held = tokio::spawn({
        let (client, address) = (client.clone(), address.clone());
        async move { ask(&client, &address, b"held").await }
    });
    let connection = tokio::time::timeout(LIMIT, server.connections.recv())
        .await
        .unwrap()
        .unwrap();
    let mut control_stream = connection.open_uni().await.unwrap();
    control_stream.write_all(&control()).await.unwrap();
    let (_first, _) = next_request(&connection).await;
    let pooled = client.pooled(&address).unwrap();
    let sends = Sends::default();
    let budget = SocketBudget::default();
    {
        let mut waiting = std::pin::pin!(client.ask(&address, b"waiting", soon(), &budget, &sends));
        assert!(
            poll_once(waiting.as_mut()).is_pending(),
            "no wait for credit"
        );
        // New credit, and then the GOAWAY, each seen by the client before the next poll.
        let credit = pooled.quic.stats().frame_rx.max_streams_bidi;
        connection.set_max_concurrent_bi_streams(VarInt::from_u32(2));
        until(|| pooled.quic.stats().frame_rx.max_streams_bidi > credit).await;
        control_stream
            .write_all(&frame(0x07, &varint(4)))
            .await
            .unwrap();
        let mut driven = pooled.driven();
        tokio::time::timeout(LIMIT, driven.wait_for(|driven| *driven != Driven::Open))
            .await
            .unwrap()
            .unwrap();
        // The request leaves the old connection and waits for a new one.
        assert!(poll_once(waiting.as_mut()).is_pending());
    }
    assert_eq!(sends.left().total(), 0, "a stream opened after the GOAWAY");
    assert!(
        tokio::time::timeout(Duration::from_millis(300), connection.accept_bi())
            .await
            .is_err(),
        "a stream opened after the GOAWAY"
    );
    held.abort();
}

/// Serve the connections of `server` after the first one: each answers its requests with the tag
/// `next`.
fn serve_the_next(mut server: Raw) {
    tokio::spawn(async move {
        while let Some(connection) = server.connections.recv().await {
            tokio::spawn(async move {
                let mut control_stream = connection.open_uni().await.unwrap();
                control_stream.write_all(&control()).await.unwrap();
                while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                    let _ = recv.read_to_end(4096).await;
                    answer(&mut send, b"next").await;
                }
                drop(control_stream);
            });
        }
    });
}

/// A request in the wait for credit, on a connection that never answered, whose connection then
/// ends: by a close alone, or by a GOAWAY and a close at once. Nothing of it left, so it moves to
/// a new connection and answers there, and the held request, whose stream opened, fails with no
/// resend (reviews H3C-X-002, H3C-A-002). Break: let an error of the start of a request reach
/// `refused` while its stream is not open.
#[tokio::test]
async fn a_request_whose_connection_ends_in_its_wait_moves() {
    for goaway_first in [false, true] {
        let mut transport = TransportConfig::default();
        transport.max_concurrent_bidi_streams(VarInt::from_u32(1));
        let mut server = raw(&[b"h3"], transport);
        let client = http3(&server);
        let address = address_of(&server);
        let accepted = Arc::clone(&server.accepted);
        let held_sends: &'static Sends = sent();
        let held = tokio::spawn({
            let (client, address) = (client.clone(), address.clone());
            async move {
                client
                    .ask(
                        &address,
                        b"held",
                        soon(),
                        &SocketBudget::default(),
                        held_sends,
                    )
                    .await
            }
        });
        let connection = tokio::time::timeout(LIMIT, server.connections.recv())
            .await
            .unwrap()
            .unwrap();
        let mut control_stream = connection.open_uni().await.unwrap();
        control_stream.write_all(&control()).await.unwrap();
        let (_first, _) = next_request(&connection).await;
        let pooled = client.pooled(&address).unwrap();
        let sends = Sends::default();
        let budget = SocketBudget::default();
        let mut waiting = std::pin::pin!(client.ask(&address, b"waiting", soon(), &budget, &sends));
        assert!(
            poll_once(waiting.as_mut()).is_pending(),
            "no wait for credit"
        );
        if goaway_first {
            control_stream
                .write_all(&frame(0x07, &varint(4)))
                .await
                .unwrap();
        }
        connection.close(VarInt::from_u32(0x100), b"");
        until(|| pooled.quic.close_reason().is_some()).await;
        serve_the_next(server);
        let asked = tokio::time::timeout(LIMIT, waiting).await.unwrap();
        assert_eq!(
            asked.unwrap().bytes,
            b"next",
            "GOAWAY first: {goaway_first}"
        );
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        let held = tokio::time::timeout(LIMIT, held).await.unwrap().unwrap();
        assert!(held.is_err(), "{held:?}");
        assert_eq!(held_sends.left().total(), 1, "the held request went again");
    }
}

/// A request on a connection whose GOAWAY `h3` read and whose driver has not told the watch yet:
/// `h3` refuses it before it opens a stream, and nothing of it left, so it is `Closed` and moves
/// (review H3C-X-002). The watch of the test stands still at `Open`. Three guards hold it: the
/// flag of `h3` in `going_away`, the rule that an error of a start with no stream is `Closed`, and
/// the arm of `RemoteClosing` in `refused`. Break: take the three out, and the request fails.
#[tokio::test]
async fn a_goaway_that_the_watch_has_not_seen_closes_the_request() {
    let mut server = raw(&[b"h3"], TransportConfig::default());
    let client = http3(&server);
    let address = address_of(&server);
    let first = tokio::spawn({
        let (client, address) = (client.clone(), address.clone());
        async move { ask(&client, &address, b"first").await }
    });
    let connection = tokio::time::timeout(LIMIT, server.connections.recv())
        .await
        .unwrap()
        .unwrap();
    let mut control_stream = connection.open_uni().await.unwrap();
    control_stream.write_all(&control()).await.unwrap();
    let (_held, _) = next_request(&connection).await;
    let mut pooled = client.pooled(&address).unwrap();
    control_stream
        .write_all(&frame(0x07, &varint(0)))
        .await
        .unwrap();
    until(|| pooled.sender.is_closing()).await;
    let (_still, stuck) = watch::channel(Driven::Open);
    pooled.state = stuck;
    let sends = Sends::default();
    let mut permit = sends
        .take(UpstreamProtocol::Http3, BoundStep::Initial)
        .unwrap();
    let asked = pooled
        .ask(
            "https://h3.example.test/dns-query",
            Bytes::from_static(b"late"),
            address.peer(),
            &mut permit,
        )
        .await;
    assert!(matches!(asked, Err(Refusal::Closed)), "{asked:?}");
    assert!(!permit.sent());
    first.abort();
}

/// A request in the wait for credit on a connection that never answered, whose connection then
/// closes while the watch of the driver stands still at `Open`: the error of the start reaches no
/// arm of `refused`, because nothing left, so the request is `Closed` and moves (reviews H3C-X-002,
/// H3C-A-002). The still watch takes the branch of the GOAWAY out, so the rule of a start with no
/// stream holds the case alone. Break: let an error of the start reach `refused` while its stream
/// is not open, and the request is `Lost` on a connection that never served, which fails it.
#[tokio::test]
async fn a_close_that_the_watch_has_not_seen_closes_the_request() {
    let mut transport = TransportConfig::default();
    transport.max_concurrent_bidi_streams(VarInt::from_u32(1));
    let mut server = raw(&[b"h3"], transport);
    let client = http3(&server);
    let address = address_of(&server);
    let held = tokio::spawn({
        let (client, address) = (client.clone(), address.clone());
        async move { ask(&client, &address, b"held").await }
    });
    let connection = tokio::time::timeout(LIMIT, server.connections.recv())
        .await
        .unwrap()
        .unwrap();
    let mut control_stream = connection.open_uni().await.unwrap();
    control_stream.write_all(&control()).await.unwrap();
    let (_first, _) = next_request(&connection).await;
    let mut pooled = client.pooled(&address).unwrap();
    let (_still, stuck) = watch::channel(Driven::Open);
    pooled.state = stuck;
    let sends = Sends::default();
    let mut permit = sends
        .take(UpstreamProtocol::Http3, BoundStep::Initial)
        .unwrap();
    let asked = {
        let mut asking = std::pin::pin!(pooled.ask(
            "https://h3.example.test/dns-query",
            Bytes::from_static(b"waiting"),
            address.peer(),
            &mut permit,
        ));
        assert!(
            poll_once(asking.as_mut()).is_pending(),
            "no wait for credit"
        );
        connection.close(VarInt::from_u32(0x100), b"");
        until(|| pooled.quic.close_reason().is_some()).await;
        tokio::time::timeout(LIMIT, asking).await.unwrap()
    };
    assert!(matches!(asked, Err(Refusal::Closed)), "{asked:?}");
    assert!(!permit.sent());
    drop(control_stream);
    held.abort();
}

/// A request in the wait for credit, whose GOAWAY `h3` reads while the watch of the driver stands
/// still at `Open`, and new credit: at the next poll, the flag of `h3` stops the start before it
/// opens a stream, so the request is `Closed`, its permit unsent, and no request comes to the old
/// connection (review H3C-K-001). Break: poll the start without reading `going_away` first.
#[tokio::test]
async fn a_goaway_that_only_h3_saw_wins_over_new_credit() {
    let mut transport = TransportConfig::default();
    transport.max_concurrent_bidi_streams(VarInt::from_u32(1));
    let mut server = raw(&[b"h3"], transport);
    let client = http3(&server);
    let address = address_of(&server);
    let held = tokio::spawn({
        let (client, address) = (client.clone(), address.clone());
        async move { ask(&client, &address, b"held").await }
    });
    let connection = tokio::time::timeout(LIMIT, server.connections.recv())
        .await
        .unwrap()
        .unwrap();
    let mut control_stream = connection.open_uni().await.unwrap();
    control_stream.write_all(&control()).await.unwrap();
    let (_first, _) = next_request(&connection).await;
    let mut pooled = client.pooled(&address).unwrap();
    let (_still, stuck) = watch::channel(Driven::Open);
    pooled.state = stuck;
    let sends = Sends::default();
    let mut permit = sends
        .take(UpstreamProtocol::Http3, BoundStep::Initial)
        .unwrap();
    let asked = {
        let mut asking = std::pin::pin!(pooled.ask(
            "https://h3.example.test/dns-query",
            Bytes::from_static(b"waiting"),
            address.peer(),
            &mut permit,
        ));
        assert!(
            poll_once(asking.as_mut()).is_pending(),
            "no wait for credit"
        );
        let credit = pooled.quic.stats().frame_rx.max_streams_bidi;
        connection.set_max_concurrent_bi_streams(VarInt::from_u32(2));
        until(|| pooled.quic.stats().frame_rx.max_streams_bidi > credit).await;
        control_stream
            .write_all(&frame(0x07, &varint(4)))
            .await
            .unwrap();
        until(|| pooled.sender.is_closing()).await;
        poll_once(asking.as_mut())
    };
    assert!(
        matches!(asked, std::task::Poll::Ready(Err(Refusal::Closed))),
        "{asked:?}"
    );
    assert!(!permit.sent());
    assert!(
        tokio::time::timeout(Duration::from_millis(300), connection.accept_bi())
            .await
            .is_err(),
        "a request came to the old connection"
    );
    drop(control_stream);
    held.abort();
}

/// A stream past its bound of octets, before its head or in its body, on a connection that
/// answered before: the attempt fails as `protocol`, with no resend and one query counted (review
/// H3C-A-001). Break: let the internal error of the glue reach the arms of a lost connection.
#[tokio::test]
async fn a_stream_past_its_bound_fails_with_no_resend() {
    for in_the_body in [false, true] {
        let mut server = raw(&[b"h3"], TransportConfig::default());
        let client = http3(&server);
        let address = address_of(&server);
        let accepted = Arc::clone(&server.accepted);
        tokio::spawn(async move {
            let connection = server.connections.recv().await.unwrap();
            let mut control_stream = connection.open_uni().await.unwrap();
            control_stream.write_all(&control()).await.unwrap();
            let (mut send, _) = next_request(&connection).await;
            answer(&mut send, b"served").await;
            let (mut send, _) = next_request(&connection).await;
            let mut octets = Vec::new();
            if in_the_body {
                octets.extend(ok_headers());
            }
            octets.extend(crate::http3_quic::tests::unknown_head(1 << 30));
            let _ = send.write_all(&octets).await;
            let chunk = [0u8; 4096];
            while send.write_all(&chunk).await.is_ok() {}
            let _ = connection.closed().await;
            drop(control_stream);
        });
        assert_eq!(
            ask(&client, &address, b"one").await.unwrap().bytes,
            b"served"
        );
        let sends = sent();
        let asked = client
            .ask(&address, b"two", soon(), &SocketBudget::default(), sends)
            .await;
        assert!(
            matches!(
                asked,
                Err(UpstreamError::Protocol {
                    protocol: PROTOCOL,
                    ..
                })
            ),
            "in the body: {in_the_body}: {asked:?}"
        );
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "in the body: {in_the_body}"
        );
        assert_eq!(sends.left().total(), 1, "in the body: {in_the_body}");
    }
}

/// A DATA frame that declares 100 octets and carries 10, on a connection that answered before. Where
/// the server ends the stream only after the client took the 10 octets, `h3` 0.0.8 reads the end
/// after it handed them out and panics in `recv_trailers`, and the guard makes the attempt fail as
/// `protocol` (decision 685, review CH-A-001). In the control, the end leaves with the octets, so
/// `h3` has read it when it takes them, and fails the stream itself. Both fail with no resend and
/// one query counted, and close the connection with `H3_FRAME_ERROR` (RFC 9114 section 7.1).
/// Break: read the body and the trailers outside `http3_cut::guard`, or leave out the close.
#[tokio::test]
async fn a_data_frame_cut_by_the_end_of_its_stream_fails_with_no_resend() {
    for (later, reason) in [
        (true, "a DATA frame cut by the end of the stream"),
        (false, "a connection that broke HTTP/3"),
    ] {
        let mut server = raw(&[b"h3"], TransportConfig::default());
        let client = http3(&server);
        let address = address_of(&server);
        let accepted = Arc::clone(&server.accepted);
        let (end, ended) = oneshot::channel::<()>();
        let (gone, closed) = oneshot::channel();
        tokio::spawn(async move {
            let connection = server.connections.recv().await.unwrap();
            let mut control_stream = connection.open_uni().await.unwrap();
            control_stream.write_all(&control()).await.unwrap();
            let (mut send, _) = next_request(&connection).await;
            answer(&mut send, b"served").await;
            let (mut send, _) = next_request(&connection).await;
            let mut octets = ok_headers();
            octets.extend(varint(0x00));
            octets.extend(varint(100));
            octets.extend([0xab; 10]);
            send.write_all(&octets).await.unwrap();
            if later {
                let _ = ended.await;
            }
            send.finish().unwrap();
            let _ = gone.send(connection.closed().await);
            drop(control_stream);
        });
        assert_eq!(
            ask(&client, &address, b"one").await.unwrap().bytes,
            b"served"
        );
        let sends = sent();
        let (taken, mut taking) = watch::channel(0);
        let budget = SocketBudget::default();
        let asking = TAKEN.scope(taken, client.ask(&address, b"two", soon(), &budget, sends));
        // The end leaves once the client took the 10 octets, so it comes in a later read.
        let ending = async {
            let _ = taking.wait_for(|octets| *octets == 10).await;
            let _ = end.send(());
        };
        let (asked, ()) = tokio::time::timeout(LIMIT, async { tokio::join!(asking, ending) })
            .await
            .unwrap();
        match &asked {
            Err(UpstreamError::Protocol {
                protocol,
                reason: got,
                ..
            }) => assert_eq!((*protocol, *got), ("HTTP/3", reason), "later: {later}"),
            other => panic!("later: {later}: {other:?}"),
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 1, "later: {later}");
        assert_eq!(sends.used().total(), 1, "later: {later}");
        assert_eq!(sends.left().total(), 1, "later: {later}");
        let closed = tokio::time::timeout(LIMIT, closed).await.unwrap().unwrap();
        match closed {
            quinn::ConnectionError::ApplicationClosed(close) => {
                assert_eq!(close.error_code.into_inner(), 0x0106, "later: {later}");
            }
            other => panic!("later: {later}: {other:?}"),
        }
    }
}

/// Two requests wait on a connection that answered before. The server cuts the DATA frame of `A`
/// after the client took its octets, and leaves `B` with no head. `B` is polled in the same pass as
/// the end of `A`, before the driver of `h3` can see the close, so it meets a local close of quinn
/// alone. It fails as `protocol` with no resend, and no new connection opens (review HP-X-001).
/// Break: leave out the check of `broke` in `refused`.
#[tokio::test]
async fn a_cut_data_frame_fails_the_other_requests_with_no_resend() {
    let mut server = raw(&[b"h3"], TransportConfig::default());
    let client = http3(&server);
    let address = address_of(&server);
    let accepted = Arc::clone(&server.accepted);
    let (end, ended) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let connection = server.connections.recv().await.unwrap();
        let mut control_stream = connection.open_uni().await.unwrap();
        control_stream.write_all(&control()).await.unwrap();
        let (mut send, _) = next_request(&connection).await;
        answer(&mut send, b"served").await;
        let mut cut = None;
        let mut held = None;
        for _ in 0..2 {
            let (send, mut recv) = tokio::time::timeout(LIMIT, connection.accept_bi())
                .await
                .unwrap()
                .unwrap();
            let request = recv.read_to_end(4096).await.unwrap();
            match request.windows(3).any(|octets| octets == b"cut") {
                true => cut = Some(send),
                false => held = Some(send),
            }
        }
        let mut send = cut.unwrap();
        let mut octets = ok_headers();
        octets.extend(varint(0x00));
        octets.extend(varint(100));
        octets.extend([0xab; 10]);
        send.write_all(&octets).await.unwrap();
        let _ = ended.await;
        send.finish().unwrap();
        let _ = connection.closed().await;
        drop((held, control_stream));
    });
    assert_eq!(
        ask(&client, &address, b"one").await.unwrap().bytes,
        b"served"
    );
    let (a_sends, b_sends) = (sent(), sent());
    let budget = SocketBudget::default();
    let (taken, mut taking) = watch::channel(0);
    let mut a = pin!(TAKEN.scope(
        taken,
        client.ask(&address, b"cut", soon(), &budget, a_sends)
    ));
    let mut b = pin!(client.ask(&address, b"wait", soon(), &budget, b_sends));
    let mut ending = pin!(async {
        let _ = taking.wait_for(|octets| *octets == 10).await;
        let _ = end.send(());
    });
    let (mut a_asked, mut b_asked, mut sent_end) = (None, None, false);
    // `A` first, then `B`, in each pass of this one task, so `B` reads the close of `A` before any
    // other task runs.
    tokio::time::timeout(
        LIMIT,
        std::future::poll_fn(|cx| {
            if a_asked.is_none()
                && let std::task::Poll::Ready(asked) = a.as_mut().poll(cx)
            {
                a_asked = Some(asked);
            }
            if b_asked.is_none()
                && let std::task::Poll::Ready(asked) = b.as_mut().poll(cx)
            {
                b_asked = Some(asked);
            }
            if !sent_end {
                sent_end = ending.as_mut().poll(cx).is_ready();
            }
            match (&a_asked, &b_asked) {
                (Some(_), Some(_)) => std::task::Poll::Ready(()),
                _ => std::task::Poll::Pending,
            }
        }),
    )
    .await
    .unwrap();
    for (name, asked, reason) in [
        ("A", a_asked, "a DATA frame cut by the end of the stream"),
        ("B", b_asked, "a connection that broke HTTP/3"),
    ] {
        match &asked {
            Some(Err(UpstreamError::Protocol {
                protocol,
                reason: got,
                ..
            })) => assert_eq!((*protocol, *got), ("HTTP/3", reason), "{name}"),
            other => panic!("{name}: {other:?}"),
        }
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    for sends in [a_sends, b_sends] {
        assert_eq!(sends.used().total(), 1);
        assert_eq!(sends.left().total(), 1);
    }
}

/// A server that rejects a request before its head, on a connection that answered before: the
/// attempt fails as `connection_lost`, with no resend and one query counted. Break: let a
/// rejected request go again where the connection served.
#[tokio::test]
async fn a_rejected_request_fails_with_no_resend() {
    let mut server = raw(&[b"h3"], TransportConfig::default());
    let client = http3(&server);
    let address = address_of(&server);
    let accepted = Arc::clone(&server.accepted);
    tokio::spawn(async move {
        let connection = server.connections.recv().await.unwrap();
        let mut control_stream = connection.open_uni().await.unwrap();
        control_stream.write_all(&control()).await.unwrap();
        let (mut send, _) = next_request(&connection).await;
        answer(&mut send, b"served").await;
        let (mut send, mut recv) = next_request(&connection).await;
        send.reset(VarInt::from_u64(Code::H3_REQUEST_REJECTED.value()).unwrap())
            .unwrap();
        let _ = recv.stop(VarInt::from_u64(Code::H3_REQUEST_REJECTED.value()).unwrap());
        let _ = connection.closed().await;
        drop(control_stream);
    });
    assert_eq!(
        ask(&client, &address, b"one").await.unwrap().bytes,
        b"served"
    );
    let sends = sent();
    let asked = client
        .ask(&address, b"two", soon(), &SocketBudget::default(), sends)
        .await;
    assert!(
        matches!(asked, Err(UpstreamError::ConnectionLost { .. })),
        "{asked:?}"
    );
    assert_eq!(sends.used().total(), 1);
    assert_eq!(sends.left().total(), 1);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

/// A query cancelled while it waits for the credit of a stream gives its allowance back and
/// opens nothing: once the server grants credit after the cancel, no stream comes in the wait of
/// 300 ms (review H3C-A-006). Break: mark the query sent before its stream opens.
#[tokio::test]
async fn a_cancel_before_the_stream_opens_gives_the_query_back() {
    let mut transport = TransportConfig::default();
    transport.max_concurrent_bidi_streams(VarInt::from_u32(1));
    let mut server = raw(&[b"h3"], transport);
    let client = http3(&server);
    let address = address_of(&server);
    let held = tokio::spawn({
        let (client, address) = (client.clone(), address.clone());
        async move { ask(&client, &address, b"held").await }
    });
    let connection = tokio::time::timeout(LIMIT, server.connections.recv())
        .await
        .unwrap()
        .unwrap();
    let (_first, _) = next_request(&connection).await;
    let sends = Sends::default();
    let budget = SocketBudget::default();
    // One poll takes the open connection from the pool and reaches the wait for credit.
    assert!(ready_now(client.ask(&address, b"waiting", soon(), &budget, &sends)).is_none());
    assert_eq!(sends.used().total(), 0, "the cancel kept its query");
    assert_eq!(sends.left().total(), 0);
    connection.set_max_concurrent_bi_streams(VarInt::from_u32(2));
    assert!(
        tokio::time::timeout(Duration::from_millis(300), connection.accept_bi())
            .await
            .is_err(),
        "a cancelled query opened a stream"
    );
    held.abort();
}

/// A query cancelled while flow control holds its HEADERS resets its stream and stays counted,
/// because its stream opened (review H3C-P-002). The window of a stream of the server takes the
/// SETTINGS of the client and not HEADERS with a path of 2 KiB. Break: drop the guard of the
/// permit, `Marks`, so that only a `send_request` that returned marks the query.
#[tokio::test]
async fn a_cancel_in_the_headers_resets_and_counts_the_query() {
    let mut transport = TransportConfig::default();
    transport.stream_receive_window(VarInt::from_u32(1024));
    let mut server = raw(&[b"h3"], transport);
    let client = http3(&server);
    let address = Upstream::http3(
        ServerName::try_from(NAME).unwrap(),
        tadoru_core::UrlPath::parse(&format!("/{}", "a".repeat(2048))).unwrap(),
        [server.socket],
    )
    .addresses()[0]
        .clone();
    let sends: &'static Sends = sent();
    let asking = tokio::spawn({
        let (client, address) = (client.clone(), address.clone());
        async move {
            client
                .ask(&address, b"query", soon(), &SocketBudget::default(), sends)
                .await
        }
    });
    let connection = tokio::time::timeout(LIMIT, server.connections.recv())
        .await
        .unwrap()
        .unwrap();
    let (_send, mut recv) = tokio::time::timeout(LIMIT, connection.accept_bi())
        .await
        .unwrap()
        .unwrap();
    asking.abort();
    assert!(asking.await.unwrap_err().is_cancelled());
    let read = tokio::time::timeout(LIMIT, recv.read_to_end(4096))
        .await
        .unwrap();
    assert!(
        matches!(
            read,
            Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(code)))
                if code.into_inner() == Code::H3_REQUEST_CANCELLED.value()
        ),
        "{read:?}"
    );
    assert_eq!(
        sends.left().total(),
        1,
        "the cancel gave back a query that left"
    );
}

/// A query cancelled while it waits for its response, or in the middle of its body, stops the
/// response with `H3_REQUEST_CANCELLED` and stays counted.
#[tokio::test]
async fn a_cancel_in_the_response_stops_it() {
    for part_of_the_body in [false, true] {
        let mut server = raw(&[b"h3"], TransportConfig::default());
        let client = http3(&server);
        let address = address_of(&server);
        let sends: &'static Sends = sent();
        let asking = tokio::spawn({
            let (client, address) = (client.clone(), address.clone());
            async move {
                client
                    .ask(&address, b"query", soon(), &SocketBudget::default(), sends)
                    .await
            }
        });
        let connection = tokio::time::timeout(LIMIT, server.connections.recv())
            .await
            .unwrap()
            .unwrap();
        let (mut send, _) = next_request(&connection).await;
        if part_of_the_body {
            let mut octets = ok_headers();
            octets.extend(varint(0x00));
            octets.extend(varint(100));
            octets.extend([7; 10]);
            send.write_all(&octets).await.unwrap();
        }
        asking.abort();
        assert!(asking.await.unwrap_err().is_cancelled());
        let stopped = tokio::time::timeout(LIMIT, send.stopped()).await.unwrap();
        assert_eq!(
            stopped.unwrap().map(VarInt::into_inner),
            Some(Code::H3_REQUEST_CANCELLED.value()),
            "part of the body: {part_of_the_body}"
        );
        assert_eq!(sends.left().total(), 1);
    }
}

/// Rules that the endpoint breaks make the pool forget its connection while a request waits on
/// it: the request still answers, the driver ends once its last handle drops, with the close of
/// `H3_NO_ERROR`, and the next query opens a new connection. Break: hold a handle of the
/// connection in its driver.
#[tokio::test]
async fn a_forgotten_connection_ends_after_its_last_request() {
    let mut server = raw(&[b"h3"], TransportConfig::default());
    let client = http3(&server);
    let address = address_of(&server);
    let accepted = Arc::clone(&server.accepted);
    let waiting = tokio::spawn({
        let (client, address) = (client.clone(), address.clone());
        async move { ask(&client, &address, b"held").await }
    });
    let connection = tokio::time::timeout(LIMIT, server.connections.recv())
        .await
        .unwrap()
        .unwrap();
    let (mut send, _) = next_request(&connection).await;
    let mut driven = client.pooled(&address).unwrap().driven();
    let local = client.endpoints.v4().unwrap();
    client.take_rules(Outbound {
        ports: crate::ports::PortSet::excluding(std::slice::from_ref(
            &(local.port()..=local.port()),
        ))
        .map(Arc::new),
        sources: Vec::new(),
    });
    assert!(!client.is_open(&address), "the pool kept the connection");
    answer(&mut send, b"held").await;
    assert_eq!(
        tokio::time::timeout(LIMIT, waiting)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .bytes,
        b"held"
    );
    tokio::time::timeout(LIMIT, driven.wait_for(|driven| *driven == Driven::Ended))
        .await
        .unwrap()
        .unwrap();
    let closed = tokio::time::timeout(LIMIT, connection.closed())
        .await
        .unwrap();
    assert!(
        matches!(
            &closed,
            quinn::ConnectionError::ApplicationClosed(close)
                if close.error_code.into_inner() == Code::H3_NO_ERROR.value()
        ),
        "{closed:?}"
    );
    client.take_rules(Outbound::default());
    let next = tokio::spawn({
        let (client, address) = (client.clone(), address.clone());
        async move { ask(&client, &address, b"next").await }
    });
    let second = tokio::time::timeout(LIMIT, server.connections.recv())
        .await
        .unwrap()
        .unwrap();
    let (mut send, _) = next_request(&second).await;
    answer(&mut send, b"next").await;
    assert_eq!(
        tokio::time::timeout(LIMIT, next)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .bytes,
        b"next"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}

/// A connect that ends after a revision changed the rules under it is refused by the pool, and
/// its connection closes. Break: settle a connection whose local address breaks the rules.
#[tokio::test]
async fn a_connect_under_changed_rules_is_refused() {
    let (release, released) = oneshot::channel::<()>();
    let mut server = crate::http3_quic::tests::raw_gated(&[b"h3"], released);
    let client = http3(&server);
    let address = address_of(&server);
    let asking = tokio::spawn({
        let (client, address) = (client.clone(), address.clone());
        async move { ask(&client, &address, b"query").await }
    });
    let local = tokio::time::timeout(LIMIT, async {
        loop {
            if let Some(local) = client.endpoints.v4() {
                return local;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    client.take_rules(Outbound {
        ports: crate::ports::PortSet::excluding(std::slice::from_ref(
            &(local.port()..=local.port()),
        ))
        .map(Arc::new),
        sources: Vec::new(),
    });
    release.send(()).unwrap();
    let connection = tokio::time::timeout(LIMIT, server.connections.recv())
        .await
        .unwrap()
        .unwrap();
    let asked = tokio::time::timeout(LIMIT, asking).await.unwrap().unwrap();
    assert!(asked.is_err(), "{asked:?}");
    assert!(!client.is_open(&address));
    tokio::time::timeout(LIMIT, connection.closed())
        .await
        .unwrap();
}

/// The handshake counts under the label `h3`. Break: label it `https`.
#[test]
fn the_handshake_counts_under_h3() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    metrics::with_local_recorder(&recorder, || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let server = raw(&[b"h3"], TransportConfig::default());
                let client = http3(&server);
                let address = address_of(&server);
                serving(server, |body| (typed(200), body));
                ask(&client, &address, b"query").await.unwrap();
            });
    });
    let text = handle.render();
    assert!(
        text.contains(r#"dns_upstream_handshakes_total{protocol="h3",resumed="unknown"} 1"#),
        "{text}"
    );
}

/// DoQ and HTTP/3 to one address are two keys on one endpoint, which holds the one socket of a
/// budget of one. Break: give HTTP/3 endpoints of its own in `Encrypted::new`.
#[tokio::test]
async fn doq_and_http3_share_one_socket() {
    let mut server = raw(&[b"h3", b"doq"], TransportConfig::default());
    let clients = TlsClients::new(server.roots.clone()).unwrap();
    let encrypted = crate::client::Encrypted::new(&clients);
    let budget = SocketBudget::new(1);
    let socket = server.socket;
    let accepted = Arc::clone(&server.accepted);
    tokio::spawn(async move {
        while let Some(connection) = server.connections.recv().await {
            let alpn = crate::doq::tests::alpn_of(&connection);
            match alpn.as_slice() {
                b"doq" => {
                    tokio::spawn(async move {
                        crate::doq::tests::serve_with(&connection, |query| {
                            crate::doq::tests::framed(query)
                        })
                        .await;
                        let _ = connection.closed().await;
                    });
                }
                _ => {
                    tokio::spawn(serve_h3(connection, |body| (typed(200), body)));
                }
            }
        }
    });
    let query = crate::doq::tests::query(0);
    let doq = Upstream::quic(ServerName::try_from(NAME).unwrap(), [socket]).addresses()[0].clone();
    let answer = encrypted
        .doq_for_tests()
        .ask(&doq, &query, soon(), &budget, sent())
        .await
        .unwrap();
    assert_eq!(answer, query);
    let h3 = Upstream::http3(
        ServerName::try_from(NAME).unwrap(),
        tadoru_core::UrlPath::parse("/dns-query").unwrap(),
        [socket],
    )
    .addresses()[0]
        .clone();
    let answer = encrypted
        .http3_for_tests()
        .ask(&h3, &query, soon(), &budget, sent())
        .await
        .unwrap();
    assert_eq!(answer.bytes, query);
    assert_eq!(accepted.load(Ordering::SeqCst), 2, "one key for both");
}

/// The body takes chunks in order up to 65535 octets in all, and refuses the first chunk that
/// passes it. 300 seeds of random splits of 0 to 70000 octets. Break: compare with `>=` in
/// `Body::take`.
#[test]
fn the_body_takes_up_to_its_bound_in_order() {
    let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = |bound: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        usize::try_from(seed % bound as u64).unwrap()
    };
    for _ in 0..300 {
        let total = next(70_001);
        let sent: Vec<u8> = (0..total)
            .map(|at| u8::try_from(at % 251).unwrap())
            .collect();
        let mut body = Body::default();
        let mut at = 0;
        let mut refused = false;
        while at < total {
            let size = (1 + next(9000)).min(total - at);
            if body.take(&sent[at..at + size]).is_err() {
                assert!(at + size > MOST_BODY, "{at} + {size}");
                refused = true;
                break;
            }
            at += size;
        }
        assert_eq!(refused, total > MOST_BODY, "{total}");
        if !refused {
            assert_eq!(body.into_bytes(), sent);
        }
    }
}
