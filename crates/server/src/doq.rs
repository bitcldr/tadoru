//! DNS over QUIC (RFC 9250): one query on each stream of a QUIC connection.
//!
//! A client opens a bidirectional stream, sends one message with the two-octet length field of TCP
//! in front of it, and ends the stream. This adapter reads the stream to its end, checks the frame,
//! calls the pipeline, and sends the answer the same way on the same stream. The queries of one
//! connection run at once, so a slow one holds up no other.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use metrics::counter;
use pipeline::{DnsService, QueryContext, Response, telemetry};
use tadoru_core::Transport;
use tracing::{Instrument, debug, trace_span};

use crate::quic::{Admission, Protocol};
use crate::tcp::{QUIC_READ_TIMEOUT, QUIC_WRITE_TIMEOUT, frame};

/// `DOQ_PROTOCOL_ERROR`, for a peer that broke a rule of RFC 9250 (section 4.3).
const PROTOCOL_ERROR: quinn::VarInt = quinn::VarInt::from_u32(0x2);

/// `DOQ_UNSPECIFIED_ERROR`, the reset of a stream whose query the pipeline dropped (section 4.3).
const UNSPECIFIED_ERROR: quinn::VarInt = quinn::VarInt::from_u32(0x5);

/// The most octets one stream can carry: the length field and a message of 65535 octets (section
/// 4.6). One octet more shows a stream that holds more than one message.
const LARGEST_STREAM: usize = 2 + 65_535;

/// How long a connection waits for the client to acknowledge its last answer before it closes.
/// A close sent at once discards an answer still in flight.
const LAST_ANSWER_WAIT: Duration = Duration::from_secs(1);

/// Why a stream broke a rule of RFC 9250 section 4.3.3. Each closes the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Broken {
    /// The ID of the query is not 0 (section 4.2.1).
    MessageId,
    /// The octets after the length field are fewer or more than it says: a stream that ended
    /// early, or one that holds two messages.
    Length,
}

impl Broken {
    /// The `reason` label of the metric.
    fn label(self) -> &'static str {
        match self {
            Self::MessageId => "message_id",
            Self::Length => "length",
        }
    }
}

/// What one stream asks of its connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    /// Nothing: the stream was answered, reset or given up.
    Done,
    /// The pipeline answered and asked for the close, for a client over a rate limit.
    Close,
    /// The stream broke a rule of the protocol.
    Broken(Broken),
}

/// What the loop of a connection does once it stops accepting streams.
enum Next {
    /// A stream ended in a way that ends the connection, or the connection ended.
    Ended(Ended),
    /// A stream signalled the close before it sent its last answer, and that stream still runs.
    Drain,
    /// The connection moved to a peer in the mapped form, which is a forged path on an IPv6 only
    /// socket.
    Forged,
}

/// Check the frame of one stream: the length field must equal the octets after it, and the ID of
/// the message must be 0. Answer the message without its length field.
///
/// A message shorter than two octets has no ID to check. It goes to the pipeline as it is, and
/// the pipeline drops what it cannot read.
fn unframe(stream: &[u8]) -> Result<&[u8], Broken> {
    let Some((length, message)) = stream.split_first_chunk::<2>() else {
        return Err(Broken::Length);
    };
    if usize::from(u16::from_be_bytes(*length)) != message.len() {
        return Err(Broken::Length);
    }
    match message.first_chunk::<2>() {
        Some(id) if *id != [0, 0] => Err(Broken::MessageId),
        _ => Ok(message),
    }
}

/// Serve one DoQ connection until it closes, holding `admission` for its whole life.
///
/// `arrived_on` is the address of the endpoint, for the client policy that reads which address a
/// client reached. Each stream reads the client's address again, because a QUIC connection can
/// move to a new address, and QUIC proves the new path before it uses it (RFC 9000 section 8.2).
pub async fn serve(
    connection: quinn::Connection,
    admission: Admission,
    arrived_on: SocketAddr,
    service: DnsService,
    max_udp_payload: u16,
) {
    serve_within(
        connection,
        admission,
        arrived_on,
        service,
        max_udp_payload,
        QUIC_READ_TIMEOUT,
    )
    .await;
}

/// [`serve`], with `read_timeout` as the time a stream has to reach its end. A test makes it short.
async fn serve_within(
    connection: quinn::Connection,
    admission: Admission,
    arrived_on: SocketAddr,
    service: DnsService,
    max_udp_payload: u16,
    read_timeout: Duration,
) {
    let mut streams = tokio::task::JoinSet::new();
    // Told by the stream whose answer asks for the close, before it sends that answer. The loop
    // then accepts no more streams while the answer waits for its acknowledgement.
    let closing = Arc::new(tokio::sync::Notify::new());
    let next = loop {
        tokio::select! {
            () = closing.notified() => break Next::Drain,
            accepted = connection.accept_bi() => {
                let Ok((send, recv)) = accepted else {
                    // The client closed the connection, or it timed out. Nothing is left to do.
                    break Next::Ended(Ended::Done);
                };
                // Read for each stream, because a QUIC connection can move to a new address.
                let Some(client) = crate::peer_of(connection.remote_address(), "quic") else {
                    break Next::Forged;
                };
                let context = QueryContext {
                    client,
                    arrived_on,
                    transport: Transport::Quic,
                    max_udp_payload,
                    received_at: std::time::Instant::now(),
                    client_address: None,
                    // A header in front of a QUIC packet breaks QUIC, so no PROXY header is read
                    // here.
                    relays: pipeline::Relays::Quic { http: None },
                    gate: None,
                };
                // The task holds the places of the connection until it drops, with its streams.
                streams.spawn(admission.holding(answer(
                    send,
                    recv,
                    context,
                    service.clone(),
                    Arc::clone(&closing),
                    read_timeout,
                )));
            }
            Some(joined) = streams.join_next() => match joined {
                Ok(Ended::Done) | Err(_) => {}
                Ok(ended) => break Next::Ended(ended),
            },
        }
    };

    match next {
        Next::Ended(Ended::Done) => {}
        Next::Forged => connection.close(Protocol::Doq.no_error(), b""),
        Next::Ended(Ended::Broken(broken)) => close_broken(&connection, broken),
        // The stream of the last answer ended, so its answer was acknowledged or its wait ran out.
        Next::Ended(Ended::Close) => connection.close(Protocol::Doq.excessive_load(), b""),
        // The stream of the last answer still waits up to a second for its acknowledgement.
        // `join_next` answers the first task to end, so a long query does not hold this up. A
        // broken rule that shows meanwhile still closes as one. The streams still running are
        // cancelled with the connection.
        Next::Drain => loop {
            match streams.join_next().await {
                Some(Ok(Ended::Broken(broken))) => {
                    close_broken(&connection, broken);
                    break;
                }
                Some(Ok(Ended::Close)) | None => {
                    connection.close(Protocol::Doq.excessive_load(), b"");
                    break;
                }
                Some(Ok(Ended::Done) | Err(_)) => {}
            }
        },
    }
    drop(admission);
}

/// Close the connection for a broken rule of RFC 9250, with `DOQ_PROTOCOL_ERROR` (section 4.3.3).
fn close_broken(connection: &quinn::Connection, broken: Broken) {
    debug!(client = %connection.remote_address(), reason = broken.label(),
        "closed a DoQ connection for a broken rule");
    counter!(telemetry::QUIC_PROTOCOL_ERRORS, "reason" => broken.label()).increment(1);
    connection.close(PROTOCOL_ERROR, b"");
}

/// Read one query from its stream, answer it on the same stream, and say what the connection
/// does next.
async fn answer(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    context: QueryContext,
    service: DnsService,
    closing: Arc<tokio::sync::Notify>,
    read_timeout: Duration,
) -> Ended {
    let client = context.client;
    let stream = match tokio::time::timeout(read_timeout, recv.read_to_end(LARGEST_STREAM)).await {
        Ok(Ok(stream)) => stream,
        // More octets than one message can take is a second message on the stream.
        Ok(Err(quinn::ReadToEndError::TooLong)) => return Ended::Broken(Broken::Length),
        // The client reset the stream, or the connection went. Either way nobody waits.
        Ok(Err(quinn::ReadToEndError::Read(_))) => return Ended::Done,
        // No end after the query. The client can be slow rather than wrong, so the stream is reset
        // and the connection stays.
        Err(_) => {
            counter!(telemetry::QUIC_PROTOCOL_ERRORS, "reason" => "fin").increment(1);
            let _ = recv.stop(PROTOCOL_ERROR);
            let _ = send.reset(PROTOCOL_ERROR);
            return Ended::Done;
        }
    };
    let query = match unframe(&stream) {
        Ok(query) => query,
        Err(broken) => return Ended::Broken(broken),
    };

    // The client can give the query up with STOP_SENDING (section 4.3.1). The query is dropped
    // then. A resolution it started carries on, because the cache wants its answer.
    let mut out = Vec::new();
    let handled = service
        .handle(query, context, &mut out)
        .instrument(trace_span!("query", %client, transport = "quic"));
    let outcome = tokio::select! {
        outcome = handled => outcome,
        _ = send.stopped() => return Ended::Done,
    };
    match outcome {
        Response::Answered => {
            write(&mut send, out).await;
            Ended::Done
        }
        Response::AnsweredThenClose => {
            closing.notify_one();
            if write(&mut send, out).await {
                let _ = tokio::time::timeout(LAST_ANSWER_WAIT, send.stopped()).await;
            }
            Ended::Close
        }
        // On a stream, silence holds the slot until the client's own timeout. A reset frees both.
        // A query the policy closes on gets the reset too. A QUIC peer carries no claim that a
        // revision withdraws, so this is for completeness.
        Response::Drop | Response::Close => {
            let _ = send.reset(UNSPECIFIED_ERROR);
            Ended::Done
        }
    }
}

/// Send `answer` with its length field and end the stream, in one write. Answers whether it went.
async fn write(send: &mut quinn::SendStream, answer: Vec<u8>) -> bool {
    let Some(framed) = frame(answer) else {
        let _ = send.reset(UNSPECIFIED_ERROR);
        return false;
    };
    let sent = tokio::time::timeout(QUIC_WRITE_TIMEOUT, async {
        send.write_all(&framed).await.ok()?;
        send.finish().ok()
    })
    .await;
    matches!(sent, Ok(Some(())))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::quic;
    use crate::testing;

    /// A query for `example.test` A with the ID `id`, as the client writes it, without the length.
    fn query(id: u16) -> Vec<u8> {
        let mut bytes = query_for(b"\x07example\x04test\x00");
        bytes[..2].copy_from_slice(&id.to_be_bytes());
        bytes
    }

    /// A query with the ID 0 for the name `wire`, type A, written as labels.
    fn query_for(wire: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        bytes.extend_from_slice(wire);
        bytes.extend_from_slice(&[0, 1, 0, 1]);
        bytes
    }

    /// DNS over QUIC and HTTP/3 keep their own waits of 10 seconds. `serve` takes no `Waits`, so
    /// a `tcp_read_timeout_seconds` of 60 cannot reach a stream of DoQ, and this holds the value
    /// it keeps.
    #[test]
    fn quic_keeps_its_own_waits_of_ten_seconds() {
        assert_eq!(QUIC_READ_TIMEOUT, Duration::from_secs(10));
        assert_eq!(QUIC_WRITE_TIMEOUT, Duration::from_secs(10));
    }

    /// A DoQ endpoint on loopback that serves `service`, and the root a client trusts.
    fn serving(service: DnsService) -> (SocketAddr, rustls::pki_types::CertificateDer<'static>) {
        serving_within(service, QUIC_READ_TIMEOUT)
    }

    /// [`serving`], with `read_timeout` as the time a stream has to reach its end.
    fn serving_within(
        service: DnsService,
        read_timeout: Duration,
    ) -> (SocketAddr, rustls::pki_types::CertificateDer<'static>) {
        let (certified, root) = testing::another_certified();
        let tuning = quic::Tuning {
            idle_timeout: Duration::from_secs(30),
            max_streams: 100,
            backlog: 256,
        };
        let crypto = quic::crypto(certified, Protocol::Doq).unwrap();
        let config = quic::server_config(crypto, tuning, Protocol::Doq);
        (serving_on(config, service, read_timeout), root)
    }

    /// A DoQ endpoint on loopback on `config`, serving `service`. Answers its address.
    fn serving_on(
        config: quinn::ServerConfig,
        service: DnsService,
        read_timeout: Duration,
    ) -> SocketAddr {
        let bound = quic::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        serving_bound(bound, config, service, read_timeout)
    }

    /// [`serving_on`], on a socket that is bound already.
    fn serving_bound(
        bound: quic::Bound,
        config: quinn::ServerConfig,
        service: DnsService,
        read_timeout: Duration,
    ) -> SocketAddr {
        let address = bound.address();
        let endpoint = bound.endpoint(Some(config)).unwrap();
        let serving = service.clone();
        tokio::spawn(quic::accept(
            endpoint,
            Protocol::Doq,
            service,
            quic::Places::default(),
            move |connection, admission| {
                serve_within(
                    connection,
                    admission,
                    address,
                    serving.clone(),
                    1232,
                    read_timeout,
                )
            },
        ));
        address
    }

    /// A connection to the endpoint at `address` from a client that trusts `root`.
    async fn connect(
        address: SocketAddr,
        root: rustls::pki_types::CertificateDer<'static>,
    ) -> quinn::Connection {
        let tls = testing::client_trusting(root, &[b"doq"]);
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
        client
            .connect(address, "example.test")
            .unwrap()
            .await
            .unwrap()
    }

    /// Migration is off, so a connection does not move to a path in the mapped form: a stream that
    /// started on the `::1` path and ends after the client moved is never read to its end, so the
    /// pipeline never sees its query and nothing answers it. The endpoint drops each packet of the
    /// new path. With migration on, quinn moved the connection, and the pipeline answered the query
    /// with the context of the old path. A relay carries the client over `::1` and then over
    /// 127.0.0.1, which the endpoint of both families sees as `::ffff:127.0.0.1`. A query on the
    /// `::1` path first is the control.
    #[test]
    fn a_stream_ended_after_a_move_to_the_mapped_form_gets_no_answer() {
        if !testing::ipv6_loopback() {
            return;
        }
        let tally = testing::Tally::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(&tally, || {
            runtime.block_on(async {
                let (certified, root) = testing::another_certified();
                let tuning = quic::Tuning {
                    idle_timeout: Duration::from_secs(30),
                    max_streams: 100,
                    backlog: 256,
                };
                let crypto = quic::crypto(certified, Protocol::Doq).unwrap();
                // A configuration that asks for migration, which the endpoint turns off.
                let mut config = quic::server_config(crypto, tuning, Protocol::Doq);
                config.migration(true);
                let bound = quic::Bound::dual_stack();
                let port = serving_bound(bound, config, service(), QUIC_READ_TIMEOUT).port();
                let (relay, moved) = testing::moving_relay(port).await;
                let connection = connect(relay, root).await;
                let control = ask(&connection, &frame(query(0)).unwrap()).await;
                assert!(control.is_ok(), "the control");

                let framed = frame(query(0)).unwrap();
                let (mut send, mut recv) = connection.open_bi().await.unwrap();
                send.write_all(&framed[..4]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(200)).await;
                moved.store(true, std::sync::atomic::Ordering::SeqCst);
                send.write_all(&framed[4..]).await.unwrap();
                send.finish().unwrap();
                let answer =
                    tokio::time::timeout(Duration::from_secs(2), recv.read_to_end(LARGEST_STREAM));
                assert!(answer.await.is_err(), "the stream was answered");
            });
        });
        assert_eq!(
            tally.of(telemetry::QUERIES, "transport", "quic"),
            1,
            "the pipeline read the query that ended on the mapped path"
        );
    }

    /// Send `stream` on a new stream, end it, and read what comes back to its end.
    async fn ask(
        connection: &quinn::Connection,
        stream: &[u8],
    ) -> Result<Vec<u8>, quinn::ReadToEndError> {
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(stream).await.unwrap();
        send.finish().unwrap();
        tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(LARGEST_STREAM))
            .await
            .expect("the stream ends one way or the other")
    }

    fn service() -> DnsService {
        let service = DnsService::new();
        service.reload(
            tadoru_core::Revision::new(1),
            pipeline::Settings {
                zones: testing::zones(),
                ..pipeline::Settings::default()
            },
        );
        service
    }

    /// A query on its own stream gets its answer on that stream: the length field, then a message
    /// with the ID 0 that answers the question.
    #[tokio::test]
    async fn a_query_is_answered_on_its_stream_with_id_zero() {
        let (address, root) = serving(service());
        let connection = connect(address, root).await;
        let answer = ask(&connection, &frame(query(0)).unwrap()).await.unwrap();
        let message = unframe(&answer).expect("one framed message with the ID 0");
        let parsed = dns_proto::Message::parse(message).unwrap();
        assert_eq!(parsed.id, 0);
        assert_eq!(parsed.answers.len(), 1);

        // Two more on two streams of the same connection, at once.
        let framed = frame(query(0)).unwrap();
        let (first, second) = tokio::join!(ask(&connection, &framed), ask(&connection, &framed));
        assert!(first.is_ok() && second.is_ok());
    }

    /// An answer over DoQ to a query with an OPT record is padded to a block of 468 octets, with
    /// the padding option last in its OPT record.
    #[tokio::test]
    async fn an_answer_over_doq_is_padded() {
        let (address, root) = serving(service());
        let connection = connect(address, root).await;
        let mut query = query(0);
        query[10..12].copy_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        let answer = ask(&connection, &frame(query).unwrap()).await.unwrap();
        let message = unframe(&answer).expect("one framed message with the ID 0");
        assert_eq!(message.len(), 468);
        let parsed = dns_proto::Message::parse(message).unwrap();
        assert_eq!(parsed.answers.len(), 1);
        let codes: Vec<u16> = parsed
            .edns
            .iter()
            .flat_map(|edns| edns.options())
            .map(|(code, _)| code)
            .collect();
        assert_eq!(codes, [dns_proto::PADDING]);
    }

    /// The write of a DoQ answer sends 65,535 octets whole, and resets the stream for one past
    /// that: no octet of a frame reaches the client first. The test drives `write` itself, with
    /// no pipeline behind it, because no query makes the pipeline answer past the field.
    #[tokio::test]
    async fn the_write_of_an_answer_past_the_length_field_resets_the_stream_and_sends_nothing() {
        let (certified, root) = testing::another_certified();
        let tuning = quic::Tuning {
            idle_timeout: Duration::from_secs(30),
            max_streams: 100,
            backlog: 256,
        };
        let crypto = quic::crypto(certified, Protocol::Doq).unwrap();
        let config = quic::server_config(crypto, tuning, Protocol::Doq);
        let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let address = endpoint.local_addr().unwrap();
        tokio::spawn(async move {
            let connection = endpoint.accept().await.unwrap().await.unwrap();
            // The size of the answer is the first octet of the query on the stream.
            while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                tokio::spawn(async move {
                    let asked = recv.read_to_end(16).await.unwrap();
                    let len = match asked[0] {
                        0 => 65_536,
                        _ => 65_535,
                    };
                    write(&mut send, vec![0xAB; len]).await;
                });
            }
        });
        let connection = connect(address, root).await;

        // Read in chunks and keep them: `read_to_end` drops what it holds when a reset comes.
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(&[0]).await.unwrap();
        send.finish().unwrap();
        let mut received = Vec::new();
        let ended = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match recv.read_chunk(usize::MAX, true).await {
                    Ok(Some(chunk)) => received.extend_from_slice(&chunk.bytes),
                    other => break other.map(|_| ()),
                }
            }
        })
        .await
        .expect("the stream ends");
        assert!(
            matches!(ended, Err(quinn::ReadError::Reset(_))),
            "the stream was reset: {ended:?}"
        );
        assert!(
            received.is_empty(),
            "{} octets arrived first",
            received.len()
        );

        // The reset of one stream does not take the connection with it.
        let answer = ask(&connection, &[1]).await.unwrap();
        assert_eq!(answer[..2], [0xFF, 0xFF]);
        assert_eq!(answer.len(), 2 + 65_535);
        assert!(answer[2..].iter().all(|octet| *octet == 0xAB));
    }

    /// A UDP relay on loopback between a client and the endpoint at `server`. Answers the address
    /// a client connects to, and the length and first octet of each datagram the server sent.
    async fn relaying(server: SocketAddr) -> (SocketAddr, Arc<std::sync::Mutex<Vec<(u8, usize)>>>) {
        let front = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let back = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        back.connect(server).await.unwrap();
        let address = front.local_addr().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        tokio::spawn(async move {
            let mut client = None;
            let (mut up, mut down) = (vec![0u8; 65536], vec![0u8; 65536]);
            loop {
                tokio::select! {
                    Ok((len, from)) = front.recv_from(&mut up) => {
                        client = Some(from);
                        let _ = back.send(&up[..len]).await;
                    }
                    Ok(len) = back.recv(&mut down) => {
                        record.lock().unwrap().push((down[0], len));
                        if let Some(client) = client {
                            let _ = front.send_to(&down[..len], client).await;
                        }
                    }
                }
            }
        });
        (address, seen)
    }

    /// The answer to a query with no OPT record carries no OPT record, so it cannot carry the
    /// padding option. quinn pads the datagram that carries it instead: every datagram of the
    /// server that starts with a short header, and so holds 1-RTT packets alone, is at least 1200
    /// octets.
    #[tokio::test]
    async fn an_answer_without_edns_goes_out_in_a_padded_datagram() {
        let (server, root) = serving(service());
        let (relay, seen) = relaying(server).await;
        let connection = connect(relay, root).await;
        let answer = ask(&connection, &frame(query(0)).unwrap()).await.unwrap();
        let message = unframe(&answer).expect("one framed message with the ID 0");
        let parsed = dns_proto::Message::parse(message).unwrap();
        assert_eq!(parsed.answers.len(), 1);
        assert!(
            parsed.edns.is_none(),
            "an OPT record the query did not ask for"
        );
        assert!(message.len() < 100, "the answer itself is short");

        let short: Vec<usize> = seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(first, _)| first & 0x80 == 0)
            .map(|(_, len)| *len)
            .collect();
        assert!(!short.is_empty(), "the server sent no 1-RTT datagram");
        assert!(
            short.iter().all(|len| *len >= 1200),
            "datagrams of {short:?} octets"
        );
    }

    /// A query the pipeline drops resets its stream with `DOQ_UNSPECIFIED_ERROR`, so the client
    /// does not wait for its own timeout. The connection serves the next stream.
    #[tokio::test]
    async fn a_dropped_query_resets_its_stream() {
        let (address, root) = serving(service());
        let connection = connect(address, root).await;
        // One octet of message: no ID to check, and nothing the pipeline can read.
        let dropped = ask(&connection, &[0, 1, 0xff]).await.unwrap_err();
        assert!(
            matches!(
                dropped,
                quinn::ReadToEndError::Read(quinn::ReadError::Reset(code)) if code == UNSPECIFIED_ERROR
            ),
            "{dropped:?}"
        );
        assert!(ask(&connection, &frame(query(0)).unwrap()).await.is_ok());
    }

    /// A client over its rate limit gets the refusal as its answer, and then the connection
    /// closes with `DOQ_EXCESSIVE_LOAD`.
    #[tokio::test]
    async fn an_answer_then_close_answers_and_closes_with_excessive_load() {
        let service = DnsService::new();
        service.reload(
            tadoru_core::Revision::new(1),
            pipeline::Settings {
                zones: testing::zones(),
                rates: tadoru_core::RateLimits::new(1, Vec::new())
                    .with_resolutions(0, 0)
                    .with_connections(0),
                ..pipeline::Settings::default()
            },
        );
        let (address, root) = serving(service);
        let connection = connect(address, root).await;
        assert!(ask(&connection, &frame(query(0)).unwrap()).await.is_ok());
        let refused = ask(&connection, &frame(query(0)).unwrap()).await.unwrap();
        let parsed = dns_proto::Message::parse(unframe(&refused).unwrap()).unwrap();
        assert_eq!(parsed.rcode(), dns_proto::Rcode::REFUSED);
        // The connection accepts no stream after the refusal, so this one gets no answer.
        assert!(ask(&connection, &frame(query(0)).unwrap()).await.is_err());
        let closed = tokio::time::timeout(Duration::from_secs(5), connection.closed())
            .await
            .unwrap();
        assert!(
            matches!(
                &closed,
                quinn::ConnectionError::ApplicationClosed(close)
                    if close.error_code == Protocol::Doq.excessive_load()
            ),
            "{closed:?}"
        );
    }

    /// DoQ takes the bar of the other transports, not the bar of UDP, though it runs on UDP: its
    /// QUIC handshake proves the address. At a UDP bar of 1 and a bar of 2, a DoQ client is
    /// answered twice, and refused at the third. Break: give `Transport::Quic` the bar of UDP in
    /// `pipeline::rate`.
    #[tokio::test]
    async fn doq_takes_the_bar_of_the_other_transports() {
        let service = DnsService::new();
        service.reload(
            tadoru_core::Revision::new(1),
            pipeline::Settings {
                zones: testing::zones(),
                rates: tadoru_core::RateLimits::new(2, Vec::new())
                    .with_udp_queries(1)
                    .with_resolutions(0, 0)
                    .with_connections(0),
                ..pipeline::Settings::default()
            },
        );
        let (address, root) = serving(service);
        let connection = connect(address, root).await;
        for _ in 0..2 {
            let answer = ask(&connection, &frame(query(0)).unwrap()).await.unwrap();
            let parsed = dns_proto::Message::parse(unframe(&answer).unwrap()).unwrap();
            assert_ne!(parsed.rcode(), dns_proto::Rcode::REFUSED);
        }
        let refused = ask(&connection, &frame(query(0)).unwrap()).await.unwrap();
        let parsed = dns_proto::Message::parse(unframe(&refused).unwrap()).unwrap();
        assert_eq!(parsed.rcode(), dns_proto::Rcode::REFUSED);
    }

    /// The frame check: the length field must say the octets after it, and the ID must be 0.
    #[test]
    fn the_frame_is_checked() {
        let good = frame(query(0)).unwrap();
        assert_eq!(unframe(&good), Ok(&good[2..]));
        assert_eq!(unframe(&frame(query(1)).unwrap()), Err(Broken::MessageId));
        assert_eq!(unframe(&good[..good.len() - 1]), Err(Broken::Length));
        let mut two = good.clone();
        two.extend_from_slice(&good);
        assert_eq!(unframe(&two), Err(Broken::Length));
        assert_eq!(unframe(&[0]), Err(Broken::Length));
        assert_eq!(unframe(&[]), Err(Broken::Length));
        // A message of one octet has no ID, and goes to the pipeline as it is.
        assert_eq!(unframe(&[0, 1, 0xff]), Ok(&[0xff][..]));
    }

    /// How the connection ended, once the server closed it.
    async fn closed(connection: &quinn::Connection) -> quinn::ConnectionError {
        tokio::time::timeout(Duration::from_secs(5), connection.closed())
            .await
            .expect("the server closes the connection")
    }

    /// Whether the server closed the connection with `DOQ_PROTOCOL_ERROR`.
    fn protocol_error(error: &quinn::ConnectionError) -> bool {
        matches!(
            error,
            quinn::ConnectionError::ApplicationClosed(close) if close.error_code == PROTOCOL_ERROR
        )
    }

    /// Send `stream` on a new connection, and answer how the server closed that connection.
    async fn closed_by(stream: &[u8]) -> quinn::ConnectionError {
        let (address, root) = serving(service());
        let connection = connect(address, root).await;
        let (mut send, _recv) = connection.open_bi().await.unwrap();
        send.write_all(stream).await.unwrap();
        send.finish().unwrap();
        closed(&connection).await
    }

    /// Each broken rule of RFC 9250 section 4.3.3 that this server detects closes the connection
    /// with `DOQ_PROTOCOL_ERROR`, and the counter names it.
    #[test]
    fn each_broken_rule_closes_the_connection() {
        let tally = testing::Tally::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(&tally, || {
            runtime.block_on(async {
                let good = frame(query(0)).unwrap();
                // A query whose ID is not 0.
                let error = closed_by(&frame(query(1)).unwrap()).await;
                assert!(protocol_error(&error), "an ID of 1: {error:?}");
                // A stream that ends before the octets its length field promises.
                let error = closed_by(&good[..good.len() - 3]).await;
                assert!(protocol_error(&error), "a short message: {error:?}");
                // Two messages on one stream.
                let error = closed_by(&[good.clone(), good.clone()].concat()).await;
                assert!(protocol_error(&error), "two messages: {error:?}");
                // More octets than the largest message and its length field can be.
                let mut long = vec![0xff, 0xff];
                long.resize(LARGEST_STREAM + 10, 0);
                // The padded datagrams of this flood fill the congestion window, and quinn holds
                // the CONNECTION_CLOSE until its close timer ends. The client then gets a
                // stateless reset in place of the code. The counter below holds that the
                // server closed for the length.
                let error = closed_by(&long).await;
                assert!(
                    protocol_error(&error) || error == quinn::ConnectionError::Reset,
                    "a stream past 65537 octets: {error:?}"
                );
            });
        });
        assert_eq!(
            tally.of(telemetry::QUIC_PROTOCOL_ERRORS, "reason", "message_id"),
            1
        );
        assert_eq!(
            tally.of(telemetry::QUIC_PROTOCOL_ERRORS, "reason", "length"),
            3
        );
    }

    /// A DoQ endpoint allows no unidirectional stream, by RFC 9250 section 4.3.3. The limit of zero
    /// is in the transport parameters, and QUIC holds the client to it: a peer that opens one
    /// anyway gets `STREAM_LIMIT_ERROR` rather than `DOQ_PROTOCOL_ERROR`, which is a deviation from
    /// RFC 9250. quinn as a client never sends a stream past the limit, so this test reads the
    /// limit from the client side. The open does not finish against DoQ, and it finishes at once
    /// against an endpoint of HTTP/3 with the same tuning. Both handshakes finish, and a
    /// certificate sets no stream limit. So the difference is the limit, and not a slow open.
    #[tokio::test]
    async fn the_endpoint_allows_no_unidirectional_stream() {
        let (address, root) = serving(service());
        let connection = connect(address, root).await;
        let opened = tokio::time::timeout(Duration::from_millis(300), connection.open_uni()).await;
        assert!(
            opened.is_err(),
            "the server allowed a unidirectional stream"
        );
        assert!(ask(&connection, &frame(query(0)).unwrap()).await.is_ok());

        // The control: the same open against a limit of 8.
        let (certified, root) = testing::another_certified();
        let tuning = quic::Tuning {
            idle_timeout: Duration::from_secs(30),
            max_streams: 100,
            backlog: 256,
        };
        let crypto = quic::crypto(certified, Protocol::Http3).unwrap();
        let http3 = quinn::Endpoint::server(
            quic::server_config(crypto, tuning, Protocol::Http3),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let accepting = http3.clone();
        tokio::spawn(async move {
            while let Some(incoming) = accepting.accept().await {
                if let Ok(connection) = incoming.await {
                    tokio::spawn(async move { connection.closed().await });
                }
            }
        });
        let tls = testing::client_trusting(root, &[b"h3"]);
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
        let other = client
            .connect(http3.local_addr().unwrap(), "example.test")
            .unwrap()
            .await
            .unwrap();
        let opened = tokio::time::timeout(Duration::from_millis(300), other.open_uni()).await;
        assert!(matches!(opened, Ok(Ok(_))), "the control opened no stream");
    }

    /// A stream with no end after its query is reset with `DOQ_PROTOCOL_ERROR` once its time runs
    /// out. The client can be slow rather than wrong, so the connection stays and serves the next
    /// stream.
    #[test]
    fn a_missing_end_resets_its_stream_alone() {
        let tally = testing::Tally::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(&tally, || {
            runtime.block_on(async {
                let (address, root) = serving_within(service(), Duration::from_millis(300));
                let connection = connect(address, root).await;
                let (mut send, mut recv) = connection.open_bi().await.unwrap();
                send.write_all(&frame(query(0)).unwrap()).await.unwrap();
                let reset =
                    tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(LARGEST_STREAM))
                        .await
                        .unwrap()
                        .unwrap_err();
                assert!(
                    matches!(
                        reset,
                        quinn::ReadToEndError::Read(quinn::ReadError::Reset(code))
                            if code == PROTOCOL_ERROR
                    ),
                    "{reset:?}"
                );
                assert!(ask(&connection, &frame(query(0)).unwrap()).await.is_ok());
                assert!(connection.close_reason().is_none());
            });
        });
        assert_eq!(
            tally.of(telemetry::QUIC_PROTOCOL_ERRORS, "reason", "fin"),
            1
        );
    }

    /// A client that stops a stream cancels its query: the pipeline call is dropped and answers
    /// nothing, even after its deadline. The connection serves the next stream.
    ///
    /// The upstream is a socket that never answers, so a query waits in the pipeline until the
    /// deadline of 300 milliseconds and then answers SERVFAIL. The second stream is the control:
    /// the same query, not stopped, is answered and counted.
    #[test]
    fn a_stopped_stream_cancels_its_query() {
        let tally = testing::Tally::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(&tally, || {
            runtime.block_on(async {
                let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let service = DnsService::new()
                    .with_upstreams(vec![pipeline::Upstream::udp([upstream
                        .local_addr()
                        .unwrap()])])
                    .with_deadline(Duration::from_millis(300));
                let (address, root) = serving(service);
                let connection = connect(address, root).await;
                let slow = frame(query_for(b"\x04slow\x07example\x03net\x00")).unwrap();

                let (mut send, mut recv) = connection.open_bi().await.unwrap();
                send.write_all(&slow).await.unwrap();
                send.finish().unwrap();
                // The query reached the upstream, so the pipeline runs it.
                let mut asked = [0; 512];
                upstream.recv_from(&mut asked).await.unwrap();
                recv.stop(quinn::VarInt::from_u32(0x3)).unwrap();
                tokio::time::sleep(Duration::from_millis(700)).await;
                assert_eq!(
                    tally.total(telemetry::RESPONSES),
                    0,
                    "the stopped query was answered"
                );

                let answer = ask(&connection, &slow).await.unwrap();
                let parsed = dns_proto::Message::parse(unframe(&answer).unwrap()).unwrap();
                assert_eq!(parsed.rcode(), dns_proto::Rcode::SERVFAIL);
                assert_eq!(tally.total(telemetry::RESPONSES), 1);
            });
        });
    }

    /// A client that keeps its session tickets and asks for early data, trusting `root`, with the
    /// count of the certificates it checked. A resumed handshake sends no certificate, so the count
    /// tells a resumption from a full handshake, as the server decided it.
    fn resuming_client(
        root: rustls::pki_types::CertificateDer<'static>,
    ) -> (quinn::Endpoint, Arc<Checking>) {
        let store = Arc::new(rustls::client::ClientSessionMemoryCache::new(256));
        let checking = checking(root);
        let (client, _) = resuming_client_of(None, store, &checking, None);
        (client, checking)
    }

    /// A verifier that trusts `root` and counts the certificates it checks.
    fn checking(root: rustls::pki_types::CertificateDer<'static>) -> Arc<Checking> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root).unwrap();
        let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .unwrap();
        Arc::new(Checking {
            inner,
            checked: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// [`resuming_client`] with `suites` alone, in their order, where given, its sessions in
    /// `store`, the verifier `checking` and the client certificates of `creds`, so two clients can
    /// share one ticket: rustls offers a ticket only to a client of the verifier and the client
    /// certificates that stored it.
    fn resuming_client_of(
        suites: Option<Vec<rustls::SupportedCipherSuite>>,
        store: Arc<dyn rustls::client::ClientSessionStore>,
        checking: &Arc<Checking>,
        creds: Option<&Arc<dyn rustls::client::ResolvesClientCert>>,
    ) -> (quinn::Endpoint, Arc<dyn rustls::client::ResolvesClientCert>) {
        let mut provider = rustls::crypto::ring::default_provider();
        if let Some(suites) = suites {
            provider.cipher_suites = suites;
        }
        let provider = Arc::new(provider);
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::clone(checking) as _)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"doq".to_vec()];
        if let Some(creds) = creds {
            tls.client_auth_cert_resolver = Arc::clone(creds);
        }
        let creds = Arc::clone(&tls.client_auth_cert_resolver);
        tls.resumption = rustls::client::Resumption::store(store);
        tls.enable_early_data = true;
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
        (client, creds)
    }

    /// The verifier of the client, with a count of the certificates it checked.
    #[derive(Debug)]
    struct Checking {
        inner: Arc<rustls::client::WebPkiServerVerifier>,
        checked: std::sync::atomic::AtomicUsize,
    }

    impl Checking {
        fn checked(&self) -> usize {
            self.checked.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl rustls::client::danger::ServerCertVerifier for Checking {
        fn verify_server_cert(
            &self,
            end_entity: &rustls::pki_types::CertificateDer<'_>,
            intermediates: &[rustls::pki_types::CertificateDer<'_>],
            server_name: &rustls::pki_types::ServerName<'_>,
            ocsp_response: &[u8],
            now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            self.checked
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            )
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            self.inner.verify_tls12_signature(message, cert, dss)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            self.inner.verify_tls13_signature(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.inner.supported_verify_schemes()
        }
    }

    /// Connect once, ask one query, and close, so the client holds a ticket. `ticketed` answers
    /// when the client has it.
    async fn hold_ticket(
        client: &quinn::Endpoint,
        address: SocketAddr,
        ticketed: impl Fn() -> bool,
    ) {
        let first = client
            .connect(address, "example.test")
            .unwrap()
            .await
            .unwrap();
        // A round trip on the connection, which carries the ticket the server sends after the
        // handshake. An endpoint with no DoQ behind it closes the stream, which is enough.
        if let Ok((mut send, mut recv)) = first.open_bi().await {
            let _ = send.write_all(&frame(query(0)).unwrap()).await;
            let _ = send.finish();
            let _ = tokio::time::timeout(Duration::from_secs(1), recv.read_to_end(LARGEST_STREAM))
                .await;
        }
        for _ in 0..100 {
            if ticketed() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(ticketed(), "the server issued no session to resume");
        // The ticket leaves the server before the client stores it, so give it one round trip.
        tokio::time::sleep(Duration::from_millis(50)).await;
        first.close(quinn::VarInt::from_u32(0), b"");
    }

    /// Connect again with the ticket of [`hold_ticket`]. Answer whether the client could send
    /// 0-RTT data, with the connection once its handshake finished, or the error of a handshake
    /// that failed. A failed handshake checks no certificate either, so the count of
    /// [`Checking`] tells a resumption only beside a connection that works.
    async fn connect_again(
        client: &quinn::Endpoint,
        address: SocketAddr,
    ) -> Result<(bool, quinn::Connection), quinn::ConnectionError> {
        let connecting = client.connect(address, "example.test").unwrap();
        let (early, connection) = match connecting.into_0rtt() {
            Ok((connection, accepted)) => {
                // The handshake goes on behind the 0-RTT data. It has finished once the server
                // said whether it took the data.
                tokio::time::timeout(Duration::from_secs(5), accepted)
                    .await
                    .map_err(|_| quinn::ConnectionError::TimedOut)?;
                (true, connection)
            }
            // The handshake, which is where the server reads the ticket.
            Err(connecting) => (
                false,
                tokio::time::timeout(Duration::from_secs(5), connecting)
                    .await
                    .map_err(|_| quinn::ConnectionError::TimedOut)??,
            ),
        };
        match connection.close_reason() {
            Some(error) => Err(error),
            None => Ok((early, connection)),
        }
    }

    /// The ticketer of a DoQ endpoint, with a count of the tickets it issued and read back. A
    /// ticket read back is a resumed session.
    #[derive(Debug)]
    struct Counting {
        inner: Arc<dyn rustls::server::ProducesTickets>,
        issued: std::sync::atomic::AtomicUsize,
        resumed: std::sync::atomic::AtomicUsize,
    }

    impl rustls::server::ProducesTickets for Counting {
        fn enabled(&self) -> bool {
            self.inner.enabled()
        }

        fn lifetime(&self) -> u32 {
            self.inner.lifetime()
        }

        fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
            let ticket = self.inner.encrypt(plain);
            if ticket.is_some() {
                self.issued
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            ticket
        }

        fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
            let plain = self.inner.decrypt(cipher);
            if plain.is_some() {
                self.resumed
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            plain
        }
    }

    /// A ticketer that issues none, so rustls resumes from its session store.
    #[derive(Debug)]
    struct NoTickets;

    impl rustls::server::ProducesTickets for NoTickets {
        fn enabled(&self) -> bool {
            false
        }

        fn lifetime(&self) -> u32 {
            0
        }

        fn encrypt(&self, _: &[u8]) -> Option<Vec<u8>> {
            None
        }

        fn decrypt(&self, _: &[u8]) -> Option<Vec<u8>> {
            None
        }
    }

    /// Connect `client` to `address`, ask one query, wait for the ticket, and close.
    async fn ask_once(client: &quinn::Endpoint, address: SocketAddr, counting: &Counting) {
        let connection = client
            .connect(address, "example.test")
            .unwrap()
            .await
            .unwrap();
        ask(&connection, &frame(query(0)).unwrap()).await.unwrap();
        for _ in 0..100 {
            if counting.issued.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // The ticket leaves the server before the client stores it, so give it a round trip.
        tokio::time::sleep(Duration::from_millis(50)).await;
        connection.close(quinn::VarInt::from_u32(0), b"");
    }

    /// A DoQ endpoint whose tickets come from `keys`, counted, on loopback.
    fn ticketed_endpoint(
        certified: rustls::sign::CertifiedKey,
        keys: &quic::TicketKeys,
    ) -> (SocketAddr, Arc<Counting>) {
        let mut tls = quic::tls_config_with(certified, Protocol::Doq, keys).unwrap();
        let counting = Arc::new(Counting {
            inner: Arc::clone(&tls.ticketer),
            issued: std::sync::atomic::AtomicUsize::new(0),
            resumed: std::sync::atomic::AtomicUsize::new(0),
        });
        tls.ticketer = counting.clone();
        let tuning = quic::Tuning {
            idle_timeout: Duration::from_secs(30),
            max_streams: 100,
            backlog: 256,
        };
        let crypto =
            Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).unwrap());
        let address = serving_on(
            quic::server_config(crypto, tuning, Protocol::Doq),
            service(),
            QUIC_READ_TIMEOUT,
        );
        (address, counting)
    }

    /// A DoQ client resumes its ticket 11 hours after the key that sealed it was made, and makes
    /// a full handshake at 12, through quinn. The client counts the certificates it
    /// checks, and a resumed handshake sends none, so the count shows what the server decided.
    #[tokio::test]
    async fn a_doq_ticket_resumes_inside_12_hours_of_its_key_and_not_after() {
        for (hours, resumes) in [(11, true), (12, false)] {
            let (certified, root) = testing::another_certified();
            let keys = quic::TicketKeys::new();
            let (address, counting) = ticketed_endpoint(certified, &keys);
            let (client, checking) = resuming_client(root);
            ask_once(&client, address, &counting).await;
            assert_eq!(checking.checked(), 1, "the first handshake was not full");
            keys.tickets().advance(Duration::from_secs(hours * 3600));
            ask_once(&client, address, &counting).await;
            assert_eq!(checking.checked() == 1, resumes, "{hours}");
        }
    }

    /// A ticket that the server opens is not a resumption. The second client offers the ticket of
    /// the first with ChaCha20 first, so rustls opens it, refuses it for its cipher suite, and
    /// makes a full handshake: the count of opened tickets rises, and the client checks the
    /// certificate again. So the tests read the certificate checks, and not that count.
    #[tokio::test]
    async fn an_opened_ticket_that_rustls_refuses_is_a_full_handshake() {
        let (certified, root) = testing::another_certified();
        let keys = quic::TicketKeys::new();
        let (address, counting) = ticketed_endpoint(certified, &keys);
        let store: Arc<dyn rustls::client::ClientSessionStore> =
            Arc::new(rustls::client::ClientSessionMemoryCache::new(256));
        let aes = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256;
        let chacha = rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256;
        let checking = checking(root);
        let (first, creds) =
            resuming_client_of(Some(vec![aes]), Arc::clone(&store), &checking, None);
        ask_once(&first, address, &counting).await;
        assert_eq!(checking.checked(), 1);
        let (second, _) =
            resuming_client_of(Some(vec![chacha, aes]), store, &checking, Some(&creds));
        ask_once(&second, address, &counting).await;
        assert!(
            counting.resumed.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "the server opened no ticket, so the test proves nothing"
        );
        assert_eq!(checking.checked(), 2, "the refused ticket resumed");
    }

    /// A resumed session gets no 0-RTT: a DoQ endpoint allows no early data, so the client sends
    /// its query after the handshake, and it is answered. Two settings close it: early data is
    /// off, and the session comes back in a ticket, which rustls never lets carry early data.
    /// 0-RTT data comes from an address that nothing proved, which is the reflection the
    /// encrypted access list relies on the handshake to stop.
    ///
    /// The client counts the certificates it checks, and a resumed handshake sends none, so the
    /// test knows the second connection resumed as the server decided it. The control is an
    /// endpoint with early data on and tickets off. A client set up the same way sends 0-RTT
    /// there, so the refusal comes from the server.
    #[tokio::test]
    async fn a_resumed_session_gets_no_early_data() {
        let (certified, root) = testing::another_certified();
        let mut tls = quic::tls_config(certified, Protocol::Doq).unwrap();
        let counting = Arc::new(Counting {
            inner: Arc::clone(&tls.ticketer),
            issued: std::sync::atomic::AtomicUsize::new(0),
            resumed: std::sync::atomic::AtomicUsize::new(0),
        });
        tls.ticketer = counting.clone();
        let tuning = quic::Tuning {
            idle_timeout: Duration::from_secs(30),
            max_streams: 100,
            backlog: 256,
        };
        let crypto =
            Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).unwrap());
        let address = serving_on(
            quic::server_config(crypto, tuning, Protocol::Doq),
            service(),
            QUIC_READ_TIMEOUT,
        );
        let (client, checking) = resuming_client(root);
        let issued = || counting.issued.load(std::sync::atomic::Ordering::SeqCst) > 0;
        hold_ticket(&client, address, issued).await;
        let (early, connection) = connect_again(&client, address)
            .await
            .expect("the second handshake failed, so the test proves nothing");
        assert!(!early, "the endpoint took early data");
        assert_eq!(
            checking.checked(),
            1,
            "the second connection did not resume, so the test proves nothing"
        );
        let answer = ask(&connection, &frame(query(0)).unwrap()).await.unwrap();
        assert!(unframe(&answer).is_ok());

        // The control: the same configuration with early data allowed. rustls offers early data
        // only from its session store and never in a ticket, so the control turns tickets off too.
        let (certified, root) = testing::another_certified();
        let mut tls = quic::tls_config(certified, Protocol::Doq).unwrap();
        tls.max_early_data_size = u32::MAX;
        tls.ticketer = Arc::new(NoTickets);
        let crypto =
            Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).unwrap());
        let tuning = quic::Tuning {
            idle_timeout: Duration::from_secs(30),
            max_streams: 100,
            backlog: 256,
        };
        let open = quinn::Endpoint::server(
            quic::server_config(crypto, tuning, Protocol::Doq),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let accepting = open.clone();
        tokio::spawn(async move {
            while let Some(incoming) = accepting.accept().await {
                tokio::spawn(async move {
                    if let Ok(connection) = incoming.await {
                        connection.closed().await;
                    }
                });
            }
        });
        // The session store has no hook to count, so the control waits a moment for its session.
        let (client, _) = resuming_client(root);
        let stored = std::sync::atomic::AtomicBool::new(false);
        let waited = || stored.swap(true, std::sync::atomic::Ordering::SeqCst);
        let address = open.local_addr().unwrap();
        hold_ticket(&client, address, waited).await;
        let (early, _connection) = connect_again(&client, address)
            .await
            .expect("the second handshake of the control failed");
        assert!(
            early,
            "the control took no early data, so the client cannot try it"
        );
    }

    /// A second handshake that fails checks no certificate either, so the count of certificate
    /// checks alone reads it as a resumption, and [`connect_again`] answers its error instead of
    /// a connection. The endpoint issues the ticket and then offers another ALPN token alone, so
    /// the handshake that offers the ticket fails.
    #[tokio::test]
    async fn a_second_handshake_that_fails_is_no_resumption() {
        let (certified, root) = testing::another_certified();
        let mut tls = quic::tls_config(certified.clone(), Protocol::Doq).unwrap();
        let counting = Arc::new(Counting {
            inner: Arc::clone(&tls.ticketer),
            issued: std::sync::atomic::AtomicUsize::new(0),
            resumed: std::sync::atomic::AtomicUsize::new(0),
        });
        tls.ticketer = counting.clone();
        let mut refusing = quic::tls_config(certified, Protocol::Doq).unwrap();
        refusing.alpn_protocols = vec![b"other".to_vec()];
        let tuning = quic::Tuning {
            idle_timeout: Duration::from_secs(30),
            max_streams: 100,
            backlog: 256,
        };
        let config = |tls: rustls::ServerConfig| {
            let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).unwrap();
            quic::server_config(Arc::new(crypto), tuning, Protocol::Doq)
        };
        let endpoint =
            quinn::Endpoint::server(config(tls), "127.0.0.1:0".parse().unwrap()).unwrap();
        let accepting = endpoint.clone();
        tokio::spawn(async move {
            while let Some(incoming) = accepting.accept().await {
                tokio::spawn(async move {
                    if let Ok(connection) = incoming.await {
                        connection.closed().await;
                    }
                });
            }
        });
        let address = endpoint.local_addr().unwrap();
        let (client, checking) = resuming_client(root);
        let issued = || counting.issued.load(std::sync::atomic::Ordering::SeqCst) > 0;
        hold_ticket(&client, address, issued).await;
        assert_eq!(checking.checked(), 1);
        endpoint.set_server_config(Some(config(refusing)));
        assert!(
            connect_again(&client, address).await.is_err(),
            "the handshake that offered the ticket finished"
        );
        assert_eq!(
            checking.checked(),
            1,
            "the failed handshake checked a certificate, so the count would tell it apart"
        );
    }

    /// An upstream on loopback that answers every query with one A record, 192.0.2.7.
    async fn answering_upstream() -> SocketAddr {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = vec![0; 512];
            while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
                let mut reply = buffer[..length].to_vec();
                reply[2] |= 0x80; // QR
                reply[3] = 0x80; // RA, NOERROR
                reply[6..8].copy_from_slice(&1u16.to_be_bytes()); // one answer
                reply[8..12].fill(0);
                // Drop any additional section the query carried, such as its OPT record.
                let question_end = 12 + {
                    let mut at = 12;
                    while reply[at] != 0 {
                        at += 1 + usize::from(reply[at]);
                    }
                    at + 1 + 4 - 12
                };
                reply.truncate(question_end);
                reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
                let _ = socket.send_to(&reply, from).await;
            }
        });
        address
    }

    /// The response code of the framed answer `framed`.
    fn rcode(framed: &[u8]) -> dns_proto::Rcode {
        dns_proto::Message::parse(unframe(framed).unwrap())
            .unwrap()
            .rcode()
    }

    /// DoQ is an encrypted transport, so it reads `encrypted_allow_recursion`. One client, outside
    /// `allow_recursion` and inside the encrypted list, asks one name that needs recursion over
    /// TCP and over DoQ. TCP answers REFUSED, and DoQ answers.
    #[tokio::test]
    async fn doq_reads_the_encrypted_recursion_list() {
        let upstream = answering_upstream().await;
        let service = DnsService::new();
        service.reload(
            tadoru_core::Revision::new(1),
            pipeline::Settings {
                recursion: crate::testing::allowing(&[]),
                encrypted_recursion: crate::testing::allowing(&["127.0.0.1/32"]),
                forwarding: pipeline::Forwarding::to(vec![pipeline::Upstream::udp([upstream])]),
                ..pipeline::Settings::default()
            },
        );
        let asked = frame(query_for(b"\x05asked\x07example\x03net\x00")).unwrap();

        // Over TCP, which reads `allow_recursion`.
        let bound = crate::tcp::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let tcp = bound.address();
        tokio::spawn(crate::tcp::serve_bound(
            bound,
            service.clone(),
            1232,
            crate::testing::live_waits(crate::tcp::Waits::DEFAULT),
        ));
        let mut stream = tokio::net::TcpStream::connect(tcp).await.unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut stream, &asked)
            .await
            .unwrap();
        let mut length = [0; 2];
        tokio::io::AsyncReadExt::read_exact(&mut stream, &mut length)
            .await
            .unwrap();
        let mut answer = vec![0; usize::from(u16::from_be_bytes(length))];
        tokio::io::AsyncReadExt::read_exact(&mut stream, &mut answer)
            .await
            .unwrap();
        let over_tcp = [length.to_vec(), answer].concat();
        assert_eq!(rcode(&over_tcp), dns_proto::Rcode::REFUSED);

        // Over DoQ, which reads `encrypted_allow_recursion`.
        let (address, root) = serving(service);
        let connection = connect(address, root).await;
        let over_doq = ask(&connection, &asked).await.unwrap();
        assert_eq!(rcode(&over_doq), dns_proto::Rcode::NOERROR);
        let parsed = dns_proto::Message::parse(unframe(&over_doq).unwrap()).unwrap();
        assert_eq!(parsed.answers.len(), 1);
    }

    /// Whether `done` holds within 20 seconds, read every few milliseconds.
    async fn within(done: impl Fn() -> bool) -> bool {
        let start = std::time::Instant::now();
        while !done() {
            if start.elapsed() > Duration::from_secs(20) {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        true
    }

    /// Each task of a stream holds the places of its connection, so they come back only once the
    /// task has dropped its streams: three streams whose queries wait for their
    /// bodies are three holders, beside the one of the serving of the connection, and the place
    /// comes back after they end. Break: a stream task of `serve_within` spawned without
    /// `holding`: one holder.
    #[test]
    fn a_task_of_a_doq_stream_holds_the_place() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (certified, root) = testing::another_certified();
            let tuning = quic::Tuning {
                idle_timeout: Duration::from_secs(30),
                max_streams: 100,
                backlog: 256,
            };
            let crypto = quic::crypto(certified, Protocol::Doq).unwrap();
            let config = quic::server_config(crypto, tuning, Protocol::Doq);
            let bound = quic::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = bound.address();
            let endpoint = bound.endpoint(Some(config)).unwrap();
            let places = quic::Places::default();
            let service = DnsService::new();
            let serving = service.clone();
            tokio::spawn(quic::accept_loop(
                endpoint,
                Protocol::Doq,
                service,
                places.clone(),
                move |connection, admission| {
                    serve_within(
                        connection,
                        admission,
                        address,
                        serving.clone(),
                        1232,
                        Duration::from_secs(30),
                    )
                },
            ));
            let connection = connect(address, root).await;
            let mut waiting = Vec::new();
            for _ in 0..3 {
                let (mut send, recv) = connection.open_bi().await.unwrap();
                // The length of a query of 30 octets, and none of them.
                send.write_all(&[0, 30]).await.unwrap();
                waiting.push((send, recv));
            }
            assert!(
                within(|| places.holders_now() == 4).await,
                "the tasks of the streams hold no places: {}",
                places.holders_now()
            );
            assert_eq!(places.held_now(), 1);
            connection.close(quinn::VarInt::from_u32(0), b"");
            assert!(within(|| places.holders_now() == 0 && places.held_now() == 0).await);
        });
    }
}
