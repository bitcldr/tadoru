//! DNS over QUIC (RFC 9250): one query on each stream of a QUIC connection.
//!
//! A client opens a bidirectional stream, sends one message with the two-octet length field of
//! TCP in front of it, and ends the stream. This adapter reads the stream to its end, checks the
//! frame, calls the pipeline, and sends the answer the same way on the same stream. The queries
//! of one connection run at once, so a slow one holds up no other. See
//! `docs/08-encrypted-transports/03-doq.md`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ariadne_core::Transport;
use metrics::counter;
use pipeline::{DnsService, QueryContext, Response, telemetry};
use tracing::{Instrument, debug, trace_span};

use crate::quic::{Admission, Protocol};
use crate::tcp::{READ_TIMEOUT, WRITE_TIMEOUT, frame};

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
                let context = QueryContext {
                    client: connection.remote_address(),
                    arrived_on,
                    transport: Transport::Quic,
                    max_udp_payload,
                    received_at: std::time::Instant::now(),
                    client_address: None,
                };
                streams.spawn(answer(send, recv, context, service.clone(), Arc::clone(&closing)));
            }
            Some(joined) = streams.join_next() => match joined {
                Ok(Ended::Done) | Err(_) => {}
                Ok(ended) => break Next::Ended(ended),
            },
        }
    };

    match next {
        Next::Ended(Ended::Done) => {}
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
) -> Ended {
    let client = context.client;
    let stream = match tokio::time::timeout(READ_TIMEOUT, recv.read_to_end(LARGEST_STREAM)).await {
        Ok(Ok(stream)) => stream,
        // More octets than one message can take is a second message on the stream.
        Ok(Err(quinn::ReadToEndError::TooLong)) => return Ended::Broken(Broken::Length),
        // The client reset the stream, or the connection went. Either way nobody waits.
        Ok(Err(quinn::ReadToEndError::Read(_))) => return Ended::Done,
        // No end after the query. The client can be slow rather than wrong, so the stream is reset
        // and the connection stays (`03-doq.md`).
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
            write(&mut send, &out).await;
            Ended::Done
        }
        Response::AnsweredThenClose => {
            closing.notify_one();
            if write(&mut send, &out).await {
                let _ = tokio::time::timeout(LAST_ANSWER_WAIT, send.stopped()).await;
            }
            Ended::Close
        }
        // On a stream, silence holds the slot until the client's own timeout. A reset frees both.
        Response::Drop => {
            let _ = send.reset(UNSPECIFIED_ERROR);
            Ended::Done
        }
    }
}

/// Send `answer` with its length field and end the stream, in one write. Answers whether it went.
async fn write(send: &mut quinn::SendStream, answer: &[u8]) -> bool {
    let Some(framed) = frame(answer) else {
        let _ = send.reset(UNSPECIFIED_ERROR);
        return false;
    };
    let sent = tokio::time::timeout(WRITE_TIMEOUT, async {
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
        let mut bytes = id.to_be_bytes().to_vec();
        bytes.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        bytes.extend_from_slice(b"\x07example\x04test\x00");
        bytes.extend_from_slice(&[0, 1, 0, 1]);
        bytes
    }

    /// A DoQ endpoint on loopback that serves `service`, and the root a client trusts.
    fn serving(service: DnsService) -> (SocketAddr, rustls::pki_types::CertificateDer<'static>) {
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
        let endpoint = bound.endpoint(config).unwrap();
        let serving = service.clone();
        tokio::spawn(quic::accept(
            endpoint,
            Protocol::Doq,
            service,
            move |connection, admission| {
                serve(connection, admission, address, serving.clone(), 1232)
            },
        ));
        (address, root)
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
            1,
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
        let answer = ask(&connection, &frame(&query(0)).unwrap()).await.unwrap();
        let message = unframe(&answer).expect("one framed message with the ID 0");
        let parsed = dns_proto::Message::parse(message).unwrap();
        assert_eq!(parsed.id, 0);
        assert_eq!(parsed.answers.len(), 1);

        // Two more on two streams of the same connection, at once.
        let framed = frame(&query(0)).unwrap();
        let (first, second) = tokio::join!(ask(&connection, &framed), ask(&connection, &framed));
        assert!(first.is_ok() && second.is_ok());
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
        assert!(ask(&connection, &frame(&query(0)).unwrap()).await.is_ok());
    }

    /// A client over its rate limit gets the refusal as its answer, and then the connection
    /// closes with `DOQ_EXCESSIVE_LOAD`.
    #[tokio::test]
    async fn an_answer_then_close_answers_and_closes_with_excessive_load() {
        let service = DnsService::new();
        service.reload(
            1,
            pipeline::Settings {
                zones: testing::zones(),
                rates: ariadne_core::RateLimits::new(1, Vec::new())
                    .with_resolutions(0, 0)
                    .with_connections(0),
                ..pipeline::Settings::default()
            },
        );
        let (address, root) = serving(service);
        let connection = connect(address, root).await;
        assert!(ask(&connection, &frame(&query(0)).unwrap()).await.is_ok());
        let refused = ask(&connection, &frame(&query(0)).unwrap()).await.unwrap();
        let parsed = dns_proto::Message::parse(unframe(&refused).unwrap()).unwrap();
        assert_eq!(parsed.rcode(), dns_proto::Rcode::REFUSED);
        // The connection accepts no stream after the refusal, so this one gets no answer.
        assert!(ask(&connection, &frame(&query(0)).unwrap()).await.is_err());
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

    /// The frame check: the length field must say the octets after it, and the ID must be 0.
    #[test]
    fn the_frame_is_checked() {
        let good = frame(&query(0)).unwrap();
        assert_eq!(unframe(&good), Ok(&good[2..]));
        assert_eq!(unframe(&frame(&query(1)).unwrap()), Err(Broken::MessageId));
        assert_eq!(unframe(&good[..good.len() - 1]), Err(Broken::Length));
        let mut two = good.clone();
        two.extend_from_slice(&good);
        assert_eq!(unframe(&two), Err(Broken::Length));
        assert_eq!(unframe(&[0]), Err(Broken::Length));
        assert_eq!(unframe(&[]), Err(Broken::Length));
        // A message of one octet has no ID, and goes to the pipeline as it is.
        assert_eq!(unframe(&[0, 1, 0xff]), Ok(&[0xff][..]));
    }
}
