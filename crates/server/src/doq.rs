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
                let context = QueryContext::new(
                    client,
                    arrived_on,
                    Transport::Quic,
                    max_udp_payload,
                    // A header in front of a QUIC packet breaks QUIC, so no PROXY header is read
                    // here.
                    pipeline::Relays::Quic { http: None },
                );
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
    let client = context.client();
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
mod tests;
