//! DNS over QUIC (RFC 9250): one query on each stream of a QUIC connection.
//!
//! A client opens a bidirectional stream, sends one message with the two-octet length field of TCP
//! in front of it, and ends the stream. This adapter reads the stream to its end, checks the frame,
//! calls the pipeline, and sends the answer the same way on the same stream. The queries of one
//! connection run at once, so a slow one holds up no other.
//!
//! A zone transfer that the pipeline admits goes on the stream of its query: each message with its
//! length field, then the FIN (RFC 9250 section 4.2). Several transfers of one connection are
//! several streams, each a task of the connection, so their messages interleave (section 5.7). The
//! listener of the binary refuses every transfer until the primary side of zone transfers over QUIC
//! opens.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use dns_proto::Rcode;
use metrics::counter;
use pipeline::{
    Alpn, CutReason, DnsService, QueryContext, Response, Seal, Session, Stop, Streamed, TlsVersion,
    Transfer, telemetry,
};
use tadoru_core::Transport;
use tokio::time::Instant;
use tracing::{Instrument, debug, trace_span, warn};

use crate::quic::{Admission, Protocol};
use crate::tcp::{QUIC_READ_TIMEOUT, QUIC_WRITE_TIMEOUT, Transfers, frame};

/// Whether the DoQ listener that the binary runs streams the zone transfers that the pipeline
/// admits. Off until the primary side of zone transfers over QUIC opens: every query then goes
/// through `DnsService::handle`, which refuses each transfer.
const TRANSFERS: Transfers = Transfers::Refused;

/// `DOQ_INTERNAL_ERROR`, the reset of a stream that cannot end in order: an answer, a message of
/// a transfer or its terminator that did not leave within the write wait, or a transfer that
/// stopped in the middle of a message (section 4.3).
const INTERNAL_ERROR: quinn::VarInt = quinn::VarInt::from_u32(0x1);

/// `DOQ_REQUEST_CANCELLED`, the reset of the answer to a query that the client reset before its
/// end (section 4.3.1).
const REQUEST_CANCELLED: quinn::VarInt = quinn::VarInt::from_u32(0x3);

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

/// The waits of a DoQ connection.
#[derive(Debug, Clone, Copy)]
struct Waits {
    /// How long a stream has to reach its end after it opens.
    read: Duration,
    /// How long quinn can take to buffer one message: an answer, each message of a transfer, and
    /// its terminator. It measures the credit that the client gives, not when the client reads.
    write: Duration,
    /// A bound below the deadline of each transfer that the pipeline sets, for a test. `None` in
    /// the binary, where the deadline of the pipeline alone holds.
    transfer: Option<Duration>,
    /// How long the stream of a transfer stays held after its FIN, so a stop of the client still
    /// gets its reset while the data is not acknowledged. `None` in the binary: until the later of
    /// the deadline of the transfer and one write wait after the FIN.
    after_fin: Option<Duration>,
    /// The points where a test watches a transfer. None in the binary.
    #[cfg(test)]
    seams: Seams,
}

/// The points where a test watches a transfer, each `None` where the test does not watch it.
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default)]
struct Seams {
    /// Told right after `finish`, before the check of a stop. The transfer then waits for a stop
    /// of the client, so the check meets a stop that quinn took after the FIN was queued.
    at_fin: Option<&'static tokio::sync::Notify>,
    /// Counts each message and each terminator whose write completed.
    written: Option<&'static std::sync::atomic::AtomicUsize>,
    /// Told when the task of a transfer has ended, after its hold.
    ended: Option<&'static tokio::sync::Notify>,
}

impl Waits {
    /// The waits of the binary: 10 seconds to read and to write, and the deadline of the pipeline.
    const SERVED: Self = Self {
        read: QUIC_READ_TIMEOUT,
        write: QUIC_WRITE_TIMEOUT,
        transfer: None,
        after_fin: None,
        #[cfg(test)]
        seams: Seams {
            at_fin: None,
            written: None,
            ended: None,
        },
    };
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
        Waits::SERVED,
        TRANSFERS,
    )
    .await;
}

/// [`serve`], with the waits `waits` and the switch `transfers`. A test makes the waits short, and
/// streams the transfers.
async fn serve_within(
    connection: quinn::Connection,
    admission: Admission,
    arrived_on: SocketAddr,
    service: DnsService,
    max_udp_payload: u16,
    waits: Waits,
    transfers: Transfers,
) {
    // Read once, after the handshake, for every stream of the connection.
    let session = session_of(&connection).map(Arc::new);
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
                let Some(context) =
                    context_of(&connection, arrived_on, max_udp_payload, session.as_ref())
                else {
                    break Next::Forged;
                };
                // The task holds the places of the connection until it drops, with its streams.
                streams.spawn(admission.holding(answer(
                    send,
                    recv,
                    context,
                    service.clone(),
                    Arc::clone(&closing),
                    waits,
                    transfers,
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

/// The facts of the TLS session of a DoQ connection whose handshake is done. The version is TLS
/// 1.3, the one version that the TLS of every QUIC endpoint takes (RFC 9001 section 4.2). The ALPN
/// is the one that the handshake agreed, and `None` for another one. The key of the client is the
/// pin of the leaf that it showed, where the endpoint asks for one (`quic::client_key`). The
/// result is `None` where quinn holds no handshake data of rustls, and the pipeline then refuses
/// every transfer of the connection.
fn session_of(connection: &quinn::Connection) -> Option<Session> {
    let data = connection
        .handshake_data()?
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .ok()?;
    let doq = data.protocol.as_deref() == Some(Protocol::Doq.alpn());
    Some(Session {
        version: TlsVersion::Tls13,
        alpn: doq.then_some(Alpn::Doq),
        client_key: crate::quic::client_key(connection),
    })
}

/// The context of a query on a new stream of `connection`, with the facts of its session, or
/// `None` where the connection moved to a peer in the mapped form.
///
/// The address is read for each stream, because a QUIC connection can move to a new address.
fn context_of(
    connection: &quinn::Connection,
    arrived_on: SocketAddr,
    max_udp_payload: u16,
    session: Option<&Arc<Session>>,
) -> Option<QueryContext> {
    let client = crate::peer_of(connection.remote_address(), "quic")?;
    let context = QueryContext::new(
        client,
        arrived_on,
        Transport::Quic,
        max_udp_payload,
        // A header in front of a QUIC packet breaks QUIC, so no PROXY header is read here.
        pipeline::Relays::Quic { http: None },
    );
    Some(match session {
        Some(session) => context.with_session(Arc::clone(session)),
        None => context,
    })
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
    waits: Waits,
    transfers: Transfers,
) -> Ended {
    let client = context.client();
    let stream = match tokio::time::timeout(waits.read, recv.read_to_end(LARGEST_STREAM)).await {
        Ok(Ok(stream)) => stream,
        // More octets than one message can take is a second message on the stream.
        Ok(Err(quinn::ReadToEndError::TooLong)) => return Ended::Broken(Broken::Length),
        // The client gave the query up before its end (section 4.3.1). The answer side is reset
        // too, so no empty answer ends it.
        Ok(Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(_)))) => {
            let _ = send.reset(REQUEST_CANCELLED);
            return Ended::Done;
        }
        // The connection went. Nobody waits.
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
    let span = trace_span!("query", %client, transport = "quic");
    let outcome = match transfers {
        Transfers::Streamed => {
            let handled = service
                .handle_stream(query, context, &mut out)
                .instrument(span);
            tokio::select! {
                outcome = handled => outcome,
                _ = send.stopped() => return Ended::Done,
            }
        }
        Transfers::Refused => {
            let handled = service.handle(query, context, &mut out).instrument(span);
            tokio::select! {
                outcome = handled => Streamed::Once(outcome),
                _ = send.stopped() => return Ended::Done,
            }
        }
    };
    let outcome = match outcome {
        Streamed::Once(outcome) => outcome,
        // Boxed, so the future of every query keeps the size of one answer.
        Streamed::Transfer(transfer) => {
            Box::pin(transfer_on(send, transfer, waits)).await;
            return Ended::Done;
        }
    };
    match outcome {
        Response::Answered => {
            write(&mut send, out, waits.write).await;
            Ended::Done
        }
        Response::AnsweredThenClose => {
            closing.notify_one();
            if write(&mut send, out, waits.write).await {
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

/// Send `answer` with its length field and end the stream, in one write within `wait`. Answers
/// whether it went.
///
/// A stop of the client wins over the write, and the drop of the stream answers it with the code
/// of the client. An answer that passes its wait resets the stream, because a drop finishes it,
/// and the client would read part of an answer and an end. quinn decides a stop and a reset under
/// two locks, so a stop that it takes between the last look at the stop and the reset gets
/// `DOQ_INTERNAL_ERROR`.
async fn write(send: &mut quinn::SendStream, answer: Vec<u8>, wait: Duration) -> bool {
    let Some(framed) = frame(answer) else {
        let _ = send.reset(UNSPECIFIED_ERROR);
        return false;
    };
    let stopped = send.stopped();
    let sent = tokio::select! {
        biased;
        _ = stopped => return false,
        sent = tokio::time::timeout(wait, async {
            send.write_all(&framed).await.ok()?;
            send.finish().ok()
        }) => sent,
    };
    match sent {
        Ok(sent) => sent.is_some(),
        // A stop that quinn took while the write waited, a write that the credit of the connection
        // holds back included, keeps the code of the client: the drop answers it. A stop that
        // quinn takes after this look and before the reset gets `DOQ_INTERNAL_ERROR`.
        Err(_) if stopped_now(send) => false,
        Err(_) => {
            let _ = send.reset(INTERNAL_ERROR);
            false
        }
    }
}

/// Whether the client stopped `send`, by what quinn has taken so far. One poll, with a waker that
/// does nothing, so it never waits. quinn takes a stop under a lock of its own, so a stop can
/// still land between this look and a reset that follows it.
fn stopped_now(send: &quinn::SendStream) -> bool {
    stop_of(send) == Some(true)
}

/// What quinn has taken so far of the end of `send`: `Some(true)` where the client stopped it,
/// `Some(false)` where the connection went, and `None` otherwise.
fn stop_of(send: &quinn::SendStream) -> Option<bool> {
    let stopped = std::pin::pin!(send.stopped());
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match stopped.poll(&mut context) {
        std::task::Poll::Ready(Ok(Some(_))) => Some(true),
        std::task::Poll::Ready(Err(_)) => Some(false),
        std::task::Poll::Ready(Ok(None)) | std::task::Poll::Pending => None,
    }
}

/// Send each message of `transfer` on its stream, each in one write within the write wait, then
/// the FIN. A stop of the transfer, or its deadline, sends the terminator and the FIN. A stream
/// that cannot end so is reset with `DOQ_INTERNAL_ERROR`. A STOP_SENDING of the client ends the
/// transfer, and gives its places back.
///
/// After a FIN the stream stays held, with no place of the transfer, until the client
/// acknowledges its data, stops it, or the connection goes, and at most until the later of the
/// deadline and one write wait after the FIN. Where quinn sees a stop while data is outstanding
/// and the handle is still held, its drop resets the stream with the code of the client, as RFC
/// 9000 section 3.5 asks. After the bound quinn keeps the data queued, and a later stop gets no
/// reset.
async fn transfer_on(send: quinn::SendStream, transfer: Transfer, waits: Waits) {
    let mut outlet = Outlet {
        send,
        state: Sending::Open,
    };
    let deadline = waits.transfer.map_or(transfer.deadline(), |bound| {
        transfer.deadline().min(Instant::now() + bound)
    });
    let ended = messages(&mut outlet, &transfer, deadline, waits).await;
    // The places go back here, at the FIN, and not after the wait below.
    transfer.end(ended);
    // From the time of the FIN, not of the line that `end` wrote.
    if let Sending::Finished { at } = outlet.state {
        let until = waits
            .after_fin
            .map_or(deadline.max(at + waits.write), |wait| at + wait);
        let _ = tokio::time::timeout_at(until, outlet.send.stopped()).await;
    }
    drop(outlet);
    #[cfg(test)]
    if let Some(ended) = waits.seams.ended {
        ended.notify_one();
    }
}

/// The body of [`transfer_on`]: how the transfer ended.
async fn messages(
    outlet: &mut Outlet,
    transfer: &Transfer,
    deadline: Instant,
    waits: Waits,
) -> pipeline::Ended {
    let seal = transfer.seal();
    let mut messages = transfer.messages().peekable();
    let stop = loop {
        // Before each message, as over TCP: a write that began goes on within its wait, so at
        // most one write of a message completes past the deadline.
        if Instant::now() >= deadline {
            break CutReason::TimeLimit;
        }
        let message = match messages.next() {
            Some(Ok(message)) => message,
            Some(Err(Stop::Oversized(_))) => break CutReason::Oversized,
            Some(Err(Stop::Octets)) => break CutReason::Octets,
            None => return fin(outlet, waits).await,
        };
        // Known before the write, as over TCP: the message with the closing SOA goes to the FIN
        // once its write completes, even where the deadline passed during that write.
        let last = messages.peek().is_none();
        if let Err(reason) = outlet.send_one(message, seal, waits).await {
            return pipeline::Ended::Cut(reason);
        }
        if last {
            return fin(outlet, waits).await;
        }
        // A write that quinn buffers at once spends none of the budget of the task, so a client
        // with a large window would keep the thread for the whole zone.
        tokio::task::coop::consume_budget().await;
    };
    drop(messages);
    // The terminator, and its FIN. Where it cannot leave, the stream is reset, and the reason of
    // the stop stays.
    if outlet
        .send_one(transfer.terminator(Rcode::SERVFAIL), seal, waits)
        .await
        .is_ok()
    {
        outlet.finish(waits).await;
    }
    pipeline::Ended::Cut(stop)
}

/// The FIN after the last message: sent, or cut as `peer-closed` where no FIN goes out.
async fn fin(outlet: &mut Outlet, waits: Waits) -> pipeline::Ended {
    match outlet.finish(waits).await {
        true => pipeline::Ended::Sent,
        false => pipeline::Ended::Cut(CutReason::PeerClosed),
    }
}

/// The send half of the stream of a transfer. It resets the stream with `DOQ_INTERNAL_ERROR`
/// where it drops before its FIN, so a task that the connection cancels in the middle of a
/// message never ends the stream with a FIN after part of it.
struct Outlet {
    send: quinn::SendStream,
    state: Sending,
}

/// Where the stream of a transfer stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sending {
    /// No FIN and no stop yet. A drop resets the stream.
    Open,
    /// The FIN is queued, at `at`. A drop leaves the stream to quinn.
    Finished { at: Instant },
    /// The client stopped the stream, or it is reset already. A drop leaves it to quinn, which
    /// resets a stopped stream with the code of the client.
    Closed,
}

impl Outlet {
    /// Sign `message` where the transfer has a seal, and send it with its length field in one
    /// write within the write wait. A stop of the client wins over the write, a blocked one
    /// included: a write that the credit of the connection holds back never sees the stop itself.
    /// quinn decides a stop and a reset under two locks, so a stop that it takes between the last
    /// look at the stop and the reset of a wait gets `DOQ_INTERNAL_ERROR`.
    async fn send_one(
        &mut self,
        mut message: Vec<u8>,
        seal: Option<&Seal>,
        waits: Waits,
    ) -> Result<(), CutReason> {
        if let Some(seal) = seal
            && let Err(error) = seal.sign(&mut message)
        {
            // The room that every message of a transfer keeps rules this out. Nothing unsigned
            // goes out.
            warn!(%error, "could not sign a message of a zone transfer");
            self.reset();
            return Err(CutReason::Drain);
        }
        // The pipeline keeps every message inside the wire limit, so this cannot happen.
        let Some(framed) = frame(message) else {
            self.reset();
            return Err(CutReason::Drain);
        };
        let stopped = self.send.stopped();
        let written = tokio::select! {
            biased;
            stopped = stopped => {
                if matches!(stopped, Ok(Some(_))) {
                    self.state = Sending::Closed;
                }
                return Err(CutReason::PeerClosed);
            }
            written = tokio::time::timeout(waits.write, self.send.write_all(&framed)) => written,
        };
        match written {
            Ok(Ok(())) => {
                #[cfg(test)]
                if let Some(written) = waits.seams.written {
                    written.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                Ok(())
            }
            Ok(Err(quinn::WriteError::Stopped(_))) => {
                self.state = Sending::Closed;
                Err(CutReason::PeerClosed)
            }
            // The connection went.
            Ok(Err(_)) => Err(CutReason::PeerClosed),
            // A stop that quinn took while the write waited keeps the code of the client.
            Err(_) if stopped_now(&self.send) => {
                self.state = Sending::Closed;
                Err(CutReason::PeerClosed)
            }
            Err(_) => {
                self.reset();
                Err(CutReason::PeerStoppedReading)
            }
        }
    }

    /// Queue the FIN. False where no FIN goes out: the stream is closed, or the client stopped it,
    /// which `finish` of quinn takes with no error, so the check comes after it.
    async fn finish(&mut self, waits: Waits) -> bool {
        if self.send.finish().is_err() {
            return false;
        }
        let finished = Instant::now();
        #[cfg(test)]
        if let Some(told) = waits.seams.at_fin {
            told.notify_one();
            let _ = tokio::time::timeout(waits.write, self.send.stopped()).await;
        }
        #[cfg(not(test))]
        let _ = waits;
        match stop_of(&self.send) {
            Some(true) => {
                self.state = Sending::Closed;
                false
            }
            // The connection went.
            Some(false) => false,
            None => {
                self.state = Sending::Finished { at: finished };
                true
            }
        }
    }

    fn reset(&mut self) {
        let _ = self.send.reset(INTERNAL_ERROR);
        self.state = Sending::Closed;
    }
}

impl Drop for Outlet {
    fn drop(&mut self) {
        if self.state == Sending::Open {
            let _ = self.send.reset(INTERNAL_ERROR);
        }
    }
}

#[cfg(test)]
mod tests;
