//! The adapter of HTTP/3 to the router of the API (`11-console-parity/07-web-service.md`, task 19,
//! ADR-345 and ADR-367). No listener calls it yet: the UDP door of `console_http3` is task 20.
//!
//! `h3` runs on the glue of `http3-quic`, which bounds what it holds. Each request stream becomes an
//! `http::Request` whose body streams from the stream, with [`DoorPeer`] in it as a TCP door puts
//! it, and no peer credential (ADR-088 point 6). So the layers of the router run as over TCP: the
//! remote layer reads `api_trust` and the header of a proxy, and then come the role, the forgery
//! token, the limits of a login and of a body, and the policy of the console files.
//!
//! The codes of ADR-367 point 8: a head past its deadline drops its stream, which the glue resets
//! with `H3_REQUEST_REJECTED`, and the router never sees it. A setup past its deadline closes the
//! connection with `H3_EXCESSIVE_LOAD`. A malformed request resets with `H3_MESSAGE_ERROR`, and a
//! cancel or a write past its deadline with `H3_REQUEST_CANCELLED`. A client that stops its answer
//! drops the request at once, as a TCP connection that closes does. So does a client that resets
//! its request while the router reads the body, or once the body dropped. A router that keeps an
//! unread body and waits on other work does not see that reset until it reads or drops the body.
//! A command that a handler already sent to a task of the binary still finishes there.

use std::future::Future;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use h3::error::Code;
use hyper::body::Bytes;
use tokio::time::Instant;

use crate::Door;
use crate::guard::DoorPeer;

mod body;

/// The send half of a request stream.
type Answering = h3::server::RequestStream<http3_quic::SendStream<Bytes>, Bytes>;

/// The bound of each act of the answer: its head, each part of its body, and its end.
const WRITE_WAIT: Duration = Duration::from_secs(30);

/// The most digits of a `Content-Length`: any value of 19 digits fits in 64 bits.
const LENGTH_DIGITS: usize = 19;

/// The fields that only a connection of HTTP/1.1 carries. A request that holds one is malformed,
/// and an answer loses them (RFC 9114 section 4.2).
const CONNECTION_FIELDS: [&str; 5] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

/// The deadlines of a connection of HTTP/3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Waits {
    /// The setup of HTTP/3: the control and QPACK streams of the server, opened and written. A
    /// peer that gives them no credit keeps the connection in no other state (review H3-P-004).
    pub(crate) setup: Duration,
    /// The head of a request, from its accept.
    pub(crate) head: Duration,
    /// Each act of an answer.
    pub(crate) write: Duration,
}

impl Waits {
    /// The setup has the bound of a handshake of a TCP door, a head the bound of a head there, and
    /// each act of an answer [`WRITE_WAIT`].
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the UDP door of task 20 serves with it")
    )]
    pub(crate) const SERVED: Self = Self {
        setup: crate::tls::HANDSHAKE_TIMEOUT,
        head: crate::tcp::IDLE_TIMEOUT,
        write: WRITE_WAIT,
    };
}

/// A code of HTTP/3 as quinn takes it.
fn quic_code(code: Code) -> quinn::VarInt {
    quinn::VarInt::from_u64(code.value()).unwrap_or(quinn::VarInt::MAX)
}

/// Serve the requests of one connection of HTTP/3 of `door` with `app`, until it closes.
/// `max_streams` is the limit of request streams of the connection: twice as many heads that drop
/// before they resolve close it, because `h3` keeps the ID of each (ADR-367 point 5).
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the UDP door of task 20 calls it")
)]
pub(crate) async fn serve(
    connection: quinn::Connection,
    app: axum::Router,
    door: Door,
    max_streams: u32,
    waits: Waits,
) {
    // A peer in the mapped form is a forged IPv6 source, closed before any request reads it, as a
    // TCP door closes it (`04-blocking-and-first-deploy/05-client-identity.md`).
    let Some(peer) = tadoru_core::PeerAddress::new(connection.remote_address()) else {
        crate::telemetry::forged(door);
        tracing::debug!(
            peer = %connection.remote_address(),
            "a door of HTTP/3 closed a peer in the IPv4-mapped form"
        );
        connection.close(quic_code(Code::H3_NO_ERROR), b"");
        return;
    };
    let glue = http3_quic::Connection::new(
        connection.clone(),
        http3_quic::Limits::for_streams(max_streams),
    );
    let streams = glue.streams();
    let built =
        tokio::time::timeout(waits.setup, http3_quic::builder().build::<_, Bytes>(glue)).await;
    let mut h3 = match built {
        Ok(Ok(h3)) => h3,
        // A setup that failed because the peer closed keeps the close of the peer.
        Ok(Err(_)) => return,
        Err(_) => {
            tracing::debug!(%peer, "the setup of a connection of HTTP/3 passed its deadline");
            connection.close(quic_code(Code::H3_EXCESSIVE_LOAD), b"");
            return;
        }
    };
    // Dropped with the loop, so a request whose connection ended drops with it.
    let mut requests = tokio::task::JoinSet::new();
    loop {
        let resolver = match h3.accept().await {
            Ok(Some(resolver)) => resolver,
            // A GOAWAY of the client, and every request that it sent before is done. Each request
            // holds its stream until the client has its whole answer, or `waits.write`, so the
            // close discards no answer that is still on its way (review H3-X-203).
            Ok(None) => {
                connection.close(quic_code(Code::H3_NO_ERROR), b"");
                break;
            }
            Err(_) => break,
        };
        // The deadline of the head counts from the accept, not from the first poll of its task.
        let head_by = Instant::now() + waits.head;
        while let Some(ended) = requests.try_join_next() {
            reaped(ended);
        }
        // Migration is off, so the address stays the one that the handshake proved. A request
        // that finds another fails closed, before it reads a byte.
        if tadoru_core::PeerAddress::new(connection.remote_address()) != Some(peer) {
            tracing::debug!(%peer, "a connection of HTTP/3 moved, so it closes");
            connection.close(quic_code(Code::H3_NO_ERROR), b"");
            break;
        }
        requests.spawn(request(
            resolver,
            head_by,
            streams.clone(),
            peer,
            app.clone(),
            waits.write,
        ));
    }
}

/// Log a task of a request that ended in a panic. An aborted one is no news.
fn reaped(ended: Result<(), tokio::task::JoinError>) {
    if let Err(error) = ended
        && error.is_panic()
    {
        tracing::warn!(error = %crate::problem::ended(&error), "a request of HTTP/3 panicked");
    }
}

/// Serve one request stream: its head by `head_by`, the router, and the answer.
async fn request(
    resolver: h3::server::RequestResolver<http3_quic::Connection, Bytes>,
    head_by: Instant,
    streams: http3_quic::Streams,
    peer: tadoru_core::PeerAddress,
    app: axum::Router,
    write: Duration,
) {
    // A head past its deadline drops its stream, which the glue resets with
    // `H3_REQUEST_REJECTED`, so a client knows that nothing ran and can send it again.
    let Ok(Ok((head, stream))) = tokio::time::timeout_at(head_by, resolver.resolve_request()).await
    else {
        return;
    };
    let Some(taken) = streams.take(stream.send_id()) else {
        return;
    };
    let (mut send, mut recv) = stream.split();
    let (parts, ()) = head.into_parts();
    let declared = read_head(&parts.headers).filter(|_| !taken.progress.malformed_head());
    let Some(declared) = declared else {
        tracing::debug!(%peer, "a request of HTTP/3 was malformed");
        send.stop_stream(Code::H3_MESSAGE_ERROR);
        recv.stop_sending(Code::H3_MESSAGE_ERROR);
        return;
    };
    let fate = std::sync::Arc::new(body::Fate::default());
    let data = http3_quic::DataReader::new(taken.progress);
    let body = body::Body::new(recv, data, declared, std::sync::Arc::clone(&fate));
    let mut request = axum::extract::Request::from_parts(parts, axum::body::Body::new(body));
    request.extensions_mut().insert(DoorPeer::new(peer));
    // The watch of this request alone, so a delivery past its deadline resets its own stream.
    let watch = crate::logs::Watch::new();
    request.extensions_mut().insert(watch.clone());
    let mut stopped = Some(taken.stopped);
    let answer = match route(app, request, &fate, &mut stopped).await {
        Ok(answer) => answer,
        Err(code) => return end(&mut send, &fate, code),
    };
    if let Err(code) = deliver(&mut send, answer, &watch, &fate, &mut stopped, write).await {
        return end(&mut send, &fate, code);
    }
    // The answer is whole, so a body that the router left unread stops with `H3_NO_ERROR`.
    if let Some(mut recv) = fate.take_returned() {
        recv.stop_sending(Code::H3_NO_ERROR);
    }
    // The stream stays until the client has the whole answer, which its stop says, so a GOAWAY of
    // the client lets the connection close only then (review H3-X-203).
    if stopped.is_some() {
        let _ = tokio::time::timeout(write, stop_of(&mut stopped)).await;
    }
}

/// End a request with `code`: its send half resets, and its receive half stops where the body gave
/// it back. A breach of the glue keeps its own code.
fn end(send: &mut Answering, fate: &body::Fate, code: Code) {
    send.stop_stream(code);
    if let Some(mut recv) = fate.take_returned() {
        recv.stop_sending(code);
    }
}

/// The declared length of a request, or `None` for a malformed head: a `Content-Length` that is
/// not one field of 1 to 19 digits, or a field of a connection (RFC 9114 sections 4.1.2 and 4.2).
/// So `guard::body` reads the same length that the body is held to (review H3-P-005). The glue
/// reads the pseudo-header fields, which `h3` folds before this sees them
/// (`http3_quic::Progress::malformed_head`).
fn read_head(headers: &axum::http::HeaderMap) -> Option<Option<u64>> {
    if CONNECTION_FIELDS
        .iter()
        .any(|name| headers.contains_key(*name))
    {
        return None;
    }
    if headers
        .get_all(axum::http::header::TE)
        .iter()
        .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"trailers"))
    {
        return None;
    }
    let mut lengths = headers.get_all(axum::http::header::CONTENT_LENGTH).iter();
    let Some(length) = lengths.next() else {
        return Some(None);
    };
    if lengths.next().is_some() {
        return None;
    }
    let digits = length.as_bytes();
    if digits.is_empty() || digits.len() > LENGTH_DIGITS || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    length.to_str().ok()?.parse().ok().map(Some)
}

/// The stop of the send half by the peer, or a wait for ever once it is read.
fn stop_of(
    stopped: &mut Option<http3_quic::Stopped>,
) -> impl Future<Output = http3_quic::Stop> + '_ {
    std::future::poll_fn(move |cx| match stopped.as_mut() {
        Some(stop) => Pin::new(stop).poll(cx),
        None => Poll::Pending,
    })
}

/// What one turn of a wait on a request saw.
enum Seen<T> {
    Done(T),
    Failed(Code),
    Stopped(http3_quic::Stop),
}

/// The answer of the router, or the code that the stream resets with. A body that fails, a reset
/// of a body that the router dropped, or a stop of the answer, drops the router at once. A stop that says the answer finished cannot come
/// before the answer, so it only turns its arm off.
async fn route(
    app: axum::Router,
    request: axum::extract::Request,
    fate: &body::Fate,
    stopped: &mut Option<http3_quic::Stopped>,
) -> Result<axum::response::Response, Code> {
    use tower::ServiceExt as _;
    let routed = app.oneshot(request);
    tokio::pin!(routed);
    loop {
        let seen = tokio::select! {
            biased;
            code = fate.failure() => Seen::Failed(code),
            code = fate.reset() => Seen::Failed(code),
            answer = &mut routed => Seen::Done(answer.unwrap_or_else(|never| match never {})),
            stop = stop_of(stopped) => Seen::Stopped(stop),
        };
        match seen {
            Seen::Done(answer) => return Ok(answer),
            Seen::Failed(code) => return Err(code),
            Seen::Stopped(http3_quic::Stop::Finished) => *stopped = None,
            Seen::Stopped(_) => return Err(Code::H3_REQUEST_CANCELLED),
        }
    }
}

/// Send `answer`, or say the code that the stream resets with: a delivery of the watch past its
/// deadline, whose bytes and what they hold go back at once (review H3-P-007), a body that fails
/// or that the client resets, a stop, or an act past `wait`.
async fn deliver(
    send: &mut Answering,
    answer: axum::response::Response,
    watch: &crate::logs::Watch,
    fate: &body::Fate,
    stopped: &mut Option<http3_quic::Stopped>,
    wait: Duration,
) -> Result<(), Code> {
    let writing = write(send, answer, wait);
    tokio::pin!(writing);
    loop {
        // The fate of the body comes before the write, so a 400 that the guard made of a body that
        // failed in the same poll never goes out: the first poll reads it before the head
        // (review H3-P-005).
        let seen = tokio::select! {
            biased;
            () = watch.expired() => {
                let dropped = watch.drop_overdue(Instant::now());
                tracing::debug!(dropped, "a body of HTTP/3 was not taken within its deadline");
                Seen::Failed(Code::H3_REQUEST_CANCELLED)
            }
            code = fate.failure() => Seen::Failed(code),
            code = fate.reset() => Seen::Failed(code),
            stop = stop_of(stopped) => Seen::Stopped(stop),
            written = &mut writing => Seen::Done(written),
        };
        match seen {
            Seen::Done(written) => return written,
            Seen::Failed(code) => return Err(code),
            Seen::Stopped(http3_quic::Stop::Finished) => *stopped = None,
            Seen::Stopped(_) => return Err(Code::H3_REQUEST_CANCELLED),
        }
    }
}

/// The head, the body and the end of `answer`, each within `wait`. Trailers are dropped: no answer
/// of the API has any.
async fn write(
    send: &mut Answering,
    answer: axum::response::Response,
    wait: Duration,
) -> Result<(), Code> {
    use http_body_util::BodyExt as _;
    let (mut parts, mut body) = answer.into_parts();
    for name in CONNECTION_FIELDS {
        parts.headers.remove(name);
    }
    let head = axum::http::Response::from_parts(parts, ());
    tokio::time::timeout(wait, send.send_response(head))
        .await
        .map_err(cancelled)?
        .map_err(cancelled)?;
    while let Some(frame) = tokio::time::timeout(wait, body.frame())
        .await
        .map_err(cancelled)?
    {
        let Ok(data) = frame.map_err(cancelled)?.into_data() else {
            continue;
        };
        if data.is_empty() {
            continue;
        }
        tokio::time::timeout(wait, send.send_data(data))
            .await
            .map_err(cancelled)?
            .map_err(cancelled)?;
    }
    tokio::time::timeout(wait, send.finish())
        .await
        .map_err(cancelled)?
        .map_err(cancelled)
}

/// The code of an act of an answer that failed or passed its bound: the stream resets as a cancel.
fn cancelled<E>(_: E) -> Code {
    Code::H3_REQUEST_CANCELLED
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
