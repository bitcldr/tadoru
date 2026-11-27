//! DNS over HTTPS on HTTP/3 (RFC 9114): the DoH requests of `https.rs` over a QUIC connection.
//!
//! h3 runs the control and header compression streams of the connection. Each request is read with
//! the request reader of `https/request.rs`, answered by the pipeline, and sent back with the
//! response builders of `https.rs`. So the refusals, the status codes and the cache lifetime are
//! the same on HTTP/1.1, HTTP/2 and HTTP/3.
//!
//! h3 runs on the glue of `http3-quic`, which bounds what h3 holds of each stream and
//! connection. The setup of HTTP/3 and the head of each request have a deadline of their own, and
//! a client that stops the answer of a query drops the query.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use pipeline::{DnsService, QueryContext};
use tracing::debug;

use crate::https::help::Door;
use crate::https::request::{self, LARGEST, Wanted};
use crate::https::{BODY_TIMEOUT, HEADER_LIST, LiveHttp, count, message, refused, status};
use crate::quic::{Admission, Protocol};
use crate::tcp::QUIC_WRITE_TIMEOUT;

/// How long the connection waits after the response that asks for its close, so the response
/// reaches the client before the close discards it. h3 reports no acknowledgement, so this is a
/// wait that ends early only when the client closes first.
const LAST_ANSWER_WAIT: Duration = Duration::from_secs(1);

/// The stream half of h3 that a request arrives on and its response leaves on.
type Stream = h3::server::RequestStream<http3_quic::BidiStream<Bytes>, Bytes>;

/// The deadlines of an HTTP/3 connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Waits {
    /// How long the setup of HTTP/3 can take: the control and QPACK streams of the server, opened
    /// and written. A peer that gives them no credit keeps the connection in no other state.
    pub setup: Duration,
    /// How long the head of a request can take from its accept. Past it the stream drops, so the
    /// glue resets and stops it with `H3_REQUEST_REJECTED`, and the pipeline never sees it.
    pub head: Duration,
}

impl Waits {
    /// Ten seconds for each, as the body of a request has (`BODY_TIMEOUT`).
    pub const SERVED: Self = Self {
        setup: Duration::from_secs(10),
        head: Duration::from_secs(10),
    };
}

/// Serve one HTTP/3 connection until it closes, holding `admission` for its whole life.
///
/// `arrived_on` is the address of the endpoint. Each request reads the client's address again,
/// because a QUIC connection can move to a new address. `max_streams` is the limit of request
/// streams of the endpoint: twice as many heads that drop before they resolve close the
/// connection, because h3 keeps the ID of each.
#[allow(clippy::too_many_arguments)]
pub async fn serve(
    connection: quinn::Connection,
    admission: Admission,
    arrived_on: SocketAddr,
    service: DnsService,
    http: LiveHttp,
    max_udp_payload: u16,
    max_streams: u32,
    waits: Waits,
) {
    // Before anything that can wait, so a cancel at any later point, the abort of a reload
    // included, closes with `H3_NO_ERROR` and never with 0.
    let _closer = Closer(connection.clone());
    let quic = connection.clone();
    let glue =
        http3_quic::Connection::new(connection, http3_quic::Limits::for_streams(max_streams));
    let streams = glue.streams();
    let mut builder = http3_quic::builder();
    builder.max_field_section_size(u64::from(HEADER_LIST));
    let setup = tokio::time::timeout(waits.setup, builder.build::<_, Bytes>(glue));
    #[cfg(test)]
    let setup = probe::Setup::new(setup, quic.remote_address());
    // A setup that fails because the peer closed keeps the peer's close.
    let mut h3 = match setup.await {
        Ok(Ok(h3)) => h3,
        Ok(Err(_)) => return,
        Err(_) => {
            debug!("the setup of an HTTP/3 connection passed its deadline");
            quic.close(Protocol::Http3.excessive_load(), b"");
            return;
        }
    };
    let mut requests = tokio::task::JoinSet::new();
    // Told by the request whose answer asks for the close, before that answer goes out. The loop
    // then takes no more requests.
    let closing = Arc::new(tokio::sync::Notify::new());
    // The one point of admission for the requests of this connection, as on the other connections.
    // Once a request closes it, every later
    // request is refused, and the requests it admitted before finish.
    let gate = Arc::new(pipeline::ConnectionGate::default());
    loop {
        tokio::select! {
            () = closing.notified() => {
                // Let the answer go out, then close with the code of excessive load. Each send is
                // bounded, and the join is bounded the same way, so a client that stops reading
                // cannot hold the close.
                let _ = tokio::time::timeout(QUIC_WRITE_TIMEOUT, async {
                    while let Some(joined) = requests.join_next().await {
                        if matches!(joined, Ok(true)) {
                            break;
                        }
                    }
                })
                .await;
                let _ = tokio::time::timeout(LAST_ANSWER_WAIT, quic.closed()).await;
                quic.close(Protocol::Http3.excessive_load(), b"");
                break;
            }
            accepted = h3.accept() => {
                let resolver = match accepted {
                    Ok(Some(resolver)) => resolver,
                    // A GOAWAY of the client, and every request it admitted is done: the
                    // connection ends with `H3_NO_ERROR`. Each request held its
                    // stream until the client had its whole answer, so the close cuts none.
                    Ok(None) => {
                        quic.close(Protocol::Http3.no_error(), b"");
                        break;
                    }
                    Err(_) => break,
                };
                // The deadline of the head counts from the accept, not from the first poll of its
                // task.
                let head_by = tokio::time::Instant::now() + waits.head;
                while requests.try_join_next().is_some() {}
                // A connection that moved to a peer in the mapped form is on a forged path.
                let Some(client) =
                    crate::peer_of(quic.remote_address(), Protocol::Http3.transport().label())
                else {
                    quic.close(Protocol::Http3.no_error(), b"");
                    break;
                };
                let context = QueryContext::new(
                    client,
                    arrived_on,
                    Protocol::Http3.transport(),
                    max_udp_payload,
                    // The HTTP claim is set in `answer`, where the trust of the sender is read.
                    pipeline::Relays::Quic { http: None },
                )
                .with_gate(Arc::clone(&gate));
                let service = service.clone();
                let http = http.load_full();
                let closing = Arc::clone(&closing);
                let streams = streams.clone();
                // The task holds the places of the connection until it drops, with its stream.
                requests.spawn(admission.holding(async move {
                    // A head past its deadline drops its stream, which the glue resets.
                    let resolved = tokio::time::timeout_at(head_by, resolver.resolve_request()).await;
                    let Ok(Ok((request, mut stream))) = resolved else {
                        return false;
                    };
                    let Some(taken) = streams.take(stream.send_id()) else {
                        return false;
                    };
                    // Pseudo-header fields that h3 folded: malformed, before the pipeline (RFC 9114
                    // section 4.3).
                    if taken.progress.malformed_head() {
                        stream.stop_stream(h3::error::Code::H3_MESSAGE_ERROR);
                        stream.stop_sending(h3::error::Code::H3_MESSAGE_ERROR);
                        return false;
                    }
                    let mut data = http3_quic::DataReader::new(taken.progress);
                    // A client that stops the answer drops the query, as a reset of HTTP/2 does.
                    let answering = answer(request, &mut stream, &mut data, context, &service, &http);
                    // An answer that is ready wins over a stop that came with it, so an answer that
                    // asks for the close of the connection is never lost.
                    let mut stopped = taken.stopped;
                    let (response, close) = tokio::select! {
                        biased;
                        answered = answering => answered,
                        _ = &mut stopped => return false,
                    };
                    if close {
                        closing.notify_one();
                    }
                    send(&mut stream, response).await;
                    // The stream stays until the client has the whole answer, which its stop
                    // says, or the bound of a write: h3 ends the request when its stream drops,
                    // and after a GOAWAY of the client the connection closes then.
                    let _ = tokio::time::timeout(QUIC_WRITE_TIMEOUT, stopped).await;
                    close
                }));
            }
        }
    }
    drop(admission);
}

/// A connection of DoH3 that closes with `H3_NO_ERROR` when this drops, where nothing closed it
/// before. It holds a handle of its own, so the last handle of the connection cannot drop before
/// its close, whatever order the others drop in, and quinn's close with code 0 never runs. h3 closes
/// the same way when it drops, but no h3 exists during the setup, which a peer that grants no
/// stream holds for its whole deadline. A close with a code of its own, such as
/// `H3_EXCESSIVE_LOAD`, comes first and keeps its code, because a second close does nothing. A
/// connection still in its handshake has no `Closer`, so it has no guaranteed code of HTTP/3.
struct Closer(quinn::Connection);

impl Drop for Closer {
    fn drop(&mut self) {
        self.0.close(Protocol::Http3.no_error(), b"");
    }
}

/// A probe of the tests on the setup of HTTP/3: it tells a test, by the address of the peer, that
/// the setup of its connection waits, which is after the [`Closer`] exists.
#[cfg(test)]
pub(crate) mod probe {
    use std::collections::HashMap;
    use std::future::Future;
    use std::net::SocketAddr;
    use std::pin::Pin;
    use std::sync::{Arc, LazyLock, Mutex};
    use std::task::{Context, Poll};

    /// The setups that a test waits for, by the address of the peer.
    static WAITING: LazyLock<Mutex<HashMap<SocketAddr, Arc<tokio::sync::Notify>>>> =
        LazyLock::new(Mutex::default);

    fn waiting() -> std::sync::MutexGuard<'static, HashMap<SocketAddr, Arc<tokio::sync::Notify>>> {
        WAITING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// What a test awaits: told once the setup of the connection of `peer` returned `Pending`.
    pub(crate) fn watch(peer: SocketAddr) -> Arc<tokio::sync::Notify> {
        let notify = Arc::new(tokio::sync::Notify::new());
        waiting().insert(peer, Arc::clone(&notify));
        notify
    }

    /// The setup future, which tells the watch of its peer at its first `Pending`.
    pub(crate) struct Setup<F> {
        work: Pin<Box<F>>,
        peer: SocketAddr,
    }

    impl<F> Setup<F> {
        pub(crate) fn new(work: F, peer: SocketAddr) -> Self {
            Self {
                work: Box::pin(work),
                peer,
            }
        }
    }

    impl<F: Future> Future for Setup<F> {
        type Output = F::Output;

        fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<F::Output> {
            let polled = self.work.as_mut().poll(context);
            if polled.is_pending()
                && let Some(notify) = waiting().remove(&self.peer)
            {
                notify.notify_one();
            }
            polled
        }
    }

    // `Setup` holds its work boxed, so it can move while pinned whatever `F` is.
    impl<F> Unpin for Setup<F> {}
}

/// Answer one request, and say whether the connection closes after it.
async fn answer(
    request: Request<()>,
    stream: &mut Stream,
    data: &mut http3_quic::DataReader,
    mut context: QueryContext,
    service: &DnsService,
    http: &crate::https::Http,
) -> (Response<Full<Bytes>>, bool) {
    let (parts, ()) = request.into_parts();
    let sender = context.client().ip();
    let trusted = http.trusts(sender);
    // `handle` checks the claim against its own policy. A QUIC peer sends no PROXY header.
    context = context.with_relays(pipeline::Relays::Quic {
        http: Some(http.claim(sender, trusted)),
    });
    // The body of a POST to the path, and nothing else. A request the first rows refuse costs no
    // read.
    let wanted = parts.method == Method::POST && parts.uri.path() == http.path;
    let body = match wanted {
        true => match tokio::time::timeout(BODY_TIMEOUT, read_body(stream, data)).await {
            Ok(Some(body)) => body,
            Ok(None) => return (status(StatusCode::BAD_REQUEST), false),
            Err(_) => return (status(StatusCode::REQUEST_TIMEOUT), false),
        },
        false => Vec::new(),
    };
    // A trusted proxy that speaks HTTP/3 to this server gets the page of a proxy door, with no
    // port, as on the other versions.
    let door = match trusted {
        true => Door::Proxy,
        false => Door::Direct(context.arrived_on().port()),
    };
    let rules = request::Rules {
        path: &http.path,
        client_header: &http.client_header,
        trusted,
        proxy_only: false,
        help: http.page(door),
    };
    let query = match request::read(&parts.method, &parts.uri, &parts.headers, &body, &rules) {
        Ok(Wanted::Query(query)) => query,
        // The page passes the admission of a query, with no query, and where `handle` would answer
        // `Close`, the page gets the answer of `Close` here.
        Ok(Wanted::Page(page)) => {
            return match service.admit_request(&context) {
                Some(_) => (page.response(), false),
                None => (status(StatusCode::SERVICE_UNAVAILABLE), false),
            };
        }
        Err(refusal) => return (refused(refusal), false),
    };
    if let Some(client) = query.client {
        // The reader of the header refuses an address that no rule can name, so this holds.
        match context.with_client_address(client) {
            Some(claimed) => context = claimed,
            None => return (refused(request::Refusal::NoClient), false),
        }
    }
    let mut out = Vec::new();
    match service.handle(&query.message, context, &mut out).await {
        pipeline::Response::Answered => (message(out), false),
        pipeline::Response::AnsweredThenClose => (message(out), true),
        // The pipeline drops what it cannot read. Over HTTP a dropped stream is a client that
        // waits for its own timeout, so it gets 400 instead.
        pipeline::Response::Drop => (status(StatusCode::BAD_REQUEST), false),
        // A claim the running policy no longer trusts, or a gate that drains. The request gets no
        // answer from the pipeline. The connection stays, so the requests it admitted before
        // finish, and the gate refuses every request after this one.
        // Found by review: the close path of
        // this loop cuts every request but the one that asked for it.
        pipeline::Response::Close => (status(StatusCode::SERVICE_UNAVAILABLE), false),
    }
}

/// Read the body of a request, up to one octet past [`LARGEST`], so the reader sees a body that is
/// too long. `None` for a stream that broke off.
async fn read_body(stream: &mut Stream, data: &mut http3_quic::DataReader) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(mut chunk) = data.next(stream).await.ok()? {
        let room = (LARGEST + 1).saturating_sub(out.len());
        let take = chunk.remaining().min(room);
        out.extend_from_slice(&chunk.copy_to_bytes(take));
        if out.len() > LARGEST {
            break;
        }
    }
    Some(out)
}

/// Send `response` on the stream, end it, and stop reading the request. The response is counted
/// by its status, as on the other versions of HTTP.
///
/// A response can go out before the request ended, for a refusal or a body past its deadline.
/// RFC 9114 section 4.1 then lets the server stop reading with `H3_NO_ERROR`, so no stream stays
/// half open. Where the request ended already, the stop changes nothing.
async fn send(stream: &mut Stream, response: Response<Full<Bytes>>) {
    count(response.status(), http::Version::HTTP_3);
    let _ = tokio::time::timeout(QUIC_WRITE_TIMEOUT, write(stream, response)).await;
    stream.stop_sending(h3::error::Code::H3_NO_ERROR);
}

/// The head, the body and the end of `response`, in that order.
async fn write(stream: &mut Stream, response: Response<Full<Bytes>>) {
    let (parts, body) = response.into_parts();
    let body = match body.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(never) => match never {},
    };
    if let Err(error) = stream.send_response(Response::from_parts(parts, ())).await {
        // The kind of the error alone: its text can hold the reason that the client sent with its
        // close.
        let kind = match &error {
            h3::error::StreamError::RemoteTerminate { .. } => "the client reset the stream",
            h3::error::StreamError::ConnectionError { .. } => "the connection ended",
            h3::error::StreamError::HeaderTooBig { .. } => "the head is too big",
            h3::error::StreamError::RemoteClosing => "the client is closing the connection",
            _ => "another error of the stream",
        };
        debug!(reason = kind, "an HTTP/3 response did not go out");
        return;
    }
    if !body.is_empty() && stream.send_data(body).await.is_err() {
        return;
    }
    let _ = stream.finish().await;
}

#[cfg(test)]
mod tests;
