//! DNS over HTTPS on HTTP/3 (RFC 9114): the DoH requests of `https.rs` over a QUIC connection.
//!
//! h3 runs the control and header compression streams of the connection. Each request is read
//! with the request reader of `https/request.rs`, answered by the pipeline, and sent back with
//! the response builders of `https.rs`. So the refusals, the status codes and the cache lifetime
//! are the same on HTTP/1.1, HTTP/2 and HTTP/3. See `docs/08-encrypted-transports/03-doq.md`.
//!
//! h3 runs on the glue of `http3-quic` (ADR-367), which bounds what h3 holds of each stream and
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
    /// and written. A peer that gives them no credit keeps the connection in no other state
    /// (review H3-Q-006).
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
/// connection, because h3 keeps the ID of each (ADR-367 point 5).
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
    // included, closes with `H3_NO_ERROR` and never with 0 (task 20c of
    // `11-console-parity/07-web-service.md`).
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
    // The one point of admission for the requests of this connection, as on the other connections
    // (`08-encrypted-transports/07-proxy-protocol.md`). Once a request closes it, every later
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
                    // connection ends with `H3_NO_ERROR` (review H3-A-105). Each request held its
                    // stream until the client had its whole answer, so the close cuts none
                    // (review H3-X-203).
                    Ok(None) => {
                        quic.close(Protocol::Http3.no_error(), b"");
                        break;
                    }
                    Err(_) => break,
                };
                // The deadline of the head counts from the accept, not from the first poll of its
                // task (review H3-X-107).
                let head_by = tokio::time::Instant::now() + waits.head;
                while requests.try_join_next().is_some() {}
                // A connection that moved to a peer in the mapped form is on a forged path
                // (`04-blocking-and-first-deploy/05-client-identity.md`).
                let Some(client) =
                    crate::peer_of(quic.remote_address(), Protocol::Http3.transport().label())
                else {
                    quic.close(Protocol::Http3.no_error(), b"");
                    break;
                };
                let context = QueryContext {
                    client,
                    arrived_on,
                    transport: Protocol::Http3.transport(),
                    max_udp_payload,
                    received_at: std::time::Instant::now(),
                    client_address: None,
                    // The HTTP claim is set in `answer`, where the trust of the sender is read.
                    relays: pipeline::Relays::Quic { http: None },
                    gate: Some(Arc::clone(&gate)),
                };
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
                    // Pseudo-header fields that h3 folded: malformed, before the pipeline
                    // (RFC 9114 section 4.3, ADR-369).
                    if taken.progress.malformed_head() {
                        stream.stop_stream(h3::error::Code::H3_MESSAGE_ERROR);
                        stream.stop_sending(h3::error::Code::H3_MESSAGE_ERROR);
                        return false;
                    }
                    let mut data = http3_quic::DataReader::new(taken.progress);
                    // A client that stops the answer drops the query, as a reset of HTTP/2 does.
                    let answering = answer(request, &mut stream, &mut data, context, &service, &http);
                    // An answer that is ready wins over a stop that came with it, so an answer that
                    // asks for the close of the connection is never lost (review H3-A-110).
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
    let trusted = http.trusts(context.client.ip());
    // `handle` checks the claim against its own policy. A QUIC peer sends no PROXY header.
    context.relays = pipeline::Relays::Quic {
        http: Some(http.claim(context.client.ip(), trusted)),
    };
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
        false => Door::Direct(context.arrived_on.port()),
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
        // finish, and the gate refuses every request after this one
        // (`08-encrypted-transports/07-proxy-protocol.md`). Found by review: the close path of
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
        // The kind of the error alone: its text can hold the reason that the client sent with
        // its close (task 8s, kind K10).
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
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::{quic, testing};
    use http::header::{ALLOW, CACHE_CONTROL, CONTENT_TYPE};

    /// A query for `example.test A` with ID 0.
    fn query() -> Vec<u8> {
        let mut bytes = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        bytes.extend_from_slice(b"\x07example\x04test\x00");
        bytes.extend_from_slice(&[0, 1, 0, 1]);
        bytes
    }

    /// `octets` in base64url with no padding, as RFC 8484 section 4.1 asks of a GET.
    fn encoded(octets: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in octets.chunks(3) {
            let bits = u32::from(chunk[0]) << 16
                | u32::from(*chunk.get(1).unwrap_or(&0)) << 8
                | u32::from(*chunk.get(2).unwrap_or(&0));
            for index in 0..=chunk.len() {
                out.push(char::from(
                    ALPHABET[((bits >> (18 - 6 * index)) & 63) as usize],
                ));
            }
        }
        out
    }

    /// An endpoint of HTTP/3 on loopback that serves the test zone, and the root a client trusts.
    fn serving() -> (SocketAddr, rustls::pki_types::CertificateDer<'static>) {
        serving_with(DnsService::new().with_zones(testing::zones()))
    }

    /// [`serving`], with `service` behind the endpoint.
    fn serving_with(
        service: DnsService,
    ) -> (SocketAddr, rustls::pki_types::CertificateDer<'static>) {
        serving_waits(service, Waits::SERVED)
    }

    /// [`serving_with`], with the deadlines `waits`.
    fn serving_waits(
        service: DnsService,
        waits: Waits,
    ) -> (SocketAddr, rustls::pki_types::CertificateDer<'static>) {
        let (certified, root) = testing::another_certified();
        let tuning = quic::Tuning {
            idle_timeout: Duration::from_secs(30),
            max_streams: 100,
            backlog: 256,
        };
        let crypto = quic::crypto(certified, Protocol::Http3).unwrap();
        let config = quic::server_config(crypto, tuning, Protocol::Http3);
        let bound = quic::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let trust = service.settings().http_trust.clone();
        let address = serving_settings_waits(bound, config, service, waits, |_| {
            crate::https::Http::new(String::from("/dns-query"), "X-Forwarded-For", trust).unwrap()
        });
        (address, root)
    }

    /// An endpoint of HTTP/3 on `bound`, on `config`, serving `service`, which believes the
    /// proxies of `trust`. Answers its address.
    fn serving_bound(
        bound: quic::Bound,
        config: quinn::ServerConfig,
        service: DnsService,
        trust: tadoru_core::AccessList,
    ) -> SocketAddr {
        serving_settings(bound, config, service, |_| {
            crate::https::Http::new(String::from("/dns-query"), "X-Forwarded-For", trust).unwrap()
        })
    }

    /// [`serving_bound`], with the listener settings that `settings` makes for the address.
    fn serving_settings(
        bound: quic::Bound,
        config: quinn::ServerConfig,
        service: DnsService,
        settings: impl FnOnce(SocketAddr) -> crate::https::Http,
    ) -> SocketAddr {
        serving_settings_waits(bound, config, service, Waits::SERVED, settings)
    }

    /// [`serving_settings`], with the deadlines `waits`.
    fn serving_settings_waits(
        bound: quic::Bound,
        config: quinn::ServerConfig,
        service: DnsService,
        waits: Waits,
        settings: impl FnOnce(SocketAddr) -> crate::https::Http,
    ) -> SocketAddr {
        let address = bound.address();
        let endpoint = bound.endpoint(Some(config)).unwrap();
        let http: LiveHttp = Arc::new(arc_swap::ArcSwap::from_pointee(settings(address)));
        let serving = service.clone();
        tokio::spawn(quic::accept(
            endpoint,
            Protocol::Http3,
            service,
            quic::Places::default(),
            move |connection, admission| {
                serve(
                    connection,
                    admission,
                    address,
                    serving.clone(),
                    Arc::clone(&http),
                    1232,
                    100,
                    waits,
                )
            },
        ));
        address
    }

    /// An HTTP/3 client of the endpoint at `address`.
    async fn client(
        address: SocketAddr,
        root: rustls::pki_types::CertificateDer<'static>,
    ) -> h3::client::SendRequest<h3_quinn::OpenStreams, Bytes> {
        client_with_connection(address, root).await.0
    }

    /// [`client`], with the QUIC connection under it, to read how the connection ended.
    async fn client_with_connection(
        address: SocketAddr,
        root: rustls::pki_types::CertificateDer<'static>,
    ) -> (
        h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        quinn::Connection,
    ) {
        let tls = testing::client_trusting(root, &[b"h3"]);
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
        let connection = endpoint
            .connect(address, "example.test")
            .unwrap()
            .await
            .unwrap();
        let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(connection.clone()))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            drop(endpoint);
        });
        (send, connection)
    }

    /// Send `request` with `body`, and answer the response with its body.
    async fn ask(
        send: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        request: Request<()>,
        body: Option<Vec<u8>>,
    ) -> (Response<()>, Vec<u8>) {
        let mut stream = send.send_request(request).await.unwrap();
        if let Some(body) = body {
            stream.send_data(Bytes::from(body)).await.unwrap();
        }
        stream.finish().await.unwrap();
        let response = stream.recv_response().await.unwrap();
        let mut out = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.unwrap() {
            out.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        (response, out)
    }

    /// Migration is off, so a request that started on the `::1` path and sends its body after the
    /// client moved to a path in the mapped form is never read to its end: the pipeline never sees
    /// its query, and nothing answers it. The endpoint drops each packet of the new path. With
    /// migration on, the pipeline answered it with the context of the old path (review RM-002). A
    /// relay carries the client over `::1` and then over 127.0.0.1, which the endpoint of both
    /// families sees as `::ffff:127.0.0.1`. A request on the `::1` path first is the control.
    #[test]
    fn a_request_ended_after_a_move_to_the_mapped_form_gets_no_answer() {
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
                let crypto = quic::crypto(certified, Protocol::Http3).unwrap();
                let config = quic::server_config(crypto, tuning, Protocol::Http3);
                let service = DnsService::new().with_zones(testing::zones());
                let port = serving_bound(
                    quic::Bound::dual_stack(),
                    config,
                    service,
                    Default::default(),
                )
                .port();
                let (relay, moved) = testing::moving_relay(port).await;
                let mut send = client(relay, root).await;
                let post = || {
                    Request::post("https://example.test/dns-query")
                        .header(CONTENT_TYPE, "application/dns-message")
                        .body(())
                        .unwrap()
                };
                let (response, body) = ask(&mut send, post(), Some(query())).await;
                holds_the_answer(&response, &body);

                let mut stream = send.send_request(post()).await.unwrap();
                tokio::time::sleep(Duration::from_millis(200)).await;
                moved.store(true, std::sync::atomic::Ordering::SeqCst);
                stream.send_data(Bytes::from(query())).await.unwrap();
                stream.finish().await.unwrap();
                let response = tokio::time::timeout(Duration::from_secs(2), stream.recv_response());
                assert!(response.await.is_err(), "the request was answered");
            });
        });
        assert_eq!(
            tally.of(pipeline::telemetry::QUERIES, "transport", "h3"),
            1,
            "the pipeline read the query that ended on the mapped path"
        );
    }

    /// The headers and the message of an answer over HTTP/3 are those of HTTP/2: status 200, the
    /// media type, the cache lifetime of the record's TTL, and the answer itself.
    fn holds_the_answer(response: &Response<()>, body: &[u8]) {
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "application/dns-message"
        );
        assert_eq!(
            response.headers().get(CACHE_CONTROL).unwrap(),
            "private, max-age=300"
        );
        let message = dns_proto::Message::parse(body).unwrap();
        assert_eq!(message.id, 0);
        assert_eq!(message.answers.len(), 1);
    }

    /// A GET and a POST over HTTP/3 get the answer that HTTP/2 gives, on one connection.
    #[tokio::test]
    async fn a_get_and_a_post_are_answered_as_on_http2() {
        let (address, root) = serving();
        let mut send = client(address, root).await;
        let uri = format!("https://example.test/dns-query?dns={}", encoded(&query()));
        let get = Request::get(uri).body(()).unwrap();
        let (response, body) = ask(&mut send, get, None).await;
        holds_the_answer(&response, &body);

        let post = Request::post("https://example.test/dns-query")
            .header(CONTENT_TYPE, "application/dns-message")
            .body(())
            .unwrap();
        let (response, body) = ask(&mut send, post, Some(query())).await;
        holds_the_answer(&response, &body);
    }

    /// HTTP/3 reads the deny entries of `http_trust` as the HTTPS and the plain listener do
    /// (ADR-342). A peer that a deny entry takes out is the client, so a request with no client
    /// header is answered. A peer beside the deny is a proxy, so the same request gets 400, and
    /// one that names its client is answered. The policy holds the same list, as the binary
    /// builds both from one revision.
    #[tokio::test]
    async fn a_denied_proxy_is_the_client_over_http3() {
        for (list, without) in [
            (&["127.0.0.0/8", "!127.0.0.1"][..], StatusCode::OK),
            (&["127.0.0.0/8", "!127.0.0.2"][..], StatusCode::BAD_REQUEST),
        ] {
            let service = DnsService::new().with_zones(testing::zones());
            let running = service.settings();
            service.reload(
                1,
                pipeline::Settings {
                    http_trust: testing::access_list(list),
                    ..running
                },
            );
            let (address, root) = serving_with(service);
            let mut send = client(address, root).await;
            let uri = format!("https://example.test/dns-query?dns={}", encoded(&query()));
            let get = Request::get(&uri).body(()).unwrap();
            let (response, _) = ask(&mut send, get, None).await;
            assert_eq!(response.status(), without, "{list:?}");
            let named = Request::get(&uri)
                .header("x-forwarded-for", "198.51.100.7")
                .body(())
                .unwrap();
            let (response, body) = ask(&mut send, named, None).await;
            holds_the_answer(&response, &body);
        }
    }

    /// A browser gets the page over HTTP/3 too: the page of the port of the endpoint, with its
    /// headers, from a client, and the page of a proxy door, with no port, from a proxy in
    /// `http_trust` (`11-console-parity/07-web-service.md`, task 4). Break: HTTP/3 that passes no
    /// page to the reader, or the door of a direct client for a proxy.
    #[tokio::test]
    async fn a_browser_gets_the_page_over_http3() {
        use crate::https::help::{Door, Pages, Site};
        let site = Site {
            name: Some("dns.example.net"),
            path: "/dns-query",
            tls_ports: &[],
            quic_ports: &[853],
        };
        for (trusted, extra) in [(false, None), (true, Some("198.51.100.7"))] {
            let trust = match trusted {
                true => testing::access_list(&["127.0.0.1"]),
                false => tadoru_core::AccessList::default(),
            };
            let service = DnsService::new().with_zones(testing::zones());
            let running = service.settings();
            service.reload(
                1,
                pipeline::Settings {
                    http_trust: trust.clone(),
                    ..running
                },
            );
            let (certified, root) = testing::another_certified();
            let tuning = quic::Tuning {
                idle_timeout: Duration::from_secs(30),
                max_streams: 100,
                backlog: 256,
            };
            let crypto = quic::crypto(certified, Protocol::Http3).unwrap();
            let config = quic::server_config(crypto, tuning, Protocol::Http3);
            let bound = quic::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let pages = std::sync::Mutex::new(None);
            let address = serving_settings(bound, config, service, |address| {
                let built = Pages::new(&site, [address.port()]);
                *pages.lock().unwrap() = Some(built.clone());
                crate::https::Http::new(String::from("/dns-query"), "X-Forwarded-For", trust)
                    .unwrap()
                    .with_help(built)
            });
            let pages = pages.lock().unwrap().take().unwrap();
            let mut send = client(address, root).await;
            let mut request = Request::get("https://example.test/dns-query")
                .header("accept", "text/html,*/*;q=0.8");
            if let Some(client) = extra {
                request = request.header("x-forwarded-for", client);
            }
            let (response, body) = ask(&mut send, request.body(()).unwrap(), None).await;
            assert_eq!(response.status(), StatusCode::OK, "trusted {trusted}");
            assert_eq!(response.headers()[CONTENT_TYPE], "text/html; charset=utf-8");
            assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
            let door = match trusted {
                true => Door::Proxy,
                false => Door::Direct(address.port()),
            };
            assert_eq!(body, pages.of(door).unwrap().body(), "trusted {trusted}");
            let text = String::from_utf8(body).unwrap();
            assert_eq!(
                text.contains(&format!(":{}/dns-query", address.port())),
                !trusted,
                "{text}"
            );
        }
    }

    /// The refusals of the request reader are the same on HTTP/3: a GET with no `dns` parameter
    /// gets 400, and another method gets 405 with `Allow`.
    #[tokio::test]
    async fn the_refusals_are_those_of_http2() {
        let (address, root) = serving();
        let mut send = client(address, root).await;
        let bare = Request::get("https://example.test/dns-query")
            .body(())
            .unwrap();
        let (response, _) = ask(&mut send, bare, None).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let put = Request::put("https://example.test/dns-query")
            .body(())
            .unwrap();
        let (response, _) = ask(&mut send, put, None).await;
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(response.headers().get(ALLOW).unwrap(), "GET, POST");
    }

    /// A client over its rate limit gets the refusal as its answer, and then the connection closes
    /// with `H3_EXCESSIVE_LOAD`.
    #[tokio::test]
    async fn an_answer_then_close_answers_and_closes_with_excessive_load() {
        let service = DnsService::new().with_zones(testing::zones());
        service.reload(
            1,
            pipeline::Settings {
                zones: testing::zones(),
                rates: tadoru_core::RateLimits::new(1, Vec::new())
                    .with_resolutions(0, 0)
                    .with_connections(0),
                ..pipeline::Settings::default()
            },
        );
        let (address, root) = serving_with(service);
        let (mut send, connection) = client_with_connection(address, root).await;
        let uri = format!("https://example.test/dns-query?dns={}", encoded(&query()));
        let (first, _) = ask(&mut send, Request::get(&uri).body(()).unwrap(), None).await;
        assert_eq!(first.status(), StatusCode::OK);
        let (refused, body) = ask(&mut send, Request::get(&uri).body(()).unwrap(), None).await;
        assert_eq!(refused.status(), StatusCode::OK);
        let message = dns_proto::Message::parse(&body).unwrap();
        assert_eq!(message.rcode(), dns_proto::Rcode::REFUSED);
        let closed = tokio::time::timeout(Duration::from_secs(5), connection.closed())
            .await
            .unwrap();
        assert!(
            matches!(
                &closed,
                quinn::ConnectionError::ApplicationClosed(close)
                    if close.error_code == Protocol::Http3.excessive_load()
            ),
            "{closed:?}"
        );
    }

    /// A response over HTTP/3 counts under `version="3"`.
    #[test]
    fn a_response_counts_under_version_three() {
        let tally = testing::Tally::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(&tally, || {
            runtime.block_on(async {
                let (address, root) = serving();
                let mut send = client(address, root).await;
                let uri = format!("https://example.test/dns-query?dns={}", encoded(&query()));
                let (response, _) = ask(&mut send, Request::get(uri).body(()).unwrap(), None).await;
                assert_eq!(response.status(), StatusCode::OK);
            });
        });
        assert_eq!(
            tally.of(pipeline::telemetry::HTTPS_RESPONSES, "version", "3"),
            1
        );
        assert_eq!(
            tally.of(pipeline::telemetry::HTTPS_RESPONSES, "status", "200"),
            1
        );
    }

    /// A query over DoH on HTTP/3 counts under the transport `h3`, apart from `https`, which
    /// DoH on HTTP/2 keeps (decision 678). On IPv4 loopback, so it runs on every machine. Break:
    /// `Protocol::transport` of `Http3` that answers `Https`.
    #[test]
    fn a_query_over_http3_counts_under_h3() {
        let tally = testing::Tally::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(&tally, || {
            runtime.block_on(async {
                let (address, root) = serving();
                let mut send = client(address, root).await;
                let post = Request::post("https://example.test/dns-query")
                    .header(CONTENT_TYPE, "application/dns-message")
                    .body(())
                    .unwrap();
                let (response, body) = ask(&mut send, post, Some(query())).await;
                holds_the_answer(&response, &body);
            });
        });
        assert_eq!(tally.of(pipeline::telemetry::QUERIES, "transport", "h3"), 1);
        assert_eq!(
            tally.of(pipeline::telemetry::QUERIES, "transport", "https"),
            0
        );
    }

    /// A raw peer of quinn at `address`, trusting `root`, with the ALPN of HTTP/3, that grants
    /// `uni` unidirectional streams and `window` octets on each stream.
    async fn raw(
        address: SocketAddr,
        root: rustls::pki_types::CertificateDer<'static>,
        uni: u32,
        window: u32,
    ) -> quinn::Connection {
        let tls = testing::client_trusting(root, &[b"h3"]);
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut transport = quinn::TransportConfig::default();
        transport
            .max_concurrent_uni_streams(quinn::VarInt::from_u32(uni))
            .stream_receive_window(quinn::VarInt::from_u32(window));
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        config.transport_config(Arc::new(transport));
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(config);
        let connection = endpoint
            .connect(address, "example.test")
            .unwrap()
            .await
            .unwrap();
        tokio::spawn({
            let connection = connection.clone();
            async move {
                connection.closed().await;
                drop(endpoint);
            }
        });
        connection
    }

    /// The code of the reset of `recv`, read to its end.
    async fn reset_of(recv: &mut quinn::RecvStream) -> u64 {
        let read = tokio::time::timeout(Duration::from_secs(10), recv.read_to_end(1 << 20));
        match read.await.unwrap() {
            Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(code))) => code.into_inner(),
            other => panic!("no reset: {other:?}"),
        }
    }

    /// The code that the server closed `connection` with.
    async fn closed_with(connection: &quinn::Connection) -> u64 {
        let closed = tokio::time::timeout(Duration::from_secs(10), connection.closed());
        match closed.await.unwrap() {
            quinn::ConnectionError::ApplicationClosed(close) => close.error_code.into_inner(),
            other => panic!("no close of the application: {other:?}"),
        }
    }

    fn post() -> Request<()> {
        Request::post("https://example.test/dns-query")
            .header(CONTENT_TYPE, "application/dns-message")
            .body(())
            .unwrap()
    }

    /// An unknown frame of 1 GiB on a request stream ends that stream with `H3_EXCESSIVE_LOAD`,
    /// and a query on the same connection is answered (ADR-367).
    #[tokio::test]
    async fn a_frame_past_its_bound_ends_its_stream_and_the_connection_answers_on() {
        let (address, root) = serving();
        let (mut send, connection) = client_with_connection(address, root).await;
        let (mut raw_send, mut raw_recv) = connection.open_bi().await.unwrap();
        // The type 0x21 and a length of 2^30 in eight octets.
        raw_send
            .write_all(&[0x21, 0xc0, 0, 0, 0, 0x40, 0, 0, 0])
            .await
            .unwrap();
        assert_eq!(reset_of(&mut raw_recv).await, 0x107);
        let (response, body) = ask(&mut send, post(), Some(query())).await;
        holds_the_answer(&response, &body);
    }

    /// The deadlines of the tests that wait for one: 300 ms.
    const SHORT: Waits = Waits {
        setup: Duration::from_millis(300),
        head: Duration::from_millis(300),
    };

    /// The HEADERS frame of a POST of DoH to `/dns-query`, its fields written by hand in QPACK:
    /// `:method POST`, `:scheme https` and `content-type: application/dns-message` from the static
    /// table, `:path` and `:authority` as literals.
    fn doh_head() -> Vec<u8> {
        doh_head_and(&[])
    }

    /// [`doh_head`], with the field lines `more` after its own.
    fn doh_head_and(more: &[u8]) -> Vec<u8> {
        let mut fields = vec![0x00, 0x00, 0xd4, 0xd7, 0x51, 10];
        fields.extend_from_slice(b"/dns-query");
        fields.extend([0x50, 12]);
        fields.extend_from_slice(b"example.test");
        fields.push(0xec);
        fields.extend_from_slice(more);
        let mut out = vec![0x01, u8::try_from(fields.len()).unwrap()];
        out.extend(fields);
        out
    }

    /// A DATA frame of `payload`, of fewer than 64 octets.
    fn data(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x00, u8::try_from(payload.len()).unwrap()];
        out.extend_from_slice(payload);
        out
    }

    /// A query of DoH by hand on a new stream of `connection`: an answer begins with HEADERS.
    async fn asked_by_hand(connection: &quinn::Connection) -> Vec<u8> {
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(&[doh_head(), data(&query())].concat())
            .await
            .unwrap();
        send.finish().unwrap();
        let read = tokio::time::timeout(Duration::from_secs(10), recv.read_to_end(1 << 20));
        let answer = read.await.unwrap().unwrap();
        assert_eq!(answer.first(), Some(&0x01), "{answer:02x?}");
        answer
    }

    /// A head that comes after its deadline: the stream is reset and stopped with
    /// `H3_REQUEST_REJECTED`, never ended, and the pipeline never sees the query. Without the
    /// deadline, the query would be answered (review H3-A-113).
    #[test]
    fn a_late_head_is_rejected_and_never_reaches_the_pipeline() {
        let tally = testing::Tally::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(&tally, || {
            runtime.block_on(async {
                let service = DnsService::new().with_zones(testing::zones());
                let (address, root) = serving_waits(service, SHORT);
                let connection = raw(address, root, 8, 64 * 1024).await;
                let (mut send, mut recv) = connection.open_bi().await.unwrap();
                let head = doh_head();
                send.write_all(&head[..3]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(500)).await;
                let _ = send.write_all(&head[3..]).await;
                let _ = send.write_all(&data(&query())).await;
                let _ = send.finish();
                assert_eq!(reset_of(&mut recv).await, 0x10b);
                let stopped = tokio::time::timeout(Duration::from_secs(10), send.stopped());
                assert_eq!(
                    stopped.await.unwrap().unwrap(),
                    Some(quinn::VarInt::from_u32(0x10b))
                );
                asked_by_hand(&connection).await;
            });
        });
        assert_eq!(
            tally.of(pipeline::telemetry::QUERIES, "transport", "h3"),
            1,
            "the pipeline saw the query of the late head"
        );
    }

    /// A client that stops the answer of a query that waits on its upstream drops the query: the
    /// server resets the stream within two seconds, where the query would wait ten, and no answer
    /// is counted (review H3-X-108).
    #[test]
    fn a_stopped_answer_drops_its_query() {
        let tally = testing::Tally::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(&tally, || {
            runtime.block_on(async {
                let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let service =
                    testing::forwarding(upstream.local_addr().unwrap(), Duration::from_secs(10));
                let (address, root) = serving_with(service);
                let connection = raw(address, root, 8, 64 * 1024).await;
                let mut slow = vec![0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
                slow.extend_from_slice(b"\x04slow\x07example\x03net\x00\x00\x01\x00\x01");
                let (mut send, mut recv) = connection.open_bi().await.unwrap();
                send.write_all(&[doh_head(), data(&slow)].concat())
                    .await
                    .unwrap();
                send.finish().unwrap();
                // The query reached the upstream, so the pipeline runs it.
                let mut asked = [0; 512];
                let reached =
                    tokio::time::timeout(Duration::from_secs(10), upstream.recv_from(&mut asked));
                reached.await.unwrap().unwrap();
                recv.stop(quinn::VarInt::from_u32(0x10c)).unwrap();
                // The server drops the query and resets its answer within 2 seconds, where the
                // query would wait 10 for its upstream.
                let dropped = tokio::time::timeout(Duration::from_secs(2), async {
                    while connection.stats().frame_rx.reset_stream == 0 {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                });
                dropped.await.expect("the query dropped");
                assert_eq!(tally.total(pipeline::telemetry::HTTPS_RESPONSES), 0);
                asked_by_hand(&connection).await;
            });
        });
    }

    /// A peer that gives the server no unidirectional stream, or no credit on one, holds the
    /// setup of HTTP/3: it closes at its deadline with `H3_EXCESSIVE_LOAD`, and its admission goes
    /// back (reviews H3-Q-006 and H3-A-114).
    #[test]
    fn a_setup_that_gets_no_credit_closes_at_its_deadline_and_frees_its_place() {
        let tally = testing::Tally::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(&tally, || {
            runtime.block_on(async {
                let service = DnsService::new().with_zones(testing::zones());
                let (address, root) = serving_waits(service, SHORT);
                let open = || tally.gauge(pipeline::telemetry::QUIC_CONNECTIONS, "protocol", "h3");
                for (uni, window) in [(0, 64 * 1024), (8, 1)] {
                    let connection = raw(address, root.clone(), uni, window).await;
                    assert_eq!(closed_with(&connection).await, 0x107, "{uni} {window}");
                    for _ in 0..100 {
                        if open() == 0.0 {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    assert_eq!(open(), 0.0, "the place of the connection went back");
                }
            });
        });
    }

    /// A peer that grants exactly the three unidirectional streams of the server, and sends
    /// SETTINGS and then a GOAWAY an octet at a time: the server sees the GOAWAY and ends the
    /// connection with `H3_NO_ERROR`. With grease, h3 would lose the GOAWAY while it waits for a
    /// fourth stream (reviews H3-Q-007 and H3-A-105).
    #[tokio::test]
    async fn a_goaway_from_a_peer_of_three_streams_is_seen() {
        let (address, root) = serving();
        let connection = raw(address, root, 3, 64 * 1024).await;
        let mut control = connection.open_uni().await.unwrap();
        for octet in [0x00, 0x04, 0x00, 0x07, 0x01, 0x00] {
            control.write_all(&[octet]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(closed_with(&connection).await, 0x100, "the GOAWAY was lost");
    }

    /// A frame past its bound in the body of a POST: the stream is reset with 0x107 and gets no
    /// answer, no 400 and no FIN, and the connection answers on (review H3-A-114).
    #[tokio::test]
    async fn a_breach_in_a_body_gets_no_answer() {
        let (address, root) = serving();
        let connection = raw(address, root, 8, 64 * 1024).await;
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(&[doh_head(), vec![0x21, 0xc0, 0, 0, 0, 0x40, 0, 0, 0]].concat())
            .await
            .unwrap();
        assert_eq!(reset_of(&mut recv).await, 0x107);
        asked_by_hand(&connection).await;
    }

    /// A DATA frame that FIN cuts closes the connection with `H3_FRAME_ERROR` and never panics,
    /// and a new connection is answered (review H3-X-101).
    #[tokio::test]
    async fn a_data_frame_cut_by_fin_closes_the_connection_and_never_panics() {
        let (address, root) = serving();
        for cut in [vec![0x00, 0x21], vec![0x00, 0x21, 1, 2, 3]] {
            let connection = raw(address, root.clone(), 8, 64 * 1024).await;
            let (mut send, _recv) = connection.open_bi().await.unwrap();
            send.write_all(&[doh_head(), cut.clone()].concat())
                .await
                .unwrap();
            send.finish().unwrap();
            assert_eq!(closed_with(&connection).await, 0x106, "{cut:02x?}");
        }
        let fresh = raw(address, root, 8, 64 * 1024).await;
        asked_by_hand(&fresh).await;
    }

    /// A query whose head holds `:status`, or `:path` twice, which h3 would fold, resets with
    /// `H3_MESSAGE_ERROR`, and the pipeline never sees it (ADR-369, review H3-Y-202). The control,
    /// the same head without them, is answered.
    #[test]
    fn a_malformed_head_never_reaches_the_pipeline() {
        let tally = testing::Tally::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(&tally, || {
            runtime.block_on(async {
                let (address, root) = serving();
                let connection = raw(address, root, 8, 64 * 1024).await;
                let mut path = vec![0x51, 2];
                path.extend_from_slice(b"/x");
                for more in [vec![0xd9], vec![0xff, 0x00], path] {
                    let (mut send, mut recv) = connection.open_bi().await.unwrap();
                    send.write_all(&[doh_head_and(&more), data(&query())].concat())
                        .await
                        .unwrap();
                    assert_eq!(reset_of(&mut recv).await, 0x10e, "{more:02x?}");
                }
                asked_by_hand(&connection).await;
            });
        });
        assert_eq!(
            tally.of(pipeline::telemetry::QUERIES, "transport", "h3"),
            1,
            "the pipeline saw a malformed head"
        );
    }

    /// Each task of a request holds the places of its connection, so they come back only once the
    /// task has dropped its stream (review DQ-P-001): three requests whose heads wait are three
    /// holders, beside the one of the serving of the connection, and the place comes back after
    /// they end. Break: a request task of `serve` spawned without `holding`: one holder.
    #[test]
    fn a_task_of_an_http3_request_holds_the_place() {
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
            let crypto = quic::crypto(certified, Protocol::Http3).unwrap();
            let config = quic::server_config(crypto, tuning, Protocol::Http3);
            let bound = quic::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = bound.address();
            let endpoint = bound.endpoint(Some(config)).unwrap();
            let places = quic::Places::default();
            let service = DnsService::new().with_zones(testing::zones());
            let trust = service.settings().http_trust.clone();
            let http: LiveHttp = Arc::new(arc_swap::ArcSwap::from_pointee(
                crate::https::Http::new(String::from("/dns-query"), "X-Forwarded-For", trust)
                    .unwrap(),
            ));
            let serving = service.clone();
            tokio::spawn(quic::accept_loop(
                endpoint,
                Protocol::Http3,
                service,
                places.clone(),
                move |connection, admission| {
                    serve(
                        connection,
                        admission,
                        address,
                        serving.clone(),
                        Arc::clone(&http),
                        1232,
                        100,
                        Waits::SERVED,
                    )
                },
            ));
            let connection = raw(address, root, 8, 64 * 1024).await;
            let head = doh_head();
            let mut waiting = Vec::new();
            for _ in 0..3 {
                let (mut send, recv) = connection.open_bi().await.unwrap();
                // A part of the head, so the task waits for the rest.
                send.write_all(&head[..3]).await.unwrap();
                waiting.push((send, recv));
            }
            let start = std::time::Instant::now();
            while places.holders_now() != 4 {
                assert!(
                    start.elapsed() < Duration::from_secs(20),
                    "the tasks of the requests hold no places: {}",
                    places.holders_now()
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(places.held_now(), 1);
            connection.close(quinn::VarInt::from_u32(0), b"");
            let start = std::time::Instant::now();
            while places.holders_now() != 0 || places.held_now() != 0 {
                assert!(
                    start.elapsed() < Duration::from_secs(20),
                    "a place never came back"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
    }

    /// An endpoint of DoH3 on its own places, served by the accept loop, with the handle that
    /// retires it as `tadoru` does and the task of its loop.
    struct Retirable {
        address: SocketAddr,
        root: rustls::pki_types::CertificateDer<'static>,
        listening: quic::Listening,
        task: tokio::task::JoinHandle<()>,
        places: quic::Places,
    }

    /// [`Retirable`], serving `service`, with the deadlines of a running server.
    fn retirable(service: DnsService) -> Retirable {
        let (certified, root) = testing::another_certified();
        let tuning = quic::Tuning {
            idle_timeout: Duration::from_secs(30),
            max_streams: 100,
            backlog: 256,
        };
        let crypto = quic::crypto(certified, Protocol::Http3).unwrap();
        let config = quic::server_config(crypto, tuning, Protocol::Http3);
        let bound = quic::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address();
        let listening = bound.endpoint(Some(config)).unwrap();
        let trust = service.settings().http_trust.clone();
        let http: LiveHttp = Arc::new(arc_swap::ArcSwap::from_pointee(
            crate::https::Http::new(String::from("/dns-query"), "X-Forwarded-For", trust).unwrap(),
        ));
        let places = quic::Places::default();
        let serving = service.clone();
        let task = tokio::spawn(quic::accept_loop(
            listening.clone(),
            Protocol::Http3,
            service,
            places.clone(),
            move |connection, admission| {
                serve(
                    connection,
                    admission,
                    address,
                    serving.clone(),
                    Arc::clone(&http),
                    1232,
                    100,
                    Waits::SERVED,
                )
            },
        ));
        Retirable {
            address,
            root,
            listening,
            task,
            places,
        }
    }

    /// A raw peer of quinn, as [`raw`] makes it, that grants no unidirectional stream, so the
    /// setup of HTTP/3 of the server waits for its deadline, and the probe that tells once the
    /// setup of its connection waits, which is after the `Closer` exists (review DC-P-002).
    async fn stalling_setup(
        address: SocketAddr,
        root: rustls::pki_types::CertificateDer<'static>,
    ) -> quinn::Connection {
        let tls = testing::client_trusting(root, &[b"h3"]);
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(0));
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        config.transport_config(Arc::new(transport));
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(config);
        let waiting = probe::watch(endpoint.local_addr().unwrap());
        let connecting = endpoint.connect(address, "example.test").unwrap();
        let connection = tokio::time::timeout(Duration::from_secs(10), connecting)
            .await
            .expect("the handshake ends within its deadline")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), waiting.notified())
            .await
            .expect("the setup of the server waits within its deadline");
        tokio::spawn({
            let connection = connection.clone();
            async move {
                connection.closed().await;
                drop(endpoint);
            }
        });
        connection
    }

    /// A connection whose setup of HTTP/3 waits, because its peer grants no stream, closes with
    /// `H3_NO_ERROR` when the task of its connection is aborted, as a reload aborts the loop of a
    /// listener that it retires (task 20c). The loop is aborted alone, with no close of the
    /// endpoint, so nothing else gives the code. Break: no `Closer`, so quinn closes with 0.
    #[tokio::test]
    async fn an_aborted_setup_closes_with_no_error() {
        let served = retirable(DnsService::new());
        let connection = stalling_setup(served.address, served.root.clone()).await;
        served.task.abort();
        assert_eq!(closed_with(&connection).await, 0x100);
    }

    /// A listener retired as `tadoru` retires it, a close of its endpoint with `H3_NO_ERROR` and
    /// then the abort of its loop, closes a connection in its setup with `H3_NO_ERROR`. Without the
    /// `Closer` the code depends on whether quinn's driver takes the close of the endpoint before
    /// the abort drops the last handle, so the break evidence is the test above.
    #[tokio::test]
    async fn a_retired_doh3_listener_closes_its_setup_with_no_error() {
        let served = retirable(DnsService::new());
        let connection = stalling_setup(served.address, served.root.clone()).await;
        served.listening.close(Protocol::Http3.no_error(), b"");
        served.task.abort();
        assert_eq!(closed_with(&connection).await, 0x100);
    }

    /// A retired listener with a request in flight closes the connection with `H3_NO_ERROR`. This
    /// held before task 20c too, because h3 closes with that code when it drops, and the test
    /// keeps it so.
    #[tokio::test]
    async fn a_retired_doh3_listener_with_a_request_in_flight_closes_with_no_error() {
        let served = retirable(DnsService::new().with_zones(testing::zones()));
        let (connection, _send, _recv) = tokio::time::timeout(Duration::from_secs(10), async {
            let connection = raw(served.address, served.root.clone(), 8, 64 * 1024).await;
            let (mut send, recv) = connection.open_bi().await.unwrap();
            // A part of the head, so the request waits for the rest.
            send.write_all(&doh_head()[..3]).await.unwrap();
            (connection, send, recv)
        })
        .await
        .expect("the connection and its request are ready within their deadline");
        // The serving of the connection holds the places once, and the task of the request once.
        let start = std::time::Instant::now();
        while served.places.holders_now() != 2 {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "the request never reached its task"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        served.listening.close(Protocol::Http3.no_error(), b"");
        served.task.abort();
        assert_eq!(closed_with(&connection).await, 0x100);
    }
}
