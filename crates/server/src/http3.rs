//! DNS over HTTPS on HTTP/3 (RFC 9114): the DoH requests of `https.rs` over a QUIC connection.
//!
//! h3 runs the control and header compression streams of the connection. Each request is read
//! with the request reader of `https/request.rs`, answered by the pipeline, and sent back with
//! the response builders of `https.rs`. So the refusals, the status codes and the cache lifetime
//! are the same on HTTP/1.1, HTTP/2 and HTTP/3. See `docs/08-encrypted-transports/03-doq.md`.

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
type Stream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

/// Serve one HTTP/3 connection until it closes, holding `admission` for its whole life.
///
/// `arrived_on` is the address of the endpoint. Each request reads the client's address again,
/// because a QUIC connection can move to a new address.
pub async fn serve(
    connection: quinn::Connection,
    admission: Admission,
    arrived_on: SocketAddr,
    service: DnsService,
    http: LiveHttp,
    max_udp_payload: u16,
) {
    let quic = connection.clone();
    let built = h3::server::builder()
        .max_field_section_size(u64::from(HEADER_LIST))
        .build::<_, Bytes>(h3_quinn::Connection::new(connection))
        .await;
    let Ok(mut h3) = built else {
        return;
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
                let Ok(Some(resolver)) = accepted else {
                    break;
                };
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
                requests.spawn(async move {
                    let Ok((request, mut stream)) = resolver.resolve_request().await else {
                        return false;
                    };
                    let (response, close) = answer(request, &mut stream, context, &service, &http).await;
                    if close {
                        closing.notify_one();
                    }
                    send(&mut stream, response).await;
                    close
                });
            }
        }
    }
    drop(admission);
}

/// Answer one request, and say whether the connection closes after it.
async fn answer(
    request: Request<()>,
    stream: &mut Stream,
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
        true => match tokio::time::timeout(BODY_TIMEOUT, read_body(stream)).await {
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
async fn read_body(stream: &mut Stream) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.ok()? {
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
        (serving_bound(bound, config, service, trust), root)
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
        let address = bound.address();
        let endpoint = bound.endpoint(Some(config)).unwrap();
        let http: LiveHttp = Arc::new(arc_swap::ArcSwap::from_pointee(settings(address)));
        let serving = service.clone();
        tokio::spawn(quic::accept(
            endpoint,
            Protocol::Http3,
            service,
            move |connection, admission| {
                serve(
                    connection,
                    admission,
                    address,
                    serving.clone(),
                    Arc::clone(&http),
                    1232,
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
}
