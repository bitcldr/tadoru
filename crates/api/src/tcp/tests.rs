#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::AsyncReadExt as _;

/// Whether this machine has IPv6 loopback. A test that needs it says so and passes where it
/// has none, such as an IPv4-only container, and runs everywhere else.
fn ipv6_loopback() -> bool {
    let up = std::net::UdpSocket::bind("[::1]:0").is_ok();
    if !up {
        eprintln!("skipped: this machine has no IPv6 loopback");
    }
    up
}

/// A door, and so the console, is IPv6 only: it refuses a bind to an IPv4 address in the
/// mapped form and binds `::1`. The control is a plain IPv6 socket that binds the mapped
/// address on the same machine.
#[test]
fn a_door_is_ipv6_only() {
    if !ipv6_loopback() {
        return;
    }
    let mapped: SocketAddr = "[::ffff:127.0.0.1]:0".parse().unwrap();
    let plain = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None).unwrap();
    plain.set_only_v6(false).unwrap();
    assert!(
        plain.bind(&mapped.into()).is_ok(),
        "the control did not bind"
    );
    assert!(bind(mapped).is_err(), "a door bound a mapped address");
    assert!(
        bind("[::1]:0".parse().unwrap()).is_ok(),
        "a door did not bind ::1"
    );
}

/// A certificate for `console.example.test`, as the slot of the door and as the root of a
/// client.
pub(crate) fn certificate() -> (crate::tls::Live, CertificateDer<'static>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["console.example.test".to_owned()]).unwrap();
    let der = params.self_signed(&key).unwrap().der().clone();
    let signing = rustls::crypto::ring::default_provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(key.serialize_der().into()))
        .unwrap();
    let certified = rustls::sign::CertifiedKey::new(vec![der.clone()], signing);
    let config = crate::tls::server_config(certified).unwrap();
    (Arc::new(arc_swap::ArcSwapOption::from_pointee(config)), der)
}

/// A door on loopback that serves until `stop` fires, and the task that serves it.
pub(crate) fn door(
    state: ApiState,
    tls: crate::tls::Live,
    exempt: bool,
) -> (
    SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    door_with(state, tls, exempt, Limits::default())
}

/// [`door`], with `limits`.
fn door_with(
    state: ApiState,
    tls: crate::tls::Live,
    exempt: bool,
    limits: Limits,
) -> (
    SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(serve_with(
        bound,
        Door::Api,
        state,
        tls,
        move |_| exempt,
        async {
            let _ = stopped.await;
        },
        limits,
    ));
    (address, stop, task)
}

/// A door on loopback that serves the router `app` of a test with `limits`, until the sender
/// drops.
fn door_of(
    app: axum::Router,
    tls: crate::tls::Live,
    limits: Limits,
) -> (
    SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(serve_app(
        bound,
        Door::Api,
        app,
        tls,
        |_| false,
        None,
        async {
            let _ = stopped.await;
        },
        limits,
    ));
    (address, stop, task)
}

/// [`door_of`], whose peer is a proxy of `api_trust` while `trusted` holds.
fn door_of_trusting(
    app: axum::Router,
    tls: crate::tls::Live,
    limits: Limits,
    trusted: &Arc<std::sync::atomic::AtomicBool>,
) -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let trust = Arc::clone(trusted);
    let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(serve_app(
        bound,
        Door::Api,
        app,
        tls,
        move |_| trust.load(Ordering::SeqCst),
        None,
        async {
            let _ = stopped.await;
        },
        limits,
    ));
    (address, stop)
}

/// A TLS connection to `address` that offers `alpn`.
pub(crate) async fn connect(
    address: SocketAddr,
    root: &CertificateDer<'static>,
    alpn: &[u8],
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root.clone()).unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(rustls::DEFAULT_VERSIONS)
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    client.alpn_protocols = vec![alpn.to_vec()];
    let stream = tokio::net::TcpStream::connect(address).await.unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(client))
        .connect(
            ServerName::try_from("console.example.test").unwrap(),
            stream,
        )
        .await
        .unwrap()
}

fn read_server(token: &str) -> hyper::Request<axum::body::Body> {
    hyper::Request::builder()
        .uri("https://console.example.test/api/server")
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::empty())
        .unwrap()
}

/// A rustls client with a bearer token reads `/api/server` through a door, over HTTP/2 and
/// over HTTP/1.1, and the answer carries the headers of every door.
#[tokio::test]
async fn a_client_reads_the_server_through_a_door() {
    let (_dir, state, _manager, token) = crate::testing::served();
    let (tls, root) = certificate();
    let (address, _stop, _task) = door(state, tls, false);

    let stream = connect(address, &root, b"h2").await;
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(connection);
    let answer = sender.send_request(read_server(&token)).await.unwrap();
    assert_eq!(answer.status(), hyper::StatusCode::OK);
    assert_eq!(answer.version(), hyper::Version::HTTP_2);
    assert_eq!(answer.headers()["cache-control"], "no-store");

    let stream = connect(address, &root, b"http/1.1").await;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(connection);
    let mut request = read_server(&token);
    *request.uri_mut() = "/api/server".parse().unwrap();
    request
        .headers_mut()
        .insert("host", "console.example.test".parse().unwrap());
    let answer = sender.send_request(request).await.unwrap();
    assert_eq!(answer.status(), hyper::StatusCode::OK);
    assert_eq!(answer.version(), hyper::Version::HTTP_11);
}

/// A request of `path` on a door, over HTTP/2.
fn asked(path: &str) -> hyper::Request<axum::body::Body> {
    hyper::Request::builder()
        .uri(format!("https://console.example.test{path}"))
        .body(axum::body::Body::empty())
        .unwrap()
}

/// A client of HTTP/2 on the door at `address` whose windows are the smallest that HTTP/2
/// starts with, and the task of its connection.
async fn small_window(
    address: SocketAddr,
    root: &CertificateDer<'static>,
) -> (
    hyper::client::conn::http2::SendRequest<axum::body::Body>,
    tokio::task::JoinHandle<hyper::Result<()>>,
) {
    let stream = connect(address, root, b"h2").await;
    let (sender, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(65_535)
        .initial_connection_window_size(65_535)
        .adaptive_window(false)
        .handshake(TokioIo::new(stream))
        .await
        .unwrap();
    (sender, tokio::spawn(connection))
}

/// A client of HTTP/2 on the door at `address` whose stream window is 64 KiB and whose
/// connection window is 16 MiB, so one stream that reads nothing stalls itself and no other
/// stream, as a proxy with one slow client of its own does, and the task of its connection.
async fn stream_window(
    address: SocketAddr,
    root: &CertificateDer<'static>,
) -> (
    hyper::client::conn::http2::SendRequest<axum::body::Body>,
    tokio::task::JoinHandle<hyper::Result<()>>,
) {
    let stream = connect(address, root, b"h2").await;
    let (sender, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(65_535)
        .initial_connection_window_size(16 * 1024 * 1024)
        .adaptive_window(false)
        .handshake(TokioIo::new(stream))
        .await
        .unwrap();
    (sender, tokio::spawn(connection))
}

/// A body that a stream of HTTP/2 does not take within its deadline loses its bytes at the
/// deadline, and its connection closes gracefully, so a stream of it that is still in flight
/// gets its answer. The client keeps its
/// stream window at 64 KiB and reads no byte of the page of 8 MiB, so the server is held back
/// on that stream, and its connection window of 16 MiB lets the other streams through. A
/// second stream of the same connection waits on a route that answers only when the test lets
/// it, and the idle bound of the door is past the deadline. Before the deadline the bytes are
/// alive and the second stream waits. At the deadline the bytes go at once, well before the
/// shutdown bound. The test then lets the second stream answer, and it gets its answer. Within
/// the shutdown bound the connection ends. Another connection answers before and after.
/// Breaks: no wait on the watch in the task of a door connection (the bytes stay); a drop of
/// the connection at the deadline (the second stream fails).
#[tokio::test]
async fn a_page_not_taken_in_time_closes_its_connection_on_http2() {
    const DEADLINE: Duration = Duration::from_secs(2);
    const AT_MOST: Duration = Duration::from_secs(30);
    let stall = crate::testing::Stall::new(DEADLINE);
    let (tls, root) = certificate();
    let limits = Limits {
        idle: Duration::from_secs(120),
        shutdown: Duration::from_secs(4),
        ..Limits::default()
    };
    let (address, _stop, _task) = door_of(stall.router(), tls, limits);

    let (mut stalled, connection) = stream_window(address, &root).await;
    let sent = Instant::now();
    let answer = stalled.send_request(asked("/page")).await.unwrap();
    assert_eq!(answer.status(), hyper::StatusCode::OK);
    let page = stall.page();
    let held = tokio::spawn(stalled.send_request(asked("/hold")));

    let (mut other, _other) = small_window(address, &root).await;
    let ok = other.send_request(asked("/ok")).await.unwrap();
    assert_eq!(
        ok.status(),
        hyper::StatusCode::OK,
        "another connection answers"
    );

    tokio::time::sleep(DEADLINE / 10).await;
    assert!(
        page.strong_count() > 0,
        "the page went out before its deadline, so the test holds nothing back"
    );
    assert!(
        !held.is_finished(),
        "the second stream ended before the deadline"
    );

    assert!(
        crate::testing::within(AT_MOST, || page.strong_count() == 0).await,
        "the page is alive past its deadline"
    );
    let dropped = sent.elapsed();
    assert!(dropped >= DEADLINE, "the bytes went after {dropped:?}");
    assert!(
        dropped < DEADLINE + limits.shutdown,
        "the bytes went at the end of the close, not at the deadline: {dropped:?}"
    );
    stall.release();
    let held = tokio::time::timeout(AT_MOST, held).await;
    let Ok(Ok(Ok(held))) = held else {
        panic!("the stream in flight lost its answer at the close: {held:?}");
    };
    assert_eq!(held.status(), hyper::StatusCode::OK);
    // The whole answer, not its head alone.
    let body =
        tokio::time::timeout(AT_MOST, http_body_util::BodyExt::collect(held.into_body())).await;
    let Ok(Ok(body)) = body else {
        panic!("the body of the stream in flight did not read whole: {body:?}");
    };
    assert_eq!(&body.to_bytes()[..], b"held");
    let ended = tokio::time::timeout(AT_MOST, connection).await;
    assert!(
        matches!(ended, Ok(Ok(_))),
        "the stalled connection did not end, or its task failed: {ended:?}"
    );
    drop(answer);

    let ok = other.send_request(asked("/ok")).await.unwrap();
    assert_eq!(
        ok.status(),
        hyper::StatusCode::OK,
        "the other connection goes on"
    );
}

/// A client that holds back the credit of its whole connection: with a
/// connection window of 64 KiB, the stalled page takes all of it, so a sibling stream in
/// flight cannot send its body, and the server cannot override that. The bytes of the page
/// still go at its deadline, and the close still ends within the shutdown bound of 4 s. The
/// test makes no promise about the sibling stream. Breaks: no wait on the watch in the task of
/// a door connection; a close that waits for the streams with no bound.
#[tokio::test]
async fn a_page_not_taken_in_time_on_a_shut_connection_window_ends_in_its_bound() {
    const DEADLINE: Duration = Duration::from_secs(2);
    const AT_MOST: Duration = Duration::from_secs(30);
    let stall = crate::testing::Stall::new(DEADLINE);
    let (tls, root) = certificate();
    let limits = Limits {
        idle: Duration::from_secs(120),
        shutdown: Duration::from_secs(4),
        ..Limits::default()
    };
    let (address, _stop, _task) = door_of(stall.router(), tls, limits);
    let (mut stalled, connection) = small_window(address, &root).await;
    let sent = Instant::now();
    let answer = stalled.send_request(asked("/page")).await.unwrap();
    assert_eq!(answer.status(), hyper::StatusCode::OK);
    let page = stall.page();
    let held = tokio::spawn(stalled.send_request(asked("/hold")));
    assert!(
        crate::testing::within(AT_MOST, || page.strong_count() == 0).await,
        "the page is alive past its deadline"
    );
    let dropped = sent.elapsed();
    assert!(dropped >= DEADLINE, "the bytes went after {dropped:?}");
    assert!(
        dropped < DEADLINE + limits.shutdown,
        "the bytes went at the end of the close, not at the deadline: {dropped:?}"
    );
    stall.release();
    let ended = tokio::time::timeout(AT_MOST, connection).await;
    assert!(
        matches!(ended, Ok(Ok(_))),
        "the connection did not end, or its task failed: {ended:?}"
    );
    let closed = sent.elapsed();
    assert!(
        closed < DEADLINE + limits.shutdown + Duration::from_secs(2),
        "the close outlived its bound: {closed:?}"
    );
    // Whatever became of the sibling, its task ended with the connection.
    let _ = tokio::time::timeout(AT_MOST, held).await;
    drop(answer);
}

/// The control: a page that a stream of HTTP/2 reads whole leaves its
/// connection open past the deadline, and the next request on it answers. Break: a close at
/// the deadline whether or not the body went out.
#[tokio::test]
async fn a_page_taken_in_time_keeps_its_connection_on_http2() {
    use http_body_util::BodyExt as _;
    const DEADLINE: Duration = Duration::from_secs(1);
    const AT_MOST: Duration = Duration::from_secs(30);
    let stall = crate::testing::Stall::new(DEADLINE);
    let (tls, root) = certificate();
    let limits = Limits {
        idle: Duration::from_secs(120),
        ..Limits::default()
    };
    let (address, _stop, _task) = door_of(stall.router(), tls, limits);
    let (mut client, connection) = small_window(address, &root).await;
    let answer = tokio::time::timeout(AT_MOST, client.send_request(asked("/page")))
        .await
        .unwrap()
        .unwrap();
    let read = tokio::time::timeout(AT_MOST, answer.into_body().collect())
        .await
        .unwrap()
        .unwrap()
        .to_bytes();
    assert_eq!(read.len(), crate::testing::Stall::PAGE);
    assert_eq!(
        stall.page().strong_count(),
        0,
        "the bytes outlived the body"
    );
    tokio::time::sleep(DEADLINE + DEADLINE / 2).await;
    assert!(
        !connection.is_finished(),
        "the connection closed at the deadline"
    );
    let ok = tokio::time::timeout(AT_MOST, client.send_request(asked("/ok")))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ok.status(), hyper::StatusCode::OK);
}

/// A close keeps expiry live: on one connection of HTTP/2, a stalled page
/// due at 2 s starts the close, with its end at 2 s plus the shutdown bound of 10 s, and a
/// second stalled page due at 4 s still loses its bytes at 4 s, well before that end, and the
/// close still ends at 12 s. Breaks: no expiry while the connection closes, and the second
/// page keeps its bytes to the end of the close; an expiry that moves the end later.
#[tokio::test]
async fn a_page_due_during_a_close_still_loses_its_bytes() {
    const AT_MOST: Duration = Duration::from_secs(30);
    let stall = crate::testing::Stall::new(Duration::from_secs(2));
    let (tls, root) = certificate();
    let limits = Limits {
        idle: Duration::from_secs(120),
        ..Limits::default()
    };
    let (address, _stop, _task) = door_of(stall.router(), tls, limits);
    let (mut stalled, connection) = small_window(address, &root).await;
    let sent = Instant::now();
    let first = stalled.send_request(asked("/page?ms=2000")).await.unwrap();
    let second = stalled.send_request(asked("/page?ms=4000")).await.unwrap();
    assert_eq!(first.status(), hyper::StatusCode::OK);
    assert_eq!(second.status(), hyper::StatusCode::OK);
    let pages = stall.pages();
    assert_eq!(pages.len(), 2);
    assert!(
        crate::testing::within(AT_MOST, || pages[0].strong_count() == 0).await,
        "the first page is alive past its deadline"
    );
    assert!(
        crate::testing::within(AT_MOST, || pages[1].strong_count() == 0).await,
        "the second page is alive past its deadline"
    );
    let second_went = sent.elapsed();
    assert!(second_went >= Duration::from_secs(4), "{second_went:?}");
    assert!(
        second_went < Duration::from_secs(2) + limits.shutdown,
        "the second page kept its bytes to the end of the close: {second_went:?}"
    );
    let ended = tokio::time::timeout(AT_MOST, connection).await;
    assert!(matches!(ended, Ok(Ok(_))), "{ended:?}");
    // The second expiry did not move the end of the close later: it ends at 2 s plus the
    // bound, not at 4 s plus the bound.
    let closed = sent.elapsed();
    assert!(
        closed < Duration::from_secs(2) + limits.shutdown + Duration::from_secs(1),
        "an expiry lengthened the close: {closed:?}"
    );
    drop((first, second));
}

/// An expiry during the drain of a proxy that left `api_trust`: the drain
/// gives the streams in flight the time of a request, 35 s, and a stalled page due during it
/// still loses its bytes at its deadline, and the end of the close moves to the deadline plus
/// the shutdown bound of 4 s. Breaks: no expiry while the connection closes (the bytes stay to
/// the end of the drain); an expiry that leaves the end of the drain as it is.
#[tokio::test]
async fn a_page_due_during_the_drain_of_a_proxy_loses_its_bytes() {
    const AT_MOST: Duration = Duration::from_secs(30);
    let stall = crate::testing::Stall::new(Duration::from_secs(3));
    let (tls, root) = certificate();
    let trusted = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let limits = Limits {
        idle: Duration::from_secs(120),
        shutdown: Duration::from_secs(4),
        ..Limits::default()
    };
    let (address, _stop) = door_of_trusting(stall.router(), tls, limits, &trusted);
    let (mut stalled, connection) = small_window(address, &root).await;
    let sent = Instant::now();
    let page = stalled.send_request(asked("/page")).await.unwrap();
    assert_eq!(page.status(), hyper::StatusCode::OK);
    let bytes = stall.page();
    // The proxy leaves `api_trust`, and its next request starts the drain of 35 s.
    trusted.store(false, Ordering::SeqCst);
    let refused = stalled.send_request(asked("/ok")).await;
    assert!(
        refused.is_err(),
        "a request of a proxy that left was answered"
    );
    assert!(
        crate::testing::within(AT_MOST, || bytes.strong_count() == 0).await,
        "the page is alive past its deadline"
    );
    let went = sent.elapsed();
    assert!(went >= Duration::from_secs(3), "{went:?}");
    assert!(
        went < Duration::from_secs(3) + limits.shutdown,
        "the page kept its bytes into the drain: {went:?}"
    );
    // The end of the close moved to the deadline plus the bound, well before the 35 s drain.
    let ended = tokio::time::timeout(AT_MOST, connection).await;
    assert!(
        matches!(ended, Ok(Ok(_))),
        "the connection did not end before the drain: {ended:?}"
    );
    assert!(
        sent.elapsed() < Duration::from_secs(20),
        "{:?}",
        sent.elapsed()
    );
    drop(page);
}

/// Small limits on a real clock, for the tests of caps and of time.
const SMALL: Limits = Limits {
    connections: 4,
    per_peer: 2,
    idle: Duration::from_millis(600),
    shutdown: Duration::from_millis(400),
};

/// The most that any wait of these tests may take, so a broken bound fails rather than hangs.
const AT_MOST: Duration = Duration::from_secs(5);

/// A connection counts in the gauge of its door from its place to its end, and a handshake
/// that fails counts with the door and the reason. A connection that opened before the
/// recorder arrived leaves the gauge at 0 when it closes, not at -1.
///
/// The console door, which no other test of this binary serves, because the level of a door is
/// the process's.
#[tokio::test]
async fn a_connection_counts_while_open_and_a_failed_handshake_counts() {
    use tokio::io::AsyncWriteExt as _;
    let (_dir, state, _manager, _) = crate::testing::served();
    let (tls, _root) = certificate();
    let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address().unwrap();
    let door = Door::Console;
    tokio::spawn(serve_with(
        bound,
        door,
        state,
        tls,
        |_| false,
        std::future::pending::<()>(),
        SMALL,
    ));
    // Before the recorder, as a connection can open before a revision names `metrics_listen`.
    let first = tokio::net::TcpStream::connect(address).await.unwrap();
    let start = Instant::now();
    while crate::telemetry::open_level(door) != 1 {
        assert!(
            start.elapsed() < AT_MOST,
            "the connection never took its place"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    // A runtime of one thread, so every task of the door sees this recorder.
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let shows = |needle: &'static str| {
        let metrics = metrics.clone();
        async move {
            let start = Instant::now();
            while !metrics.render().contains(needle) {
                assert!(start.elapsed() < AT_MOST, "{}", metrics.render());
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    };
    drop(first);
    shows(r#"dns_api_connections_open{door="console"} 0"#).await;
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    shows(r#"dns_api_connections_open{door="console"} 1"#).await;
    stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    shows(r#"dns_api_tls_handshake_failures_total{door="console",reason="protocol"} 1"#).await;
    shows(r#"dns_api_connections_open{door="console"} 0"#).await;
    assert!(!metrics.render().contains("-1"), "{}", metrics.render());
}

/// Whether the door closed `stream` at once, before any handshake: a read ends rather than
/// waits.
async fn closed_at_once(stream: &mut tokio::net::TcpStream) -> bool {
    let mut byte = [0u8; 1];
    matches!(
        tokio::time::timeout(Duration::from_millis(300), stream.read(&mut byte)).await,
        Ok(Ok(0) | Err(_))
    )
}

/// A TLS connection that reads `/api/server` over HTTP/2, and keeps its sender.
async fn reading(
    address: SocketAddr,
    root: &CertificateDer<'static>,
    token: &str,
) -> (
    hyper::client::conn::http2::SendRequest<axum::body::Body>,
    tokio::task::JoinHandle<hyper::Result<()>>,
) {
    let stream = connect(address, root, b"h2").await;
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    let ended = tokio::spawn(connection);
    let answer = sender.send_request(read_server(token)).await.unwrap();
    assert_eq!(answer.status(), hyper::StatusCode::OK);
    (sender, ended)
}

/// A peer gets 2 connections that each read through the door, and the next one is closed at
/// once. When one of the two ends, a new one takes its place. An exempt peer has the cap of
/// the door alone, 4, and the next one past it is closed.
#[tokio::test]
async fn a_peer_and_a_door_have_their_caps() {
    let (_dir, state, _manager, token) = crate::testing::served();
    let (tls, root) = certificate();
    // A long idle, so no connection idles out while the test opens the next.
    let caps = Limits {
        idle: Duration::from_secs(30),
        ..SMALL
    };
    let (address, _stop, _task) = door_with(state.clone(), Arc::clone(&tls), false, caps);
    let mut held = Vec::new();
    for _ in 0..2 {
        held.push(reading(address, &root, &token).await);
    }
    let mut third = tokio::net::TcpStream::connect(address).await.unwrap();
    assert!(
        closed_at_once(&mut third).await,
        "the third connection of a peer stayed"
    );
    drop(held.pop());
    // The place comes back once the door saw the end of the connection.
    let mut replaced = false;
    for _ in 0..50 {
        let mut next = tokio::net::TcpStream::connect(address).await.unwrap();
        if !closed_at_once(&mut next).await {
            replaced = true;
            break;
        }
    }
    assert!(
        replaced,
        "an ended connection gave its place back to nobody"
    );

    let (address, _stop, _task) = door_with(state, tls, true, caps);
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(reading(address, &root, &token).await);
    }
    let mut fifth = tokio::net::TcpStream::connect(address).await.unwrap();
    assert!(
        closed_at_once(&mut fifth).await,
        "the fifth connection of a door stayed"
    );
}

/// A peer in the mapped form is closed at the accept and counted, before the places of the
/// door, its cap and `api_trust`: on a door that trusts every peer and holds its one place
/// already, a connection from it is closed at once, and no request of it reaches HTTP. The
/// door runs on a test socket of both families, which the server never opens, so 127.0.0.1
/// reaches it as `::ffff:127.0.0.1`. A connection from `::1` is the control, and takes the
/// one place.
#[tokio::test]
async fn a_peer_in_the_mapped_form_never_reaches_http() {
    if !ipv6_loopback() {
        return;
    }
    let (_dir, state, _manager, token) = crate::testing::served();
    let (tls, root) = certificate();
    let socket = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None).unwrap();
    socket.set_only_v6(false).unwrap();
    socket
        .bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())
        .unwrap();
    socket.listen(8).unwrap();
    let listener = std::net::TcpListener::from(socket);
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let one = Limits {
        connections: 1,
        idle: Duration::from_secs(30),
        ..SMALL
    };
    tokio::spawn(serve_with(
        Bound { listener },
        Door::Api,
        state,
        tls,
        |_| true,
        std::future::pending::<()>(),
        one,
    ));
    let native = SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port));
    let _held = reading(native, &root, &token).await;
    let mut mapped = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    assert!(closed_at_once(&mut mapped).await, "the mapped peer stayed");
    let counted = r#"dns_api_forged_peers_total{door="api"} 1"#;
    let start = Instant::now();
    while !metrics.render().contains(counted) {
        assert!(start.elapsed() < AT_MOST, "{}", metrics.render());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// The seat of a peer counts an IPv6 `/64` as one peer, and a mapped IPv4 address as its
/// IPv4 address.
#[test]
fn a_peer_counts_by_its_slash_64() {
    let peers = Peers::new(2);
    let one: IpAddr = "2001:db8:1:2::1".parse().unwrap();
    let two: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
    let three: IpAddr = "2001:db8:1:2:aaaa::3".parse().unwrap();
    let elsewhere: IpAddr = "2001:db8:1:3::1".parse().unwrap();
    let _a = peers.take(one, false).unwrap();
    let _b = peers.take(two, false).unwrap();
    assert!(
        peers.take(three, false).is_none(),
        "a third address of one /64 took a seat"
    );
    assert!(peers.take(elsewhere, false).is_some());
    let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
    let plain: IpAddr = "192.0.2.1".parse().unwrap();
    assert_eq!(peer_key(mapped), peer_key(plain));
}

/// A connection that a console polls every third of its idle timeout stays open across two
/// timeouts, and closes once the polls stop and it has idled for its timeout.
#[tokio::test]
async fn a_polled_connection_stays_and_an_idle_one_closes() {
    let (_dir, state, _manager, token) = crate::testing::served();
    let (tls, root) = certificate();
    let (address, _stop, _task) = door_with(state, tls, false, SMALL);
    let (mut sender, ended) = reading(address, &root, &token).await;
    for _ in 0..6 {
        tokio::time::sleep(SMALL.idle / 3).await;
        let answer = sender.send_request(read_server(&token)).await;
        assert!(answer.is_ok(), "a polled connection closed: {answer:?}");
    }
    let start = Instant::now();
    let done = tokio::time::timeout(AT_MOST, ended).await;
    assert!(done.is_ok(), "an idle connection never closed");
    let took = start.elapsed();
    assert!(took >= SMALL.idle / 2, "it closed after {took:?}");
}

/// A shutdown closes the listening socket at once, drops a connection that holds on, such as
/// one in its handshake, at its bound, and the door stops. That the door waits for the dropped
/// connection to let go before it returns is held by reading: the scheduler of a test runs the
/// aborted task before the test resumes, with the join or without it.
#[tokio::test]
async fn a_shutdown_ends_at_its_bound() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let (tls, _) = certificate();
    let limits = Limits {
        connections: 1,
        ..SMALL
    };
    let (address, stop, task) = door_with(state, tls, true, limits);
    let mut silent = tokio::net::TcpStream::connect(address).await.unwrap();
    // The door holds it: the only place of the door is taken, so the next one closes at once.
    let mut next = tokio::net::TcpStream::connect(address).await.unwrap();
    assert!(closed_at_once(&mut next).await);
    let start = Instant::now();
    stop.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        tokio::net::TcpStream::connect(address).await.is_err(),
        "the listening socket stayed open through the drain"
    );
    let stopped = tokio::time::timeout(AT_MOST, task).await;
    stopped
        .expect("the door never stopped")
        .expect("the task of the door panicked")
        .expect("the door failed");
    let took = start.elapsed();
    assert!(
        took >= SMALL.shutdown - Duration::from_millis(50),
        "it took {took:?}"
    );
    let mut byte = [0u8; 1];
    assert!(
        matches!(
            tokio::time::timeout(Duration::from_millis(300), silent.read(&mut byte)).await,
            Ok(Ok(0) | Err(_))
        ),
        "the held connection outlived the door"
    );
}

/// A request that arrives once its connection started to close never reaches the router. The
/// test runs the handler of a connection with its activity closed. That the shutdown of the
/// door closes it before the graceful shutdown of hyper is held by reading: a client of hyper
/// acknowledges the PING of the shutdown, so no client of a test sends a stream past it.
#[tokio::test]
async fn a_closing_connection_refuses_new_requests() {
    let reached = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let app = {
        let reached = Arc::clone(&reached);
        axum::Router::new().route(
            "/api/server",
            axum::routing::get(move || {
                reached.store(true, Ordering::SeqCst);
                async { "ran" }
            }),
        )
    };
    let activity = Arc::new(Activity::new(SMALL.idle));
    activity.close();
    let peer = tadoru_core::PeerAddress::new("127.0.0.1:1".parse().unwrap()).unwrap();
    let service = handler(app, peer, None, None, activity, crate::logs::Watch::new());
    let (near, far) = tokio::io::duplex(1 << 16);
    tokio::spawn(
        hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(far), service),
    );
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(near))
        .await
        .unwrap();
    tokio::spawn(connection);
    let request = hyper::Request::builder()
        .uri("/api/server")
        .header("host", "console.example.test")
        .body(axum::body::Body::empty())
        .unwrap();
    assert!(sender.send_request(request).await.is_err());
    assert!(
        !reached.load(Ordering::SeqCst),
        "a request ran after the close"
    );
}

/// An error about one peer costs nothing, and a run of other errors waits a moment between
/// accepts after 100 in a row, and `absorb` returns for each: the rule that keeps an accept
/// loop running. The loops call it for every error of their accept.
#[tokio::test(start_paused = true)]
async fn absorbing_accept_errors_keeps_a_loop_running() {
    let mut failures = Failures::default();
    let start = Instant::now();
    for _ in 0..1000 {
        failures
            .absorb(&io::Error::from(io::ErrorKind::ConnectionAborted))
            .await;
    }
    assert_eq!(
        start.elapsed(),
        Duration::ZERO,
        "an error about one peer slowed the loop"
    );
    // `EMFILE`, which no rule names: the first 100 go at once, and the rest wait.
    let busy = || io::Error::from_raw_os_error(24);
    for _ in 0..100 {
        failures.absorb(&busy()).await;
    }
    assert_eq!(start.elapsed(), Duration::ZERO);
    failures.absorb(&busy()).await;
    assert_eq!(start.elapsed(), Duration::from_millis(1));
    failures.cleared();
    failures.absorb(&busy()).await;
    assert_eq!(
        start.elapsed(),
        Duration::from_millis(1),
        "a success did not end the run"
    );
}

/// A body that arrives once `go` fires, for a request that stays in flight.
struct Late(Option<tokio::sync::oneshot::Receiver<()>>);

impl hyper::body::Body for Late {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        use std::future::Future as _;
        let Some(go) = self.0.as_mut() else {
            return std::task::Poll::Ready(None);
        };
        if std::pin::Pin::new(go).poll(context).is_pending() {
            return std::task::Poll::Pending;
        }
        self.0 = None;
        std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(
            axum::body::Bytes::from_static(b"{}"),
        ))))
    }
}

/// A door whose test of trust reads `trusted`.
fn trusting(
    state: ApiState,
    tls: crate::tls::Live,
    trusted: &Arc<std::sync::atomic::AtomicBool>,
) -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let trust = Arc::clone(trusted);
    let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(serve_with(
        bound,
        Door::Api,
        state,
        tls,
        move |_| trust.load(Ordering::SeqCst),
        async {
            let _ = stopped.await;
        },
        Limits {
            idle: Duration::from_secs(30),
            ..SMALL
        },
    ));
    (address, stop)
}

/// A proxy that leaves `api_trust` loses its exempt connection of HTTP/2 at its next request,
/// which gets a reset with `REFUSED_STREAM`. A request in flight still gets its answer, after
/// the bound of a shutdown, and then the connection ends gracefully. A new connection of the
/// peer is an ordinary client's, which its cap counts.
#[tokio::test]
async fn a_dropped_proxy_loses_its_exempt_connection() {
    let (_dir, state, _manager, token) = crate::testing::served();
    let (tls, root) = certificate();
    let trusted = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (address, _stop) = trusting(state, tls, &trusted);

    let (mut sender, ended) = reading(address, &root, &token).await;
    let (go, wait) = tokio::sync::oneshot::channel();
    let slow = hyper::Request::builder()
        .method("PATCH")
        .uri("https://console.example.test/api/server")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(axum::body::Body::new(Late(Some(wait))))
        .unwrap();
    let in_flight = tokio::spawn(sender.send_request(slow));
    // The head of the slow request reaches the door before the trust goes.
    tokio::time::sleep(Duration::from_millis(200)).await;
    trusted.store(false, Ordering::SeqCst);
    let refused = sender.send_request(read_server(&token)).await.unwrap_err();
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(&refused);
    let mut reason = None;
    while let Some(error) = cause {
        if let Some(h2) = error.downcast_ref::<h2::Error>() {
            reason = h2.reason();
        }
        cause = error.source();
    }
    assert_eq!(reason, Some(h2::Reason::REFUSED_STREAM), "{refused}");
    tokio::time::sleep(SMALL.shutdown * 2).await;
    assert!(
        !in_flight.is_finished(),
        "the slow request was answered before its body"
    );
    assert!(go.send(()).is_ok(), "the door dropped the slow body");
    let answer = tokio::time::timeout(AT_MOST, in_flight).await;
    let Ok(Ok(Ok(answer))) = answer else {
        panic!("the request in flight lost its answer: {answer:?}");
    };
    // `{}` changes nothing that the schema of the server needs, so the handler read the body
    // and answered it, rather than a guard before the body.
    assert!(!answer.status().is_server_error(), "{}", answer.status());
    assert!(
        !matches!(
            answer.status(),
            hyper::StatusCode::UNAUTHORIZED | hyper::StatusCode::FORBIDDEN
        ),
        "{}",
        answer.status()
    );
    let body = http_body_util::BodyExt::collect(answer.into_body()).await;
    assert!(body.is_ok(), "the body of the answer broke off");
    let ended = tokio::time::timeout(AT_MOST, ended).await;
    assert!(
        matches!(ended, Ok(Ok(Ok(())))),
        "the connection did not end gracefully: {ended:?}"
    );

    let mut held = Vec::new();
    for _ in 0..SMALL.per_peer {
        held.push(reading(address, &root, &token).await);
    }
    let mut next = tokio::net::TcpStream::connect(address).await.unwrap();
    assert!(
        closed_at_once(&mut next).await,
        "the cap of the peer did not count it"
    );
}

/// Over HTTP/1.1 the request of a proxy that left `api_trust` gets 503 with `Connection:
/// close`, a request pipelined behind it gets nothing, and the door closes the connection.
#[tokio::test]
async fn a_dropped_proxy_of_http1_gets_503_and_a_close() {
    use tokio::io::AsyncWriteExt as _;
    let (_dir, state, _manager, token) = crate::testing::served();
    let (tls, root) = certificate();
    let trusted = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (address, _stop) = trusting(state, tls, &trusted);
    let mut stream = connect(address, &root, b"http/1.1").await;
    trusted.store(false, Ordering::SeqCst);
    let request = format!(
        "GET /api/server HTTP/1.1\r\nHost: console.example.test\r\n\
             Authorization: Bearer {token}\r\n\r\n"
    );
    stream
        .write_all(format!("{request}{request}").as_bytes())
        .await
        .unwrap();
    let mut read = Vec::new();
    let closed = tokio::time::timeout(AT_MOST, stream.read_to_end(&mut read)).await;
    assert!(
        matches!(closed, Ok(Ok(_))),
        "the door did not close the connection: {closed:?}"
    );
    let read = String::from_utf8_lossy(&read).to_ascii_lowercase();
    assert_eq!(read.matches("http/1.1 ").count(), 1, "{read}");
    assert!(read.starts_with("http/1.1 503"), "{read}");
    assert!(read.contains("connection: close"), "{read}");
    assert!(read.contains("cache-control: no-store"), "{read}");
    // The whole answer, with its empty body, and nothing after it.
    assert!(read.contains("content-length: 0"), "{read}");
    assert!(read.ends_with("\r\n\r\n"), "{read}");
}

/// A server whose source `id` reads `blocklists/<id>.txt`, which holds `lines` names.
fn list_server(id: &str, lines: usize) -> crate::list_upload::testing::Server {
    let place = format!("blocklists/{id}.txt");
    let text: String = (0..lines)
        .map(|at| format!("n{at:07}.example.com\n"))
        .collect();
    crate::list_upload::testing::server(
        &format!("min_rules = 1\n[[source]]\nid = \"{id}\"\npath = \"{place}\"\n"),
        &[(&place, &text)],
    )
}

/// The read of the list of `id`, with the token of the tests.
fn list_read(id: &str) -> hyper::Request<axum::body::Body> {
    hyper::Request::builder()
        .uri(format!(
            "https://console.example.test/api/blocking/sources/{id}/list"
        ))
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .body(axum::body::Body::empty())
        .unwrap()
}

/// A slow download of a list larger than 1 MiB is not cut by the idle close of its connection:
/// the body that the watch holds counts as activity until it is sent. The client takes 64 KiB
/// at a time with a pause, so the download outlasts the idle bound and the shutdown bound
/// together several times over, and gets every byte. Break: the idle arm that looks at the
/// requests in flight alone.
#[tokio::test]
async fn a_slow_download_of_a_large_list_is_not_cut_by_the_idle_close() {
    const AT_MOST: Duration = Duration::from_secs(60);
    let server = list_server("slow-door", 120_000);
    let size = 120_000 * "n0000000.example.com\n".len();
    let (tls, root) = certificate();
    let limits = Limits {
        idle: Duration::from_millis(300),
        shutdown: Duration::from_millis(300),
        ..Limits::default()
    };
    let (address, _stop, _task) = door_with(server.state.clone(), tls, false, limits);
    let (mut client, _connection) = stream_window(address, &root).await;
    let answer = client.send_request(list_read("slow-door")).await.unwrap();
    assert_eq!(answer.status(), hyper::StatusCode::OK);
    let started = Instant::now();
    let mut body = answer.into_body();
    let mut read = 0;
    let whole = tokio::time::timeout(AT_MOST, async {
        while let Some(frame) = http_body_util::BodyExt::frame(&mut body).await {
            let frame = frame.expect("the body is not cut");
            if let Some(data) = frame.data_ref() {
                read += data.len();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(whole.is_ok(), "the download did not end in {AT_MOST:?}");
    assert_eq!(read, size);
    assert!(
        started.elapsed() > (limits.idle + limits.shutdown) * 2,
        "the download was not slow: {:?}",
        started.elapsed()
    );
}

/// A large list that a stream of HTTP/2 does not take gives the place of the large bodies back
/// at its delivery deadline, long before the idle bound of the door. Break: a delivery with no
/// deadline.
#[tokio::test]
async fn a_large_list_held_unread_gives_the_place_back_at_its_deadline() {
    const DEADLINE: Duration = Duration::from_secs(1);
    let server = list_server("held-door", 60_000);
    crate::list_upload::read::hooks::shorten_delivery("held-door", DEADLINE);
    let (tls, root) = certificate();
    let limits = Limits {
        idle: Duration::from_secs(120),
        ..Limits::default()
    };
    let (address, _stop, _task) = door_with(server.state.clone(), tls, false, limits);
    let (mut client, _connection) = stream_window(address, &root).await;
    let sent = Instant::now();
    let answer = client.send_request(list_read("held-door")).await.unwrap();
    assert_eq!(answer.status(), hyper::StatusCode::OK);
    assert!(
        !server.state.bodies.large_free(),
        "the place is held while the body waits"
    );
    assert!(
        crate::testing::within(Duration::from_secs(30), || server.state.bodies.large_free()).await,
        "the place outlived the deadline"
    );
    assert!(sent.elapsed() >= DEADLINE, "{:?}", sent.elapsed());
    assert!(sent.elapsed() < limits.idle, "{:?}", sent.elapsed());
    drop(answer);
}

/// A list of 1 MiB or less reads at the door while the place of the large bodies is taken, as
/// by an upload.
#[tokio::test]
async fn a_small_list_reads_at_the_door_while_the_place_is_taken() {
    let server = list_server("small-door", 100);
    let taken = crate::guard::Charge::for_test(&server.state.bodies, 1).expect("the place");
    let (tls, root) = certificate();
    let (address, _stop, _task) = door_with(server.state.clone(), tls, false, Limits::default());
    let (mut client, _connection) = stream_window(address, &root).await;
    let answer = client.send_request(list_read("small-door")).await.unwrap();
    assert_eq!(answer.status(), hyper::StatusCode::OK);
    let body = http_body_util::BodyExt::collect(answer.into_body())
        .await
        .unwrap();
    assert_eq!(body.to_bytes().len(), 100 * "n0000000.example.com\n".len());
    drop(taken);
}

/// A leased page of the query log that a stream of HTTP/2 does not take within its deadline
/// gives the lease of its read back by the deadline and the shutdown bound of the door: the
/// client keeps its stream window at 64 KiB and reads no byte of a page of 1,000 long rows. The
/// lease is out before the deadline. At the deadline the watch drops the source and the
/// connection closes, and the chunks that the transport holds go with the drop of the connection
/// at the shutdown bound, so the whole lease goes by the deadline and that bound. Break: hold a
/// leased body out of the watch of its connection, and the lease stays.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread")]
async fn a_leased_page_not_taken_in_time_gives_its_lease_back_on_http2() {
    const DEADLINE: Duration = Duration::from_secs(2);
    const AT_MOST: Duration = Duration::from_secs(30);
    let (_dir, running) = crate::testing::filled_log().await;
    let app = crate::testing::leased_router(running.store.clone(), DEADLINE);
    let (tls, root) = certificate();
    let limits = Limits {
        idle: Duration::from_secs(120),
        shutdown: Duration::from_secs(4),
        ..Limits::default()
    };
    let (address, _stop, _task) = door_of(app, tls, limits);
    let leases = || query_log::testing::leases(&running.store).unwrap();

    let (mut stalled, connection) = stream_window(address, &root).await;
    let sent = Instant::now();
    let answer = stalled.send_request(asked("/leased")).await.unwrap();
    assert_eq!(answer.status(), hyper::StatusCode::OK);
    tokio::time::sleep(DEADLINE / 4).await;
    assert!(
        leases() > 0,
        "the page went out before its deadline, so the test holds nothing back"
    );
    assert!(
        crate::testing::within(AT_MOST, || leases() == 0).await,
        "the lease is out past its bound"
    );
    let given = sent.elapsed();
    assert!(given >= DEADLINE, "the lease went after {given:?}");
    // The source goes at the deadline, and the chunks that the transport holds with the drop of
    // the connection, which the shutdown bound of the door ends: the bound of a lease.
    assert!(
        given < DEADLINE + limits.shutdown + Duration::from_secs(2),
        "the lease went past the deadline and the shutdown bound: {given:?}"
    );
    drop(answer);
    let _ = tokio::time::timeout(AT_MOST, connection).await;
}

/// The client end of a pipe whose reads wait while `shut` is set, as a client that reads nothing.
#[cfg(debug_assertions)]
struct ShutReads {
    io: tokio::io::DuplexStream,
    shut: Arc<std::sync::atomic::AtomicBool>,
    waker: Arc<std::sync::Mutex<Option<std::task::Waker>>>,
}

#[cfg(debug_assertions)]
impl tokio::io::AsyncRead for ShutReads {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if self.shut.load(Ordering::SeqCst) {
            *self.waker.lock().unwrap() = Some(cx.waker().clone());
            return std::task::Poll::Pending;
        }
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

#[cfg(debug_assertions)]
impl tokio::io::AsyncWrite for ShutReads {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// A leased page of three rows, one chunk, over TLS on a pipe of 64 octets, served as a door
/// serves it: through the watch of the connection, which counts the flushes of the transport.
/// The client reads nothing once its request is out, so TLS takes the whole chunk and its flush
/// waits. The lease stays out after the body dropped, and the watch still names the body. Once
/// the client reads, the flush ends, the client has the page, and the lease goes back. On HTTP/1.1
/// and on HTTP/2, where a task of the stream drops the body. Break: give the lease back as the
/// body drops, with no wait for a flush.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread")]
async fn a_leased_page_keeps_its_lease_until_tls_flushed_it() {
    use http_body_util::BodyExt as _;
    const AT_MOST: Duration = Duration::from_secs(30);
    let dir = tempfile::tempdir().unwrap();
    let running = query_log::testing::store_on_disk(dir.path(), query_log::Privacy::STORE_ALL);
    for n in 0..3_i64 {
        let mut facts = query_log::testing::facts(1_000 + n, 1, 0, query_log::Source::Cache);
        facts.name = Some(query_log::testing::name(&format!("host-{n}.example.")));
        running.log.record_stamped(query_log::testing::row(facts));
    }
    let store = running.store.clone();
    tokio::task::spawn_blocking(move || query_log::testing::until_rows(&store, 3))
        .await
        .unwrap();
    let leases = || query_log::testing::leases(&running.store).unwrap();
    for alpn in [&b"http/1.1"[..], &b"h2"[..]] {
        let app = crate::testing::leased_router(running.store.clone(), Duration::from_secs(20));
        let (tls, root) = certificate();
        let config = tls.load_full().expect("a configuration of TLS");
        let (client_io, server_io) = tokio::io::duplex(64);
        let watch = crate::logs::Watch::new();
        let server = tokio::spawn({
            let watch = watch.clone();
            async move {
                let stream = tokio_rustls::TlsAcceptor::from(config)
                    .accept(server_io)
                    .await
                    .unwrap();
                let watched = watch.clone();
                let service = hyper::service::service_fn(move |mut request| {
                    request.extensions_mut().insert(watched.clone());
                    tower::ServiceExt::oneshot(app.clone(), request)
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(watch.io(stream)), service)
                    .await;
            }
        });
        let shut = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let waker = Arc::new(std::sync::Mutex::new(None::<std::task::Waker>));
        let client_io = ShutReads {
            io: client_io,
            shut: Arc::clone(&shut),
            waker: Arc::clone(&waker),
        };
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root.clone()).unwrap();
        let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        client.alpn_protocols = vec![alpn.to_vec()];
        let stream = tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(
                ServerName::try_from("console.example.test").unwrap(),
                client_io,
            )
            .await
            .unwrap();
        let answer = if alpn == b"h2" {
            let (mut sender, connection) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                    .await
                    .unwrap();
            tokio::spawn(connection);
            // A first answer, read whole, so the client took what TLS sent after its handshake.
            let first = sender.send_request(asked("/first")).await.unwrap();
            drop(first.into_body().collect().await.unwrap());
            sender.ready().await.unwrap();
            shut.store(true, Ordering::SeqCst);
            tokio::spawn(async move { sender.send_request(asked("/leased")).await })
        } else {
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .unwrap();
            tokio::spawn(connection);
            // A first answer, read whole, so the client took what TLS sent after its handshake.
            let first = sender.send_request(asked("/first")).await.unwrap();
            drop(first.into_body().collect().await.unwrap());
            sender.ready().await.unwrap();
            shut.store(true, Ordering::SeqCst);
            tokio::spawn(async move { sender.send_request(asked("/leased")).await })
        };
        assert!(
            crate::testing::within(AT_MOST, || leases() > 0).await,
            "the page took no lease"
        );
        // The chunk is in TLS, which waits to flush it, once the source ended.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(leases() > 0, "the lease went before a flush, on {alpn:?}");
        assert!(
            watch.due().is_some(),
            "the watch forgot the body, on {alpn:?}"
        );
        shut.store(false, Ordering::SeqCst);
        if let Some(waker) = waker.lock().unwrap().take() {
            waker.wake();
        }
        let answer = tokio::time::timeout(AT_MOST, answer)
            .await
            .expect("an answer")
            .unwrap()
            .unwrap();
        assert_eq!(answer.status(), hyper::StatusCode::OK);
        let page = tokio::time::timeout(AT_MOST, answer.into_body().collect())
            .await
            .expect("the page")
            .unwrap()
            .to_bytes();
        let page: serde_json::Value = serde_json::from_slice(&page).unwrap();
        assert_eq!(page["rows"].as_array().map(Vec::len), Some(3), "{page}");
        assert!(
            crate::testing::within(AT_MOST, || leases() == 0).await,
            "the lease stayed after the flush, on {alpn:?}"
        );
        server.abort();
    }
}
