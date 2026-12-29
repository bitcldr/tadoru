//! The tests of the adapter of HTTP/3, with clients of `h3` and raw peers of quinn on loopback.
//! Every wait has a deadline, and each step of a cancel has a signal of its own: a count that the
//! handler entered, and one that its future dropped.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::{Request, StatusCode, header};
use h3::error::{Code, StreamError};
use hyper::body::{Buf as _, Bytes};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use super::body::{Event, Length, Outcome};
use super::*;

mod drain;
mod layers;

/// The name of the certificate of the doors of the tests.
const NAME: &str = "console.example.test";

/// The deadlines of a test that waits for one to pass: 300 ms each. quinn runs on the real clock,
/// so a paused one cannot drive them.
const SHORT: Waits = Waits {
    setup: Duration::from_millis(300),
    head: Duration::from_millis(300),
    write: Duration::from_millis(300),
    idle: Duration::from_secs(30),
    drain: Duration::from_secs(10),
};

/// What a connection of a test shares with its door: places for every request, no peer of
/// `api_trust`, and a stop that never comes.
pub(super) fn shared() -> Shared {
    let (stop, closing) = tokio::sync::watch::channel(None);
    // Kept for the life of the test process, because a dropped sender stops the connection.
    std::mem::forget(stop);
    Shared {
        kept: std::sync::Arc::new(()),
        requests: std::sync::Arc::new(tokio::sync::Semaphore::new(1024)),
        peer_requests: crate::tcp::Peers::new(64),
        exempt: None,
        closing,
    }
}

/// How long a test waits for what must come: far past every deadline that it waits for.
const AT_MOST: Duration = Duration::from_secs(10);

/// The codes of HTTP/3 that the tests read.
const NO_ERROR: u64 = 0x100;
const EXCESSIVE_LOAD: u64 = 0x107;
const REQUEST_REJECTED: u64 = 0x10b;
const REQUEST_CANCELLED: u64 = 0x10c;
const MESSAGE_ERROR: u64 = 0x10e;

/// A certificate of [`NAME`] and its key.
fn certified() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec![NAME.to_owned()]).unwrap();
    let der = params.self_signed(&key).unwrap().der().clone();
    (der, PrivateKeyDer::Pkcs8(key.serialize_der().into()))
}

/// The provider of every TLS of the tests, the one that the server uses.
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// The configuration of quinn of a door of a test: TLS 1.3 alone with the ALPN of HTTP/3, 100
/// request streams and 8 unidirectional ones, and no migration, as the server serves it.
fn server_config(der: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> quinn::ServerConfig {
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key)
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).unwrap();
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(quinn::VarInt::from_u32(100))
        .max_concurrent_uni_streams(quinn::VarInt::from_u32(8));
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    config
        .transport_config(Arc::new(transport))
        .migration(false);
    config
}

/// A door of HTTP/3 on IPv4 loopback that serves `app` with `waits`, and the root that a client
/// trusts.
pub(crate) fn door(app: axum::Router, waits: Waits) -> (SocketAddr, CertificateDer<'static>) {
    door_on(
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
        app,
        waits,
    )
}

/// [`door`], on `socket`.
fn door_on(
    socket: std::net::UdpSocket,
    app: axum::Router,
    waits: Waits,
) -> (SocketAddr, CertificateDer<'static>) {
    door_sharing(socket, app, waits, shared())
}

/// [`door_on`], where each connection shares `shared` with the door.
fn door_sharing(
    socket: std::net::UdpSocket,
    app: axum::Router,
    waits: Waits,
    shared: Shared,
) -> (SocketAddr, CertificateDer<'static>) {
    let (der, key) = certified();
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config(der.clone(), key)),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    let address = endpoint.local_addr().unwrap();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let app = app.clone();
            let shared = shared.clone();
            tokio::spawn(async move {
                if let Ok(connection) = incoming.await {
                    serve(connection, app, crate::Door::Console, 100, waits, shared).await;
                }
            });
        }
    });
    (address, der)
}

/// A connection of quinn to `address`, trusting `root`, that grants `uni` unidirectional streams
/// and `window` octets on each stream. The endpoint lives as long as the connection.
pub(super) async fn raw(
    address: SocketAddr,
    root: CertificateDer<'static>,
    uni: u32,
    window: u32,
) -> quinn::Connection {
    raw_with(address, root, |transport| {
        transport
            .max_concurrent_uni_streams(quinn::VarInt::from_u32(uni))
            .stream_receive_window(quinn::VarInt::from_u32(window));
    })
    .await
    .0
}

/// A connection of quinn to `address`, trusting `root`, with the transport that `tune` sets, and the
/// address of its own end.
async fn raw_with(
    address: SocketAddr,
    root: CertificateDer<'static>,
    tune: impl FnOnce(&mut quinn::TransportConfig),
) -> (quinn::Connection, SocketAddr) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut transport = quinn::TransportConfig::default();
    tune(&mut transport);
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(transport));
    let local: SocketAddr = match address {
        SocketAddr::V4(_) => "127.0.0.1:0".parse().unwrap(),
        SocketAddr::V6(_) => "[::1]:0".parse().unwrap(),
    };
    let mut endpoint = quinn::Endpoint::client(local).unwrap();
    endpoint.set_default_client_config(config);
    let mine = endpoint.local_addr().unwrap();
    let connection = endpoint.connect(address, NAME).unwrap().await.unwrap();
    tokio::spawn({
        let connection = connection.clone();
        async move {
            connection.closed().await;
            drop(endpoint);
        }
    });
    (connection, mine)
}

/// The requests of a client of `h3`.
pub(crate) type Asking = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

/// A client of `h3` at `address`, and its connection.
pub(crate) async fn client(
    address: SocketAddr,
    root: CertificateDer<'static>,
) -> (Asking, quinn::Connection) {
    let connection = raw(address, root, 100, 1_250_000).await;
    let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(connection.clone()))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    (send, connection)
}

/// An answer, with its body.
pub(crate) struct Answer {
    pub(crate) status: StatusCode,
    pub(crate) headers: axum::http::HeaderMap,
    pub(super) body: Vec<u8>,
}

impl Answer {
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Take a send of a request body that ended. The server can answer before the body ends, and then
/// it stops the read with `H3_NO_ERROR`. That ends the send too, and the answer is still to read.
fn sent_or_unread(sent: Result<(), StreamError>) {
    match sent {
        Ok(())
        | Err(StreamError::RemoteTerminate {
            code: Code::H3_NO_ERROR,
            ..
        }) => {}
        Err(other) => panic!("the body was not sent: {other}"),
    }
}

/// The server answers a request whose body it does not need, and it stops the read of the body.
/// [`ask`] reads that answer. The body is far larger than what the server takes unread, so the
/// stop reaches the client while it still sends. Break: unwrap the send of the body.
#[tokio::test]
async fn an_answer_before_the_body_ended_is_read() {
    let (address, root) = door(Probe::default().router(), Waits::SERVED);
    let (mut asking, _connection) = client(address, root).await;
    let request = to("POST", "/no-such-route").body(()).unwrap();
    let answer = ask(&mut asking, request, &vec![0; 8 << 20]).await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
}

/// Send `request` with `body`, end it, and read the answer whole, within [`AT_MOST`].
pub(crate) async fn ask(asking: &mut Asking, request: Request<()>, body: &[u8]) -> Answer {
    tokio::time::timeout(AT_MOST, async {
        let mut stream = asking.send_request(request).await.unwrap();
        let sent = async {
            if !body.is_empty() {
                stream.send_data(Bytes::copy_from_slice(body)).await?;
            }
            stream.finish().await
        }
        .await;
        sent_or_unread(sent);
        read_answer(&mut stream).await
    })
    .await
    .expect("an answer within its deadline")
}

/// The answer on `stream`, read whole.
pub(super) async fn read_answer(
    stream: &mut h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) -> Answer {
    let response = stream.recv_response().await.unwrap();
    let mut body = Vec::new();
    while let Some(mut part) = stream.recv_data().await.unwrap() {
        body.extend_from_slice(&part.copy_to_bytes(part.remaining()));
    }
    Answer {
        status: response.status(),
        headers: response.headers().clone(),
        body,
    }
}

/// A request of `method` on `path` of the doors.
pub(super) fn to(method: &str, path: &str) -> axum::http::request::Builder {
    Request::builder()
        .method(method)
        .uri(format!("https://{NAME}{path}"))
}

/// A varint of QUIC.
fn varint(value: usize) -> Vec<u8> {
    let value = u64::try_from(value).unwrap();
    match value {
        0..=63 => vec![u8::try_from(value).unwrap()],
        64..=16_383 => (0x4000 | u16::try_from(value).unwrap())
            .to_be_bytes()
            .to_vec(),
        _ => (0x8000_0000 | u32::try_from(value).unwrap())
            .to_be_bytes()
            .to_vec(),
    }
}

/// An integer of QPACK with an `bits`-bit prefix after the bits of `first` (RFC 7541 section
/// 5.1).
fn prefixed(out: &mut Vec<u8>, first: u8, bits: u32, value: usize) {
    let most = (1_usize << bits) - 1;
    if value < most {
        out.push(first | u8::try_from(value).unwrap());
        return;
    }
    out.push(first | u8::try_from(most).unwrap());
    let mut rest = value - most;
    while rest >= 128 {
        out.push(u8::try_from(rest % 128).unwrap() | 0x80);
        rest /= 128;
    }
    out.push(u8::try_from(rest).unwrap());
}

/// A frame of `kind` with `payload`.
fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend(varint(payload.len()));
    out.extend_from_slice(payload);
    out
}

/// A HEADERS frame of `fields`, each a literal with a literal name in QPACK (RFC 9204 section
/// 4.5.6), with no dynamic table.
fn headers(fields: &[(&str, &str)]) -> Vec<u8> {
    headers_and(fields, &[])
}

/// [`headers`], with the field lines `more`, written by hand, after them.
fn headers_and(fields: &[(&str, &str)], more: &[u8]) -> Vec<u8> {
    let mut section = vec![0x00, 0x00];
    for (name, value) in fields {
        prefixed(&mut section, 0x20, 3, name.len());
        section.extend_from_slice(name.as_bytes());
        prefixed(&mut section, 0x00, 7, value.len());
        section.extend_from_slice(value.as_bytes());
    }
    section.extend_from_slice(more);
    frame(0x01, &section)
}

/// The HEADERS frame of a request of `method` on `path`, with `extra` fields after the pseudo ones.
pub(super) fn head(method: &str, path: &str, extra: &[(&str, &str)]) -> Vec<u8> {
    let mut fields = vec![
        (":method", method),
        (":scheme", "https"),
        (":authority", NAME),
        (":path", path),
    ];
    fields.extend_from_slice(extra);
    headers(&fields)
}

/// A DATA frame of `payload`.
fn data(payload: &[u8]) -> Vec<u8> {
    frame(0x00, payload)
}

/// The code of the reset of `recv`, read to its end within [`AT_MOST`].
pub(super) async fn reset_of(recv: &mut quinn::RecvStream) -> u64 {
    let read = tokio::time::timeout(AT_MOST, recv.read_to_end(1 << 24));
    match read.await.expect("an end within its deadline") {
        Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(code))) => code.into_inner(),
        other => panic!("no reset: {other:?}"),
    }
}

/// The code that the server stopped `send` with, within [`AT_MOST`].
async fn stop_of_send(send: &mut quinn::SendStream) -> Option<u64> {
    let stopped = tokio::time::timeout(AT_MOST, send.stopped());
    stopped
        .await
        .expect("a stop within its deadline")
        .unwrap()
        .map(quinn::VarInt::into_inner)
}

/// The code that the server closed `connection` with, within [`AT_MOST`].
async fn closed_with(connection: &quinn::Connection) -> u64 {
    let closed = tokio::time::timeout(AT_MOST, connection.closed());
    match closed.await.expect("a close within its deadline") {
        quinn::ConnectionError::ApplicationClosed(close) => close.error_code.into_inner(),
        other => panic!("no close of the application: {other:?}"),
    }
}

/// The body of an answer read whole by hand: the payloads of its DATA frames, after its HEADERS
/// frame. Any other frame, or a frame cut short, fails the test.
fn body_of(answer: &[u8]) -> Vec<u8> {
    let mut rest = answer;
    let mut body = Vec::new();
    let mut heads = 0;
    while !rest.is_empty() {
        let (kind, after) = read_varint(rest);
        let (length, after) = read_varint(after);
        let length = usize::try_from(length).unwrap();
        assert!(after.len() >= length, "a frame cut short: {answer:02x?}");
        match kind {
            0x01 => heads += 1,
            0x00 => body.extend_from_slice(&after[..length]),
            other => panic!("a frame of type {other:#x}"),
        }
        rest = &after[length..];
    }
    assert_eq!(heads, 1, "{answer:02x?}");
    body
}

/// A varint of QUIC at the start of `octets`, and the octets after it.
fn read_varint(octets: &[u8]) -> (u64, &[u8]) {
    let size = 1_usize << (octets[0] >> 6);
    let mut value = u64::from(octets[0] & 0x3f);
    for octet in &octets[1..size] {
        value = (value << 8) | u64::from(*octet);
    }
    (value, &octets[size..])
}

/// Send `octets` on a new stream of `connection` and end it, and read the answer whole: it
/// begins with a HEADERS frame.
async fn answered_by_hand(connection: &quinn::Connection, octets: &[u8]) -> Vec<u8> {
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(octets).await.unwrap();
    send.finish().unwrap();
    let read = tokio::time::timeout(AT_MOST, recv.read_to_end(1 << 24));
    let answer = read.await.expect("an answer within its deadline").unwrap();
    assert_eq!(answer.first(), Some(&0x01), "{answer:02x?}");
    answer
}

/// A token that a handler holds while it runs: its drop, with the future of the handler, adds one
/// to `dropped`.
struct Held(Arc<AtomicUsize>);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// A router of the tests of the adapter alone, without the layers of the API, and what its
/// handlers saw.
#[derive(Clone, Default)]
struct Probe {
    entered: Arc<AtomicUsize>,
    dropped: Arc<AtomicUsize>,
    /// The bodies that `POST /echo` read whole, or `None` for one that broke off.
    bodies: Arc<Mutex<Vec<Option<Vec<u8>>>>>,
    /// The requests that `GET /count` answered.
    counted: Arc<AtomicUsize>,
    /// Opened by the test for `POST /gated`.
    gate: Arc<tokio::sync::Notify>,
}

/// The octets of the answer of `GET /big`.
const BIG: usize = 4 * 1024 * 1024;

impl Probe {
    fn router(&self) -> axum::Router {
        use axum::routing::{get, post};
        let probe = self.clone();
        let echo = {
            let probe = probe.clone();
            move |body: axum::body::Body| {
                let probe = probe.clone();
                async move {
                    probe.entered.fetch_add(1, Ordering::SeqCst);
                    let read = axum::body::to_bytes(body, usize::MAX).await;
                    let ok = read.is_ok();
                    probe
                        .bodies
                        .lock()
                        .unwrap()
                        .push(read.ok().map(|bytes| bytes.to_vec()));
                    match ok {
                        true => (StatusCode::OK, "read"),
                        false => (StatusCode::BAD_REQUEST, "broken"),
                    }
                }
            }
        };
        // Enters, then waits on the rest of its own body, and then for ever.
        let hold = {
            let probe = probe.clone();
            move |mut body: axum::body::Body| {
                let probe = probe.clone();
                async move {
                    use http_body_util::BodyExt as _;
                    let _held = Held(Arc::clone(&probe.dropped));
                    probe.entered.fetch_add(1, Ordering::SeqCst);
                    while let Some(Ok(_)) = body.frame().await {}
                    std::future::pending::<()>().await;
                }
            }
        };
        // Drops its body unread, enters, and answers once the test opens the gate.
        let gated = {
            let probe = probe.clone();
            move |body: axum::body::Body| {
                let probe = probe.clone();
                async move {
                    drop(body);
                    let _held = Held(Arc::clone(&probe.dropped));
                    let gate = probe.gate.notified();
                    probe.entered.fetch_add(1, Ordering::SeqCst);
                    gate.await;
                    "opened"
                }
            }
        };
        let count = {
            let probe = probe.clone();
            move || {
                let probe = probe.clone();
                async move {
                    probe.counted.fetch_add(1, Ordering::SeqCst);
                    "counted"
                }
            }
        };
        axum::Router::new()
            .route("/echo", post(echo))
            .route("/hold", post(hold.clone()).get(hold))
            .route("/gated", post(gated))
            .route("/count", get(count))
            .route("/big", get(|| async { vec![b'b'; BIG] }))
            .route(
                "/peer",
                get(
                    |axum::Extension(peer): axum::Extension<DoorPeer>| async move {
                        peer.address().to_string()
                    },
                ),
            )
            .route(
                "/connection",
                get(|| async {
                    (
                        [
                            (header::CONNECTION, "close"),
                            (axum::http::HeaderName::from_static("keep-alive"), "5"),
                            (header::UPGRADE, "h2c"),
                            (axum::http::HeaderName::from_static("x-kept"), "yes"),
                        ],
                        "kept",
                    )
                }),
            )
    }

    fn entered(&self) -> usize {
        self.entered.load(Ordering::SeqCst)
    }

    fn dropped(&self) -> usize {
        self.dropped.load(Ordering::SeqCst)
    }

    fn counted(&self) -> usize {
        self.counted.load(Ordering::SeqCst)
    }
}

/// Wait within [`AT_MOST`] until `done` holds, and say whether it did.
async fn within(done: impl Fn() -> bool) -> bool {
    crate::testing::within(AT_MOST, done).await
}

/// Each request carries the peer of its connection as [`DoorPeer`], as a TCP door gives it: the
/// address and the port of the client, on each request of the connection.
#[tokio::test]
async fn each_request_carries_the_peer_of_its_connection() {
    let (address, root) = door(Probe::default().router(), Waits::SERVED);
    let (connection, mine) = raw_with(address, root, |_| {}).await;
    let (mut driver, mut asking) = h3::client::new(h3_quinn::Connection::new(connection.clone()))
        .await
        .unwrap();
    tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    for _ in 0..2 {
        let answer = ask(&mut asking, to("GET", "/peer").body(()).unwrap(), b"").await;
        assert_eq!(answer.status, StatusCode::OK);
        let peer: SocketAddr = answer.text().parse().unwrap();
        assert_eq!(peer, mine);
    }
}

/// A body sent in parts, with empty DATA frames before, between and after them, reaches the handler
/// whole, with and without its `Content-Length` and with and without trailers, and with its parts
/// a moment apart. Break: a body that takes the `None` of an empty DATA frame for its end.
#[tokio::test]
async fn a_body_with_empty_data_frames_reaches_the_handler_whole() {
    let probe = Probe::default();
    let (address, root) = door(probe.router(), Waits::SERVED);
    let connection = raw(address, root, 8, 1 << 20).await;
    let mut expected = Vec::new();
    for (declared, trailers) in [(false, false), (true, false), (false, true), (true, true)] {
        let extra: &[(&str, &str)] = match declared {
            true => &[("content-length", "6")],
            false => &[],
        };
        let parts = [
            data(b""),
            data(b"ab"),
            data(b""),
            data(b""),
            data(b"cd"),
            data(b"ef"),
            data(b""),
        ];
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(&head("POST", "/echo", extra)).await.unwrap();
        for part in parts {
            send.write_all(&part).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        if trailers {
            send.write_all(&headers(&[("x-trailer", "1")]))
                .await
                .unwrap();
        }
        send.finish().unwrap();
        let read = tokio::time::timeout(AT_MOST, recv.read_to_end(1 << 20));
        let answer = read.await.unwrap().unwrap();
        assert_eq!(answer.first(), Some(&0x01), "{declared} {trailers}");
        expected.push(Some(b"abcdef".to_vec()));
    }
    assert_eq!(*probe.bodies.lock().unwrap(), expected);
}

/// A head that is malformed resets with `H3_MESSAGE_ERROR`, and stops the body, and the router
/// never sees it: a `Content-Length` that is not one field of 1 to 19 digits, and a field of a
/// connection (RFC 9114 sections 4.1.2 and 4.2). The controls, a length of 5, the same with
/// leading zeros, and `te: Trailers`, are answered.
#[tokio::test]
async fn a_malformed_head_resets_and_never_reaches_the_router() {
    let probe = Probe::default();
    let (address, root) = door(probe.router(), Waits::SERVED);
    let connection = raw(address, root, 8, 1 << 20).await;
    let twenty = "1".repeat(20);
    let malformed: [&[(&str, &str)]; 9] = [
        &[("content-length", "12a")],
        &[("content-length", "")],
        &[("content-length", &twenty)],
        &[("content-length", "5"), ("content-length", "5")],
        &[("content-length", "5"), ("content-length", "6")],
        &[("content-length", "5, 5")],
        &[("connection", "close")],
        &[("transfer-encoding", "chunked")],
        &[("te", "gzip")],
    ];
    for extra in malformed {
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(&[head("POST", "/echo", extra), data(b"hello")].concat())
            .await
            .unwrap();
        // No FIN, so the stop of the server finds the stream open and is read whatever the race.
        assert_eq!(reset_of(&mut recv).await, MESSAGE_ERROR, "{extra:?}");
        assert_eq!(
            stop_of_send(&mut send).await,
            Some(MESSAGE_ERROR),
            "{extra:?}"
        );
    }
    assert_eq!(probe.entered(), 0, "the router saw a malformed head");
    for extra in [
        &[("content-length", "5")][..],
        &[("content-length", "0000000000000000005")],
        &[("te", "Trailers")],
    ] {
        answered_by_hand(
            &connection,
            &[head("POST", "/echo", extra), data(b"hello")].concat(),
        )
        .await;
    }
    assert_eq!(
        *probe.bodies.lock().unwrap(),
        vec![Some(b"hello".to_vec()); 3]
    );
}

/// A body longer or shorter than its `Content-Length` resets with `H3_MESSAGE_ERROR`, and the
/// handler saw it break off, so its own answer, the 400 of a guard, never goes out. The control,
/// the length that the head declared, is answered.
#[tokio::test]
async fn a_body_of_another_length_resets_with_message_error() {
    let probe = Probe::default();
    let (address, root) = door(probe.router(), Waits::SERVED);
    let connection = raw(address, root, 8, 1 << 20).await;
    for declared in ["5", "7"] {
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        let octets = [
            head("POST", "/echo", &[("content-length", declared)]),
            data(b"abc"),
            data(b"def"),
        ];
        send.write_all(&octets.concat()).await.unwrap();
        send.finish().unwrap();
        assert_eq!(reset_of(&mut recv).await, MESSAGE_ERROR, "{declared}");
    }
    assert_eq!(*probe.bodies.lock().unwrap(), vec![None, None]);
    let octets = [
        head("POST", "/echo", &[("content-length", "6")]),
        data(b"abcdef"),
    ];
    answered_by_hand(&connection, &octets.concat()).await;
}

/// A head that is not whole by its deadline resets and stops with `H3_REQUEST_REJECTED`, which
/// tells the client that nothing ran, and the router never sees it. The connection answers on.
#[tokio::test]
async fn a_late_head_is_rejected_and_never_reaches_the_router() {
    let probe = Probe::default();
    let (address, root) = door(probe.router(), SHORT);
    let connection = raw(address, root, 8, 1 << 20).await;
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    let late = head("GET", "/count", &[]);
    send.write_all(&late[..3]).await.unwrap();
    assert_eq!(reset_of(&mut recv).await, REQUEST_REJECTED);
    assert_eq!(stop_of_send(&mut send).await, Some(REQUEST_REJECTED));
    let _ = send.write_all(&late[3..]).await;
    assert_eq!(probe.counted(), 0, "the late head reached the router");
    // The control: the same head, whole, is counted.
    answered_by_hand(&connection, &late).await;
    assert_eq!(probe.counted(), 1);
}

/// A peer that gives the server no unidirectional stream, or no credit on one, holds the setup of
/// HTTP/3: the connection closes at its deadline with `H3_EXCESSIVE_LOAD`.
#[tokio::test]
async fn a_setup_with_no_credit_closes_at_its_deadline() {
    let (address, root) = door(Probe::default().router(), SHORT);
    for (uni, window) in [(0, 1 << 20), (8, 1)] {
        let connection = raw(address, root.clone(), uni, window).await;
        assert_eq!(
            closed_with(&connection).await,
            EXCESSIVE_LOAD,
            "{uni} {window}"
        );
    }
}

/// A client that resets its request while the handler waits on the rest of the body drops the
/// handler, and the stream resets with `H3_REQUEST_CANCELLED`. The connection answers on.
#[tokio::test]
async fn a_reset_of_the_body_drops_the_handler() {
    let probe = Probe::default();
    let (address, root) = door(probe.router(), Waits::SERVED);
    let connection = raw(address, root, 8, 1 << 20).await;
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&[head("POST", "/hold", &[]), data(b"abc")].concat())
        .await
        .unwrap();
    assert!(within(|| probe.entered() == 1).await, "the handler entered");
    assert_eq!(probe.dropped(), 0);
    send.reset(quinn::VarInt::from_u64(REQUEST_CANCELLED).unwrap())
        .unwrap();
    assert!(within(|| probe.dropped() == 1).await, "the handler dropped");
    assert_eq!(reset_of(&mut recv).await, REQUEST_CANCELLED);
    answered_by_hand(&connection, &head("GET", "/peer", &[])).await;
}

/// A client that sent its whole request and then stops the answer alone drops the handler, which
/// waits after its body ended: the stop of the send half is one arm of the request. The connection
/// answers on.
#[tokio::test]
async fn a_stop_after_the_request_ended_drops_the_handler() {
    let probe = Probe::default();
    let (address, root) = door(probe.router(), Waits::SERVED);
    let connection = raw(address, root, 8, 1 << 20).await;
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&[head("POST", "/hold", &[]), data(b"abc")].concat())
        .await
        .unwrap();
    send.finish().unwrap();
    assert!(within(|| probe.entered() == 1).await, "the handler entered");
    assert_eq!(probe.dropped(), 0);
    recv.stop(quinn::VarInt::from_u64(REQUEST_CANCELLED).unwrap())
        .unwrap();
    assert!(within(|| probe.dropped() == 1).await, "the handler dropped");
    answered_by_hand(&connection, &head("GET", "/peer", &[])).await;
}

/// A connection that closes drops the handlers that wait on it.
#[tokio::test]
async fn a_closed_connection_drops_its_handlers() {
    let probe = Probe::default();
    let (address, root) = door(probe.router(), Waits::SERVED);
    let connection = raw(address, root, 8, 1 << 20).await;
    let mut kept = Vec::new();
    for _ in 0..2 {
        let (mut send, recv) = connection.open_bi().await.unwrap();
        send.write_all(&head("GET", "/hold", &[])).await.unwrap();
        send.finish().unwrap();
        kept.push((send, recv));
    }
    assert!(
        within(|| probe.entered() == 2).await,
        "the handlers entered"
    );
    assert_eq!(probe.dropped(), 0);
    connection.close(quinn::VarInt::from_u32(0), b"");
    assert!(
        within(|| probe.dropped() == 2).await,
        "the handlers dropped"
    );
}

/// A client that resets its request alone, after the handler dropped the body unread, drops the
/// handler before its gate opens, and the answer resets with `H3_REQUEST_CANCELLED`. The reset
/// comes while the handler waits on other work, so only the watch of the receive half that the body
/// gave back can see it. The connection answers on.
#[tokio::test]
async fn a_reset_after_the_body_dropped_drops_the_handler() {
    let probe = Probe::default();
    let (address, root) = door(probe.router(), Waits::SERVED);
    let connection = raw(address, root, 8, 1 << 20).await;
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&[head("POST", "/gated", &[]), data(b"abc")].concat())
        .await
        .unwrap();
    assert!(within(|| probe.entered() == 1).await, "the handler entered");
    assert_eq!(probe.dropped(), 0);
    send.reset(quinn::VarInt::from_u64(REQUEST_CANCELLED).unwrap())
        .unwrap();
    assert!(
        within(|| probe.dropped() == 1).await,
        "the handler dropped before its gate opened"
    );
    assert_eq!(reset_of(&mut recv).await, REQUEST_CANCELLED);
    probe.gate.notify_waiters();
    answered_by_hand(&connection, &head("GET", "/count", &[])).await;
}

/// A handler that drops its body unread and answers later: the body stops only after the whole
/// answer, with `H3_NO_ERROR`, and not while the handler waits. The client sends more of its body
/// while the handler waits, which the server reads and drops (RFC 9114 section 4.1). The wait of
/// 300 ms can only miss an early stop, never fail a right one.
#[tokio::test]
async fn an_answer_before_the_body_ends_stops_the_body_only_after_it() {
    let probe = Probe::default();
    let (address, root) = door(probe.router(), Waits::SERVED);
    let connection = raw(address, root, 8, 1 << 20).await;
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&[head("POST", "/gated", &[]), data(b"abc")].concat())
        .await
        .unwrap();
    assert!(within(|| probe.entered() == 1).await, "the handler entered");
    send.write_all(&data(&[b'x'; 4096])).await.unwrap();
    let early = tokio::time::timeout(Duration::from_millis(300), send.stopped()).await;
    assert!(
        early.is_err(),
        "the body stopped before the answer: {early:?}"
    );
    probe.gate.notify_waiters();
    let read = tokio::time::timeout(AT_MOST, recv.read_to_end(1 << 20));
    let answer = read.await.expect("an answer within its deadline").unwrap();
    assert_eq!(body_of(&answer), b"opened");
    assert_eq!(stop_of_send(&mut send).await, Some(NO_ERROR));
}

/// After a GOAWAY of the client, the last answer still reaches it whole: the stream stays until the
/// client has the answer, and only then does the connection close. The client takes 64 KiB of the
/// answer at a time, so most of its 4 MiB waits in the server when the GOAWAY comes.
#[tokio::test]
async fn a_goaway_lets_the_last_answer_arrive_whole() {
    let (address, root) = door(Probe::default().router(), Waits::SERVED);
    let (connection, _) = raw_with(address, root, |transport| {
        transport.stream_receive_window(quinn::VarInt::from_u32(64 * 1024));
    })
    .await;
    let (mut driver, mut asking) = h3::client::new(h3_quinn::Connection::new(connection.clone()))
        .await
        .unwrap();
    let (going, gone) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = gone.await;
        let _ = driver.shutdown(0).await;
        std::future::poll_fn(|cx| driver.poll_close(cx)).await
    });
    let read = tokio::time::timeout(AT_MOST, async {
        let mut stream = asking
            .send_request(to("GET", "/big").body(()).unwrap())
            .await
            .unwrap();
        stream.finish().await.unwrap();
        let response = stream.recv_response().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let _ = going.send(());
        let mut length = 0;
        while let Some(part) = stream.recv_data().await.unwrap() {
            length += part.remaining();
        }
        length
    });
    assert_eq!(read.await.expect("the answer within its deadline"), BIG);
    assert_eq!(closed_with(&connection).await, NO_ERROR);
}

/// A delivery of the watch that is not taken by its deadline drops its bytes at once, and its
/// stream resets with `H3_REQUEST_CANCELLED`, while a send of it waits for the credit of the
/// stream. Another request of the same connection is answered.
#[tokio::test]
async fn a_delivery_past_its_deadline_resets_its_stream_alone() {
    let stall = crate::testing::Stall::new(Duration::from_millis(300));
    let (address, root) = door(stall.router(), Waits::SERVED);
    let (mut asking, _connection) = client(address, root).await;
    let mut stream = asking
        .send_request(to("GET", "/page").body(()).unwrap())
        .await
        .unwrap();
    stream.finish().await.unwrap();
    let response = tokio::time::timeout(AT_MOST, stream.recv_response()).await;
    assert_eq!(response.unwrap().unwrap().status(), StatusCode::OK);
    assert!(
        within(|| stall.page().upgrade().is_none()).await,
        "the bytes of the page went back"
    );
    let ended = tokio::time::timeout(AT_MOST, async {
        loop {
            match stream.recv_data().await {
                Ok(Some(_)) => {}
                other => return other.map(|_| ()),
            }
        }
    });
    match ended.await.expect("an end within its deadline") {
        Err(h3::error::StreamError::RemoteTerminate { code }) => {
            assert_eq!(code, Code::H3_REQUEST_CANCELLED);
        }
        other => panic!("not a reset: {other:?}"),
    }
    let answer = ask(&mut asking, to("GET", "/ok").body(()).unwrap(), b"").await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.text(), "ok");
}

/// An answer loses the fields that only a connection of HTTP/1.1 carries, and keeps the others.
#[tokio::test]
async fn an_answer_loses_the_fields_of_a_connection() {
    let (address, root) = door(Probe::default().router(), Waits::SERVED);
    let (mut asking, _connection) = client(address, root).await;
    let answer = ask(&mut asking, to("GET", "/connection").body(()).unwrap(), b"").await;
    assert_eq!(answer.status, StatusCode::OK);
    for name in ["connection", "keep-alive", "upgrade"] {
        assert!(answer.headers.get(name).is_none(), "{name}");
    }
    assert_eq!(answer.headers["x-kept"], "yes");
    assert_eq!(answer.text(), "kept");
}

/// A peer in the IPv4-mapped form, which an endpoint of both families sees for an IPv4 client, is
/// closed with `H3_NO_ERROR` before any request, as a TCP door closes it. Where this host has no
/// IPv6, the test passes and says so.
#[tokio::test]
async fn a_peer_in_the_mapped_form_is_closed() {
    let Ok(socket) = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None) else {
        eprintln!("skipped: this machine has no IPv6");
        return;
    };
    let any: SocketAddr = "[::]:0".parse().unwrap();
    if socket.set_only_v6(false).is_err() || socket.bind(&any.into()).is_err() {
        eprintln!("skipped: this machine has no socket of both families");
        return;
    }
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let probe = Probe::default();
    let (address, root) = door_on(socket.into(), probe.router(), Waits::SERVED);
    let ipv4 = SocketAddr::from(([127, 0, 0, 1], address.port()));
    let connection = raw(ipv4, root.clone(), 8, 1 << 20).await;
    assert_eq!(closed_with(&connection).await, NO_ERROR);
    let counted = r#"dns_api_forged_peers_total{door="console"} 1"#;
    assert!(
        within(|| metrics.render().contains(counted)).await,
        "{}",
        metrics.render()
    );
    assert_eq!(probe.counted(), 0);
    // The control: a client of IPv6 on the same door is answered.
    let native = SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], address.port()));
    let connection = raw(native, root, 8, 1 << 20).await;
    answered_by_hand(&connection, &head("GET", "/count", &[])).await;
    assert_eq!(probe.counted(), 1);
}

/// The length of a body, held to its `Content-Length`, over every split of a body of 6 octets into
/// parts, with up to two empty parts anywhere, a declared length of none, 5, 6 or 7, and a break
/// before each event or none. The oracle walks the octets one by one.
#[test]
fn the_length_of_a_body_holds_its_declared_length_at_every_split() {
    const BODY: usize = 6;
    let mut cases = 0;
    for cuts in 0_u32..(1 << (BODY - 1)) {
        let mut parts = Vec::new();
        let mut run = 1;
        for at in 0..BODY - 1 {
            if cuts & (1 << at) != 0 {
                parts.push(run);
                run = 0;
            }
            run += 1;
        }
        parts.push(run);
        for empties in 0..=2 {
            for first in 0..=parts.len() {
                for second in first..=parts.len() {
                    let mut split = parts.clone();
                    if empties >= 2 {
                        split.insert(second, 0);
                    }
                    if empties >= 1 {
                        split.insert(first, 0);
                    }
                    for declared in [None, Some(5_u64), Some(6), Some(7)] {
                        for broken in (0..=split.len()).map(Some).chain([None]) {
                            check_length(&split, declared, broken);
                            cases += 1;
                        }
                    }
                }
            }
        }
    }
    assert!(cases > 1000, "{cases}");
}

/// Run one case of [`the_length_of_a_body_holds_its_declared_length_at_every_split`].
fn check_length(split: &[usize], declared: Option<u64>, broken: Option<usize>) {
    let mut length = Length::new(declared);
    // The oracle: octet by octet, the first octet past the declared length is malformed.
    let mut seen = 0_u64;
    let mut expected = None;
    let mut got = None;
    for (index, part) in split.iter().enumerate() {
        if broken == Some(index) {
            expected = expected.or(Some(Outcome::Cancelled));
            got = got.or(length.step(Event::Broken));
            break;
        }
        for _ in 0..*part {
            seen += 1;
            if declared.is_some_and(|declared| seen > declared) {
                expected = expected.or(Some(Outcome::Malformed));
            }
        }
        let step = length.step(Event::Part(*part));
        got = got.or(step);
        assert_eq!(
            got, expected,
            "{split:?} {declared:?} {broken:?} at {index}"
        );
    }
    if broken.is_none_or(|broken| broken == split.len()) {
        let end = match broken {
            Some(_) => Outcome::Cancelled,
            None if declared.is_some_and(|declared| declared != seen) => Outcome::Malformed,
            None => Outcome::Ended,
        };
        expected = expected.or(Some(end));
        let event = match broken {
            Some(_) => Event::Broken,
            None => Event::End,
        };
        got = got.or(length.step(event));
    }
    assert_eq!(got, expected, "{split:?} {declared:?} {broken:?}");
    // An outcome is final: every later event gives it again.
    for event in [Event::Part(1), Event::End, Event::Broken] {
        assert_eq!(length.step(event), got, "{split:?} {declared:?} {broken:?}");
    }
}

/// The table of console files of the tests: each body is its path.
static TABLE: [console_files::File; 2] = [
    console_files::File {
        path: "404.html",
        body: b"404.html",
        content_type: "text/html; charset=utf-8",
        etag: "\"t404\"",
    },
    console_files::File {
        path: "index.html",
        body: b"index.html",
        content_type: "text/html; charset=utf-8",
        etag: "\"tindex\"",
    },
];

/// The policy of the console files of the tests.
const POLICY: &str = "default-src 'self'; script-src 'self' 'sha256-AAAA'; frame-ancestors 'none'";

static FILES: console_files::Files = match console_files::Files::new(&TABLE, POLICY) {
    Some(files) => files,
    None => panic!("the table of the tests is out of order"),
};

/// A door of HTTP/3 with the router of a door of `console_listen` on a served state: the files of
/// the console, and the API under `/api` with its layers. No layer of a test puts a peer in: the
/// adapter does.
pub(super) fn console_door(
    waits: Waits,
) -> (
    tempfile::TempDir,
    crate::ApiState,
    Arc<config::ConfigManager>,
    SocketAddr,
    CertificateDer<'static>,
) {
    let (dir, state, manager, _token) = crate::testing::served();
    let (address, root) = door(crate::console::router(state.clone(), &FILES), waits);
    (dir, state, manager, address, root)
}

/// A page of the console comes with the policy of its table and its body, and a read of the API on
/// the same connection comes with the headers of the API: the remote layer found the peer that
/// the adapter put in, or it answered 500 `no-peer`.
#[tokio::test]
async fn a_page_and_a_read_of_the_api_answer_as_over_tcp() {
    let (_dir, _state, _manager, address, root) = console_door(Waits::SERVED);
    let (mut asking, _connection) = client(address, root).await;
    let page = ask(&mut asking, to("GET", "/").body(()).unwrap(), b"").await;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page.headers[header::CONTENT_SECURITY_POLICY], POLICY);
    assert_eq!(page.body, b"index.html");
    let read = ask(
        &mut asking,
        to("GET", "/api/server")
            .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
            .body(())
            .unwrap(),
        b"",
    )
    .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.text());
    assert_eq!(
        read.headers[header::CONTENT_SECURITY_POLICY],
        "default-src 'none'; frame-ancestors 'none'"
    );
}

/// A login of `tester` with `password`.
pub(super) fn login(password: &str) -> Vec<u8> {
    serde_json::json!({"user": "tester", "password": password})
        .to_string()
        .into_bytes()
}

/// A POST under the limit of its route is answered, with and without its length. Over the limit,
/// declared or streamed, it gets the whole 413 of the guard: the answer goes out before the rest of
/// the body, which stops only then.
#[tokio::test]
async fn a_post_under_its_limit_is_answered_and_one_over_it_gets_413() {
    let (_dir, _state, _manager, address, root) = console_door(Waits::SERVED);
    let (mut asking, _connection) = client(address, root).await;
    let body = login("a long enough passphrase");
    for declared in [true, false] {
        let mut request = to("POST", "/api/session").header("content-type", "application/json");
        if declared {
            request = request.header("content-length", body.len());
        }
        let answer = ask(&mut asking, request.body(()).unwrap(), &body).await;
        assert_eq!(
            answer.status,
            StatusCode::OK,
            "{declared}: {}",
            answer.text()
        );
        assert!(answer.headers.contains_key(header::SET_COOKIE));
    }
    let limit = crate::guard::SMALL_BODY;
    let declared = to("POST", "/api/session")
        .header("content-type", "application/json")
        .header("content-length", limit + 1)
        .body(())
        .unwrap();
    let mut stream = asking.send_request(declared).await.unwrap();
    let answer = tokio::time::timeout(AT_MOST, read_answer(&mut stream))
        .await
        .unwrap();
    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(
        answer.text().contains("body-too-large"),
        "{}",
        answer.text()
    );

    let streamed = to("POST", "/api/session")
        .header("content-type", "application/json")
        .body(())
        .unwrap();
    let mut stream = asking.send_request(streamed).await.unwrap();
    // The send can fail once the server stopped the body, after its answer.
    let sending = stream.send_data(Bytes::from(vec![b' '; limit + 1]));
    let _ = tokio::time::timeout(AT_MOST, sending).await;
    let answer = tokio::time::timeout(AT_MOST, read_answer(&mut stream))
        .await
        .unwrap();
    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(
        answer.text().contains("body-too-large"),
        "{}",
        answer.text()
    );
}

/// A body that is not whole at the end of the time of a body gets the whole 408 of the guard. The time
/// is a short one of this test.
#[tokio::test]
async fn a_body_too_slow_gets_408() {
    let (_dir, mut state, _manager, _token) = crate::testing::served();
    let (wait, server) = (Duration::from_millis(500), state.waits);
    state.waits = crate::Waits::of_a_test(wait, server.change(), server.request());
    let (address, root) = door(crate::console::router(state, &FILES), Waits::SERVED);
    let (mut asking, _connection) = client(address, root).await;
    let request = to("POST", "/api/session")
        .header("content-type", "application/json")
        .header("content-length", 100)
        .body(())
        .unwrap();
    let mut stream = asking.send_request(request).await.unwrap();
    stream.send_data(Bytes::from_static(b"{")).await.unwrap();
    let answer = tokio::time::timeout(AT_MOST, read_answer(&mut stream))
        .await
        .unwrap();
    assert_eq!(answer.status, StatusCode::REQUEST_TIMEOUT);
    assert!(answer.text().contains("body-too-slow"), "{}", answer.text());
}

/// A body of another length than its head declared breaks off in the guard of the body, whose 400
/// is ready in the same poll as the outcome of the body: the stream resets with
/// `H3_MESSAGE_ERROR`, and the 400 never goes out.
#[tokio::test]
async fn a_body_of_another_length_wins_over_the_400_of_the_guard() {
    let (_dir, _state, _manager, address, root) = console_door(Waits::SERVED);
    let connection = raw(address, root, 8, 1 << 20).await;
    let body = login("a wrong passphrase");
    for declared in [body.len() - 1, body.len() + 1] {
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        let declared = declared.to_string();
        let fields = [
            ("content-type", "application/json"),
            ("content-length", declared.as_str()),
        ];
        send.write_all(&[head("POST", "/api/session", &fields), data(&body)].concat())
            .await
            .unwrap();
        send.finish().unwrap();
        assert_eq!(reset_of(&mut recv).await, MESSAGE_ERROR, "{declared}");
    }
}

/// A body that the guard never reads, past its declared limit, stops only after the whole 413
/// went out, and with `H3_NO_ERROR` (RFC 9114 section 4.1). Break: a body that drops its receive
/// half with itself, which the glue stops with `H3_REQUEST_CANCELLED` before the answer.
#[tokio::test]
async fn a_body_left_unread_stops_with_no_error_after_the_answer() {
    let (_dir, _state, _manager, address, root) = console_door(Waits::SERVED);
    let connection = raw(address, root, 8, 1 << 20).await;
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    let past = (crate::guard::SMALL_BODY + 1).to_string();
    let fields = [
        ("content-type", "application/json"),
        ("content-length", past.as_str()),
    ];
    send.write_all(&head("POST", "/api/session", &fields))
        .await
        .unwrap();
    let read = tokio::time::timeout(AT_MOST, recv.read_to_end(1 << 20));
    let answer = read.await.expect("an answer within its deadline").unwrap();
    let problem: serde_json::Value = serde_json::from_slice(&body_of(&answer)).unwrap();
    assert_eq!(problem["type"], "/problems/body-too-large", "{problem}");
    assert_eq!(problem["status"], 413, "{problem}");
    assert_eq!(stop_of_send(&mut send).await, Some(NO_ERROR));
}

/// Pseudo-header fields that `h3` folds before the adapter sees them reset with `H3_MESSAGE_ERROR`,
/// and the router never sees them: two of one, one after a regular field, `:status` in a request,
/// and one that RFC 9114 does not define (section 4.3). The control, the same head whole and in
/// order, is counted.
#[tokio::test]
async fn malformed_pseudo_headers_reset_and_never_reach_the_router() {
    let probe = Probe::default();
    let (address, root) = door(probe.router(), Waits::SERVED);
    let connection = raw(address, root, 8, 1 << 20).await;
    let valid = [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", NAME),
        (":path", "/count"),
    ];
    let with = |extra: &[(&'static str, &'static str)]| {
        let mut fields = valid.to_vec();
        fields.extend_from_slice(extra);
        fields
    };
    let after_regular = vec![
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", NAME),
        ("x-a", "1"),
        (":path", "/count"),
    ];
    for fields in [
        with(&[(":path", "/peer")]),
        with(&[(":method", "GET")]),
        after_regular,
        with(&[(":status", "200")]),
        with(&[(":foo", "1")]),
    ] {
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(&headers(&fields)).await.unwrap();
        assert_eq!(reset_of(&mut recv).await, MESSAGE_ERROR, "{fields:?}");
        assert_eq!(
            stop_of_send(&mut send).await,
            Some(MESSAGE_ERROR),
            "{fields:?}"
        );
    }
    // Each `:status` of the static table of QPACK, at 24 to 28 and 63 to 71, indexed and as the
    // name of a literal.
    for index in (24_u8..=28).chain(63..=71) {
        let indexed = match index {
            0..=62 => vec![0xc0 | index],
            _ => vec![0xff, index - 63],
        };
        let named = vec![0x5f, index - 15, 0x03, b'2', b'0', b'0'];
        for line in [indexed, named] {
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(&headers_and(&valid, &line)).await.unwrap();
            assert_eq!(
                reset_of(&mut recv).await,
                MESSAGE_ERROR,
                "{index} {line:02x?}"
            );
        }
    }
    assert_eq!(probe.counted(), 0, "the router saw a malformed head");
    answered_by_hand(&connection, &headers(&with(&[("x-a", "1")]))).await;
    assert_eq!(probe.counted(), 1);
}

/// A varint of QUIC at the start of `octets`, and the octets after it, or `None` where it is cut.
fn varint_at(octets: &[u8]) -> Option<(u64, &[u8])> {
    let size = 1_usize << (octets.first()? >> 6);
    let head = octets.get(..size)?;
    let value = head[1..]
        .iter()
        .fold(u64::from(head[0] & 0x3f), |value, octet| {
            (value << 8) | u64::from(*octet)
        });
    Some((value, &octets[size..]))
}

/// Whether `octets` are whole frames, none cut short.
fn whole_frames(octets: &[u8]) -> bool {
    let mut rest = octets;
    while !rest.is_empty() {
        let Some((_, after)) = varint_at(rest) else {
            return false;
        };
        let Some((length, after)) = varint_at(after) else {
            return false;
        };
        let Some(next) = after.get(usize::try_from(length).unwrap()..) else {
            return false;
        };
        rest = next;
    }
    true
}

/// A 431 that `h3` writes itself, before the head of its request resolved, and that the deadline
/// of the head cuts in the middle of its frame, resets with `H3_REQUEST_REJECTED`: it never ends
/// with FIN, which would give the client a cut frame for an answer. The client
/// gives the connection a window of 1 to 48 octets and reads nothing before the deadline, so at
/// some window the setup of the server fits and the 431 does not.
#[tokio::test]
async fn a_cut_answer_of_h3_resets_and_never_ends_with_fin() {
    let (address, root) = door(Probe::default().router(), SHORT);
    let big = "v".repeat(16 * 1024);
    let mut fields = vec![
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", NAME),
        (":path", "/count"),
    ];
    fields.push(("x-big", big.as_str()));
    let octets = headers(&fields);
    let mut runs = tokio::task::JoinSet::new();
    for window in 1..=48_u32 {
        let (root, octets) = (root.clone(), octets.clone());
        runs.spawn(async move {
            let (connection, _) = raw_with(address, root, |transport| {
                transport.receive_window(quinn::VarInt::from_u32(window));
            })
            .await;
            let Ok((mut send, mut recv)) = connection.open_bi().await else {
                return (window, None);
            };
            if send.write_all(&octets).await.is_err() {
                return (window, None);
            }
            // Past the deadline of the head, so the server decided before this reads anything.
            tokio::time::sleep(SHORT.head * 2).await;
            let read = tokio::time::timeout(AT_MOST, recv.read_to_end(1 << 20)).await;
            (window, Some(read.expect("an end within its deadline")))
        });
    }
    let mut rejected = 0;
    while let Some(run) = runs.join_next().await {
        let (window, read) = run.unwrap();
        match read {
            Some(Ok(octets)) => assert!(
                whole_frames(&octets),
                "a cut frame ended with FIN at a window of {window}: {octets:02x?}"
            ),
            Some(Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(code)))) => {
                assert_eq!(code.into_inner(), REQUEST_REJECTED, "{window}");
                rejected += 1;
            }
            // A setup that did not fit the window: the connection closed.
            Some(Err(_)) | None => {}
        }
    }
    assert!(rejected > 0, "no window cut the 431");
}

/// A value that writes its name to `order` when it drops.
struct Mark(
    std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>,
    &'static str,
);

impl Drop for Mark {
    fn drop(&mut self) {
        self.0.lock().unwrap().push(self.1);
    }
}

/// The task of a request drops all that its request owns, a stream among it, before what it holds
/// of its connection, whether the request had started or not. Break: the fields of `Holding` the
/// other way round.
#[test]
fn a_request_task_drops_its_work_before_what_it_holds() {
    for started in [false, true] {
        let order = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let stream = Mark(std::sync::Arc::clone(&order), "stream");
        let mut task = Holding {
            work: Box::pin(async move {
                let _stream = stream;
                std::future::pending::<()>().await;
            }),
            _kept: std::sync::Arc::new(Mark(std::sync::Arc::clone(&order), "kept")),
        };
        if started {
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(Pin::new(&mut task).poll(&mut context).is_pending());
        }
        drop(task);
        assert_eq!(
            *order.lock().unwrap(),
            ["stream", "kept"],
            "started: {started}"
        );
    }
}

/// A stop that the door published is read before a bound is made from it, with no wait: a deadline
/// in the past is taken as it is, and a door that dropped its sender gives the drain of the
/// connection. So the timer of a setup that wins its race with the watch cannot hide a deadline of
/// the door that came first. Break: no read of the published stop.
#[tokio::test]
async fn a_published_stop_is_read_before_a_bound() {
    let past = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .expect("a second after the start of the clock");
    let (published, closing) = tokio::sync::watch::channel(Some(past));
    let mut stop = Stop {
        closing,
        by: None,
        drain: Duration::from_secs(10),
    };
    stop.look();
    assert_eq!(stop.by, Some(past));
    let before = Instant::now();
    let (dropped, closing) = tokio::sync::watch::channel(None);
    drop(dropped);
    let mut stop = Stop {
        closing,
        by: None,
        drain: Duration::from_secs(10),
    };
    stop.look();
    let by = stop.by.expect("a door that dropped its sender stopped");
    assert!(by >= before + Duration::from_secs(10));
    drop(published);
}

/// A leased page of the query log that a stream of HTTP/3 does not take within its deadline
/// gives the lease of its read back by the deadline: the client grants each stream 64 KiB and
/// reads no byte of a page of 1,000 long rows. The glue copies each chunk into quinn, so the
/// source alone holds the lease while the stream waits for credit. The lease is out before the
/// deadline, and goes at it, as the stream resets with `H3_REQUEST_CANCELLED`. Break: hold a
/// leased body out of the watch of its connection, and the lease stays.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread")]
async fn a_leased_page_not_taken_in_time_gives_its_lease_back_on_http3() {
    const DEADLINE: Duration = Duration::from_secs(2);
    let (_dir, running) = crate::testing::filled_log().await;
    let app = crate::testing::leased_router(running.store.clone(), DEADLINE);
    let (address, root) = door(app, Waits::SERVED);
    let leases = || query_log::testing::leases(&running.store).unwrap();
    let connection = raw(address, root, 3, 64 * 1024).await;
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    let sent = std::time::Instant::now();
    send.write_all(&head("GET", "/leased", &[])).await.unwrap();
    send.finish().unwrap();
    tokio::time::sleep(DEADLINE / 4).await;
    assert!(
        leases() > 0,
        "the page went out before its deadline, so the test holds nothing back"
    );
    assert!(
        within(|| leases() == 0).await,
        "the lease is out past its bound"
    );
    let given = sent.elapsed();
    assert!(given >= DEADLINE, "the lease went after {given:?}");
    assert!(
        given < DEADLINE + Duration::from_secs(2),
        "the lease went past its deadline: {given:?}"
    );
    assert_eq!(reset_of(&mut recv).await, REQUEST_CANCELLED);
}

/// A leased page of the query log that the client reads to its end over HTTP/3: the status, the
/// whole page, the lease back once the peer acknowledged the answer, and no panic of the task of
/// the request, which reads the stop of the answer once. Break: keep the stop after the wait that
/// read it, and the task polls the finished future again and panics.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_leased_page_read_to_its_end_gives_its_lease_back_with_no_panic() {
    let (kept, _guard) = crate::testing::capture();
    let (_dir, running) = crate::testing::filled_log().await;
    let app = crate::testing::leased_router(running.store.clone(), Duration::from_secs(20));
    let (address, root) = door(app, Waits::SERVED);
    let leases = || query_log::testing::leases(&running.store).unwrap();
    let (mut asking, _connection) = client(address, root).await;
    let answer = ask(&mut asking, to("GET", "/leased").body(()).unwrap(), &[]).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
    let page: serde_json::Value = serde_json::from_slice(&answer.body).unwrap();
    assert_eq!(page["rows"].as_array().map(Vec::len), Some(1000));
    assert!(within(|| leases() == 0).await, "the lease is still out");
    // The task of the request ends after the stop of its answer, and its reap logs a panic.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let logged = kept.text();
    assert!(!logged.contains("a request of HTTP/3 panicked"), "{logged}");
}

/// A relay of UDP between one client and a door, which goes mute by itself once it passed a set
/// count of octets of the door: it drops each later datagram of the client, so the door gets no
/// acknowledgment of what it sent. The relay counts and drops in one task, so the point where it
/// goes mute does not depend on when the task of a test runs.
#[cfg(debug_assertions)]
struct Muting {
    address: SocketAddr,
    /// The octets of the door to pass before the relay is mute, or `usize::MAX` until
    /// [`Muting::mute_after`] sets them.
    left: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

#[cfg(debug_assertions)]
impl Muting {
    async fn to(door: SocketAddr) -> Self {
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let address = socket.local_addr().unwrap();
        let left = Arc::new(AtomicUsize::new(usize::MAX));
        let task = tokio::spawn({
            let left = Arc::clone(&left);
            async move {
                let mut client = None;
                let mut buffer = vec![0_u8; 65_536];
                while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
                    let to = match from == door {
                        true => match client {
                            Some(client) => {
                                // An error says that no count is set, so there is none to lower.
                                let _ =
                                    left.try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                                        (left != usize::MAX).then(|| left.saturating_sub(length))
                                    });
                                client
                            }
                            None => continue,
                        },
                        false if left.load(Ordering::SeqCst) == 0 => continue,
                        false => {
                            client = Some(from);
                            door
                        }
                    };
                    let _ = socket.send_to(&buffer[..length], to).await;
                }
            }
        });
        Self {
            address,
            left,
            task,
        }
    }

    /// Go mute once `octets` more of the door passed.
    fn mute_after(&self, octets: usize) {
        self.left.store(octets, Ordering::SeqCst);
    }

    fn is_mute(&self) -> bool {
        self.left.load(Ordering::SeqCst) == 0
    }
}

#[cfg(debug_assertions)]
impl Drop for Muting {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A leased page whose whole answer and its end went into quinn, while the peer acknowledges
/// none of its last data: the lease stays out until the deadline, past the end of the write,
/// and goes back at it, after the stream resets, also after its end. The client grants the whole
/// page, so the door writes it at once, and the relay drops each datagram of the client once it
/// passed [`PASSED`] octets of the door, a small part of the page, so the end never reaches the
/// client: a client that had it could read the page to its end before the reset came. Breaks: let
/// the lease go with the last chunk that quinn copied, and it goes before the deadline. Keep a
/// reset after the end from going out, and the client gets no reset.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread")]
async fn a_leased_page_whose_end_is_not_acknowledged_keeps_its_lease_to_its_deadline() {
    const DEADLINE: Duration = Duration::from_secs(2);
    // More than one flight of a new connection, so the first octet of the answer is among them,
    // and far less than the page of [`crate::testing::filled_log`], some hundreds of kilobytes.
    const PASSED: usize = 32 * 1024;
    let (_dir, running) = crate::testing::filled_log().await;
    let app = crate::testing::leased_router(running.store.clone(), DEADLINE);
    let (address, root) = door(app, Waits::SERVED);
    let leases = || query_log::testing::leases(&running.store).unwrap();
    let relay = Muting::to(address).await;
    let (connection, _) = raw_with(relay.address, root, |transport| {
        transport
            .max_concurrent_uni_streams(quinn::VarInt::from_u32(3))
            .stream_receive_window(quinn::VarInt::from_u32(16 << 20))
            .receive_window(quinn::VarInt::from_u32(32 << 20));
    })
    .await;
    // Set before the request, which passes before the door has anything of its answer to send.
    relay.mute_after(PASSED);
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    let sent = std::time::Instant::now();
    send.write_all(&head("GET", "/leased", &[])).await.unwrap();
    send.finish().unwrap();
    let mut first = [0_u8; 1];
    tokio::time::timeout(AT_MOST, recv.read_exact(&mut first))
        .await
        .expect("a first octet within its deadline")
        .unwrap();
    tokio::time::sleep(DEADLINE / 2).await;
    assert!(relay.is_mute(), "the answer is too short to mute the relay");
    assert!(
        leases() > 0,
        "the lease went before the peer acknowledged the answer"
    );
    assert!(
        within(|| leases() == 0).await,
        "the lease is out past its bound"
    );
    let given = sent.elapsed();
    assert!(given >= DEADLINE, "the lease went after {given:?}");
    assert!(
        given < DEADLINE + Duration::from_secs(2),
        "the lease went past its deadline: {given:?}"
    );
    assert_eq!(reset_of(&mut recv).await, REQUEST_CANCELLED);
}
