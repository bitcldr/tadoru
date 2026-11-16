//! The tests of the glue of `h3` over quinn, and the servers of HTTP/3 that the tests of the client
//! (`crate::http3`) ask.
//!
//! A raw server writes the octets of HTTP/3 and QPACK by hand, where a test must break a rule that a
//! server of `h3` keeps. The QPACK of these octets is a field section with no dynamic table: each
//! field a literal with a literal name (RFC 9204 section 4.5.6).

use std::net::SocketAddr;
use std::pin::pin;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use bytes::Buf;
use h3::ConnectionState;
use quinn::{Endpoint, ServerConfig};
use rustls::RootCertStore;
use tokio::sync::{mpsc, oneshot};

use super::*;
use crate::TlsClients;

/// The name of the certificate of the test servers.
pub(crate) const NAME: &str = "h3.example.test";

/// The longest that a test waits for a step that must come.
pub(crate) const LIMIT: Duration = Duration::from_secs(10);

/// `future` polled once, with a waker that does nothing: its output where it is ready at once.
pub(crate) fn ready_now<F: Future>(future: F) -> Option<F::Output> {
    let mut future = pin!(future);
    let mut context = Context::from_waker(std::task::Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

/// A QUIC server on loopback, whose connections arrive on `connections` for the test to serve.
pub(crate) struct Raw {
    pub(crate) socket: SocketAddr,
    pub(crate) roots: RootCertStore,
    pub(crate) connections: mpsc::UnboundedReceiver<quinn::Connection>,
    /// The connections that the server accepted.
    pub(crate) accepted: Arc<AtomicUsize>,
}

/// A server that offers `alpn`, with `transport`: what it lets the client open, and its windows.
pub(crate) fn raw(alpn: &[&[u8]], transport: TransportConfig) -> Raw {
    raw_with(alpn, transport, None)
}

/// A server like [`raw`] whose first handshake waits until `gate` opens, so a test can act while
/// the connect of a client is under way.
pub(crate) fn raw_gated(alpn: &[&[u8]], gate: oneshot::Receiver<()>) -> Raw {
    raw_with(alpn, TransportConfig::default(), Some(gate))
}

fn raw_with(
    alpn: &[&[u8]],
    transport: TransportConfig,
    mut gate: Option<oneshot::Receiver<()>>,
) -> Raw {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec![NAME.to_owned()]).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    let certificate = params.self_signed(&key).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate.der().clone()).unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(crate::crypto::tls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
    tls.alpn_protocols = alpn.iter().map(|alpn| alpn.to_vec()).collect();
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).unwrap();
    let mut config = ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(Arc::new(transport));
    let endpoint = Endpoint::server(config, SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let socket = endpoint.local_addr().unwrap();
    let (sender, connections) = mpsc::unbounded_channel();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            if let Some(gate) = gate.take() {
                let _ = gate.await;
            }
            if let Ok(connection) = incoming.await {
                count.fetch_add(1, Ordering::SeqCst);
                if sender.send(connection).is_err() {
                    return;
                }
            }
        }
    });
    Raw {
        socket,
        roots,
        connections,
        accepted,
    }
}

/// A connection to `server` from an endpoint of its own, with the configuration of HTTP/3.
async fn connect(server: &Raw) -> quinn::Connection {
    let clients = TlsClients::new(server.roots.clone()).unwrap();
    let endpoint = Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    endpoint
        .connect_with(
            client_config(Arc::clone(clients.quic_http3())),
            server.socket,
            NAME,
        )
        .unwrap()
        .await
        .unwrap()
}

type Driver = h3::client::Connection<Connection, Bytes>;
type Sender = h3::client::SendRequest<Opener, Bytes>;

/// The client of `h3` on the glue over `connection`, built by [`builder`].
async fn client(connection: quinn::Connection) -> (Driver, Sender) {
    builder()
        .build::<_, _, Bytes>(Connection::new(connection))
        .await
        .unwrap()
}

/// The same, with its driver in a task of its own, which ends with the error that closed it.
async fn driven(
    connection: quinn::Connection,
) -> (Sender, tokio::task::JoinHandle<h3::error::ConnectionError>) {
    let (mut driver, sender) = client(connection).await;
    let driving =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    (sender, driving)
}

/// A POST of a DNS query, as the client sends one.
pub(crate) fn post() -> http::Request<()> {
    http::Request::post(format!("https://{NAME}/dns-query"))
        .header(http::header::CONTENT_TYPE, "application/dns-message")
        .body(())
        .unwrap()
}

/// The QUIC variable-length integer of `value` (RFC 9000 section 16).
pub(crate) fn varint(value: u64) -> Vec<u8> {
    match value {
        0..=63 => vec![u8::try_from(value).unwrap()],
        64..=16383 => (0x4000 | u16::try_from(value).unwrap())
            .to_be_bytes()
            .to_vec(),
        16384..=0x3fff_ffff => (0x8000_0000 | u32::try_from(value).unwrap())
            .to_be_bytes()
            .to_vec(),
        _ => (0xc000_0000_0000_0000 | value).to_be_bytes().to_vec(),
    }
}

/// A frame of HTTP/3: its type, its length and its payload (RFC 9114 section 7.1).
pub(crate) fn frame(kind: u64, payload: &[u8]) -> Vec<u8> {
    let mut frame = varint(kind);
    frame.extend(varint(payload.len() as u64));
    frame.extend_from_slice(payload);
    frame
}

/// A QPACK integer with a prefix of `bits` bits under `flags` (RFC 9204 section 4.1.1).
fn qpack_integer(bits: u32, flags: u8, value: usize) -> Vec<u8> {
    let most = (1usize << bits) - 1;
    if value < most {
        return vec![flags | u8::try_from(value).unwrap()];
    }
    let mut out = vec![flags | u8::try_from(most).unwrap()];
    let mut rest = value - most;
    while rest >= 128 {
        out.push(u8::try_from(rest % 128).unwrap() | 0x80);
        rest /= 128;
    }
    out.push(u8::try_from(rest).unwrap());
    out
}

/// A HEADERS frame of `fields`, each a literal with a literal name and no Huffman code. Its decoded
/// size is the sum of each name, each value and 32 (RFC 9114 section 4.2.2).
pub(crate) fn headers(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
    // No dynamic table: a Required Insert Count of 0 and a Delta Base of 0.
    let mut section = vec![0, 0];
    for (name, value) in fields {
        section.extend(qpack_integer(3, 0x20, name.len()));
        section.extend_from_slice(name);
        section.extend(qpack_integer(7, 0, value.len()));
        section.extend_from_slice(value);
    }
    frame(0x01, &section)
}

/// The HEADERS of a 200 of the media type of DNS.
pub(crate) fn ok_headers() -> Vec<u8> {
    headers(&[
        (b":status", b"200"),
        (b"content-type", b"application/dns-message"),
    ])
}

/// The start of a control stream of a server: its type and an empty SETTINGS (RFC 9114 section
/// 6.2.1).
pub(crate) fn control() -> Vec<u8> {
    let mut stream = varint(0x00);
    stream.extend(frame(0x04, &[]));
    stream
}

/// The header of an unknown frame of `length` octets, which `h3` buffers whole and skips. 0x21 is
/// a reserved type (RFC 9114 section 7.2.8).
pub(crate) fn unknown_head(length: u64) -> Vec<u8> {
    let mut head = varint(0x21);
    head.extend(varint(length));
    head
}

/// Write chunks of 4 KiB on `send` until a write fails, and answer how many octets went out.
async fn flood(send: &mut quinn::SendStream) -> usize {
    let chunk = [0u8; 4096];
    let mut written = 0;
    while send.write_all(&chunk).await.is_ok() {
        written += chunk.len();
        if written > 64 * 1024 * 1024 {
            break;
        }
    }
    written
}

/// The configuration names each bound of the client of HTTP/3: the streams that the peer opens,
/// the two windows, the idle time and no keep-alive. Break: change one of them.
#[test]
fn the_configuration_names_each_bound() {
    let clients = TlsClients::new(RootCertStore::empty()).unwrap();
    let text = format!("{:?}", client_config(Arc::clone(clients.quic_http3())));
    for bound in [
        "max_concurrent_bidi_streams: 0",
        "max_concurrent_uni_streams: 3",
        "stream_receive_window: 131072",
        "receive_window: 1048576",
        "max_idle_timeout: Some(30000)",
        "keep_alive_interval: None",
    ] {
        assert!(text.contains(bound), "{bound} in {text}");
    }
}

/// A seeded generator, so the property test needs no crate and repeats from its seed.
struct Random(u64);

impl Random {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % bound as u64).unwrap()
    }
}

/// The bound refuses a read at its first octet past the bound and never before, and a read never
/// asks for more than one octet past what is left. 500 seeds of up to 40 reads. Break: let `take`
/// take one octet past the bound.
#[test]
fn the_bound_refuses_its_first_octet_over_and_none_before() {
    for seed in 1..=500 {
        let mut random = Random(seed);
        let most = random.below(3 * CHUNK);
        let mut bound = Bound::new(most);
        let mut total = 0;
        for _ in 0..40 {
            let room = bound.room();
            assert!((1..=CHUNK).contains(&room), "{seed}: {room}");
            assert!(
                room <= most - total + 1,
                "{seed}: {room} past {most} - {total}"
            );
            let read = random.below(room + 1);
            total += read;
            let taken = bound.take(read);
            assert_eq!(taken.is_ok(), total <= most, "{seed}: {total} of {most}");
            if taken.is_err() {
                break;
            }
        }
    }
    let mut exact = Bound::new(10);
    assert_eq!(exact.take(10), Ok(()));
    assert_eq!(exact.take(1), Err(Over));
}

/// The client lets the server open three unidirectional streams and no bidirectional one: the
/// fourth and the first wait at once, with no credit. Break: raise either limit.
#[tokio::test]
async fn the_peer_opens_three_unidirectional_streams_and_no_bidirectional_one() {
    let mut server = raw(&[b"h3"], TransportConfig::default());
    let _client = connect(&server).await;
    let connection = server.connections.recv().await.unwrap();
    for _ in 0..3 {
        assert!(matches!(ready_now(connection.open_uni()), Some(Ok(_))));
    }
    assert!(
        ready_now(connection.open_uni()).is_none(),
        "a fourth opened"
    );
    assert!(
        ready_now(connection.open_bi()).is_none(),
        "a bidirectional one opened"
    );
}

/// An `h3` server, which greases by default, answers two queries through the limit of three
/// streams. Only an `h3` server is tested here; another server that greases is not.
#[tokio::test]
async fn a_server_of_h3_answers_through_the_limit() {
    let mut server = raw(&[b"h3"], TransportConfig::default());
    let client = tokio::time::timeout(LIMIT, connect(&server)).await.unwrap();
    let connection = tokio::time::timeout(LIMIT, server.connections.recv())
        .await
        .unwrap()
        .unwrap();
    let serving = tokio::spawn(serve_h3(connection, |body| {
        (
            http::Response::builder()
                .header(http::header::CONTENT_TYPE, "application/dns-message")
                .body(())
                .unwrap(),
            body,
        )
    }));
    let (mut sender, _driving) = tokio::time::timeout(LIMIT, driven(client)).await.unwrap();
    for query in [b"one".to_vec(), b"two".to_vec()] {
        // Each whole exchange under the deadline of the test (review H3C-X-004).
        let (status, body) = tokio::time::timeout(LIMIT, async {
            let mut stream = sender.send_request(post()).await.unwrap();
            stream.send_data(Bytes::from(query.clone())).await.unwrap();
            stream.finish().await.unwrap();
            let response = stream.recv_response().await.unwrap();
            let mut body = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            }
            (response.status(), body)
        })
        .await
        .expect("the exchange did not end");
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(body, query);
    }
    assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
    serving.abort();
}

/// Serve each request of `connection` with `h3`, its grease on: `answer` gives the head and the
/// body of the response to the body of the request.
pub(crate) async fn serve_h3(
    connection: quinn::Connection,
    answer: impl Fn(Vec<u8>) -> (http::Response<()>, Vec<u8>),
) {
    let Ok(mut h3) = h3::server::builder()
        .build::<_, Bytes>(h3_quinn::Connection::new(connection))
        .await
    else {
        return;
    };
    while let Ok(Some(resolver)) = h3.accept().await {
        let Ok((_, mut stream)) = resolver.resolve_request().await else {
            return;
        };
        let mut body = Vec::new();
        while let Ok(Some(mut chunk)) = stream.recv_data().await {
            body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        let (head, out) = answer(body);
        if stream.send_response(head).await.is_err()
            || stream.send_data(Bytes::from(out)).await.is_err()
        {
            return;
        }
        let _ = stream.finish().await;
    }
}

/// A server that grants the client exactly three unidirectional streams sends a GOAWAY on its
/// control stream, and the client reads it. With grease on, the client's fourth stream waits for
/// credit, `h3` drops the GOAWAY that it just read, and this fails (decision 659, Q4). Break: turn
/// grease on in `builder`.
#[tokio::test]
async fn a_goaway_reaches_a_client_with_three_credits() {
    let mut transport = TransportConfig::default();
    transport.max_concurrent_uni_streams(VarInt::from_u32(3));
    let mut server = raw(&[b"h3"], transport);
    let client = connect(&server).await;
    let connection = server.connections.recv().await.unwrap();
    let (mut driver, _sender) = self::client(client).await;
    let mut control_stream = connection.open_uni().await.unwrap();
    let mut octets = control();
    octets.extend(frame(0x07, &varint(0)));
    control_stream.write_all(&octets).await.unwrap();
    let closing = tokio::time::timeout(
        LIMIT,
        std::future::poll_fn(|cx| {
            let ended = driver.poll_close(cx).is_ready();
            if ended || driver.is_closing() {
                Poll::Ready(driver.is_closing())
            } else {
                Poll::Pending
            }
        }),
    )
    .await;
    assert_eq!(closing, Ok(true), "the GOAWAY did not reach the client");
}

/// A request stream hands at most 128 KiB to `h3`. An unknown frame that declares 1 GiB closes the
/// connection once the client read past the bound, long before the frame ends. Break: raise
/// `REQUEST_STREAM_MOST` to a GiB, and the server writes on.
#[tokio::test]
async fn a_request_stream_stops_at_its_bound() {
    let mut server = raw(&[b"h3"], TransportConfig::default());
    let client = connect(&server).await;
    let connection = server.connections.recv().await.unwrap();
    let serving = tokio::spawn(async move {
        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
        let _ = recv.read_to_end(4096).await;
        send.write_all(&unknown_head(1 << 30)).await.unwrap();
        flood(&mut send).await
    });
    let (mut sender, driving) = driven(client).await;
    let asked = tokio::time::timeout(LIMIT, async {
        let mut stream = sender.send_request(post()).await?;
        stream.finish().await?;
        stream.recv_response().await
    })
    .await
    .expect("the request did not end");
    assert!(asked.is_err(), "{asked:?}");
    let written = tokio::time::timeout(LIMIT, serving).await.unwrap().unwrap();
    assert!(written > REQUEST_STREAM_MOST, "{written}");
    assert!(written < 4 * REQUEST_STREAM_MOST, "{written}");
    let closed = tokio::time::timeout(LIMIT, driving).await.unwrap().unwrap();
    assert!(!closed.is_h3_no_error(), "{closed:?}");
}

/// The same bound, met exactly: an unknown frame and an answer that make 131072 octets in all
/// answer, and 131073 close the connection. The sizes are literals, so a change of
/// `REQUEST_STREAM_MOST` fails here (review H3C-X-003). Break: refuse a read that meets the bound,
/// or move the bound.
#[tokio::test]
async fn a_request_stream_of_exactly_its_bound_answers() {
    for extra in [0, 1] {
        let mut server = raw(&[b"h3"], TransportConfig::default());
        let client = connect(&server).await;
        let connection = server.connections.recv().await.unwrap();
        let mut answer = ok_headers();
        answer.extend(frame(0x00, b"answer"));
        // The unknown frame takes the rest: its type of one octet, its length of four, and its
        // payload.
        let payload = 131_072 - answer.len() - 1 - 4 + extra;
        let mut octets = unknown_head(payload as u64);
        assert_eq!(octets.len(), 5);
        octets.extend(vec![0; payload]);
        octets.extend(answer);
        assert_eq!(octets.len(), 131_072 + extra);
        tokio::spawn(async move {
            let (mut send, mut recv) = connection.accept_bi().await.unwrap();
            let _ = recv.read_to_end(4096).await;
            let _ = send.write_all(&octets).await;
            let _ = send.finish();
            let _ = connection.closed().await;
        });
        let (mut sender, _driving) = driven(client).await;
        let body = tokio::time::timeout(LIMIT, async {
            let mut stream = sender.send_request(post()).await?;
            stream.finish().await?;
            stream.recv_response().await?;
            let mut body = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await? {
                body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            }
            Ok::<_, h3::error::StreamError>(body)
        })
        .await
        .expect("the request did not end");
        match extra {
            0 => assert_eq!(body.unwrap(), b"answer"),
            _ => assert!(body.is_err(), "{body:?}"),
        }
    }
}

/// A control stream hands at most 16 KiB to `h3` in its life. An unknown frame that declares 1 GiB
/// on it, with no request open, closes the connection. Break: raise `PEER_STREAM_MOST`.
#[tokio::test]
async fn the_control_stream_stops_at_its_bound() {
    let mut server = raw(&[b"h3"], TransportConfig::default());
    let client = connect(&server).await;
    let connection = server.connections.recv().await.unwrap();
    let (_sender, driving) = driven(client).await;
    let mut control_stream = connection.open_uni().await.unwrap();
    let mut octets = control();
    octets.extend(unknown_head(1 << 30));
    control_stream.write_all(&octets).await.unwrap();
    let written = tokio::time::timeout(LIMIT, flood(&mut control_stream))
        .await
        .unwrap();
    assert!(written > PEER_STREAM_MOST, "{written}");
    assert!(written < 16 * PEER_STREAM_MOST, "{written}");
    let closed = tokio::time::timeout(LIMIT, driving).await.unwrap().unwrap();
    assert!(!closed.is_h3_no_error(), "{closed:?}");
}

/// A request that waits for the credit of a stream and drops opens nothing: its mark stays clear,
/// and once the server grants credit after the drop, no stream comes in the wait of 300 ms. The
/// control: a request after that opens its stream on the same credit (review H3C-A-006). Break:
/// set the mark before the open, or keep the open of a dropped request alive.
#[tokio::test]
async fn a_request_dropped_before_its_stream_opens_nothing() {
    let mut transport = TransportConfig::default();
    transport.max_concurrent_bidi_streams(VarInt::from_u32(0));
    let mut server = raw(&[b"h3"], transport);
    let client = connect(&server).await;
    let connection = server.connections.recv().await.unwrap();
    let (sender, _driving) = driven(client).await;
    let mark = Opened::default();
    let mut request = sender.clone();
    assert!(ready_now(mark.scope(request.send_request(post()))).is_none());
    drop(request);
    assert!(!mark.is_set());
    connection.set_max_concurrent_bi_streams(VarInt::from_u32(1));
    assert!(
        tokio::time::timeout(Duration::from_millis(300), connection.accept_bi())
            .await
            .is_err(),
        "a dropped request opened a stream"
    );
    let mut request = sender.clone();
    let later = Opened::default();
    let asking = tokio::spawn({
        let later = later.clone();
        async move { later.scope(request.send_request(post())).await.map(|_| ()) }
    });
    tokio::time::timeout(LIMIT, connection.accept_bi())
        .await
        .expect("the control request did not open its stream")
        .unwrap();
    assert!(later.is_set());
    asking.abort();
}

/// A control stream hands exactly 16384 octets to `h3` in its life, and a GOAWAY that ends them
/// reaches the client. With 16385, the read past the bound closes the connection before the
/// GOAWAY. The sizes are literals, so a change of `PEER_STREAM_MOST` fails here (reviews
/// H3C-X-003, H3C-A-006). Break: move the bound by one either way.
#[tokio::test]
async fn a_control_stream_of_exactly_its_bound_keeps_its_connection() {
    for extra in [0, 1] {
        let mut server = raw(&[b"h3"], TransportConfig::default());
        let client = connect(&server).await;
        let connection = server.connections.recv().await.unwrap();
        let (mut driver, _sender) = self::client(client).await;
        let goaway = frame(0x07, &varint(0));
        // The type and the SETTINGS of the control stream, the unknown frame with its type of one
        // octet and its length of two, and the GOAWAY.
        let payload = 16_384 - control().len() - 3 - goaway.len() + extra;
        let mut octets = control();
        octets.extend(unknown_head(payload as u64));
        assert_eq!(octets.len(), control().len() + 3);
        octets.extend(vec![0; payload]);
        octets.extend(goaway);
        assert_eq!(octets.len(), 16_384 + extra);
        let mut control_stream = connection.open_uni().await.unwrap();
        control_stream.write_all(&octets).await.unwrap();
        let (ended, closing) = tokio::time::timeout(
            LIMIT,
            std::future::poll_fn(|cx| {
                let ended = driver.poll_close(cx).is_ready();
                if ended || driver.is_closing() {
                    Poll::Ready((ended, driver.is_closing()))
                } else {
                    Poll::Pending
                }
            }),
        )
        .await
        .expect("the client neither read the GOAWAY nor closed");
        match extra {
            0 => assert_eq!((ended, closing), (false, true)),
            _ => assert_eq!((ended, closing), (true, false)),
        }
        drop(control_stream);
    }
}

/// A request dropped while flow control holds its HEADERS resets its stream with
/// `H3_REQUEST_CANCELLED`, and its mark is set, because its stream opened. The window of a stream
/// of the server takes the SETTINGS of the control stream of the client and not the HEADERS of
/// 4 KiB. Break: leave the reset out of the drop of `SendStream`, and quinn finishes the stream.
#[tokio::test]
async fn a_request_dropped_in_its_headers_resets_its_stream() {
    let mut transport = TransportConfig::default();
    transport.stream_receive_window(VarInt::from_u32(1024));
    let mut server = raw(&[b"h3"], transport);
    let client = connect(&server).await;
    let connection = server.connections.recv().await.unwrap();
    let (sender, _driving) = driven(client).await;
    let mark = Opened::default();
    let asking = tokio::spawn({
        let mark = mark.clone();
        let mut sender = sender.clone();
        async move {
            let mut request = post();
            request.headers_mut().insert(
                "x-pad",
                http::HeaderValue::from_str(&"a".repeat(4096)).unwrap(),
            );
            mark.scope(sender.send_request(request)).await.map(|_| ())
        }
    });
    let (_send, mut recv) = tokio::time::timeout(LIMIT, connection.accept_bi())
        .await
        .unwrap()
        .unwrap();
    assert!(!asking.is_finished(), "the HEADERS left whole");
    asking.abort();
    assert!(asking.await.unwrap_err().is_cancelled());
    assert!(mark.is_set());
    let read = tokio::time::timeout(LIMIT, recv.read_to_end(4096))
        .await
        .unwrap();
    assert!(
        matches!(
            read,
            Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(code)))
                if code.into_inner() == Code::H3_REQUEST_CANCELLED.value()
        ),
        "{read:?}"
    );
}

/// A request dropped while it waits for the head of its response, or in the middle of its body,
/// stops the response with `H3_REQUEST_CANCELLED`, and nothing panics (review H3C-P-001: the glue
/// of `h3-quinn` took the stream into the read that waits, and the stop found none). Break: take
/// the stream out of `RecvStream` while a read waits.
#[tokio::test]
async fn a_request_dropped_in_its_response_stops_it() {
    for part_of_the_body in [false, true] {
        let mut server = raw(&[b"h3"], TransportConfig::default());
        let client = connect(&server).await;
        let connection = server.connections.recv().await.unwrap();
        let (sender, _driving) = driven(client).await;
        let (read, read_now) = oneshot::channel();
        let serving = tokio::spawn(async move {
            let (mut send, mut recv) = connection.accept_bi().await.unwrap();
            let _ = recv.read_to_end(4096).await;
            if part_of_the_body {
                let mut octets = ok_headers();
                // A DATA frame of 100 octets, of which 10 come.
                octets.extend(varint(0x00));
                octets.extend(varint(100));
                octets.extend([7; 10]);
                send.write_all(&octets).await.unwrap();
            }
            let _ = read.send(());
            send.stopped().await
        });
        let (got, got_now) = oneshot::channel();
        let asking = tokio::spawn({
            let mut sender = sender.clone();
            async move {
                let mut stream = sender.send_request(post()).await.unwrap();
                stream.finish().await.unwrap();
                let head = stream.recv_response().await;
                if part_of_the_body {
                    head.unwrap();
                    let chunk = stream.recv_data().await.unwrap().unwrap();
                    assert_eq!(chunk.remaining(), 10);
                    let _ = got.send(());
                    let _ = stream.recv_data().await;
                }
            }
        });
        tokio::time::timeout(LIMIT, read_now)
            .await
            .unwrap()
            .unwrap();
        if part_of_the_body {
            tokio::time::timeout(LIMIT, got_now).await.unwrap().unwrap();
        }
        asking.abort();
        assert!(
            asking.await.unwrap_err().is_cancelled(),
            "the request panicked"
        );
        let stopped = tokio::time::timeout(LIMIT, serving).await.unwrap().unwrap();
        assert_eq!(
            stopped.unwrap().map(VarInt::into_inner),
            Some(Code::H3_REQUEST_CANCELLED.value()),
            "part of the body: {part_of_the_body}"
        );
    }
}
