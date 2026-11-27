#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use rustls::RootCertStore;
use tokio::io::DuplexStream;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream as ServerStream;

use super::*;

/// A count of its own for each query of a test, so no test spends from another's allowance.
/// Leaked, because a query can outlive the statement that asked it, and a test is short.
fn sent() -> &'static crate::client::Sends {
    Box::leak(Box::new(crate::client::Sends::default()))
}
use crate::TlsClients;
use crate::upstream::Upstream;

pub(crate) const NAME: &str = "dns.example.test";

/// The write limit of the tests, the default of `upstream_timeout_ms`.
const LIMIT: Duration = Duration::from_secs(2);

/// A DoT server on loopback. Each connection it accepts, after the handshake, arrives on
/// `streams`, and the test answers on it by hand.
pub(crate) struct Peer {
    pub(crate) address: UpstreamAddress,
    pub(crate) roots: RootCertStore,
    pub(crate) streams: mpsc::UnboundedReceiver<ServerStream<TcpStream>>,
    /// Every TCP connection it accepted, with a handshake or without one.
    pub(crate) accepted: Arc<std::sync::atomic::AtomicUsize>,
    /// The task that accepts. Abort it, and await it, and the next connect is refused.
    pub(crate) accepting: tokio::task::JoinHandle<()>,
}

/// A server whose certificate holds `holds`. The client asks for [`NAME`] and trusts that
/// certificate as a root.
pub(crate) async fn peer(holds: &str) -> Peer {
    let (config, roots) = certified(holds);
    peer_with(config, roots).await
}

/// The configuration of a server whose certificate holds `holds`, and the roots of a client
/// that trusts it.
pub(crate) fn certified(holds: &str) -> (rustls::ServerConfig, RootCertStore) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec![holds.to_owned()]).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    let certificate = params.self_signed(&key).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate.der().clone()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(crate::crypto::tls_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
    (config, roots)
}

/// A DoT server on loopback that serves `config`, for a client that trusts `roots`.
async fn peer_with(mut config: rustls::ServerConfig, roots: RootCertStore) -> Peer {
    config.alpn_protocols = vec![b"dot".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = listener.local_addr().unwrap();
    let (sender, streams) = mpsc::unbounded_channel();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counting = Arc::clone(&accepted);
    let accepting = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counting.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // A refused handshake ends here, and the next connection is served.
            if let Ok(stream) = acceptor.accept(stream).await {
                let _ = sender.send(stream);
            }
        }
    });
    let name = ServerName::try_from(NAME).unwrap();
    let upstream = Upstream::tls(name, [socket]);
    Peer {
        address: upstream.addresses()[0].clone(),
        roots,
        streams,
        accepted,
        accepting,
    }
}

/// The key of the pool for `address`, as `Dot::ask` makes it.
fn key(address: &UpstreamAddress) -> Key {
    Key {
        protocol: UpstreamProtocol::Tls,
        peer: address.peer().clone(),
        name: address.server_name().cloned(),
        path: None,
        route: tadoru_core::Route::Direct,
        stamp: None,
    }
}

/// A DoT test server that answers every query with one A record, and the upstream that asks
/// it.
pub(crate) async fn answering() -> (Peer, Upstream) {
    answering_after(Duration::ZERO).await
}

/// The same, where each answer waits `delay` first.
pub(crate) async fn answering_after(delay: Duration) -> (Peer, Upstream) {
    answers(peer(NAME).await, delay)
}

/// A DoT server that presents a certificate for another name until `fixed` is set, and then
/// one for [`NAME`]. It answers as [`answering_after`] does, after `delay`.
pub(crate) async fn switching(
    fixed: Arc<std::sync::atomic::AtomicBool>,
    delay: Duration,
) -> (Peer, Upstream) {
    #[derive(Debug)]
    struct Switching {
        fixed: Arc<std::sync::atomic::AtomicBool>,
        good: Arc<rustls::sign::CertifiedKey>,
        other: Arc<rustls::sign::CertifiedKey>,
    }
    impl rustls::server::ResolvesServerCert for Switching {
        fn resolve(
            &self,
            _: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(Arc::clone(
                if self.fixed.load(std::sync::atomic::Ordering::SeqCst) {
                    &self.good
                } else {
                    &self.other
                },
            ))
        }
    }
    let provider = crate::crypto::tls_provider();
    let mut roots = RootCertStore::empty();
    let mut certified = |holds: &str| {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![holds.to_owned()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        let certificate = params.self_signed(&key).unwrap();
        roots.add(certificate.der().clone()).unwrap();
        let signing = provider
            .key_provider
            .load_private_key(rustls::pki_types::PrivateKeyDer::Pkcs8(
                key.serialize_der().into(),
            ))
            .unwrap();
        Arc::new(rustls::sign::CertifiedKey::new(
            vec![certificate.der().clone()],
            signing,
        ))
    };
    let good = certified(NAME);
    let other = certified("other.example.test");
    let config = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Switching { fixed, good, other }));
    answers(peer_with(config, roots).await, delay)
}

/// Answer each query on the connections of `peer` with one A record, after `delay`.
fn answers(mut peer: Peer, delay: Duration) -> (Peer, Upstream) {
    let mut streams = std::mem::replace(&mut peer.streams, mpsc::unbounded_channel().1);
    tokio::spawn(async move {
        while let Some(mut stream) = streams.recv().await {
            tokio::spawn(async move {
                while let Some(frame) = read_frame(&mut stream).await {
                    tokio::time::sleep(delay).await;
                    let query = dns_proto::Message::parse(&frame).unwrap();
                    let mut response = dns_proto::Message::response_to(&query, 1232).into_owned();
                    response.answers.push(dns_proto::Record::new(
                        query.questions[0].name.clone().into_owned(),
                        dns_proto::Class::IN,
                        dns_proto::Ttl::new(300).unwrap(),
                        dns_proto::RData::A([192, 0, 2, 1].into()),
                    ));
                    let mut reply = Vec::new();
                    response.write(&mut reply).unwrap();
                    write_frame(&mut stream, &reply).await;
                }
            });
        }
    });
    let upstream = Upstream::tls(
        peer.address.server_name().cloned().unwrap(),
        [peer.address.socket()],
    );
    (peer, upstream)
}

fn dot(roots: RootCertStore) -> Dot {
    Dot::new(Arc::clone(TlsClients::new(roots).unwrap().dot()))
}

/// A query for `q<n>.example. A`, with ID 0. The connection writes its own.
fn query(n: u8) -> Vec<u8> {
    let mut bytes = vec![0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    let label = format!("q{n}");
    bytes.push(u8::try_from(label.len()).unwrap());
    bytes.extend_from_slice(label.as_bytes());
    bytes.extend_from_slice(b"\x07example\x00\x00\x01\x00\x01");
    bytes
}

pub(crate) async fn read_frame<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Vec<u8>> {
    let mut prefix = [0u8; 2];
    stream.read_exact(&mut prefix).await.ok()?;
    let mut bytes = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut bytes).await.ok()?;
    Some(bytes)
}

/// Send `bytes` back as the answer. The test server echoes each query.
/// The test servers echo a query as its reply, with the QR bit set, which a reply that
/// is one already has. A test that writes a frame that is no reply uses [`write_raw`].
pub(crate) async fn write_frame<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) {
    let mut reply = bytes.to_vec();
    if let Some(flags) = reply.get_mut(2) {
        *flags |= 0x80;
    }
    write_raw(stream, &reply).await;
}

/// Send `bytes` as one frame, as they are.
pub(crate) async fn write_raw<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) {
    let length = u16::try_from(bytes.len()).unwrap();
    stream.write_all(&length.to_be_bytes()).await.unwrap();
    stream.write_all(bytes).await.unwrap();
    stream.flush().await.unwrap();
}

/// `running`, under a limit, so a test that waits on a server which never hears from the
/// client fails rather than hangs.
async fn within<F: std::future::Future>(running: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(10), running)
        .await
        .expect("the test waited past its limit")
}

/// A budget that no test here fills, shared by the tests of the module.
static PLENTY: std::sync::LazyLock<crate::SocketBudget> =
    std::sync::LazyLock::new(crate::SocketBudget::default);

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

/// The answer is the echo of `query`, under the ID the connection gave it.
fn assert_echo(answer: &Answer, query: &[u8]) {
    assert_eq!(answer.bytes[..2], answer.id.to_be_bytes());
    assert_eq!(answer.bytes[2], query[2] | 0x80, "the QR bit");
    assert_eq!(answer.bytes[3..], query[3..]);
}

/// Ten queries go out on one connection without a wait for each answer. The server holds the
/// query that arrives first and answers the other nine before it, and each query gets its own
/// answer.
#[tokio::test]
async fn ten_queries_share_one_connection_and_a_slow_one_holds_none() {
    let mut peer = peer(NAME).await;
    let dot = dot(peer.roots.clone());
    let mut asking = tokio::task::JoinSet::new();
    for n in 0..10 {
        let dot = dot.clone();
        let address = peer.address.clone();
        asking.spawn(async move {
            let query = query(n);
            (
                dot.ask(
                    &address,
                    Way::direct(),
                    &query,
                    soon(),
                    LIMIT,
                    &PLENTY,
                    sent(),
                )
                .await,
                query,
            )
        });
    }
    let mut stream = within(peer.streams.recv()).await.unwrap();
    let mut frames = Vec::new();
    for _ in 0..10 {
        frames.push(read_frame(&mut stream).await.unwrap());
    }
    let mut ids: Vec<_> = frames.iter().map(|frame| [frame[0], frame[1]]).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 10, "two queries in flight shared an ID");
    for frame in frames.iter().skip(1).chain(frames.first()) {
        write_frame(&mut stream, frame).await;
    }
    let mut answered = 0;
    while let Some(joined) = asking.join_next().await {
        let (answer, query) = joined.unwrap();
        assert_echo(&answer.unwrap(), &query);
        answered += 1;
    }
    assert_eq!(answered, 10);
    assert!(
        peer.streams.try_recv().is_err(),
        "a query opened a second connection"
    );
}

/// A second connection to the same server resumes the TLS session of the first, and the
/// handshake counter says so.
#[tokio::test]
async fn a_second_connection_resumes() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    // A runtime of one thread, so every task of the test sees this recorder.
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let mut peer = peer(NAME).await;
    // Two pools on one client: each connects once, and the session cache is the client's.
    let client = Arc::clone(TlsClients::new(peer.roots.clone()).unwrap().dot());
    for dot in [Dot::new(Arc::clone(&client)), Dot::new(client)] {
        let query = query(1);
        let asking = dot.ask(
            &peer.address,
            Way::direct(),
            &query,
            soon(),
            LIMIT,
            &PLENTY,
            sent(),
        );
        let serving = async {
            let mut stream = peer.streams.recv().await.unwrap();
            let frame = read_frame(&mut stream).await.unwrap();
            write_frame(&mut stream, &frame).await;
            stream
        };
        let (answer, _stream) = within(async { tokio::join!(asking, serving) }).await;
        assert_echo(&answer.unwrap(), &query);
    }
    let rendered = handle.render();
    let count = |resumed: &str| {
        rendered
            .lines()
            .find(|line| {
                line.starts_with(UPSTREAM_HANDSHAKES)
                    && line.contains(r#"protocol="tls""#)
                    && line.contains(&format!(r#"resumed="{resumed}""#))
            })
            .and_then(|line| line.rsplit(' ').next())
            .map(str::to_owned)
    };
    assert_eq!(count("false").as_deref(), Some("1"), "{rendered}");
    assert_eq!(count("true").as_deref(), Some("1"), "{rendered}");
}

/// A certificate for another name fails with `Certificate`, and the next query fails at once
/// with `Down`, with no second handshake.
#[tokio::test]
async fn a_certificate_for_another_name_is_refused() {
    let mut peer = peer("other.example.test").await;
    let dot = dot(peer.roots.clone());
    let error = dot
        .ask(
            &peer.address,
            Way::direct(),
            &query(1),
            soon(),
            LIMIT,
            &PLENTY,
            sent(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.label(), "certificate", "{error}");
    let error = dot
        .ask(
            &peer.address,
            Way::direct(),
            &query(2),
            soon(),
            LIMIT,
            &PLENTY,
            sent(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.label(), "down", "{error}");
    assert!(
        peer.streams.try_recv().is_err(),
        "the server finished a handshake"
    );
}

/// A server that closes a connection after it answered costs the next query nothing: the
/// query goes again on a new connection.
#[tokio::test]
async fn a_server_that_closes_an_idle_connection_costs_no_query() {
    let mut peer = peer(NAME).await;
    let dot = dot(peer.roots.clone());
    let serving = async {
        let mut stream = peer.streams.recv().await.unwrap();
        let frame = read_frame(&mut stream).await.unwrap();
        write_frame(&mut stream, &frame).await;
        stream
    };
    let first = query(1);
    let (answer, mut stream) = within(async {
        tokio::join!(
            dot.ask(
                &peer.address,
                Way::direct(),
                &first,
                soon(),
                LIMIT,
                &PLENTY,
                sent()
            ),
            serving
        )
    })
    .await;
    assert_echo(&answer.unwrap(), &first);
    stream.shutdown().await.unwrap();
    drop(stream);
    // The client sees the close before the next query, as it does when a server closed an
    // idle connection long ago. The pool still holds the connection.
    let connection = dot
        .streams
        .pool
        .get(&key(&peer.address), soon(), |_| async {
            unreachable!("the connection is in the pool")
        })
        .await
        .unwrap()
        .connection;
    within(async {
        while !connection.inner.shared.lock().closed {
            tokio::task::yield_now().await;
        }
    })
    .await;
    drop(connection);

    let second = query(2);
    let serving = async {
        let mut stream = peer.streams.recv().await.unwrap();
        let frame = read_frame(&mut stream).await.unwrap();
        write_frame(&mut stream, &frame).await;
        stream
    };
    let (answer, _stream) = within(async {
        tokio::join!(
            dot.ask(
                &peer.address,
                Way::direct(),
                &second,
                soon(),
                LIMIT,
                &PLENTY,
                sent()
            ),
            serving
        )
    })
    .await;
    assert_echo(&answer.unwrap(), &second);
}

/// A connection that closes before its first answer fails the query with `ConnectionLost`,
/// with no second send. Only a connection that answered before earns one.
#[tokio::test]
async fn a_new_connection_that_closes_fails_the_query() {
    let mut peer = peer(NAME).await;
    let dot = dot(peer.roots.clone());
    let serving = async {
        let mut stream = peer.streams.recv().await.unwrap();
        read_frame(&mut stream).await.unwrap();
        stream.shutdown().await.unwrap();
    };
    let first = query(1);
    let (answer, ()) = within(async {
        tokio::join!(
            dot.ask(
                &peer.address,
                Way::direct(),
                &first,
                soon(),
                LIMIT,
                &PLENTY,
                sent()
            ),
            serving
        )
    })
    .await;
    // A second send would wait on a connection that nobody answers, and end with `timeout`.
    assert_eq!(answer.unwrap_err().label(), "connection_lost");
}

/// A query that times out after its write leaves its entry abandoned. The ID stays taken until
/// the late answer arrives, and that answer then frees it and reaches nobody.
#[tokio::test]
async fn a_written_query_keeps_its_id_until_the_late_answer() {
    let mut peer = peer(NAME).await;
    let dot = dot(peer.roots.clone());
    let first = query(1);
    let serving = async {
        let mut stream = peer.streams.recv().await.unwrap();
        let frame = read_frame(&mut stream).await.unwrap();
        (stream, frame)
    };
    let shortly = Instant::now() + Duration::from_millis(500);
    let (answer, (mut stream, frame)) = within(async {
        tokio::join!(
            dot.ask(
                &peer.address,
                Way::direct(),
                &first,
                shortly,
                LIMIT,
                &PLENTY,
                sent()
            ),
            serving
        )
    })
    .await;
    assert_eq!(answer.unwrap_err().label(), "timeout");

    let connection = dot
        .streams
        .pool
        .get(&key(&peer.address), soon(), |_| async {
            unreachable!("the connection is in the pool")
        })
        .await
        .unwrap()
        .connection;
    let id = u16::from_be_bytes([frame[0], frame[1]]);
    let abandoned = |connection: &StreamConnection| {
        connection
            .inner
            .shared
            .lock()
            .entries
            .get(&id)
            .is_some_and(|entry| entry.written && entry.answer.is_none())
    };
    assert!(abandoned(&connection), "the ID went free after its write");

    write_frame(&mut stream, &frame).await;
    within(async {
        while abandoned(&connection) {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(connection.inner.shared.lock().entries.is_empty());

    // The connection serves the next query as before.
    let second = query(2);
    let serving = async {
        let frame = read_frame(&mut stream).await.unwrap();
        write_frame(&mut stream, &frame).await;
    };
    let (answer, ()) = within(async {
        tokio::join!(
            dot.ask(
                &peer.address,
                Way::direct(),
                &second,
                soon(),
                LIMIT,
                &PLENTY,
                sent()
            ),
            serving
        )
    })
    .await;
    assert_echo(&answer.unwrap(), &second);
}

/// A connection holds 100 waiting queries, and the next one fails with `Busy` at once.
#[tokio::test]
async fn the_hundred_and_first_query_is_busy() {
    let mut peer = peer(NAME).await;
    let dot = dot(peer.roots.clone());
    let mut asking = tokio::task::JoinSet::new();
    for _ in 0..MOST_PENDING {
        let dot = dot.clone();
        let address = peer.address.clone();
        asking.spawn(async move {
            dot.ask(
                &address,
                Way::direct(),
                &query(1),
                soon(),
                LIMIT,
                &PLENTY,
                sent(),
            )
            .await
        });
    }
    let mut stream = within(peer.streams.recv()).await.unwrap();
    for _ in 0..MOST_PENDING {
        read_frame(&mut stream).await.unwrap();
    }
    let error = dot
        .ask(
            &peer.address,
            Way::direct(),
            &query(2),
            soon(),
            LIMIT,
            &PLENTY,
            sent(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.label(), "busy", "{error}");
    asking.abort_all();
}

/// A connection over an in-memory pipe that holds `buffer` bytes, and the end of the peer.
fn piped(buffer: usize) -> (StreamConnection, DuplexStream) {
    let (client, server) = tokio::io::duplex(buffer);
    (
        StreamConnection::start(client, None, UpstreamProtocol::Tls),
        server,
    )
}

/// A write limit that no test reaches but the one that tests it.
const SLOW: Duration = Duration::from_secs(100);

/// A query of `length` bytes. A frame of it fills a small pipe, and the writer then blocks.
fn padded(n: u8, length: usize) -> Vec<u8> {
    // An OPT record with a padding option fills the rest, so the query, and its echo as a
    // reply, parses whole.
    let mut bytes = query(n);
    let room = length - bytes.len() - 15;
    bytes[11] = 1;
    bytes.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0]);
    bytes.extend_from_slice(&u16::try_from(room + 4).unwrap().to_be_bytes());
    bytes.extend_from_slice(&[0, 12]);
    bytes.extend_from_slice(&u16::try_from(room).unwrap().to_be_bytes());
    bytes.resize(length, 0);
    bytes
}

fn send(
    connection: &StreamConnection,
    query: Vec<u8>,
) -> tokio::task::JoinHandle<Result<Answer, Refusal>> {
    send_limited(connection, query, SLOW)
}

/// The same, where the write of the frame can take `limit`.
fn send_limited(
    connection: &StreamConnection,
    query: Vec<u8>,
    limit: Duration,
) -> tokio::task::JoinHandle<Result<Answer, Refusal>> {
    let connection = connection.clone();
    tokio::spawn(async move {
        let length = u16::try_from(query.len()).unwrap();
        let sends = Sends::default();
        let mut permit = permit(&sends);
        connection.ask(&query, length, limit, &mut permit).await
    })
}

/// A permit of one query over TLS from `sends`.
fn permit(sends: &Sends) -> SendPermit<'_> {
    sends
        .take(UpstreamProtocol::Tls, BoundStep::Initial)
        .unwrap()
}

/// The same, where the query stops waiting after `after`.
fn send_for(
    connection: &StreamConnection,
    query: Vec<u8>,
    after: Duration,
) -> tokio::task::JoinHandle<Option<Result<Answer, Refusal>>> {
    let connection = connection.clone();
    tokio::spawn(async move {
        let length = u16::try_from(query.len()).unwrap();
        let sends = Sends::default();
        let mut permit = permit(&sends);
        tokio::time::timeout(after, connection.ask(&query, length, SLOW, &mut permit))
            .await
            .ok()
    })
}

/// The same, answering with what the query left of the allowance over TLS once its attempt
/// ended, as `Dot::ask` ends it.
fn send_for_counted(
    connection: &StreamConnection,
    query: Vec<u8>,
    after: Duration,
) -> tokio::task::JoinHandle<(Option<Result<Answer, Refusal>>, u8)> {
    let connection = connection.clone();
    tokio::spawn(async move {
        let length = u16::try_from(query.len()).unwrap();
        let sends = Sends::default();
        let mut permit = permit(&sends);
        let heard = tokio::time::timeout(after, connection.ask(&query, length, SLOW, &mut permit))
            .await
            .ok();
        permit.done();
        (heard, sends.used().on(UpstreamProtocol::Tls))
    })
}

/// Run the other tasks until `holds` is true of the connection. A sleep rather than a yield,
/// so a paused clock moves on and the timeouts of the queries can end.
async fn until(connection: &StreamConnection, holds: impl Fn(&Waiting) -> bool) {
    within(async {
        while !holds(&connection.inner.shared.lock()) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
}

/// The message of a frame without its ID, to compare with the query that went out.
fn body(frame: &[u8]) -> &[u8] {
    &frame[2..]
}

/// A query that times out while its frame waits behind a blocked write frees its ID at once,
/// and its frame never goes out.
#[tokio::test(start_paused = true)]
async fn a_timeout_frees_a_queued_id_and_sends_nothing() {
    let (connection, mut peer) = piped(64);
    let blocking = padded(1, 300);
    let _first = send(&connection, blocking.clone());
    until(&connection, |waiting| {
        waiting.entries.values().any(|entry| entry.written)
    })
    .await;
    let queued = send_for_counted(&connection, query(2), Duration::from_secs(1));
    let (heard, used) = queued.await.unwrap();
    assert!(heard.is_none(), "the queued query got an answer");
    // Its frame never left the queue, so it spent nothing of the allowance of the address.
    // Found by review.
    assert_eq!(used, 0, "a query that never left kept its permit");
    assert_eq!(
        connection.inner.shared.lock().entries.len(),
        1,
        "the queued ID stayed taken"
    );

    // The peer reads again: the blocked frame, then the next query, and nothing between.
    assert_eq!(body(&read_frame(&mut peer).await.unwrap()), &blocking[2..]);
    let third = query(3);
    let _third = send(&connection, third.clone());
    assert_eq!(
        body(&within(read_frame(&mut peer)).await.unwrap()),
        &third[2..]
    );
}

/// A close takes out the entry of a query that a caller abandoned, which no query reads, and
/// the entry of each query that waited goes when that query leaves. So a closed connection
/// keeps no entry. Abandoned entries once stayed until the connection dropped. Found by review.
#[tokio::test(start_paused = true)]
async fn a_close_leaves_no_entry_behind() {
    let (connection, peer) = piped(64);
    let abandoned = send_for(&connection, padded(1, 300), Duration::from_secs(1));
    until(&connection, |waiting| {
        waiting.entries.values().any(|entry| entry.written)
    })
    .await;
    assert!(
        abandoned.await.unwrap().is_none(),
        "the blocked query got an answer"
    );
    assert!(
        connection
            .inner
            .shared
            .lock()
            .entries
            .values()
            .all(|entry| entry.written && entry.answer.is_none()),
        "the written query was not abandoned"
    );
    let waits = send_for_counted(&connection, query(2), Duration::from_secs(5));
    until(&connection, |waiting| waiting.entries.len() == 2).await;
    drop(peer);
    let (heard, used) = waits.await.unwrap();
    assert!(matches!(heard, Some(Err(Refusal::Lost { .. }))));
    assert_eq!(used, 0);
    let waiting = connection.inner.shared.lock();
    assert!(waiting.closed);
    assert_eq!(waiting.entries.len(), 0, "an entry stayed behind the close");
}

/// A resend that never left, because the new connection for it failed, stays counted as the
/// work of its attempt, as a first send does, and gives back its allowance. It was dropped with
/// the wait, which gave back its count as if the attempt had been cancelled. Found by review.
#[tokio::test]
async fn a_resend_that_never_left_stays_counted() {
    let mut peer = peer(NAME).await;
    let dot = dot(peer.roots.clone());
    let first = query(1);
    let serving = async {
        let mut stream = peer.streams.recv().await.unwrap();
        let frame = read_frame(&mut stream).await.unwrap();
        write_frame(&mut stream, &frame).await;
        stream
    };
    let (answer, mut stream) = within(async {
        tokio::join!(
            dot.ask(
                &peer.address,
                Way::direct(),
                &first,
                soon(),
                LIMIT,
                &PLENTY,
                sent()
            ),
            serving
        )
    })
    .await;
    answer.unwrap();
    // No new connection gets in, and the open one closes on the next query, which it read.
    peer.accepting.abort();
    let _ = (&mut peer.accepting).await;
    let closing = async {
        read_frame(&mut stream).await.unwrap();
        drop(stream);
    };
    let sends = Sends::default();
    let second = query(2);
    let (lost, ()) = within(async {
        tokio::join!(
            dot.ask(
                &peer.address,
                Way::direct(),
                &second,
                soon(),
                LIMIT,
                &PLENTY,
                &sends
            ),
            closing
        )
    })
    .await;
    assert!(lost.is_err());
    let tls = UpstreamProtocol::Tls;
    assert_eq!(
        (sends.count(), sends.used().on(tls)),
        (2, 1),
        "the query that left, and the resend as work"
    );
}

/// A peer that closes while a frame waits behind a blocked write fails both queries, and only
/// the frame the writer took stays counted. A close once cleared the entries, and the frame
/// that never left its queue was then counted as sent. Found by review.
#[tokio::test(start_paused = true)]
async fn a_close_leaves_a_queued_frame_uncounted() {
    let (connection, peer) = piped(64);
    let blocked = send_for_counted(&connection, padded(1, 300), Duration::from_secs(5));
    until(&connection, |waiting| {
        waiting.entries.values().any(|entry| entry.written)
    })
    .await;
    let queued = send_for_counted(&connection, query(2), Duration::from_secs(5));
    until(&connection, |waiting| waiting.entries.len() == 2).await;
    drop(peer);
    let (heard, used) = queued.await.unwrap();
    assert!(
        matches!(heard, Some(Err(Refusal::Lost { .. }))),
        "the queued query was not told of the close"
    );
    assert_eq!(used, 0, "a frame that never left its queue stayed counted");
    let (heard, used) = blocked.await.unwrap();
    assert!(matches!(heard, Some(Err(Refusal::Lost { .. }))));
    assert_eq!(used, 1, "the frame the writer took");
    assert!(
        connection.inner.shared.lock().entries.is_empty(),
        "an entry stayed behind its query"
    );
}

/// A query dropped while its frame is half written leaves the frame to finish, and the next
/// frame follows whole.
#[tokio::test(start_paused = true)]
async fn a_drop_in_the_middle_of_a_write_leaves_the_next_frame_whole() {
    let (connection, mut peer) = piped(64);
    let first = padded(1, 300);
    let dropped = send(&connection, first.clone());
    until(&connection, |waiting| {
        waiting.entries.values().any(|entry| entry.written)
    })
    .await;
    dropped.abort();
    let _ = dropped.await;
    until(&connection, |waiting| {
        waiting.entries.values().all(|entry| entry.answer.is_none())
    })
    .await;
    let second = query(2);
    let _second = send(&connection, second.clone());
    assert_eq!(body(&read_frame(&mut peer).await.unwrap()), &first[2..]);
    assert_eq!(
        body(&within(read_frame(&mut peer)).await.unwrap()),
        &second[2..]
    );
}

/// 15 abandoned entries leave the connection open, and the 16th drains it: it takes no new
/// query, and it closes once the last query that waits on it ends. `answered` says whether
/// that query ends with its answer or at its deadline.
async fn drain(answered: bool) {
    let (connection, mut peer) = piped(64 * 1024);
    let lasting = query(99);
    let last = send_for(&connection, lasting.clone(), Duration::from_secs(5));
    let waits = within(read_frame(&mut peer)).await.unwrap();
    let abandoned = |waiting: &Waiting| {
        waiting
            .entries
            .values()
            .filter(|entry| entry.answer.is_none())
            .count()
    };
    for n in 0..u8::try_from(DRAIN_AT - 1).unwrap() {
        drop(send_for(&connection, query(n), Duration::from_secs(1)));
    }
    for _ in 1..DRAIN_AT {
        within(read_frame(&mut peer)).await.unwrap();
    }
    until(&connection, |waiting| abandoned(waiting) == DRAIN_AT - 1).await;
    assert!(!connection.inner.shared.lock().draining, "drained at 15");

    drop(send_for(&connection, query(16), Duration::from_secs(1)));
    within(read_frame(&mut peer)).await.unwrap();
    until(&connection, |waiting| waiting.draining).await;
    assert!(
        !connection.inner.shared.lock().closed,
        "closed while a query waited"
    );
    let sends = Sends::default();
    let mut permit = permit(&sends);
    let refused = connection
        .ask(
            &query(50),
            u16::try_from(query(50).len()).unwrap(),
            SLOW,
            &mut permit,
        )
        .await;
    assert!(
        matches!(refused, Err(Refusal::Closed)),
        "a draining connection took a query"
    );

    if answered {
        write_frame(&mut peer, &waits).await;
        assert_echo(&last.await.unwrap().unwrap().ok().unwrap(), &lasting);
    } else {
        assert!(last.await.unwrap().is_none());
    }
    until(&connection, |waiting| waiting.closed).await;
    assert!(
        within(read_frame(&mut peer)).await.is_none(),
        "the stream stayed open"
    );
}

#[tokio::test(start_paused = true)]
async fn sixteen_abandoned_entries_drain_the_connection() {
    drain(true).await;
}

#[tokio::test(start_paused = true)]
async fn a_draining_connection_closes_when_its_last_query_times_out() {
    drain(false).await;
}

/// A writer blocked behind a peer that stops reading, with 99 queued queries that time out,
/// frees their IDs. A new query then gets an entry.
#[tokio::test(start_paused = true)]
async fn a_blocked_writer_with_cancelled_frames_frees_their_ids() {
    let (connection, _peer) = piped(64);
    let _blocking = send(&connection, padded(1, 300));
    until(&connection, |waiting| {
        waiting.entries.values().any(|entry| entry.written)
    })
    .await;
    let mut queued = Vec::new();
    for n in 0..u8::try_from(MOST_PENDING - 1).unwrap() {
        queued.push(send_for(&connection, query(n), Duration::from_secs(1)));
    }
    until(&connection, |waiting| waiting.entries.len() == MOST_PENDING).await;
    for query in queued {
        assert!(query.await.unwrap().is_none());
    }
    assert_eq!(connection.inner.shared.lock().entries.len(), 1);
    let _new = send(&connection, query(200));
    until(&connection, |waiting| waiting.entries.len() == 2).await;
}

/// The write limit is the one of each frame, not the one of the query that opened the
/// connection. So a revision that lowers `upstream_timeout_ms` reaches a pooled connection.
#[tokio::test(start_paused = true)]
async fn each_frame_carries_its_own_write_limit() {
    let (connection, mut peer) = piped(64);
    let first = query(1);
    let answered = send(&connection, first.clone());
    let frame = within(read_frame(&mut peer)).await.unwrap();
    write_frame(&mut peer, &frame).await;
    assert_echo(&answered.await.unwrap().ok().unwrap(), &first);

    // The peer stops reading, and a frame under the shorter limit fills the pipe.
    let started = Instant::now();
    let blocked = send_limited(&connection, padded(2, 300), LIMIT);
    assert!(matches!(
        within(blocked).await.unwrap(),
        Err(Refusal::Lost { .. })
    ));
    let elapsed = started.elapsed();
    assert!(
        elapsed >= LIMIT && elapsed < LIMIT + Duration::from_millis(50),
        "the connection closed after {elapsed:?}"
    );
}

/// A TLS stream to a peer that stops reading, over a small pipe. `write_all` hands the frame
/// to the TLS layer and returns, `flush` blocks, and the write limit closes the connection.
#[tokio::test(start_paused = true)]
async fn a_write_past_the_limit_closes_the_connection() {
    let key = rcgen::KeyPair::generate().unwrap();
    let certificate = rcgen::CertificateParams::new(vec![NAME.to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate.der().clone()).unwrap();
    let server = rustls::ServerConfig::builder_with_provider(crate::crypto::tls_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
    // No session tickets. The server flushes them at the end of its handshake, and the client
    // stops reading once its own handshake ends, so they would fill the small pipe.
    let mut server = server;
    server.send_tls13_tickets = 0;
    let (client, server_end) = tokio::io::duplex(64);
    let tls = TlsConnector::from(Arc::clone(TlsClients::new(roots).unwrap().dot()));
    let (client, server_end) = within(async {
        tokio::join!(
            tls.connect(ServerName::try_from(NAME).unwrap(), client),
            TlsAcceptor::from(Arc::new(server)).accept(server_end)
        )
    })
    .await;
    // The peer holds its end open and never reads again.
    let server_end = server_end.unwrap();
    let connection = StreamConnection::start(client.unwrap(), None, UpstreamProtocol::Tls);

    let started = Instant::now();
    let first = send_limited(&connection, padded(1, 300), LIMIT);
    until(&connection, |waiting| {
        waiting.entries.values().any(|entry| entry.written)
    })
    .await;
    let second = send(&connection, query(2));
    assert!(matches!(
        within(first).await.unwrap(),
        Err(Refusal::Lost { .. })
    ));
    // The polls of `until` move the paused clock a millisecond at a time.
    let elapsed = started.elapsed();
    assert!(
        elapsed >= LIMIT && elapsed < LIMIT + Duration::from_millis(50),
        "the connection closed after {elapsed:?}"
    );
    assert!(matches!(second.await.unwrap(), Err(Refusal::Lost { .. })));
    assert!(connection.inner.shared.lock().closed);
    // The peer sees the stream end.
    let mut server_end = server_end;
    let mut rest = [0u8; 256];
    within(async { while matches!(server_end.read(&mut rest).await, Ok(read) if read > 0) {} })
        .await;
}

/// New rules that leave out the local port of the open connection of `address`.
fn without_port_of(dot: &Dot, address: &UpstreamAddress) -> u16 {
    let old = dot
        .streams
        .pool
        .local_of(&Key::of(UpstreamProtocol::Tls, address, Way::direct()))
        .expect("an open connection");
    dot.set_rules(crate::connections::Outbound {
        ports: crate::ports::PortSet::excluding(std::slice::from_ref(&(old.port()..=old.port())))
            .map(Arc::new),
        sources: Vec::new(),
    });
    old.port()
}

/// A rule change drains a connection that breaks it, and the next query opens a connection
/// from an allowed port.
#[tokio::test]
async fn a_rule_change_drains_a_connection_that_breaks_it() {
    let (peer, upstream) = answering().await;
    let dot = dot(peer.roots.clone());
    let address = upstream.addresses()[0].clone();
    within(dot.ask(
        &address,
        Way::direct(),
        &query(1),
        soon(),
        LIMIT,
        &PLENTY,
        sent(),
    ))
    .await
    .unwrap();
    let old = without_port_of(&dot, &address);
    within(dot.ask(
        &address,
        Way::direct(),
        &query(2),
        soon(),
        LIMIT,
        &PLENTY,
        sent(),
    ))
    .await
    .unwrap();
    assert_eq!(peer.accepted.load(std::sync::atomic::Ordering::SeqCst), 2);
    let new = dot
        .streams
        .pool
        .local_of(&Key::of(UpstreamProtocol::Tls, &address, Way::direct()))
        .unwrap();
    assert_ne!(new.port(), old);
}

/// With a budget of one, a rule change during a query drains its connection. The replacement
/// gets no place while that query waits, and it connects once the query ended.
#[tokio::test]
async fn the_replacement_connects_once_the_drained_query_ended() {
    let mut peer = peer(NAME).await;
    let dot = dot(peer.roots.clone());
    let budget = crate::SocketBudget::new(1);
    let address = peer.address.clone();
    let first = query(1);
    let waiting = tokio::spawn({
        let (dot, address, budget, first) =
            (dot.clone(), address.clone(), budget.clone(), first.clone());
        async move {
            dot.ask(
                &address,
                Way::direct(),
                &first,
                soon(),
                LIMIT,
                &budget,
                sent(),
            )
            .await
        }
    });
    let mut stream = within(peer.streams.recv()).await.unwrap();
    let frame = within(read_frame(&mut stream)).await.unwrap();
    without_port_of(&dot, &address);

    let refused = dot
        .ask(
            &address,
            Way::direct(),
            &query(2),
            soon(),
            LIMIT,
            &budget,
            sent(),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.label(), "no_sockets_left", "{refused}");

    write_frame(&mut stream, &frame).await;
    assert_echo(&within(waiting).await.unwrap().unwrap(), &first);
    within(async {
        while budget.acquire().is_err() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let third = query(3);
    let serving = async {
        let mut stream = within(peer.streams.recv()).await.unwrap();
        let frame = within(read_frame(&mut stream)).await.unwrap();
        write_frame(&mut stream, &frame).await;
        stream
    };
    let (answer, _stream) = within(async {
        tokio::join!(
            dot.ask(
                &address,
                Way::direct(),
                &third,
                soon(),
                LIMIT,
                &budget,
                sent()
            ),
            serving
        )
    })
    .await;
    assert_echo(&answer.unwrap(), &third);
}

/// The gauge of open connections counts a DoT connection from its handshake, and drops it once
/// the pool forgot it and no query holds it.
#[tokio::test]
async fn the_gauge_counts_an_open_connection() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    // A runtime of one thread, so every task of the test sees this recorder.
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let open = || {
        handle
            .render()
            .lines()
            .find(|line| {
                line.starts_with(crate::telemetry::UPSTREAM_CONNECTIONS_OPEN)
                    && line.contains(r#"protocol="tls""#)
            })
            .and_then(|line| line.rsplit(' ').next())
            .map(str::to_owned)
    };
    let (peer, upstream) = answering().await;
    let dot = dot(peer.roots.clone());
    let address = upstream.addresses()[0].clone();
    within(dot.ask(
        &address,
        Way::direct(),
        &query(1),
        soon(),
        LIMIT,
        &PLENTY,
        sent(),
    ))
    .await
    .unwrap();
    assert_eq!(open().as_deref(), Some("1"));
    without_port_of(&dot, &address);
    assert_eq!(open().as_deref(), Some("0"));
}

/// A query whose frame can take `limit` to write, which a race settles after `after`: its
/// `Sends` is marked settled before the query drops, as `Schedule::lose` marks it.
fn send_settled(
    connection: &StreamConnection,
    query: Vec<u8>,
    limit: Duration,
    after: Duration,
) -> tokio::task::JoinHandle<Option<Result<Answer, Refusal>>> {
    let connection = connection.clone();
    tokio::spawn(async move {
        let length = u16::try_from(query.len()).unwrap();
        let sends = Sends::default();
        let mut permit = permit(&sends);
        let asking = connection.ask(&query, length, limit, &mut permit);
        tokio::pin!(asking);
        match tokio::time::timeout(after, &mut asking).await {
            Ok(answer) => Some(answer),
            Err(_) => {
                sends.settle();
                None
            }
        }
    })
}

/// The entries that a query stopped waiting on, and of them the settled ones.
fn left_behind(waiting: &Waiting) -> (usize, usize) {
    let stopped = waiting
        .entries
        .values()
        .filter(|entry| entry.answer.is_none());
    let settled = stopped
        .clone()
        .filter(|entry| entry.settled.is_some())
        .count();
    (stopped.count(), settled)
}

/// Ask `query` on the connection now, and answer whether the connection refused it as closed
/// or draining.
async fn refused(connection: &StreamConnection, query: Vec<u8>) -> bool {
    let sends = Sends::default();
    let mut permit = permit(&sends);
    let length = u16::try_from(query.len()).unwrap();
    let asking = connection.ask(&query, length, SLOW, &mut permit);
    matches!(
        tokio::time::timeout(Duration::from_millis(10), asking).await,
        Ok(Err(Refusal::Closed | Refusal::Drained))
    )
}

/// Many races against a server that answers late but answers keep the connection: 40 losers
/// settled while their frames wait for a reply, more than `DRAIN_AT`, leave it open and
/// keep their IDs, the late replies free them, and the connection answers the next query.
/// Control: one query that stops waiting with no settle mark is abandoned at once. Break:
/// count a settled entry as abandoned in `Waiting::abandoned`, and the connection drains at 16.
#[tokio::test(start_paused = true)]
async fn settled_losers_of_a_live_server_keep_the_connection() {
    let (connection, mut peer) = piped(64 * 1024);
    let mut frames = Vec::new();
    for n in 0..40 {
        drop(send_settled(
            &connection,
            query(n),
            Duration::from_secs(10),
            Duration::from_millis(10),
        ));
        frames.push(within(read_frame(&mut peer)).await.unwrap());
    }
    until(&connection, |waiting| left_behind(waiting) == (40, 40)).await;
    {
        let waiting = connection.inner.shared.lock();
        assert!(!waiting.draining && !waiting.closed);
        assert_eq!(waiting.entries.len(), 40, "each settled ID stays taken");
    }
    for frame in &frames {
        write_frame(&mut peer, frame).await;
    }
    until(&connection, |waiting| waiting.entries.is_empty()).await;
    let next = query(77);
    let asking = send(&connection, next.clone());
    let frame = within(read_frame(&mut peer)).await.unwrap();
    write_frame(&mut peer, &frame).await;
    assert_echo(&asking.await.unwrap().ok().unwrap(), &next);

    drop(send_for(&connection, query(78), Duration::from_millis(10)));
    within(read_frame(&mut peer)).await.unwrap();
    until(&connection, |waiting| left_behind(waiting) == (1, 0)).await;
}

/// A settled entry with no reply becomes abandoned at its own deadline, the write plus the
/// timeout of its attempt, here 2 s. Before it, 16 of them leave the connection open and a
/// query goes out. After it, the next query finds the drain due: the connection is refused as
/// draining, and with no query waiting it closes at once, so the peer sees the stream end.
/// Breaks: never let a settled entry age (the query after the deadline goes out); set
/// `draining` in `ask` with no close (the stream stays open).
#[tokio::test(start_paused = true)]
async fn settled_entries_past_their_deadline_drain_at_the_next_query() {
    let (connection, mut peer) = piped(64 * 1024);
    for n in 0..u8::try_from(DRAIN_AT).unwrap() {
        drop(send_settled(
            &connection,
            query(n),
            Duration::from_secs(2),
            Duration::from_millis(10),
        ));
        within(read_frame(&mut peer)).await.unwrap();
    }
    until(&connection, |waiting| {
        left_behind(waiting) == (DRAIN_AT, DRAIN_AT)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let before = query(90);
    let asking = send_for(&connection, before.clone(), Duration::from_millis(50));
    assert_eq!(
        body(&within(read_frame(&mut peer)).await.unwrap()),
        &before[2..],
        "a query before the deadline goes out"
    );
    assert!(asking.await.unwrap().is_none());

    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        refused(&connection, query(91)).await,
        "the drain was not due"
    );
    {
        let waiting = connection.inner.shared.lock();
        assert!(
            waiting.draining && waiting.closed,
            "nothing waits, so it closes"
        );
    }
    assert!(
        within(read_frame(&mut peer)).await.is_none(),
        "the stream stayed open"
    );
}

/// Where a query still waits on the connection when the drain comes due, the ask is refused,
/// and the connection closes only when that query leaves, here with its answer.
#[tokio::test(start_paused = true)]
async fn a_due_drain_waits_for_the_last_query() {
    let (connection, mut peer) = piped(64 * 1024);
    let lasting = query(99);
    let last = send_for(&connection, lasting.clone(), Duration::from_secs(30));
    let waits = within(read_frame(&mut peer)).await.unwrap();
    for n in 0..u8::try_from(DRAIN_AT).unwrap() {
        drop(send_settled(
            &connection,
            query(n),
            Duration::from_secs(2),
            Duration::from_millis(10),
        ));
        within(read_frame(&mut peer)).await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(refused(&connection, query(91)).await);
    {
        let waiting = connection.inner.shared.lock();
        assert!(
            waiting.draining && !waiting.closed,
            "closed while a query waited"
        );
    }
    write_frame(&mut peer, &waits).await;
    assert_echo(&last.await.unwrap().unwrap().ok().unwrap(), &lasting);
    until(&connection, |waiting| waiting.closed).await;
}

/// A settled entry keeps its ID past its deadline, until its reply or the close: the entry is
/// still there after the deadline, and a new query on the connection waits under another ID.
/// The late reply frees the settled ID and reaches nobody, so the new query still waits. A
/// settled query whose frame never left frees its ID at once and spends nothing. Breaks:
/// remove the entry of a settled query (the ID goes free); hand the late reply to any waiter.
#[tokio::test(start_paused = true)]
async fn a_settled_entry_keeps_its_id_until_its_reply() {
    let (connection, mut peer) = piped(64 * 1024);
    drop(send_settled(
        &connection,
        query(1),
        Duration::from_secs(2),
        Duration::from_millis(10),
    ));
    let late = within(read_frame(&mut peer)).await.unwrap();
    let id = u16::from_be_bytes([late[0], late[1]]);
    until(&connection, |waiting| left_behind(waiting) == (1, 1)).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        connection.inner.shared.lock().entries.contains_key(&id),
        "the settled ID went free before its reply"
    );
    let waiting_one = query(2);
    let asking = send_for(&connection, waiting_one.clone(), Duration::from_secs(30));
    let frame = within(read_frame(&mut peer)).await.unwrap();
    assert_ne!(u16::from_be_bytes([frame[0], frame[1]]), id);
    write_frame(&mut peer, &late).await;
    until(&connection, |waiting| !waiting.entries.contains_key(&id)).await;
    assert!(
        !asking.is_finished(),
        "the late reply reached the new query"
    );
    write_frame(&mut peer, &frame).await;
    assert_echo(&asking.await.unwrap().unwrap().ok().unwrap(), &waiting_one);

    // A frame that waits behind a blocked write, settled: its ID goes at once.
    let (connection, _peer) = piped(64);
    let _first = send(&connection, padded(1, 300));
    until(&connection, |waiting| {
        waiting.entries.values().any(|entry| entry.written)
    })
    .await;
    let queued = send_settled(
        &connection,
        query(2),
        Duration::from_secs(2),
        Duration::from_millis(10),
    );
    assert!(queued.await.unwrap().is_none());
    assert_eq!(connection.inner.shared.lock().entries.len(), 1);
}

/// A drain that an ask finds due, with nothing waiting on the connection and a budget of one
/// socket that the old connection holds, still moves the query to a new connection once: the
/// ask waits until the old stream dropped and its socket is back. 16 queries to a server that
/// reads and never answers are settled after their write, with a write limit of 200 ms. After
/// it, the next query opens a second connection, which answers. Break: move at once with no
/// wait for the release, and the move finds no socket left.
#[tokio::test]
async fn a_due_drain_moves_the_query_once_within_a_full_budget() {
    let mut peer = peer(NAME).await;
    let dot = dot(peer.roots.clone());
    let budget = crate::SocketBudget::new(1);
    let limit = Duration::from_millis(200);
    // Each query is asked until the server read its frame, however long the handshake of
    // the first takes, then settled and dropped.
    let mut silent = None;
    for n in 0..u8::try_from(DRAIN_AT).unwrap() {
        let sends = Sends::default();
        let nth = query(n);
        let asked = dot.ask(
            &peer.address,
            Way::direct(),
            &nth,
            soon(),
            limit,
            &budget,
            &sends,
        );
        tokio::pin!(asked);
        let reading = async {
            let stream = match silent.as_mut() {
                Some(stream) => stream,
                None => silent.insert(peer.streams.recv().await.unwrap()),
            };
            read_frame(stream).await
        };
        let frame = within(async {
            tokio::select! {
                asked = &mut asked => panic!("the silent server answered: {asked:?}"),
                frame = reading => frame,
            }
        })
        .await;
        assert!(frame.is_some());
        sends.settle();
    }
    let silent = silent.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let last = query(77);
    let serving = async {
        let mut stream = peer.streams.recv().await.unwrap();
        let frame = read_frame(&mut stream).await.unwrap();
        write_frame(&mut stream, &frame).await;
        stream
    };
    let (answer, _second) = within(async {
        tokio::join!(
            dot.ask(
                &peer.address,
                Way::direct(),
                &last,
                soon(),
                LIMIT,
                &budget,
                sent()
            ),
            serving
        )
    })
    .await;
    assert_echo(&answer.expect("the move found a socket"), &last);
    drop(silent);
}

/// The deadline of a settled entry runs from its write, with the limit of its own frame, and a
/// settle in the middle of a write leaves the frame whole:
///
/// - a frame queued behind a blocked write is written 1 s after its query, and is settled
///   until its write plus 2 s, not its query plus 2 s;
/// - two frames with limits of 1 s and 5 s on one connection age apart;
/// - a frame settled while its write was cut in two by a full pipe reaches the peer whole.
///
/// Breaks: run the deadline from the insert (the queued frame ages at 2 s); use one limit for
/// the connection (the 5 s one ages at 1 s).
#[tokio::test(start_paused = true)]
async fn a_settled_deadline_runs_from_the_write_with_its_own_limit() {
    let (connection, mut peer) = piped(64);
    let blocking = padded(1, 300);
    let _first = send(&connection, blocking.clone());
    until(&connection, |waiting| {
        waiting.entries.values().any(|entry| entry.written)
    })
    .await;
    let queued = send_settled(
        &connection,
        query(2),
        Duration::from_secs(2),
        Duration::from_millis(1100),
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(body(&read_frame(&mut peer).await.unwrap()), &blocking[2..]);
    within(read_frame(&mut peer)).await.unwrap();
    assert!(queued.await.unwrap().is_none());
    let settled_until = |connection: &StreamConnection| {
        let waiting = connection.inner.shared.lock();
        let mut until: Vec<Option<Instant>> = waiting
            .entries
            .values()
            .filter(|entry| entry.answer.is_none())
            .map(|entry| entry.settled)
            .collect();
        until.sort();
        until
    };
    let start = Instant::now();
    assert_eq!(settled_until(&connection).len(), 1);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let waiting_abandoned =
        |connection: &StreamConnection| connection.inner.shared.lock().abandoned(Instant::now());
    assert_eq!(
        waiting_abandoned(&connection),
        0,
        "aged from the query, not the write, at {:?}",
        start.elapsed()
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        waiting_abandoned(&connection),
        1,
        "aged at its write plus 2 s"
    );

    let (connection, mut peer) = piped(64 * 1024);
    for (n, limit) in [(1, 1), (2, 5)] {
        drop(send_settled(
            &connection,
            query(n),
            Duration::from_secs(limit),
            Duration::from_millis(10),
        ));
        within(read_frame(&mut peer)).await.unwrap();
    }
    until(&connection, |waiting| left_behind(waiting) == (2, 2)).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        waiting_abandoned(&connection),
        1,
        "the 1 s one aged, the 5 s one not"
    );

    let (connection, mut peer) = piped(64);
    let long = padded(3, 300);
    let cut = send_settled(&connection, long.clone(), SLOW, Duration::from_millis(10));
    until(&connection, |waiting| {
        waiting.entries.values().any(|entry| entry.written)
    })
    .await;
    assert!(cut.await.unwrap().is_none());
    assert_eq!(
        body(&within(read_frame(&mut peer)).await.unwrap()),
        &long[2..]
    );
    assert_eq!(left_behind(&connection.inner.shared.lock()), (1, 1));
}

/// 15 settled entries past their deadline leave the connection open, and a query still goes
/// out; the 16th makes the next query find the drain due. A queued frame that a race settled
/// spends nothing of its allowance, and a close frees a settled ID.
#[tokio::test(start_paused = true)]
async fn the_sixteenth_aged_entry_drains_and_a_close_frees_settled_ids() {
    let (connection, mut peer) = piped(64 * 1024);
    for n in 0..u8::try_from(DRAIN_AT - 1).unwrap() {
        drop(send_settled(
            &connection,
            query(n),
            Duration::from_secs(1),
            Duration::from_millis(10),
        ));
        within(read_frame(&mut peer)).await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let goes = query(80);
    let asking = send_for(&connection, goes.clone(), Duration::from_millis(50));
    assert_eq!(
        body(&within(read_frame(&mut peer)).await.unwrap()),
        &goes[2..]
    );
    assert!(asking.await.unwrap().is_none(), "15 aged and 1 abandoned");
    assert!(
        refused(&connection, query(81)).await,
        "the 16th makes the drain due"
    );

    let (connection, peer) = piped(64 * 1024);
    drop(send_settled(
        &connection,
        query(1),
        Duration::from_secs(10),
        Duration::from_millis(10),
    ));
    until(&connection, |waiting| left_behind(waiting) == (1, 1)).await;
    drop(peer);
    until(&connection, |waiting| {
        waiting.closed && waiting.entries.is_empty()
    })
    .await;

    let (connection, _peer) = piped(64);
    let _first = send(&connection, padded(1, 300));
    until(&connection, |waiting| {
        waiting.entries.values().any(|entry| entry.written)
    })
    .await;
    let left = {
        let connection = connection.clone();
        tokio::spawn(async move {
            let sends = Sends::default();
            {
                let mut permit = permit(&sends);
                let query = query(2);
                let length = u16::try_from(query.len()).unwrap();
                let asking = connection.ask(&query, length, SLOW, &mut permit);
                tokio::pin!(asking);
                let _ = tokio::time::timeout(Duration::from_millis(10), &mut asking).await;
                sends.settle();
            }
            sends.left().total()
        })
    };
    assert_eq!(
        left.await.unwrap(),
        0,
        "a settled frame that never left spent nothing"
    );
}

/// The stream of a connection is destroyed before its release is published: an inner stream
/// that reads the mark of the release as it drops sees it unset, and the mark is set after.
/// Break: publish the release before the stream drops.
#[test]
fn the_stream_drops_before_its_release() {
    struct Probe {
        shared: Arc<Shared>,
        seen: Arc<std::sync::atomic::AtomicBool>,
    }
    impl Drop for Probe {
        fn drop(&mut self) {
            let released = self
                .shared
                .released
                .load(std::sync::atomic::Ordering::SeqCst);
            self.seen
                .store(released, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let shared = Arc::new(Shared::default());
    let seen = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let watched = Watched {
        inner: Some(Probe {
            shared: Arc::clone(&shared),
            seen: Arc::clone(&seen),
        }),
        shared: Arc::clone(&shared),
    };
    drop(watched);
    assert!(
        !seen.load(std::sync::atomic::Ordering::SeqCst),
        "the release came before the stream dropped"
    );
    assert!(shared.released.load(std::sync::atomic::Ordering::SeqCst));
}

/// A replacement of a connection that an ask closed as drained waits for the release of the old
/// one, whoever opens it: with the old connection noted and not yet released, an ask of another
/// caller opens no connection, and once the old stream is gone it connects, is answered, and
/// the note goes. Break: open at once, with no look at the note.
#[tokio::test]
async fn a_replacement_waits_for_the_release_of_the_drained_connection() {
    let (peer, upstream) = answering().await;
    let dot = dot(peer.roots.clone());
    let address = upstream.addresses()[0].clone();
    let old = Arc::new(Shared::default());
    dot.streams
        .releasing
        .lock()
        .unwrap()
        .insert(key(&address), Arc::clone(&old));
    let asking = {
        let (dot, address) = (dot.clone(), address.clone());
        tokio::spawn(async move {
            let query = query(1);
            let answer = dot
                .ask(
                    &address,
                    Way::direct(),
                    &query,
                    soon(),
                    LIMIT,
                    &PLENTY,
                    sent(),
                )
                .await;
            (query, answer)
        })
    };
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        peer.accepted.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a connection opened before the old one was released"
    );
    old.released
        .store(true, std::sync::atomic::Ordering::SeqCst);
    old.gone.notify_waiters();
    let (_, answer) = within(asking).await.unwrap();
    assert!(answer.is_ok(), "the replacement was answered: {answer:?}");
    assert_eq!(peer.accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(
        dot.streams.releasing.lock().unwrap().is_empty(),
        "the note went"
    );
}

/// A piped connection that notes itself in `releasing` under `key` as it closes.
fn piped_noted(
    buffer: usize,
    releasing: &Releasing,
    key: &Key,
) -> (StreamConnection, DuplexStream) {
    let (client, server) = tokio::io::duplex(buffer);
    let note = Some((Arc::clone(releasing), key.clone()));
    (
        StreamConnection::start(client, note, UpstreamProtocol::Tls),
        server,
    )
}

/// A connection notes itself as it closes, under the lock of its table, so a caller that finds
/// it closed finds the note already, and the note goes when its stream dropped. The ask that
/// finds the drain due is refused, and the note is there as it returns; a second caller then
/// finds the connection closed, with the note still there; once the stream dropped, the release
/// is published and the note is gone. A drain that the last query to leave makes notes the
/// connection too. Breaks: note in `Dot::ask` after the refusal in place of in `close` (the
/// note is missing as the ask returns, and `close` notes nothing); keep the note after the
/// release.
#[tokio::test(start_paused = true)]
async fn a_connection_notes_itself_as_it_closes() {
    let releasing: Releasing = Arc::default();
    let key = Key {
        protocol: UpstreamProtocol::Tls,
        peer: tadoru_core::Destination::Address(SocketAddr::from(([127, 0, 0, 1], 853))),
        name: None,
        path: None,
        route: tadoru_core::Route::Direct,
        stamp: None,
    };
    let noted = || releasing.lock().unwrap().contains_key(&key);

    let (connection, mut peer) = piped_noted(64 * 1024, &releasing, &key);
    for n in 0..u8::try_from(DRAIN_AT).unwrap() {
        drop(send_settled(
            &connection,
            query(n),
            Duration::from_secs(1),
            Duration::from_millis(10),
        ));
        within(read_frame(&mut peer)).await.unwrap();
    }
    until(&connection, |waiting| {
        left_behind(waiting) == (DRAIN_AT, DRAIN_AT)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!noted());
    assert!(refused(&connection, query(90)).await, "the drain was due");
    assert!(noted(), "the note is there as the refusal returns");
    assert!(
        refused(&connection, query(91)).await,
        "another caller finds it closed"
    );
    assert!(noted());
    drop(peer);
    within(connection.inner.shared.released()).await;
    until(&connection, |_| {
        !releasing.lock().unwrap().contains_key(&key)
    })
    .await;

    // Every close goes through `Shared::close`, a drain that the last query to leave makes, a
    // failed write and a stream that ended included, and it notes the connection there.
    releasing.lock().unwrap().clear();
    let shared = Arc::new(Shared {
        note: Some((Arc::clone(&releasing), key.clone())),
        ..Shared::default()
    });
    shared.close(&mut shared.lock());
    let held = releasing.lock().unwrap().get(&key).cloned();
    assert!(held.is_some_and(|held| Arc::ptr_eq(&held, &shared)));
}

/// `query` under `id`, as a peer writes an answer for the query of that ID.
fn under(id: [u8; 2], query: &[u8]) -> Vec<u8> {
    let mut bytes = query.to_vec();
    bytes[..2].copy_from_slice(&id);
    bytes
}

/// The ID of the one entry whose frame the writer has not taken, or of the one whose frame it
/// took.
fn id_where(connection: &StreamConnection, written: bool) -> [u8; 2] {
    let waiting = connection.inner.shared.lock();
    let ids: Vec<u16> = waiting
        .entries
        .iter()
        .filter(|(_, entry)| entry.written == written)
        .map(|(id, _)| *id)
        .collect();
    assert_eq!(ids.len(), 1, "{ids:?}");
    ids[0].to_be_bytes()
}

/// A reply with the ID of a written query and another name, type or class reaches nobody. The
/// query keeps its ID and its wait, and the reply to its own question reaches it after them. A
/// name in another case asks the same question. Break: hand a frame to the
/// entry of its ID alone, as before.
#[tokio::test]
async fn a_frame_with_another_question_keeps_the_id_and_the_wait() {
    let (connection, mut peer) = piped(64 * 1024);
    let asked = query(1);
    let waiting = send(&connection, asked.clone());
    let frame = within(read_frame(&mut peer)).await.unwrap();
    let id = [frame[0], frame[1]];
    // `query(1)` is the header, `q1.example.` in 12 octets, the type at 24 and the class at 26.
    let mut other_type = asked.clone();
    other_type[25] = 28;
    let mut other_class = asked.clone();
    other_class[27] = 3;
    for wrong in [query(2), other_type, other_class] {
        write_frame(&mut peer, &under(id, &wrong)).await;
    }
    // The reader reads in order, so once the answer of a later query arrived, it read each
    // frame above.
    let marker = query(3);
    let marking = send(&connection, marker.clone());
    let marker_frame = within(read_frame(&mut peer)).await.unwrap();
    write_frame(&mut peer, &marker_frame).await;
    assert_echo(&within(marking).await.unwrap().unwrap(), &marker);
    assert!(
        !waiting.is_finished(),
        "a frame of another question ended the wait"
    );
    assert!(
        connection
            .inner
            .shared
            .lock()
            .entries
            .contains_key(&u16::from_be_bytes(id)),
        "a frame of another question freed the ID"
    );
    let mut upper = asked.clone();
    upper[13] = b'Q';
    write_frame(&mut peer, &under(id, &upper)).await;
    let answer = within(waiting).await.unwrap().unwrap();
    assert_eq!(answer.bytes[2], upper[2] | 0x80);
    assert_eq!(answer.bytes[3..], upper[3..]);
}

/// The frames under the ID of a written query that are no reply to it: a query (QR clear),
/// another opcode, no question, two questions, a question that does not read, and records that
/// do not parse. Each closes the connection, and the query loses it at once, with `served`
/// false on a new connection, rather than wait for its timeout. Break: drop such a frame, or
/// hand it to the query.
#[tokio::test]
async fn a_frame_under_a_written_id_that_is_no_reply_closes_the_connection() {
    let asked = query(1);
    let mut other_opcode = asked.clone();
    other_opcode[2] |= 0x80 | 0x10;
    let mut no_question = asked[..12].to_vec();
    no_question[5] = 0;
    let mut two_questions = asked.clone();
    two_questions[5] = 2;
    let mut a_record_missing = asked.clone();
    a_record_missing[7] = 1;
    let reply_of = |bytes: &[u8]| {
        let mut bytes = bytes.to_vec();
        bytes[2] |= 0x80;
        bytes
    };
    let cases = [
        ("a query", asked.clone()),
        ("another opcode", other_opcode),
        ("no question", reply_of(&no_question)),
        ("two questions", reply_of(&two_questions)),
        ("a short question", reply_of(&asked[..17])),
        ("a record missing", reply_of(&a_record_missing)),
    ];
    for (case, frame) in cases {
        let (connection, mut peer) = piped(64 * 1024);
        let waiting = send(&connection, asked.clone());
        let sent = within(read_frame(&mut peer)).await.unwrap();
        write_raw(&mut peer, &under([sent[0], sent[1]], &frame)).await;
        assert!(
            matches!(
                within(waiting).await.unwrap(),
                Err(Refusal::Lost { served: false })
            ),
            "{case}"
        );
        assert!(connection.inner.shared.lock().closed, "{case}");
    }
}

/// A reply under the ID of a written query with another question and a record missing is no
/// reply either: it closes the connection, and the query fails at once. The control, the same
/// reply to another question with its records whole, is dropped and the query still waits.
/// Break: compare the question before the whole message parses.
#[tokio::test]
async fn another_question_with_records_that_do_not_parse_closes_the_connection() {
    let asked = query(1);
    let mut broken = query(2);
    broken[2] |= 0x80;
    broken[7] = 1;
    let mut whole = query(2);
    whole[2] |= 0x80;
    for (frame, closes) in [(broken, true), (whole, false)] {
        let (connection, mut peer) = piped(64 * 1024);
        let waiting = send(&connection, asked.clone());
        let sent = within(read_frame(&mut peer)).await.unwrap();
        write_raw(&mut peer, &under([sent[0], sent[1]], &frame)).await;
        match closes {
            true => assert!(matches!(
                within(waiting).await.unwrap(),
                Err(Refusal::Lost { served: false })
            )),
            false => {
                // A later query is answered, so the reader read the frame above.
                let marker = query(3);
                let marking = send(&connection, marker.clone());
                let marker_frame = within(read_frame(&mut peer)).await.unwrap();
                write_frame(&mut peer, &marker_frame).await;
                assert_echo(&within(marking).await.unwrap().unwrap(), &marker);
                assert!(
                    !waiting.is_finished(),
                    "a whole reply to another question ended it"
                );
            }
        }
        assert_eq!(connection.inner.shared.lock().closed, closes);
    }
}

/// The regression test: a frame under the ID of a waiting query that is no reply to it, then a
/// second query for the same question, then the late reply of the first. The frame closed the
/// connection, so the second query gets no place on it and never takes the ID 7 of the first,
/// and the late reply reaches nobody. Break: free the ID at such a frame.
#[tokio::test]
async fn no_query_takes_the_id_of_one_whose_reply_can_still_come() {
    let (connection, mut peer) = piped(64 * 1024);
    connection.inner.shared.draws.lock().unwrap().extend([7, 7]);
    let asked = query(1);
    let first = send(&connection, asked.clone());
    let frame = within(read_frame(&mut peer)).await.unwrap();
    assert_eq!(frame[..2], [0, 7]);
    // The query itself under its ID, with QR clear: no reply.
    write_raw(&mut peer, &frame).await;
    assert!(matches!(
        within(first).await.unwrap(),
        Err(Refusal::Lost { served: false })
    ));
    let second = send(&connection, asked.clone());
    assert!(
        matches!(within(second).await.unwrap(), Err(Refusal::Closed)),
        "the second query got a place on the connection"
    );
    let _ = tokio::io::AsyncWriteExt::write_all(&mut peer, &framed([0, 7], &frame)).await;
    assert!(
        connection.inner.shared.lock().entries.is_empty(),
        "an ID is held"
    );
}

/// A frame for a query whose frame has not left reaches nobody, even with its ID and its
/// question, and the query keeps its entry until the writer took its own frame and its reply came.
/// Break: drop the check of `written` in the reader.
#[tokio::test]
async fn a_frame_before_the_write_of_its_query_reaches_nobody() {
    let (connection, mut peer) = piped(64);
    let blocking = padded(1, 300);
    let first = send(&connection, blocking.clone());
    until(&connection, |waiting| {
        waiting.entries.values().any(|entry| entry.written)
    })
    .await;
    let second = query(2);
    let waiting = send(&connection, second.clone());
    until(&connection, |waiting| waiting.entries.len() == 2).await;
    let early = id_where(&connection, false);
    write_frame(&mut peer, &under(early, &second)).await;
    // The answer of the first query comes after, so once it arrived the frame above was read.
    let written = id_where(&connection, true);
    let echo = under(written, &blocking);
    let (_, answered) = within(async { tokio::join!(write_frame(&mut peer, &echo), first) }).await;
    assert_echo(&answered.unwrap().unwrap(), &blocking);
    assert!(
        !waiting.is_finished(),
        "an answer reached a query before its write"
    );
    assert_eq!(
        id_where(&connection, false),
        early,
        "the entry left before its write"
    );
    within(read_frame(&mut peer)).await.unwrap();
    let frame = within(read_frame(&mut peer)).await.unwrap();
    assert_eq!(frame[..2], early);
    write_frame(&mut peer, &frame).await;
    assert_echo(&within(waiting).await.unwrap().unwrap(), &second);
}

/// Two queries that draw one ID. While the first waits, a frame of another question under its
/// ID frees nothing, so the second draws again, and the late answer of the first reaches the
/// first. Break: hand a frame to the entry of its ID alone, and the second
/// gets ID 7.
#[tokio::test]
async fn a_drawn_id_of_a_waiting_query_is_drawn_again() {
    let (connection, mut peer) = piped(64 * 1024);
    connection
        .inner
        .shared
        .draws
        .lock()
        .unwrap()
        .extend([7, 7, 8]);
    let first_query = query(1);
    let first = send(&connection, first_query.clone());
    let first_frame = within(read_frame(&mut peer)).await.unwrap();
    assert_eq!(first_frame[..2], [0, 7]);
    write_frame(&mut peer, &under([0, 7], &query(9))).await;
    let second_query = query(2);
    let second = send(&connection, second_query.clone());
    let second_frame = within(read_frame(&mut peer)).await.unwrap();
    assert_eq!(
        second_frame[..2],
        [0, 8],
        "the second took an ID that still waits"
    );
    write_frame(&mut peer, &first_frame).await;
    write_frame(&mut peer, &second_frame).await;
    assert_echo(&within(first).await.unwrap().unwrap(), &first_query);
    assert_echo(&within(second).await.unwrap().unwrap(), &second_query);
}

/// A query reads whether the connection answered before as it takes its ID. Two queries in a
/// new connection: the first is answered, the connection closes, and the second loses it with
/// `served` false, so it is not sent again. A query that got in after the answer loses it with
/// `served` true. Break: read `served` as the connection closes.
#[tokio::test]
async fn served_is_what_the_connection_had_answered_as_a_query_got_in() {
    let (connection, mut peer) = piped(64 * 1024);
    let one = send(&connection, query(1));
    let two = send(&connection, query(2));
    let frame = within(read_frame(&mut peer)).await.unwrap();
    within(read_frame(&mut peer)).await.unwrap();
    write_frame(&mut peer, &frame).await;
    within(one).await.unwrap().unwrap();
    let three = send(&connection, query(3));
    within(read_frame(&mut peer)).await.unwrap();
    drop(peer);
    let (two, three) = within(async { tokio::join!(two, three) }).await;
    assert!(
        matches!(two.unwrap(), Err(Refusal::Lost { served: false })),
        "the query that got in before the answer"
    );
    assert!(
        matches!(three.unwrap(), Err(Refusal::Lost { served: true })),
        "the query that got in after the answer"
    );
}

/// A stream whose writes take `room` octets and then wait at a gate. A test opens the gate to
/// take more, or makes every write fail. Its reads never end.
#[derive(Clone, Default)]
struct Gated {
    state: Arc<Mutex<Gate>>,
}

#[derive(Default)]
struct Gate {
    taken: Vec<u8>,
    room: usize,
    failing: bool,
    waker: Option<std::task::Waker>,
}

impl Gated {
    fn with_room(room: usize) -> Self {
        let gated = Self::default();
        gated.state.lock().unwrap().room = room;
        gated
    }

    fn taken(&self) -> Vec<u8> {
        self.state.lock().unwrap().taken.clone()
    }

    fn open(&self, room: usize, failing: bool) {
        let mut state = self.state.lock().unwrap();
        state.room += room;
        state.failing = failing;
        if let Some(waker) = state.waker.take() {
            waker.wake();
        }
    }
}

impl AsyncRead for Gated {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }
}

impl AsyncWrite for Gated {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let mut state = self.state.lock().unwrap();
        if state.failing {
            return std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        if state.room == 0 {
            state.waker = Some(context.waker().clone());
            return std::task::Poll::Pending;
        }
        let taken = state.room.min(bytes.len());
        state.room -= taken;
        state.taken.extend_from_slice(&bytes[..taken]);
        std::task::Poll::Ready(Ok(taken))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// The frame of `query` under `id`, as the writer sends it.
fn framed(id: [u8; 2], query: &[u8]) -> Vec<u8> {
    let mut bytes = u16::try_from(query.len()).unwrap().to_be_bytes().to_vec();
    bytes.extend_from_slice(&under(id, query));
    bytes
}

/// A write that fails after 10 octets of a frame closes the connection, the query loses it, and
/// no octet more leaves. Break: keep the connection open after a failed write.
#[tokio::test]
async fn a_write_that_fails_in_the_middle_of_a_frame_closes_the_connection() {
    let gated = Gated::with_room(10);
    let connection = StreamConnection::start(gated.clone(), None, UpstreamProtocol::Tcp);
    let asked = query(1);
    let waiting = send(&connection, asked.clone());
    until(&connection, |_| gated.taken().len() == 10).await;
    let id = id_where(&connection, true);
    gated.open(0, true);
    assert!(matches!(
        within(waiting).await.unwrap(),
        Err(Refusal::Lost { served: false })
    ));
    assert_eq!(gated.taken(), framed(id, &asked)[..10]);
    assert!(connection.inner.shared.lock().closed);
}

/// A write that stops after 10 octets of a frame and passes the limit of its frame closes the
/// connection, and no octet more leaves. Break: no limit on a write.
#[tokio::test(start_paused = true)]
async fn a_write_that_stops_in_the_middle_of_a_frame_closes_at_its_limit() {
    let gated = Gated::with_room(10);
    let connection = StreamConnection::start(gated.clone(), None, UpstreamProtocol::Tcp);
    let asked = query(1);
    let waiting = send_limited(&connection, asked.clone(), Duration::from_millis(50));
    until(&connection, |_| gated.taken().len() == 10).await;
    let id = id_where(&connection, true);
    assert!(matches!(
        within(waiting).await.unwrap(),
        Err(Refusal::Lost { served: false })
    ));
    assert_eq!(gated.taken(), framed(id, &asked)[..10]);
}

/// A query that stops waiting in the middle of the write of its frame leaves the frame to end
/// whole, and the frame of the next query follows it whole. Break: stop the
/// write of a frame whose query left.
#[tokio::test(start_paused = true)]
async fn a_query_that_leaves_in_the_middle_of_its_write_leaves_the_frame_whole() {
    let gated = Gated::with_room(10);
    let connection = StreamConnection::start(gated.clone(), None, UpstreamProtocol::Tcp);
    let first = query(1);
    let leaving = send_for(&connection, first.clone(), Duration::from_millis(50));
    until(&connection, |_| gated.taken().len() == 10).await;
    let first_id = id_where(&connection, true);
    assert!(
        within(leaving).await.unwrap().is_none(),
        "the query stopped waiting"
    );
    let second = query(2);
    let waiting = send(&connection, second.clone());
    until(&connection, |waiting| waiting.entries.len() == 2).await;
    let second_id = id_where(&connection, false);
    gated.open(1000, false);
    until(&connection, |_| gated.taken().len() == 60).await;
    let mut expected = framed(first_id, &first);
    expected.extend_from_slice(&framed(second_id, &second));
    assert_eq!(gated.taken(), expected);
    assert!(!waiting.is_finished());
    assert!(!connection.inner.shared.lock().closed);
}

/// A query to a DoT upstream takes the allowance of TLS alone: it goes out where TCP has none
/// left, and nothing leaves where TLS has none. Break: take the first permit
/// over another protocol in `Streams::ask`.
#[tokio::test]
async fn a_dot_query_spends_the_allowance_of_tls_alone() {
    use crate::allowance::{Allowance, Used};
    let (peer, upstream) = answering().await;
    let dot = dot(peer.roots.clone());
    let address = upstream.addresses()[0].clone();
    let spent = |slot: usize| {
        let mut counts = [0; crate::allowance::TRANSPORTS];
        counts[slot] = 3;
        crate::client::Sends::within(Allowance::FULL.after(Used::from_counts(counts)))
    };
    let no_tcp = spent(1);
    within(dot.ask(
        &address,
        Way::direct(),
        &query(1),
        soon(),
        LIMIT,
        &PLENTY,
        &no_tcp,
    ))
    .await
    .unwrap();
    assert_eq!(no_tcp.used().on(UpstreamProtocol::Tls), 1);
    assert_eq!(no_tcp.used().on(UpstreamProtocol::Tcp), 0);
    let accepted = peer.accepted.load(std::sync::atomic::Ordering::SeqCst);
    let no_tls = spent(2);
    let refused = within(dot.ask(
        &address,
        Way::direct(),
        &query(2),
        soon(),
        LIMIT,
        &PLENTY,
        &no_tls,
    ))
    .await
    .unwrap_err();
    assert_eq!(refused.label(), "bounded", "{refused}");
    assert_eq!(no_tls.count(), 0);
    assert_eq!(
        peer.accepted.load(std::sync::atomic::Ordering::SeqCst),
        accepted
    );
}

/// A DoT query whose connection answered before and then breaks with its frame out goes once
/// more on a new connection, and both sends count over TLS. Break: take the
/// resend over another protocol.
#[tokio::test]
async fn a_dot_resend_counts_over_tls() {
    let mut peer = peer(NAME).await;
    let first = query(1);
    let dot = dot(peer.roots.clone());
    let address = peer.address.clone();
    let warm = async {
        let mut stream = within(peer.streams.recv()).await.unwrap();
        let frame = within(read_frame(&mut stream)).await.unwrap();
        write_frame(&mut stream, &frame).await;
        stream
    };
    let (answer, mut stream) = within(async {
        tokio::join!(
            dot.ask(
                &address,
                Way::direct(),
                &first,
                soon(),
                LIMIT,
                &PLENTY,
                sent()
            ),
            warm
        )
    })
    .await;
    answer.unwrap();
    let sends = crate::client::Sends::default();
    let second = query(2);
    let serving = async {
        within(read_frame(&mut stream)).await.unwrap();
        drop(stream);
        let mut stream = within(peer.streams.recv()).await.unwrap();
        let frame = within(read_frame(&mut stream)).await.unwrap();
        write_frame(&mut stream, &frame).await;
        stream
    };
    let (answer, _stream) = within(async {
        tokio::join!(
            dot.ask(
                &address,
                Way::direct(),
                &second,
                soon(),
                LIMIT,
                &PLENTY,
                &sends
            ),
            serving
        )
    })
    .await;
    assert_echo(&answer.unwrap(), &second);
    assert_eq!(sends.used().on(UpstreamProtocol::Tls), 2);
    assert_eq!(sends.used().on(UpstreamProtocol::Tcp), 0);
}

/// A DoT address with no name fails before it takes a query or a socket, and connects to
/// nothing. Break: check the name after the first permit.
#[tokio::test]
async fn a_dot_address_with_no_name_opens_nothing() {
    let peer = peer(NAME).await;
    let dot = dot(peer.roots.clone());
    let budget = crate::SocketBudget::new(1);
    let sends = crate::client::Sends::default();
    let plain = UpstreamAddress::plain(peer.address.socket());
    let refused = dot
        .ask(
            &plain,
            Way::direct(),
            &query(1),
            soon(),
            LIMIT,
            &budget,
            &sends,
        )
        .await
        .unwrap_err();
    assert_eq!(refused.label(), "no_transport", "{refused}");
    assert_eq!(sends.count(), 0);
    drop(budget.acquire().expect("the place of the budget is free"));
    assert_eq!(peer.accepted.load(std::sync::atomic::Ordering::SeqCst), 0);
}
