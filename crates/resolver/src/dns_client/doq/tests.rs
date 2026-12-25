//! The tests of the attempt over DoQ, against fake DoQ servers on loopback with certificates that
//! the tests make, each under a watchdog. The tests of time run on a paused clock that a busy task
//! keeps still, so the clock moves only where a test moves it.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quinn::crypto::rustls::{HandshakeData, QuicServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::StoresServerSessions;
use rustls::{RootCertStore, ServerConfig};
use tadoru_core::destination::{DnsListener, Refusal, Unsendable};
use tadoru_core::{ClientTarget, Transport};
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

use super::*;
use crate::SocketBudget;
use crate::TlsClients;
use crate::dns_client::tcp::tests::{ended, spin};
use crate::dns_client::udp::tests::{Silent, answer, other_id, query_to, soon, watchdog};
use crate::dns_client::{Answer, ClientEdns, ClientServer};

const NAME: &str = "doq.example.test";

/// A certificate and its key, signed by itself, for `names`.
fn certified(names: &[&str]) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
    let mut params = rcgen::CertificateParams::new(names).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    let certificate = params.self_signed(&key).unwrap();
    (
        certificate.der().clone(),
        PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    )
}

/// A store of sessions that counts the lookups of resumption, beside the store of rustls.
#[derive(Debug)]
pub(crate) struct Counting {
    inner: Arc<dyn StoresServerSessions>,
    pub(crate) lookups: AtomicUsize,
}

impl StoresServerSessions for Counting {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.inner.put(key, value)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        self.inner.get(key)
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        self.inner.take(key)
    }

    fn can_cache(&self) -> bool {
        true
    }
}

/// The server side of a test: its config of quinn, the clients that trust it, and its store of
/// sessions.
pub(crate) struct Side {
    pub(crate) config: quinn::ServerConfig,
    pub(crate) clients: TlsClients,
    pub(crate) sessions: Arc<Counting>,
}

/// The most connections that [`resumed`] makes. The last of them stays open for five seconds.
pub(crate) const RESUMING: u32 = 10;

/// Connect `client` to the server `name` of `sessions` at `address` again and again, until a handshake asks its
/// store for a session, and give the count of the lookups. That is the control of a test that a client
/// resumes nothing: this one does. A client can resume only with a ticket, which TLS 1.3 sends after the
/// handshake, and a busy machine sends it late. So no time is long enough for sure, and each connection
/// stays open twice as long as the one before it.
pub(crate) async fn resumed(
    client: quinn::ClientConfig,
    (address, name): (SocketAddr, &str),
    sessions: &Counting,
) -> usize {
    for count in 0..RESUMING {
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(client.clone());
        let connection = endpoint.connect(address, name).unwrap().await.unwrap();
        let lookups = sessions.lookups.load(Ordering::SeqCst);
        if lookups == 0 {
            tokio::time::sleep(Duration::from_millis(10) * 2_u32.pow(count)).await;
        }
        connection.close(VarInt::from_u32(0), b"");
        endpoint.wait_idle().await;
        if lookups > 0 {
            return lookups;
        }
    }
    panic!("the client resumed no session in {RESUMING} connections");
}

/// A DoQ server of a certificate for `names` that offers `alpn`, and clients that trust it.
pub(crate) fn side(names: &[&str], alpn: &[u8]) -> Side {
    let (certificate, key) = certified(names);
    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    side_of(certificate, key, alpn, TlsClients::new(roots).unwrap())
}

fn side_of(
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    alpn: &[u8],
    clients: TlsClients,
) -> Side {
    side_asking(certificate, key, alpn, clients, None)
}

/// The same, where a server with `client_roots` asks the client for a certificate that one of them
/// signed.
fn side_asking(
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    alpn: &[u8],
    clients: TlsClients,
    client_roots: Option<RootCertStore>,
) -> Side {
    let builder = ServerConfig::builder_with_provider(crate::crypto::tls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap();
    let builder = match client_roots {
        Some(roots) => builder.with_client_cert_verifier(
            rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                crate::crypto::tls_provider(),
            )
            .build()
            .unwrap(),
        ),
        None => builder.with_no_client_auth(),
    };
    let mut tls = builder.with_single_cert(vec![certificate], key).unwrap();
    tls.alpn_protocols = vec![alpn.to_vec()];
    let sessions = Arc::new(Counting {
        inner: rustls::server::ServerSessionMemoryCache::new(64),
        lookups: AtomicUsize::new(0),
    });
    tls.session_storage = Arc::clone(&sessions) as Arc<dyn StoresServerSessions>;
    let crypto = Arc::new(QuicServerConfig::try_from(Arc::new(tls)).unwrap());
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(VarInt::from_u32(16));
    let mut config = quinn::ServerConfig::with_crypto(crypto);
    config.transport_config(Arc::new(transport));
    Side {
        config,
        clients,
        sessions,
    }
}

/// What the fake server does on the stream of the query.
#[derive(Clone, Copy)]
enum Act {
    /// Read the whole query, then write these octets and FIN.
    Reply(fn(&[u8]) -> Vec<u8>),
    /// Read the whole query, then say nothing, and note a stop of its own stream.
    Silent,
    /// Stop the stream of the query (STOP_SENDING) with this code, before any read.
    Stop(u32),
    /// Read the whole query, then reset the stream of the answer with this code.
    Reset(u32),
    /// Read the whole query, then close the connection with this code.
    Close(u32),
    /// Read the whole query, then write this many octets of the reply with no FIN, and wait.
    Part(usize),
}

/// The steps of one connection of the fake server.
struct Plan {
    told_hello: Option<oneshot::Sender<()>>,
    hold_handshake: Option<oneshot::Receiver<()>>,
    told_query: Option<oneshot::Sender<()>>,
    hold_reply: Option<oneshot::Receiver<()>>,
    answer: Act,
}

impl Plan {
    fn answering() -> Self {
        Self {
            told_hello: None,
            hold_handshake: None,
            told_query: None,
            hold_reply: None,
            answer: Act::Reply(|query| framed(&answer(query, [192, 0, 2, 1]))),
        }
    }
}

/// What the fake server saw.
#[derive(Default)]
struct Seen {
    accepted: AtomicUsize,
    names: Mutex<Vec<Option<String>>>,
    peers: Mutex<Vec<SocketAddr>>,
    /// The whole stream of each query, the length field included.
    queries: Mutex<Vec<Vec<u8>>>,
    /// The code of each stop of a stream of the server by the attempt.
    stops: Mutex<Vec<u64>>,
    /// The code of each close of a connection by the attempt.
    closes: Mutex<Vec<u64>>,
}

/// `message` with its length field in front.
fn framed(message: &[u8]) -> Vec<u8> {
    let mut out = (message.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(message);
    out
}

/// A fake DoQ server on 127.0.0.1 that serves `plans`, one connection each, and then takes and
/// counts every later connection.
async fn serve(config: quinn::ServerConfig, plans: Vec<Plan>) -> (SocketAddr, Arc<Seen>) {
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let address = endpoint.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let serving = Arc::clone(&seen);
    tokio::spawn(async move {
        let mut plans = plans.into_iter();
        while let Some(incoming) = endpoint.accept().await {
            serving.accepted.fetch_add(1, Ordering::SeqCst);
            let Some(plan) = plans.next() else {
                continue;
            };
            let seen = Arc::clone(&serving);
            tokio::spawn(serve_one(incoming, plan, seen));
        }
    });
    (address, seen)
}

async fn serve_one(incoming: quinn::Incoming, mut plan: Plan, seen: Arc<Seen>) {
    if let Some(told) = plan.told_hello.take() {
        let _ = told.send(());
    }
    if let Some(hold) = plan.hold_handshake.take() {
        let _ = hold.await;
    }
    let Ok(connection) = incoming.await else {
        return;
    };
    let name = connection
        .handshake_data()
        .and_then(|data| data.downcast::<HandshakeData>().ok())
        .and_then(|data| data.server_name);
    seen.names.lock().unwrap().push(name);
    seen.peers.lock().unwrap().push(connection.remote_address());
    let watching = connection.clone();
    let closes = Arc::clone(&seen);
    tokio::spawn(async move {
        if let quinn::ConnectionError::ApplicationClosed(close) = watching.closed().await {
            closes
                .closes
                .lock()
                .unwrap()
                .push(close.error_code.into_inner());
        }
    });
    let Ok((mut send, mut recv)) = connection.accept_bi().await else {
        return;
    };
    if let Act::Stop(code) = plan.answer {
        let _ = recv.stop(VarInt::from_u32(code));
        let _ = connection.closed().await;
        return;
    }
    let Ok(query) = recv.read_to_end(MOST_STREAM).await else {
        return;
    };
    seen.queries.lock().unwrap().push(query.clone());
    if let Some(told) = plan.told_query.take() {
        let _ = told.send(());
    }
    if let Some(hold) = plan.hold_reply.take() {
        let _ = hold.await;
    }
    let message = query.get(2..).unwrap_or(&[]).to_vec();
    match plan.answer {
        Act::Reply(reply) => {
            let _ = send.write_all(&reply(&message)).await;
            let _ = send.finish();
        }
        Act::Silent => {
            if let Ok(Some(code)) = send.stopped().await {
                seen.stops.lock().unwrap().push(code.into_inner());
            }
        }
        Act::Reset(code) => {
            let _ = send.reset(VarInt::from_u32(code));
        }
        Act::Close(code) => connection.close(VarInt::from_u32(code), b""),
        Act::Part(length) => {
            let reply = framed(&answer(&message, [192, 0, 2, 1]));
            let _ = send.write_all(reply.get(..length).unwrap_or(&reply)).await;
        }
        Act::Stop(_) => {}
    }
    let _ = connection.closed().await;
}

/// A query of `www.Example.com` A IN over DoQ to `name` at `address`, with no OPT record.
fn doq_query(name: &str, address: SocketAddr) -> ClientQuery {
    let text = format!("quic://{name}:{} ({})", address.port(), address.ip());
    let target = ClientTarget::parse(&text, None).unwrap();
    ClientQuery {
        server: ClientServer::pinned(&target, address.ip()).unwrap(),
        ..query_to(address)
    }
}

fn quic_transports(clients: &TlsClients) -> Transports {
    Transports::new(SocketBudget::new(8)).with_tls(clients)
}

async fn ask(query: &ClientQuery, transports: &Transports, deadline: Instant) -> Attempt {
    over_doq(
        query,
        Gate::Local,
        transports,
        &Lingering::default(),
        deadline,
    )
    .await
}

/// Move a paused clock on in steps of 100 ms until `lingering` is closed, at most 10 s.
async fn drain(lingering: &Lingering) -> bool {
    for _ in 0..100 {
        let closed = lingering.closed();
        tokio::pin!(closed);
        if tokio::time::timeout(Duration::ZERO, &mut closed)
            .await
            .is_ok()
        {
            return true;
        }
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_millis(100)).await;
    }
    false
}

/// Wait on the real clock, at most 10 s, until `lingering` is closed.
async fn closed_within(lingering: &Lingering) -> bool {
    tokio::time::timeout(Duration::from_secs(10), lingering.closed())
        .await
        .is_ok()
}

fn address_of(reply: &Answer) -> [u8; 4] {
    reply.octets()[45..49].try_into().unwrap()
}

// The answer and the stream.

/// An answer over DoQ, on a clock that only the test moves: the handshake is held 40 ms and the
/// answer 70 ms. The handshake took 40 ms of the 110 ms of the attempt, which ends at its result.
/// The query went with the ID 0 on one stream with FIN, the server got the server name, and the
/// close of the connection after the answer has the code 0.
#[test]
fn an_answer_over_doq_comes_with_the_time_of_its_handshake() {
    watchdog(20, true, || async {
        let _spinner = spin();
        let side = side(&[NAME], b"doq");
        let (told_hello, hello) = oneshot::channel();
        let (go_handshake, hold_handshake) = oneshot::channel();
        let (told_query, query_in) = oneshot::channel();
        let (go_reply, hold_reply) = oneshot::channel();
        let plan = Plan {
            told_hello: Some(told_hello),
            hold_handshake: Some(hold_handshake),
            told_query: Some(told_query),
            hold_reply: Some(hold_reply),
            ..Plan::answering()
        };
        let (address, seen) = serve(side.config, vec![plan]).await;
        let query = doq_query(NAME, address);
        let transports = quic_transports(&side.clients);
        let lingering = Lingering::default();
        let holding = lingering.clone();
        let asking = tokio::spawn(async move {
            over_doq(&query, Gate::Local, &transports, &holding, soon(5000)).await
        });
        hello.await.unwrap();
        tokio::time::advance(Duration::from_millis(40)).await;
        go_handshake.send(()).unwrap();
        query_in.await.unwrap();
        tokio::time::advance(Duration::from_millis(70)).await;
        go_reply.send(()).unwrap();
        let attempt = asking.await.unwrap();
        let AttemptOutcome::Answered(reply) = attempt.outcome() else {
            panic!("{attempt:?}");
        };
        assert_eq!(address_of(reply), [192, 0, 2, 1]);
        assert_eq!(attempt.transport(), Transport::Quic);
        assert_eq!(attempt.handshake(), Some(Duration::from_millis(40)));
        assert_eq!(attempt.elapsed(), Duration::from_millis(110));
        let queries = seen.queries.lock().unwrap().clone();
        assert_eq!(queries.len(), 1);
        assert_eq!(&queries[0][2..4], &[0, 0], "the ID 0");
        assert_eq!(
            usize::from(u16::from_be_bytes([queries[0][0], queries[0][1]])),
            queries[0].len() - 2
        );
        assert_eq!(*seen.names.lock().unwrap(), [Some(NAME.to_owned())]);
        assert!(drain(&lingering).await, "the socket closed");
        assert_eq!(*seen.closes.lock().unwrap(), [0]);
    });
}

/// A reply with an ID other than 0 is `malformed`, and the connection closes with the code 2.
#[test]
fn a_reply_with_a_nonzero_id_is_malformed() {
    watchdog(10, false, || async {
        let side = side(&[NAME], b"doq");
        let plan = Plan {
            answer: Act::Reply(|query| framed(&other_id(&answer(query, [192, 0, 2, 1])))),
            ..Plan::answering()
        };
        let (address, seen) = serve(side.config, vec![plan]).await;
        let lingering = Lingering::default();
        let query = doq_query(NAME, address);
        let attempt = over_doq(
            &query,
            Gate::Local,
            &quic_transports(&side.clients),
            &lingering,
            soon(3000),
        )
        .await;
        assert!(
            matches!(
                attempt.outcome(),
                AttemptOutcome::Malformed(Broken::Id { sent: 0, .. })
            ),
            "{attempt:?}"
        );
        assert!(closed_within(&lingering).await);
        assert_eq!(*seen.closes.lock().unwrap(), [2]);
    });
}

/// One attempt against a fake server that does `act`, with `millis` of time on the real clock. It
/// gives the attempt, what the server saw once the socket closed, and whether it closed in time.
async fn one_attempt(act: Act, millis: u64) -> (Attempt, Arc<Seen>, bool) {
    let side = side(&[NAME], b"doq");
    let plan = Plan {
        answer: act,
        ..Plan::answering()
    };
    let (address, seen) = serve(side.config, vec![plan]).await;
    let lingering = Lingering::default();
    let query = doq_query(NAME, address);
    let transports = quic_transports(&side.clients);
    let attempt = over_doq(&query, Gate::Local, &transports, &lingering, soon(millis)).await;
    let closed = closed_within(&lingering).await;
    (attempt, seen, closed)
}

/// A stream of more octets than the length field and the largest message is `malformed` once the
/// count passes 65537, and the connection closes with the code 2.
#[test]
fn a_stream_past_the_largest_message_is_too_long() {
    watchdog(10, false, || async {
        let (attempt, seen, closed) = one_attempt(Act::Reply(|_| vec![0; 70_000]), 3000).await;
        let AttemptOutcome::Malformed(Broken::TooLong { length, most }) = attempt.outcome() else {
            panic!("{attempt:?}");
        };
        assert!(*length > 65537 && *length <= 65537 + 4096, "{length}");
        assert_eq!(*most, 65537);
        // The count is where the reads stopped, so the text says it is a lower bound.
        let text = Broken::TooLong {
            length: *length,
            most: *most,
        }
        .to_string();
        assert!(
            text.starts_with(&format!("the reply has at least {length} octets")),
            "{text}"
        );
        assert!(closed);
        assert_eq!(*seen.closes.lock().unwrap(), [2]);
    });
}

/// The counts of a cut stream are true: one octet and FIN is `Closed { got: 1 }`, with the code 2,
/// and 7 octets with no FIN at the deadline are `Partial { got: 7 }`.
#[test]
fn a_cut_stream_gives_the_octets_that_came() {
    watchdog(10, false, || async {
        let (attempt, seen, closed) = one_attempt(Act::Reply(|_| vec![0]), 3000).await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Malformed(Broken::Closed { got: 1 })
        );
        assert!(closed);
        assert_eq!(*seen.closes.lock().unwrap(), [2]);

        let (attempt, _, closed) = one_attempt(Act::Part(7), 1000).await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Timeout(Timeout::Partial { got: 7 })
        );
        assert!(closed);
    });
}

/// A length field that names more octets than the stream holds is `malformed`, and the connection
/// closes with the code 2.
#[test]
fn a_length_field_that_does_not_match_the_stream_is_malformed() {
    watchdog(10, false, || async {
        let side = side(&[NAME], b"doq");
        let plan = Plan {
            answer: Act::Reply(|query| {
                let reply = answer(query, [192, 0, 2, 1]);
                let mut out = ((reply.len() + 3) as u16).to_be_bytes().to_vec();
                out.extend_from_slice(&reply);
                out
            }),
            ..Plan::answering()
        };
        let (address, seen) = serve(side.config, vec![plan]).await;
        let lingering = Lingering::default();
        let query = doq_query(NAME, address);
        let attempt = over_doq(
            &query,
            Gate::Local,
            &quic_transports(&side.clients),
            &lingering,
            soon(3000),
        )
        .await;
        assert!(
            matches!(
                attempt.outcome(),
                AttemptOutcome::Malformed(Broken::Framing { .. })
            ),
            "{attempt:?}"
        );
        assert!(closed_within(&lingering).await);
        assert_eq!(*seen.closes.lock().unwrap(), [2]);
    });
}

/// A reply with the option of TCP keepalive is `malformed` over DoQ, with the code 2.
#[test]
fn a_reply_with_tcp_keepalive_is_malformed() {
    watchdog(10, false, || async {
        let side = side(&[NAME], b"doq");
        let plan = Plan {
            answer: Act::Reply(|query| {
                let mut reply = answer(query, [192, 0, 2, 1]);
                reply[11] = 1;
                reply.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 6, 0, 11, 0, 2, 0, 1]);
                framed(&reply)
            }),
            ..Plan::answering()
        };
        let (address, seen) = serve(side.config, vec![plan]).await;
        let lingering = Lingering::default();
        let query = doq_query(NAME, address);
        let attempt = over_doq(
            &query,
            Gate::Local,
            &quic_transports(&side.clients),
            &lingering,
            soon(3000),
        )
        .await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Malformed(Broken::Keepalive)
        );
        assert!(closed_within(&lingering).await);
        assert_eq!(*seen.closes.lock().unwrap(), [2]);
    });
}

/// A stop of the stream of the query by the server is a protocol error: `malformed` with its code,
/// and the code 2 (RFC 9250 section 4.3.3). The server lets the stream carry 8 octets, so the query
/// is not whole when its stop comes. quinn drops a stop that comes after the server acknowledged
/// the whole query, and the attempt then waits for the reply.
#[test]
fn a_stop_of_the_stream_of_the_query_is_malformed() {
    watchdog(10, false, || async {
        let mut side = side(&[NAME], b"doq");
        let mut transport = quinn::TransportConfig::default();
        transport
            .max_concurrent_bidi_streams(VarInt::from_u32(16))
            .stream_receive_window(VarInt::from_u32(8));
        side.config.transport_config(Arc::new(transport));
        let plan = Plan {
            answer: Act::Stop(5),
            ..Plan::answering()
        };
        let (address, seen) = serve(side.config, vec![plan]).await;
        let lingering = Lingering::default();
        let query = doq_query(NAME, address);
        let attempt = over_doq(
            &query,
            Gate::Local,
            &quic_transports(&side.clients),
            &lingering,
            soon(3000),
        )
        .await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Malformed(Broken::Stopped { code: 5 })
        );
        assert!(closed_within(&lingering).await);
        assert_eq!(*seen.closes.lock().unwrap(), [2]);
    });
}

/// A server may give up the stream of a query with any code, such as 1 (DOQ_INTERNAL_ERROR) or one
/// that RFC 9250 does not name: `unreachable`, and the close is normal, with the code 0. A close of
/// the connection by the server after the handshake is `unreachable` too.
#[test]
fn a_stream_or_connection_that_the_server_ends_is_unreachable() {
    watchdog(20, false, || async {
        for answer in [Act::Reset(1), Act::Reset(99), Act::Close(7)] {
            let side = side(&[NAME], b"doq");
            let plan = Plan {
                answer,
                ..Plan::answering()
            };
            let (address, seen) = serve(side.config, vec![plan]).await;
            let lingering = Lingering::default();
            let query = doq_query(NAME, address);
            let attempt = over_doq(
                &query,
                Gate::Local,
                &quic_transports(&side.clients),
                &lingering,
                soon(3000),
            )
            .await;
            assert_eq!(
                attempt.outcome(),
                &AttemptOutcome::Unreachable(std::io::ErrorKind::ConnectionReset)
            );
            assert!(closed_within(&lingering).await);
            if !matches!(answer, Act::Close(_)) {
                assert_eq!(*seen.closes.lock().unwrap(), [0]);
            }
        }
    });
}

// The socket and its place of the budget.

/// With a budget of one, three attempts in a row each answer. After each, on a clock that only the
/// test moves, the socket is still open: the budget is full, and its port is taken. Once the test
/// moves the clock through the drain, the register says it closed, and the place and the port are
/// free.
#[test]
fn the_socket_keeps_its_place_until_it_closes() {
    watchdog(30, true, || async {
        let _spinner = spin();
        let side = side(&[NAME], b"doq");
        let plans = (0..3).map(|_| Plan::answering()).collect();
        let (address, seen) = serve(side.config, plans).await;
        let budget = SocketBudget::new(1);
        let transports = Transports::new(budget.clone()).with_tls(&side.clients);
        for round in 0..3 {
            let lingering = Lingering::default();
            let query = doq_query(NAME, address);
            let attempt = over_doq(&query, Gate::Local, &transports, &lingering, soon(5000)).await;
            assert!(
                matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
                "{attempt:?}"
            );
            let port = seen.peers.lock().unwrap()[round].port();
            assert!(budget.acquire().is_err(), "the socket holds its place");
            assert!(
                std::net::UdpSocket::bind(("127.0.0.1", port)).is_err(),
                "the port is taken"
            );
            assert!(drain(&lingering).await, "the socket closed");
            assert!(budget.acquire().is_ok(), "the place came back");
            assert!(
                std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok(),
                "the port is free"
            );
        }
    });
}

/// A full budget gives `local`, and the server sees no connection.
#[test]
fn a_full_budget_is_local() {
    watchdog(10, false, || async {
        let side = side(&[NAME], b"doq");
        let (address, seen) = serve(side.config, vec![Plan::answering()]).await;
        let budget = SocketBudget::new(1);
        let transports = Transports::new(budget.clone()).with_tls(&side.clients);
        let _held = budget.acquire().unwrap();
        let attempt = ask(&doq_query(NAME, address), &transports, soon(3000)).await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Local(Local::NoSocketsLeft { limit: 1 })
        );
        assert_eq!(seen.accepted.load(Ordering::SeqCst), 0);
    });
}

/// The drain of a cancelled attempt goes on past the deadline of the query, and the register still
/// says when the socket closed. The server sees the stream of its answer stopped with the code 3
/// before the connection closes.
#[test]
fn a_cancelled_attempt_still_closes_its_socket() {
    watchdog(30, true, || async {
        let _spinner = spin();
        let side = side(&[NAME], b"doq");
        let (told_query, query_in) = oneshot::channel();
        let plan = Plan {
            told_query: Some(told_query),
            answer: Act::Silent,
            ..Plan::answering()
        };
        let (address, seen) = serve(side.config, vec![plan]).await;
        let budget = SocketBudget::new(1);
        let transports = Transports::new(budget.clone()).with_tls(&side.clients);
        let lingering = Lingering::default();
        let holding = lingering.clone();
        let query = doq_query(NAME, address);
        let asking = tokio::spawn(async move {
            over_doq(&query, Gate::Local, &transports, &holding, soon(500)).await
        });
        query_in.await.unwrap();
        asking.abort();
        assert!(asking.await.unwrap_err().is_cancelled());
        assert!(budget.acquire().is_err(), "the socket is still open");
        tokio::time::advance(Duration::from_millis(600)).await;
        assert!(
            drain(&lingering).await,
            "the socket closed past the deadline"
        );
        assert!(budget.acquire().is_ok());
        assert_eq!(*seen.stops.lock().unwrap(), [3]);
    });
}

// The deadline.

/// A server that does not speak QUIC ends the attempt at its deadline: the Initial packets came,
/// the attempt holds its place, at 299 ms it still waits, and at 300 ms it is silent.
#[test]
fn a_server_that_does_not_speak_quic_ends_at_the_deadline() {
    watchdog(20, true, || async {
        let _spinner = spin();
        let silent = Silent::bind();
        let clients = side(&[NAME], b"doq").clients;
        let budget = SocketBudget::new(1);
        let transports = Transports::new(budget.clone()).with_tls(&clients);
        let lingering = Lingering::default();
        let holding = lingering.clone();
        let query = doq_query(NAME, silent.address());
        let deadline = Instant::now() + Duration::from_millis(300);
        let asking = tokio::spawn(async move {
            over_doq(&query, Gate::Local, &transports, &holding, deadline).await
        });
        for _ in 0..200 {
            tokio::task::yield_now().await;
        }
        assert!(silent.queued() > 0, "the Initial packets came");
        assert!(budget.acquire().is_err());
        tokio::time::advance(Duration::from_millis(299)).await;
        assert!(!ended(&asking).await, "the attempt still waits at 299 ms");
        tokio::time::advance(Duration::from_millis(1)).await;
        let attempt = asking.await.unwrap();
        assert_eq!(attempt.outcome(), &AttemptOutcome::Timeout(Timeout::Silent));
        assert_eq!(attempt.handshake(), None);
        assert!(drain(&lingering).await);
        assert!(budget.acquire().is_ok());
    });
}

/// A closed UDP port is a timeout, because quinn reads no ICMP.
#[test]
fn a_closed_port_is_a_timeout() {
    watchdog(10, false, || async {
        let clients = side(&[NAME], b"doq").clients;
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let attempt = ask(
            &doq_query(NAME, port),
            &quic_transports(&clients),
            soon(300),
        )
        .await;
        assert_eq!(attempt.outcome(), &AttemptOutcome::Timeout(Timeout::Silent));
    });
}

/// One deadline holds the handshake and the exchange: a handshake of 150 ms and a reply that does
/// not come, against 250 ms. At 249 ms the attempt still waits, and at 250 ms it is silent, with a
/// handshake of 150 ms. The server sees its stream stopped with the code 3.
#[test]
fn one_deadline_holds_the_handshake_and_the_exchange() {
    watchdog(20, true, || async {
        let _spinner = spin();
        let side = side(&[NAME], b"doq");
        let (told_hello, hello) = oneshot::channel();
        let (go_handshake, hold_handshake) = oneshot::channel();
        let (told_query, query_in) = oneshot::channel();
        let plan = Plan {
            told_hello: Some(told_hello),
            hold_handshake: Some(hold_handshake),
            told_query: Some(told_query),
            answer: Act::Silent,
            ..Plan::answering()
        };
        let (address, seen) = serve(side.config, vec![plan]).await;
        let query = doq_query(NAME, address);
        let transports = quic_transports(&side.clients);
        let lingering = Lingering::default();
        let holding = lingering.clone();
        let deadline = Instant::now() + Duration::from_millis(250);
        let asking = tokio::spawn(async move {
            over_doq(&query, Gate::Local, &transports, &holding, deadline).await
        });
        hello.await.unwrap();
        tokio::time::advance(Duration::from_millis(150)).await;
        go_handshake.send(()).unwrap();
        query_in.await.unwrap();
        tokio::time::advance(Duration::from_millis(99)).await;
        assert!(!ended(&asking).await, "the attempt still waits at 249 ms");
        tokio::time::advance(Duration::from_millis(1)).await;
        let attempt = asking.await.unwrap();
        assert_eq!(attempt.outcome(), &AttemptOutcome::Timeout(Timeout::Silent));
        assert_eq!(attempt.handshake(), Some(Duration::from_millis(150)));
        assert_eq!(attempt.elapsed(), Duration::from_millis(250));
        assert!(drain(&lingering).await);
        assert_eq!(*seen.stops.lock().unwrap(), [3]);
    });
}

/// The longest that a [`Spinner`] holds its worker: past it, the spinner ends whatever its guard
/// says. It is shorter than the 10 s of [`on_workers`], so a lost guard cannot hold a runtime past
/// its test.
const SPIN_LIMIT: Duration = Duration::from_secs(8);

/// A task that holds one worker thread and never yields, until its guard drops, on unwind too, or
/// until [`SPIN_LIMIT`] passes on the wall clock.
struct Spinner(Arc<std::sync::atomic::AtomicBool>);

impl Spinner {
    /// Start a spinner on the runtime of the caller, or a guard of nothing where `busy` is false.
    fn start(busy: bool) -> Self {
        let spinning = Arc::new(std::sync::atomic::AtomicBool::new(busy));
        let held = Arc::clone(&spinning);
        let until = std::time::Instant::now() + SPIN_LIMIT;
        tokio::spawn(async move {
            while held.load(Ordering::Relaxed) && std::time::Instant::now() < until {
                std::hint::spin_loop();
            }
        });
        Self(spinning)
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

/// Run `test` on a runtime of `workers` worker threads, in a thread of its own, within 10 s. It
/// gives the value of `test`, or `Err` where `test` panicked and its runtime ended.
fn on_workers<T, F>(workers: usize, test: impl FnOnce() -> F + Send + 'static) -> Result<T, ()>
where
    T: Send + 'static,
    F: std::future::Future<Output = T>,
{
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .enable_all()
            .build()
            .unwrap();
        let value = runtime.block_on(test());
        let _ = done.send(value);
    });
    match finished.recv_timeout(Duration::from_secs(10)) {
        Ok(value) => Ok(value),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!("the test did not end in 10 s"),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(()),
    }
}

/// The attempt of the cancel tests: in a task on a runtime of `workers` worker threads, with one
/// of them kept busy where `busy`, against a server that says nothing, to its deadline on the real
/// clock. It gives the codes of the stops that the server saw.
fn cancel_on_workers(workers: usize, busy: bool) -> Vec<u64> {
    let stops = on_workers(workers, move || async move {
        let side = side(&[NAME], b"doq");
        let plan = Plan {
            answer: Act::Silent,
            ..Plan::answering()
        };
        let (address, seen) = serve(side.config, vec![plan]).await;
        let spinner = Spinner::start(busy);
        let lingering = Lingering::default();
        let holding = lingering.clone();
        let query = doq_query(NAME, address);
        let transports = quic_transports(&side.clients);
        let attempt = tokio::spawn(async move {
            over_doq(&query, Gate::Local, &transports, &holding, soon(300)).await
        })
        .await
        .unwrap();
        assert_eq!(attempt.outcome(), &AttemptOutcome::Timeout(Timeout::Silent));
        assert!(closed_within(&lingering).await);
        // The server notes the stop of its stream as it comes. The close that follows ends
        // its connection, so a stop that comes after the close is never noted.
        for _ in 0..200 {
            if !seen.stops.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(spinner);
        seen.stops.lock().unwrap().clone()
    });
    stops.unwrap_or_else(|()| panic!("the test failed: see its panic above"))
}

/// A failed assert beside a busy worker ends its runtime at once: the guard of the spinner frees
/// the worker as the panic unwinds, so the shutdown of the runtime does not wait for the spinner.
#[test]
fn a_failed_assert_beside_a_busy_worker_ends_its_runtime() {
    let started = std::time::Instant::now();
    let ended = on_workers(2, || async {
        let _spinner = Spinner::start(true);
        // Time for the spinner to take its worker.
        tokio::time::sleep(Duration::from_millis(50)).await;
        panic!("a failed assert, on purpose");
    });
    assert!(ended.is_err());
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "the runtime ended after {:?}, so the guard did not free the worker",
        started.elapsed()
    );
}

/// The cancel of the stream goes out before the close on a runtime of one worker thread, where
/// tokio runs the task of the close, spawned last, before the driver of the connection. The task of
/// the close waits until quinn counts the STOP_SENDING sent.
#[test]
fn the_cancel_goes_out_before_the_close_on_one_worker() {
    assert_eq!(cancel_on_workers(1, false), [3]);
}

/// The same on two worker threads, one of which a task holds the whole time, so the driver, the
/// attempt and the task of the close share the other. A test cannot hold the pacer or the
/// congestion window of quinn, so the bound of 50 ms past which the close goes anyway is not tested
/// here.
#[test]
fn the_cancel_goes_out_before_the_close_beside_a_busy_worker() {
    assert_eq!(cancel_on_workers(2, true), [3]);
}

// The padding.

/// The attempt through a relay, and the datagrams that the relay carried from the attempt to the
/// server until the attempt ended: their lengths and whether each has a short header, which carries
/// application data (RFC 9000 section 17.3).
async fn relayed(
    side: Side,
    query: impl FnOnce(SocketAddr) -> ClientQuery,
) -> (Attempt, Vec<(usize, bool)>) {
    let (server, _) = serve(side.config, vec![Plan::answering()]).await;
    let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let relay_address = relay.local_addr().unwrap();
    let carried = Arc::new(Mutex::new(Vec::new()));
    let noting = Arc::clone(&carried);
    let relaying = Arc::clone(&relay);
    tokio::spawn(async move {
        let mut client = None;
        let mut buffer = vec![0u8; 65536];
        while let Ok((length, from)) = relaying.recv_from(&mut buffer).await {
            if from == server {
                if let Some(client) = client {
                    let _ = relaying.send_to(&buffer[..length], client).await;
                }
            } else {
                client = Some(from);
                noting.lock().unwrap().push((length, buffer[0] & 0x80 == 0));
                let _ = relaying.send_to(&buffer[..length], server).await;
            }
        }
    });
    let transports = quic_transports(&side.clients);
    let attempt = ask(&query(relay_address), &transports, soon(3000)).await;
    let carried = carried.lock().unwrap().clone();
    (attempt, carried)
}

/// Without EDNS, every datagram of application data of the attempt is padded to the MTU, 1200
/// octets at least. With EDNS, the control, the datagram of the query is smaller, because its OPT
/// record pads the message instead.
#[test]
fn a_query_without_edns_has_its_packets_padded() {
    watchdog(20, false, || async {
        let short = |carried: &[(usize, bool)]| -> Vec<usize> {
            carried
                .iter()
                .filter(|(_, short)| *short)
                .map(|(length, _)| *length)
                .collect()
        };
        let (attempt, plain) = relayed(side(&[NAME], b"doq"), |relay| doq_query(NAME, relay)).await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
            "{attempt:?}"
        );
        let plain = short(&plain);
        assert!(!plain.is_empty());
        assert!(plain.iter().all(|length| *length >= 1200), "{plain:?}");
        // The fake server puts its answer after the OPT record of the query, so this reply is
        // `malformed`: what counts is that the query went whole and a reply came.
        let (attempt, edns) = relayed(side(&[NAME], b"doq"), |relay| ClientQuery {
            edns: Some(ClientEdns {
                payload_size: tadoru_core::PayloadSize::DEFAULT,
                dnssec_ok: false,
            }),
            ..doq_query(NAME, relay)
        })
        .await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Malformed(_)),
            "{attempt:?}"
        );
        let edns = short(&edns);
        assert!(edns.iter().any(|length| *length < 1200), "{edns:?}");
    });
}

/// A query with EDNS over DoQ carries the padding option: its message is a multiple of 128.
#[test]
fn a_query_with_edns_over_doq_is_padded_to_128() {
    watchdog(10, false, || async {
        let side = side(&[NAME], b"doq");
        let (address, seen) = serve(side.config, vec![Plan::answering()]).await;
        let query = ClientQuery {
            edns: Some(ClientEdns {
                payload_size: tadoru_core::PayloadSize::DEFAULT,
                dnssec_ok: false,
            }),
            ..doq_query(NAME, address)
        };
        let _ = ask(&query, &quic_transports(&side.clients), soon(3000)).await;
        let queries = seen.queries.lock().unwrap().clone();
        assert_eq!((queries[0].len() - 2) % 128, 0, "{}", queries[0].len());
    });
}

// The certificate and the name.

/// A certificate for another name, a certificate of an untrusted authority, and a server that does
/// not offer the ALPN `doq` are each `tls`, with no query, and the socket closes.
#[test]
fn a_failure_of_tls_is_tls() {
    watchdog(20, false, || async {
        let (certificate, key) = certified(&[NAME]);
        let (other, _) = certified(&[NAME]);
        let mut roots = RootCertStore::empty();
        roots.add(other).unwrap();
        let untrusted = side_of(certificate, key, b"doq", TlsClients::new(roots).unwrap());
        for side in [
            side(&["other.example.test"], b"doq"),
            untrusted,
            side(&[NAME], b"dot"),
        ] {
            let (address, seen) = serve(side.config, vec![Plan::answering()]).await;
            let lingering = Lingering::default();
            let query = doq_query(NAME, address);
            let attempt = over_doq(
                &query,
                Gate::Local,
                &quic_transports(&side.clients),
                &lingering,
                soon(3000),
            )
            .await;
            assert!(
                matches!(attempt.outcome(), AttemptOutcome::Tls(_)),
                "{attempt:?}"
            );
            assert!(seen.queries.lock().unwrap().is_empty());
            assert!(closed_within(&lingering).await);
        }
    });
}

/// A server that asks for a certificate of the client closes the connection with the alert of TLS
/// after the handshake of the client ended: `tls`, with the time of the handshake, and no query.
#[test]
fn a_server_that_asks_for_a_client_certificate_is_tls() {
    watchdog(10, false, || async {
        let (certificate, key) = certified(&[NAME]);
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();
        let clients = TlsClients::new(roots.clone()).unwrap();
        let side = side_asking(certificate, key, b"doq", clients, Some(roots));
        let (address, seen) = serve(side.config, vec![Plan::answering()]).await;
        let lingering = Lingering::default();
        let query = doq_query(NAME, address);
        let transports = quic_transports(&side.clients);
        let attempt = over_doq(&query, Gate::Local, &transports, &lingering, soon(3000)).await;
        let AttemptOutcome::Tls(reason) = attempt.outcome() else {
            panic!("{attempt:?}");
        };
        assert!(reason.contains("certificate"), "{reason}");
        assert!(attempt.handshake().is_some(), "{attempt:?}");
        assert!(seen.queries.lock().unwrap().is_empty());
        assert!(closed_within(&lingering).await);
    });
}

/// A target named by its address sends no server name and needs the address in the certificate.
#[test]
fn an_address_must_be_in_the_certificate() {
    watchdog(10, false, || async {
        let listed = side(&["127.0.0.1"], b"doq");
        let (address, seen) = serve(listed.config, vec![Plan::answering()]).await;
        let attempt = ask(
            &doq_query("127.0.0.1", address),
            &quic_transports(&listed.clients),
            soon(3000),
        )
        .await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
            "{attempt:?}"
        );
        assert_eq!(*seen.names.lock().unwrap(), [None]);

        let named = side(&[NAME], b"doq");
        let (address, _) = serve(named.config, vec![Plan::answering()]).await;
        let attempt = ask(
            &doq_query("127.0.0.1", address),
            &quic_transports(&named.clients),
            soon(3000),
        )
        .await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Tls(_)),
            "{attempt:?}"
        );
    });
}

/// The DNS client resumes no session that the forwarders hold: the client of DoQ of the forwarders
/// connects until its handshake asks the store of the server for a session, the control
/// ([`resumed`]). The DNS client then connects, and the store is not asked again.
#[test]
fn the_dns_client_resumes_no_session_of_the_forwarders() {
    watchdog(40, false, || async {
        let side = side(&[NAME], b"doq");
        let sessions = Arc::clone(&side.sessions);
        let quic = Arc::clone(side.clients.quic());
        let plans = (0..=RESUMING).map(|_| Plan::answering()).collect();
        let (address, _) = serve(side.config, plans).await;
        let client =
            quinn::ClientConfig::new(Arc::clone(&quic) as Arc<dyn quinn::crypto::ClientConfig>);
        let warm = resumed(client, (address, NAME), &sessions).await;
        let attempt = ask(
            &doq_query(NAME, address),
            &quic_transports(&side.clients),
            soon(3000),
        )
        .await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
            "{attempt:?}"
        );
        assert_eq!(sessions.lookups.load(Ordering::SeqCst), warm);
    });
}

// The gate and the steps before a socket.

/// No trust store, a refused target with a full budget, and a server that is not DoQ each send
/// nothing.
#[test]
fn nothing_is_sent_before_the_socket() {
    watchdog(10, false, || async {
        let silent = Silent::bind();
        let clients = side(&[NAME], b"doq").clients;
        let attempt = ask(
            &doq_query(NAME, silent.address()),
            &Transports::new(SocketBudget::new(8)),
            soon(3000),
        )
        .await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Tls(
                "this machine has no trust store that the server reads".to_owned()
            )
        );

        let budget = SocketBudget::new(1);
        let transports = Transports::new(budget.clone()).with_tls(&clients);
        let _held = budget.acquire().unwrap();
        let none = watch::channel::<Arc<[DnsListener]>>(Arc::from(Vec::new())).1;
        let gate = Gate::Route {
            listeners: &none,
            nat64: &[],
        };
        let attempt = over_doq(
            &doq_query(NAME, silent.address()),
            gate,
            &transports,
            &Lingering::default(),
            soon(3000),
        )
        .await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Refused {
                address: "127.0.0.1".parse().unwrap(),
                refusal: Refusal::Address(Unsendable::Loopback),
            }
        );

        for text in [
            silent.address().to_string(),
            format!("tls://{NAME}:{} (127.0.0.1)", silent.address().port()),
            format!(
                "https://{NAME}:{}/dns-query (127.0.0.1)",
                silent.address().port()
            ),
        ] {
            let target = ClientTarget::parse(&text, None).unwrap();
            let query = ClientQuery {
                server: ClientServer::pinned(&target, "127.0.0.1".parse().unwrap()).unwrap(),
                ..query_to(silent.address())
            };
            let attempt = ask(&query, &quic_transports(&clients), soon(3000)).await;
            assert_eq!(
                attempt.outcome(),
                &AttemptOutcome::Local(Local::Unsent(Unsent::NotQuic)),
                "{text}"
            );
        }
        assert_eq!(silent.queued(), 0);
    });
}

// The pure parts.

/// The frame of a stream, against an oracle that reads it by hand: 2 octets of length, then that
/// many, over drawn lengths near 0, 2 and the bound.
#[test]
fn unframe_agrees_with_an_oracle() {
    let mut state: u64 = 0x5eed_1234_abcd_ef01;
    let mut draw = |bound: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 11) % bound
    };
    for _ in 0..2000 {
        let length = match draw(4) {
            0 => draw(4) as usize,
            1 => 2 + draw(40) as usize,
            2 => 65535 + draw(4) as usize,
            _ => draw(600) as usize,
        };
        let mut octets: Vec<u8> = (0..length).map(|_| draw(256) as u8).collect();
        // A length field of the octets after it, one more or one less, or what the draw gave.
        if length >= 2 {
            let rest = length - 2;
            let declared = match draw(4) {
                0 => Some(rest),
                1 => Some(rest + 1),
                2 => rest.checked_sub(1),
                _ => None,
            };
            if let Some(declared) = declared.and_then(|declared| u16::try_from(declared).ok()) {
                octets[..2].copy_from_slice(&declared.to_be_bytes());
            }
        }
        let expected = if length < 2 {
            Err(Broken::Closed { got: length })
        } else {
            let declared = usize::from(octets[0]) * 256 + usize::from(octets[1]);
            if declared == length - 2 {
                Ok(&octets[2..])
            } else {
                Err(Broken::Framing {
                    declared,
                    got: length - 2,
                })
            }
        };
        assert_eq!(unframe(&octets), expected, "{length}");
    }
}

/// The errors of a connection: in the handshake, an alert and a peer that ends it are `tls`; after
/// it, a close or a reset of the peer is `unreachable`; a timeout of quinn is a timeout, partial
/// where octets came.
#[test]
fn each_error_of_a_connection_has_its_outcome() {
    let heard = Heard::default();
    let alert = ConnectionError::TransportError(quinn::TransportErrorCode::crypto(42).into());
    assert!(matches!(
        handshake_failure(&alert, &heard),
        AttemptOutcome::Tls(_)
    ));
    assert!(matches!(
        handshake_failure(&ConnectionError::Reset, &heard),
        AttemptOutcome::Tls(_)
    ));
    assert_eq!(
        handshake_failure(&ConnectionError::TimedOut, &heard),
        AttemptOutcome::Timeout(Timeout::Silent)
    );
    // A close of the peer with a code of the crypto range, its two ends and the alert 116
    // (certificate_required), is `tls`, and one with another code is `unreachable`.
    let closed = |error_code| {
        ConnectionError::ConnectionClosed(quinn::ConnectionClose {
            error_code,
            frame_type: None,
            reason: bytes::Bytes::new(),
        })
    };
    for alert in [0, 116, 255] {
        let error = closed(quinn::TransportErrorCode::crypto(alert));
        assert!(
            matches!(connection_lost(&error, 0, &heard), AttemptOutcome::Tls(_)),
            "{alert}"
        );
    }
    assert_eq!(
        connection_lost(
            &closed(quinn::TransportErrorCode::PROTOCOL_VIOLATION),
            0,
            &heard
        ),
        AttemptOutcome::Unreachable(std::io::ErrorKind::ConnectionReset)
    );
    assert!(matches!(
        connection_lost(&alert, 0, &heard),
        AttemptOutcome::Tls(_)
    ));
    assert_eq!(
        connection_lost(&ConnectionError::Reset, 0, &heard),
        AttemptOutcome::Unreachable(std::io::ErrorKind::ConnectionReset)
    );
    assert_eq!(
        connection_lost(&ConnectionError::TimedOut, 0, &heard),
        AttemptOutcome::Timeout(Timeout::Silent)
    );
    assert_eq!(
        connection_lost(&ConnectionError::TimedOut, 9, &heard),
        AttemptOutcome::Timeout(Timeout::Partial { got: 9 })
    );
}

/// A stop that is ready comes before a read that is ready too, so a reply that came with the stop
/// cannot hide it. With no stop to watch, the step is the read.
#[test]
fn a_ready_stop_comes_before_a_ready_read() {
    watchdog(5, false, || async {
        let stop = Some(async { Some(VarInt::from_u32(5)) });
        let step = first_step(stop, async { Ok(Some(40)) }).await;
        assert!(
            matches!(step, Step::Stopped(Some(code)) if code.into_inner() == 5),
            "{step:?}"
        );
        let none: Option<std::future::Ready<Option<VarInt>>> = None;
        let step = first_step(none, async { Ok(Some(40)) }).await;
        assert!(matches!(step, Step::Read(Ok(Some(40)))), "{step:?}");
        let pending = Some(std::future::pending::<Option<VarInt>>());
        let step = first_step(pending, async { Ok(None) }).await;
        assert!(matches!(step, Step::Read(Ok(None))), "{step:?}");
    });
}

/// The verdict of a whole stream counts only where the clock is still before the deadline after the
/// judge. A clock at the deadline drops it, and the connection closes with the code 0, for a reply
/// that answers and for one that breaks a rule.
#[test]
fn a_verdict_at_the_deadline_does_not_count() {
    let heard = Heard::default();
    let query = doq_query(NAME, "127.0.0.1:853".parse().unwrap());
    let sent = query.first().unwrap();
    let good = framed(&answer(&sent.octets, [192, 0, 2, 1]));
    let bad = framed(&other_id(&answer(&sent.octets, [192, 0, 2, 1])));
    let deadline = Instant::now() + Duration::from_secs(1);
    let before = || deadline - Duration::from_millis(1);
    let (outcome, code) = verdict(&sent, &good, deadline, &heard, before);
    assert!(
        matches!(outcome, AttemptOutcome::Answered(_)),
        "{outcome:?}"
    );
    assert_eq!(code.into_inner(), 0);
    let (outcome, code) = verdict(&sent, &bad, deadline, &heard, before);
    assert!(
        matches!(outcome, AttemptOutcome::Malformed(_)),
        "{outcome:?}"
    );
    assert_eq!(code.into_inner(), 2);
    for octets in [&good, &bad] {
        let (outcome, code) = verdict(&sent, octets, deadline, &heard, || deadline);
        assert_eq!(
            outcome,
            AttemptOutcome::Timeout(Timeout::Partial { got: octets.len() })
        );
        assert_eq!(code.into_inner(), 0);
    }
}
