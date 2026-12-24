//! The UDP doors of `console_listen`, with real quinn and clients of our own: the transport and
//! its bounds, 0-RTT, the tickets, the places of every door, the install of a certificate, the
//! stop and the idle.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;

use super::*;

mod churn;
mod stop;

/// The name of the certificate of the doors of the tests.
const NAME: &str = "console.example.test";

/// How long a test waits for what must come.
const AT_MOST: Duration = Duration::from_secs(10);

/// The codes of HTTP/3 that the tests read.
const NO_ERROR: u64 = 0x100;
const REQUEST_REJECTED: u64 = 0x10b;

/// A certificate of [`NAME`], for the server and for the roots of a client.
fn certificate() -> (CertifiedKey, CertificateDer<'static>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec![NAME.to_owned()]).unwrap();
    let der = params.self_signed(&key).unwrap().der().clone();
    let signing = rustls::crypto::ring::default_provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(key.serialize_der().into()))
        .unwrap();
    (CertifiedKey::new(vec![der.clone()], signing), der)
}

/// The router of the tests: `GET /count` counts and answers, and `POST /gated` waits for the gate.
#[derive(Clone, Default)]
struct Probe {
    counted: Arc<AtomicUsize>,
    entered: Arc<AtomicUsize>,
    gate: Arc<tokio::sync::Notify>,
}

impl Probe {
    fn router(&self) -> axum::Router {
        use axum::routing::{get, post};
        let counted = Arc::clone(&self.counted);
        let entered = Arc::clone(&self.entered);
        let gate = Arc::clone(&self.gate);
        axum::Router::new()
            .route(
                "/count",
                get(move || {
                    let counted = Arc::clone(&counted);
                    async move {
                        counted.fetch_add(1, Ordering::SeqCst);
                        "counted"
                    }
                }),
            )
            .route(
                "/gated",
                post(move || {
                    let entered = Arc::clone(&entered);
                    let gate = Arc::clone(&gate);
                    async move {
                        let opened = gate.notified();
                        entered.fetch_add(1, Ordering::SeqCst);
                        opened.await;
                        "opened"
                    }
                }),
            )
    }

    fn counted(&self) -> usize {
        self.counted.load(Ordering::SeqCst)
    }

    fn entered(&self) -> usize {
        self.entered.load(Ordering::SeqCst)
    }
}

/// One door of a test, served until its stop.
struct Served {
    address: SocketAddr,
    live: Live,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

/// A door on `at` with `crypto`, the router `app`, the places `places` and the trust `exempt`.
fn door_at(
    at: &str,
    app: axum::Router,
    places: &Places,
    crypto: Option<Arc<QuicServerConfig>>,
    exempt: impl Fn(IpAddr) -> bool + Send + Sync + 'static,
) -> Served {
    let bound = bind(at.parse().unwrap()).unwrap();
    let live = Live::start(bound, crypto).unwrap();
    let address = live.address().unwrap();
    let (stop, stopping) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(serve_app(
        live.accepting(),
        Door::Console,
        app,
        places.clone(),
        exempt,
        async move {
            let _ = stopping.await;
        },
    ));
    Served {
        address,
        live,
        stop: Some(stop),
        task,
    }
}

/// [`door_at`] on IPv4 loopback, with no peer of `api_trust`.
fn door(app: axum::Router, places: &Places, crypto: Arc<QuicServerConfig>) -> Served {
    door_at("127.0.0.1:0", app, places, Some(crypto), |_| false)
}

/// The verifier of a client, with a count of the certificates that it checked, and a hold that
/// stalls the next check until the test lets it go.
#[derive(Debug)]
struct Checking {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    checked: AtomicUsize,
    hold: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl Checking {
    fn checked(&self) -> usize {
        self.checked.load(Ordering::SeqCst)
    }
}

impl rustls::client::danger::ServerCertVerifier for Checking {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.checked.fetch_add(1, Ordering::SeqCst);
        let hold = self.hold.lock().unwrap().take();
        if let Some(hold) = hold {
            let _ = hold.recv_timeout(AT_MOST);
        }
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// The store of sessions of a client, with a count of the TLS 1.3 tickets that it took.
#[derive(Debug)]
struct Tickets {
    inner: rustls::client::ClientSessionMemoryCache,
    stored: AtomicUsize,
}

impl rustls::client::ClientSessionStore for Tickets {
    fn set_kx_hint(&self, name: rustls::pki_types::ServerName<'static>, group: rustls::NamedGroup) {
        self.inner.set_kx_hint(name, group);
    }

    fn kx_hint(&self, name: &rustls::pki_types::ServerName<'_>) -> Option<rustls::NamedGroup> {
        self.inner.kx_hint(name)
    }

    fn set_tls12_session(
        &self,
        name: rustls::pki_types::ServerName<'static>,
        value: rustls::client::Tls12ClientSessionValue,
    ) {
        self.inner.set_tls12_session(name, value);
    }

    fn tls12_session(
        &self,
        name: &rustls::pki_types::ServerName<'_>,
    ) -> Option<rustls::client::Tls12ClientSessionValue> {
        self.inner.tls12_session(name)
    }

    fn remove_tls12_session(&self, name: &rustls::pki_types::ServerName<'static>) {
        self.inner.remove_tls12_session(name);
    }

    fn insert_tls13_ticket(
        &self,
        name: rustls::pki_types::ServerName<'static>,
        value: rustls::client::Tls13ClientSessionValue,
    ) {
        self.stored.fetch_add(1, Ordering::SeqCst);
        self.inner.insert_tls13_ticket(name, value);
    }

    fn take_tls13_ticket(
        &self,
        name: &rustls::pki_types::ServerName<'static>,
    ) -> Option<rustls::client::Tls13ClientSessionValue> {
        self.inner.take_tls13_ticket(name)
    }
}

/// A client of QUIC with one store of sessions and one verifier for all its connections.
struct Client {
    endpoint: quinn::Endpoint,
    checking: Arc<Checking>,
    tickets: Arc<Tickets>,
}

impl Client {
    /// A client on `local` that trusts `roots`, asks for 0-RTT where `early`, and sends a PING
    /// every `ping` where it is set.
    fn new(
        local: &str,
        roots: &[CertificateDer<'static>],
        early: bool,
        ping: Option<Duration>,
    ) -> Self {
        let mut store = rustls::RootCertStore::empty();
        for root in roots {
            store.add(root.clone()).unwrap();
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let checking = Arc::new(Checking {
            inner: rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(store),
                Arc::clone(&provider),
            )
            .build()
            .unwrap(),
            checked: AtomicUsize::new(0),
            hold: Mutex::new(None),
        });
        let tickets = Arc::new(Tickets {
            inner: rustls::client::ClientSessionMemoryCache::new(32),
            stored: AtomicUsize::new(0),
        });
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::clone(&checking) as _)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        tls.enable_early_data = early;
        tls.resumption = rustls::client::Resumption::store(Arc::clone(&tickets) as _);
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut transport = quinn::TransportConfig::default();
        transport
            .max_concurrent_uni_streams(quinn::VarInt::from_u32(3))
            .keep_alive_interval(ping);
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        config.transport_config(Arc::new(transport));
        let mut endpoint = quinn::Endpoint::client(local.parse().unwrap()).unwrap();
        endpoint.set_default_client_config(config);
        Self {
            endpoint,
            checking,
            tickets,
        }
    }

    /// [`Client::new`] on IPv4 loopback, trusting `root`.
    fn of(root: &CertificateDer<'static>) -> Self {
        Self::new("127.0.0.1:0", std::slice::from_ref(root), false, None)
    }

    /// A connection to `address`, or why the attempt ended.
    async fn connect(
        &self,
        address: SocketAddr,
    ) -> Result<quinn::Connection, quinn::ConnectionError> {
        let connecting = self.endpoint.connect(address, NAME).unwrap();
        tokio::time::timeout(AT_MOST, connecting)
            .await
            .expect("the attempt ends one way or the other")
    }

    /// The tickets that the client took.
    fn stored(&self) -> usize {
        self.tickets.stored.load(Ordering::SeqCst)
    }

    /// A connection to `address`, one request on it, and its close.
    async fn visit(&self, address: SocketAddr) {
        let connection = self.connect(address).await.unwrap();
        assert_eq!(get(&connection, "/count").await, Ok(b"counted".to_vec()));
        connection.close(quinn::VarInt::from_u32(0), b"");
    }

    /// [`Client::visit`], with the close once the client holds a ticket of `address`.
    async fn hold_ticket(&self, address: SocketAddr) {
        let before = self.stored();
        let connection = self.connect(address).await.unwrap();
        assert_eq!(get(&connection, "/count").await, Ok(b"counted".to_vec()));
        assert!(
            crate::testing::within(AT_MOST, || self.stored() > before).await,
            "the door issued no ticket"
        );
        connection.close(quinn::VarInt::from_u32(0), b"");
    }
}

/// Whether the error is the CONNECTION_REFUSED that `Incoming::refuse` sends.
fn refused(error: &quinn::ConnectionError) -> bool {
    matches!(
        error,
        quinn::ConnectionError::ConnectionClosed(close)
            if close.error_code == quinn::TransportErrorCode::CONNECTION_REFUSED
    )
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

/// An integer of QPACK with an `bits`-bit prefix after the flags of `first`.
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

/// The HEADERS frame of a request of `method` on `path`, each field a literal with a literal name
/// in QPACK, with no dynamic table.
fn head(method: &str, path: &str) -> Vec<u8> {
    let mut section = vec![0x00, 0x00];
    for (name, value) in [
        (":method", method),
        (":scheme", "https"),
        (":authority", NAME),
        (":path", path),
        ("content-length", "0"),
    ] {
        prefixed(&mut section, 0x20, 3, name.len());
        section.extend_from_slice(name.as_bytes());
        prefixed(&mut section, 0x00, 7, value.len());
        section.extend_from_slice(value.as_bytes());
    }
    let mut frame = vec![0x01];
    frame.extend(varint(section.len()));
    frame.extend(section);
    frame
}

/// The payload of the DATA frames of `answer`, after its HEADERS frame.
fn body_of(answer: &[u8]) -> Vec<u8> {
    let mut rest = answer;
    let mut body = Vec::new();
    while !rest.is_empty() {
        let read = |octets: &[u8]| {
            let size = 1_usize << (octets[0] >> 6);
            let value = octets[1..size]
                .iter()
                .fold(u64::from(octets[0] & 0x3f), |value, octet| {
                    (value << 8) | u64::from(*octet)
                });
            (value, size)
        };
        let (kind, size) = read(rest);
        let (length, more) = read(&rest[size..]);
        let start = size + more;
        let end = start + usize::try_from(length).unwrap();
        if kind == 0x00 {
            body.extend_from_slice(&rest[start..end]);
        }
        rest = &rest[end..];
    }
    body
}

/// The body of the answer to `method` on `path` on a new stream of `connection`, or the code that
/// the stream reset with.
async fn ask(connection: &quinn::Connection, method: &str, path: &str) -> Result<Vec<u8>, u64> {
    let (mut send, mut recv) = connection.open_bi().await.map_err(|_| 0_u64)?;
    send.write_all(&head(method, path))
        .await
        .map_err(|_| 0_u64)?;
    let _ = send.finish();
    let read = tokio::time::timeout(AT_MOST, recv.read_to_end(1 << 20));
    match read.await.expect("an end within its deadline") {
        Ok(answer) => Ok(body_of(&answer)),
        Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(code))) => Err(code.into_inner()),
        Err(_) => Err(0),
    }
}

/// [`ask`] with `GET`.
async fn get(connection: &quinn::Connection, path: &str) -> Result<Vec<u8>, u64> {
    ask(connection, "GET", path).await
}

/// The code that the server closed `connection` with, within [`AT_MOST`].
async fn closed_with(connection: &quinn::Connection) -> u64 {
    let closed = tokio::time::timeout(AT_MOST, connection.closed());
    match closed.await.expect("a close within its deadline") {
        quinn::ConnectionError::ApplicationClosed(close) => close.error_code.into_inner(),
        other => panic!("no close of the application: {other:?}"),
    }
}

/// The text of what a recorder of this thread rendered, once it holds `needle`, within
/// [`AT_MOST`].
async fn shows(metrics: &metrics_exporter_prometheus::PrometheusHandle, needle: &str) {
    let start = std::time::Instant::now();
    while !metrics.render().contains(needle) {
        assert!(
            start.elapsed() < AT_MOST,
            "{needle} not in {}",
            metrics.render()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// The transport holds its bounds: the windows, a send window of 256 KiB rather than the 10 MB of
/// quinn, no datagrams, and the buffers of attempts. An install keeps migration off on a
/// configuration that asked for it. Break: drop the call that sets each, or `fixed` in
/// [`Live::install`].
#[tokio::test]
async fn the_transport_holds_its_bounds_and_keeps_migration_off() {
    let (certified, _) = certificate();
    let crypto = crate::tls::quic_config(certified.clone()).unwrap();
    let text = format!("{:?}", server_config(Arc::clone(&crypto)));
    for held in [
        "stream_receive_window: 65536",
        "receive_window: 262144",
        "send_window: 262144",
        "datagram_receive_buffer_size: None",
        "max_concurrent_bidi_streams: 100",
        "max_concurrent_uni_streams: 8",
        "max_incoming: 256",
        "incoming_buffer_size: 65536",
        "incoming_buffer_size_total: 4194304",
        "migration: false",
    ] {
        assert!(text.contains(held), "{held} is not in {text}");
    }

    let mut live =
        Live::start(bind("127.0.0.1:0".parse().unwrap()).unwrap(), Some(crypto)).unwrap();
    live.config.as_mut().unwrap().migration(true);
    assert!(live.config_text().contains("migration: true"));
    live.install(Some(crate::tls::quic_config(certified).unwrap()));
    let kept = live.config_text();
    assert!(kept.contains("migration: false"), "{kept}");
    assert!(kept.contains("send_window: 262144"), "{kept}");
}

/// A door answers a request over HTTP/3, and counts its connection in the gauge of the door
/// `console`.
#[tokio::test]
async fn a_request_over_http3_is_answered() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let (certified, root) = certificate();
    let probe = Probe::default();
    let places = Places::default();
    let served = door(
        probe.router(),
        &places,
        crate::tls::quic_config(certified).unwrap(),
    );
    let client = Client::of(&root);
    let connection = client.connect(served.address).await.unwrap();
    assert_eq!(get(&connection, "/count").await, Ok(b"counted".to_vec()));
    assert_eq!(probe.counted(), 1);
    shows(&metrics, r#"dns_api_connections_open{door="console"}"#).await;
}

/// A client that asks for 0-RTT sends none, and it stays off by its own setting: a door that keeps
/// sessions and issues tickets resumes the client, and still takes no early data. The control
/// allows early data as well, and there 0-RTT is taken, so the refusal comes from the setting. The
/// client counts the certificates that it checks, and a resumed handshake checks none. Break:
/// `max_early_data_size = u32::MAX` in [`crate::tls::quic_tls`].
#[tokio::test]
async fn a_client_sends_no_early_data_even_where_it_could_resume() {
    let places = Places::default();
    for resumes in [false, true] {
        let (certified, root) = certificate();
        let mut tls = crate::tls::quic_tls(certified).unwrap();
        if resumes {
            tls.session_storage = rustls::server::ServerSessionMemoryCache::new(32);
            tls.send_tls13_tickets = 1;
        }
        let crypto = Arc::new(QuicServerConfig::try_from(Arc::new(tls)).unwrap());
        let probe = Probe::default();
        let served = door(probe.router(), &places, crypto);
        let client = Client::new("127.0.0.1:0", std::slice::from_ref(&root), true, None);
        if resumes {
            client.hold_ticket(served.address).await;
        } else {
            client.visit(served.address).await;
        }

        let connecting = client.endpoint.connect(served.address, NAME).unwrap();
        let Err(connecting) = connecting.into_0rtt() else {
            panic!("the client could send 0-RTT data, resumes: {resumes}");
        };
        assert_eq!(probe.counted(), 1, "a request ran before the handshake");
        let connection = tokio::time::timeout(AT_MOST, connecting)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            client.checking.checked(),
            if resumes { 1 } else { 2 },
            "resumes: {resumes}"
        );
        assert_eq!(get(&connection, "/count").await, Ok(b"counted".to_vec()));
    }

    // The control: early data on, beside a store of sessions and a ticket.
    let (certified, root) = certificate();
    let mut tls = crate::tls::quic_tls(certified).unwrap();
    tls.max_early_data_size = u32::MAX;
    tls.session_storage = rustls::server::ServerSessionMemoryCache::new(32);
    tls.send_tls13_tickets = 1;
    let crypto = Arc::new(QuicServerConfig::try_from(Arc::new(tls)).unwrap());
    let control = Probe::default();
    let served = door(control.router(), &places, crypto);
    let client = Client::new("127.0.0.1:0", std::slice::from_ref(&root), true, None);
    client.hold_ticket(served.address).await;
    let connecting = client.endpoint.connect(served.address, NAME).unwrap();
    let Ok((connection, accepted)) = connecting.into_0rtt() else {
        panic!("the control took no 0-RTT data, so the test proves nothing");
    };
    assert_eq!(get(&connection, "/count").await, Ok(b"counted".to_vec()));
    assert!(tokio::time::timeout(AT_MOST, accepted).await.unwrap());
}

/// No connection to a UDP door resumes: the client takes no ticket and checks the certificate each
/// time. The control is the door with the ring ticketer of rustls, where the second connection
/// resumes. Break: [`crate::tls::quic_tls`] with that ticketer and tickets.
#[tokio::test]
async fn no_connection_to_a_udp_door_resumes() {
    let (certified, root) = certificate();
    let places = Places::default();
    let served = door(
        Probe::default().router(),
        &places,
        crate::tls::quic_config(certified.clone()).unwrap(),
    );
    let client = Client::of(&root);
    for connections in 1..=3 {
        client.visit(served.address).await;
        assert_eq!(
            client.checking.checked(),
            connections,
            "a connection resumed on a UDP door"
        );
    }
    assert_eq!(client.stored(), 0, "a UDP door issued a ticket");

    let mut tls = crate::tls::quic_tls(certified).unwrap();
    tls.ticketer = rustls::crypto::ring::Ticketer::new().unwrap();
    tls.send_tls13_tickets = 1;
    let crypto = Arc::new(QuicServerConfig::try_from(Arc::new(tls)).unwrap());
    let control = door(Probe::default().router(), &places, crypto);
    let client = Client::of(&root);
    client.hold_ticket(control.address).await;
    client.hold_ticket(control.address).await;
    assert_eq!(
        client.checking.checked(),
        1,
        "the control: a ticket of the ring ticketer did not resume, so the test proves nothing"
    );
}

/// The budget of connections holds on every door at once: with two places, a connection on each
/// door fills it, and a third attempt on either is refused and counted. Break: places per door.
#[tokio::test]
async fn the_budget_of_connections_holds_on_every_door() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let (certified, root) = certificate();
    let crypto = crate::tls::quic_config(certified).unwrap();
    let places = Places::new(Limits {
        connections: 2,
        ..Limits::default()
    });
    let first = door(Probe::default().router(), &places, Arc::clone(&crypto));
    let second = door(Probe::default().router(), &places, crypto);
    let client = Client::of(&root);
    let one = client.connect(first.address).await.unwrap();
    let two = client.connect(second.address).await.unwrap();
    for address in [first.address, second.address] {
        let error = client.connect(address).await.unwrap_err();
        assert!(refused(&error), "{error:?}");
    }
    shows(&metrics, r#"dns_api_quic_refused_total{reason="budget"} 2"#).await;
    // A place comes back with its connection.
    one.close(quinn::VarInt::from_u32(0), b"");
    let start = std::time::Instant::now();
    let three = loop {
        match client.connect(second.address).await {
            Ok(connection) => break connection,
            Err(error) => assert!(refused(&error), "{error:?}"),
        }
        assert!(start.elapsed() < AT_MOST, "the place never came back");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(get(&three, "/count").await, Ok(b"counted".to_vec()));
    drop(two);
}

/// A handshake takes a place of the budget before it runs, on every door, so the handshakes at
/// once are bounded by the places and not by the threshold of a Retry, which a proven address
/// skips. Two handshakes that stall in the verifier of their client fill two
/// places on two doors, and a third attempt is refused. Break: places per door, or a place taken
/// after the handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_handshake_in_flight_takes_a_place_on_every_door() {
    let (certified, root) = certificate();
    let crypto = crate::tls::quic_config(certified).unwrap();
    let places = Places::new(Limits {
        connections: 2,
        ..Limits::default()
    });
    let first = door(Probe::default().router(), &places, Arc::clone(&crypto));
    let second = door(Probe::default().router(), &places, crypto);
    let mut releases = Vec::new();
    let mut stalled = Vec::new();
    for address in [first.address, second.address] {
        let client = Client::of(&root);
        let (release, hold) = std::sync::mpsc::channel();
        *client.checking.hold.lock().unwrap() = Some(hold);
        releases.push(release);
        let connecting = client.endpoint.connect(address, NAME).unwrap();
        stalled.push((client, tokio::spawn(connecting)));
    }
    let start = std::time::Instant::now();
    while places.held_now() != 2 {
        assert!(start.elapsed() < AT_MOST, "the handshakes took no place");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let third = Client::of(&root);
    let error = third.connect(first.address).await.unwrap_err();
    assert!(refused(&error), "{error:?}");
    for release in releases {
        let _ = release.send(());
    }
    for (_client, connecting) in stalled {
        assert!(connecting.await.unwrap().is_ok());
    }
}

/// The cap of one peer holds on every door: with a cap of one, a second connection of the same
/// address on the other door first gets a Retry, then a refusal once its address is proven, and
/// both are counted. Another peer is still served. Break: a cap per door.
#[tokio::test]
async fn the_cap_of_a_peer_holds_on_every_door() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let (certified, root) = certificate();
    let crypto = crate::tls::quic_config(certified).unwrap();
    let places = Places::new(Limits {
        per_peer: 1,
        ..Limits::default()
    });
    let first = door(Probe::default().router(), &places, Arc::clone(&crypto));
    let second = door(Probe::default().router(), &places, Arc::clone(&crypto));
    let client = Client::of(&root);
    let one = client.connect(first.address).await.unwrap();
    let error = client.connect(second.address).await.unwrap_err();
    assert!(refused(&error), "{error:?}");
    shows(&metrics, "dns_api_quic_retries_total 1").await;
    shows(&metrics, r#"dns_api_quic_refused_total{reason="client"} 1"#).await;
    if let Ok(six) = std::net::UdpSocket::bind("[::1]:0") {
        drop(six);
        let other = door_at(
            "[::1]:0",
            Probe::default().router(),
            &places,
            Some(crypto),
            |_| false,
        );
        let client = Client::new("[::1]:0", std::slice::from_ref(&root), false, None);
        let connection = client.connect(other.address).await.unwrap();
        assert_eq!(get(&connection, "/count").await, Ok(b"counted".to_vec()));
    }
    drop(one);
}

/// Two IPv6 addresses of one `/64` share the cap of a peer, as the failed attempts count them.
#[test]
fn the_addresses_of_one_slash_64_share_a_cap() {
    let peers = crate::tcp::Peers::new(1);
    let first: IpAddr = "2001:db8::1".parse().unwrap();
    let seat = peers.take(first, false).unwrap();
    assert!(!peers.has_room("2001:db8::2".parse().unwrap(), false));
    assert!(peers.has_room("2001:db8:0:1::1".parse().unwrap(), false));
    assert!(peers.has_room("2001:db8::2".parse().unwrap(), true));
    drop(seat);
    assert!(peers.has_room("2001:db8::2".parse().unwrap(), false));
}

/// A peer of `api_trust` has no cap of its own, and once it leaves `api_trust` its next request is
/// refused and its connection drains, as on a TCP door. Break: no test of trust per request.
#[tokio::test]
async fn a_peer_of_api_trust_has_no_cap_until_it_leaves() {
    let (certified, root) = certificate();
    let trusted = Arc::new(AtomicBool::new(true));
    let places = Places::new(Limits {
        per_peer: 1,
        ..Limits::default()
    });
    let probe = Probe::default();
    let served = {
        let trusted = Arc::clone(&trusted);
        door_at(
            "127.0.0.1:0",
            probe.router(),
            &places,
            Some(crate::tls::quic_config(certified).unwrap()),
            move |_| trusted.load(Ordering::SeqCst),
        )
    };
    let client = Client::of(&root);
    let one = client.connect(served.address).await.unwrap();
    let two = client.connect(served.address).await.unwrap();
    assert_eq!(get(&two, "/count").await, Ok(b"counted".to_vec()));
    trusted.store(false, Ordering::SeqCst);
    assert_eq!(get(&one, "/count").await, Err(REQUEST_REJECTED));
    assert_eq!(closed_with(&one).await, NO_ERROR);
    assert_eq!(probe.counted(), 1);
}

/// At a threshold of 0, every attempt from an address that nothing proved gets a Retry first,
/// and is served once its address is proven. Break: no Retry where the threshold is reached.
#[tokio::test]
async fn an_attempt_past_the_threshold_gets_a_retry() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let (certified, root) = certificate();
    let places = Places::new(Limits {
        retry_at: 0,
        ..Limits::default()
    });
    let served = door(
        Probe::default().router(),
        &places,
        crate::tls::quic_config(certified).unwrap(),
    );
    let client = Client::of(&root);
    let connection = client.connect(served.address).await.unwrap();
    assert_eq!(get(&connection, "/count").await, Ok(b"counted".to_vec()));
    shows(&metrics, "dns_api_quic_retries_total 1").await;
}

/// The requests of every door share their places: with one place, a request held on one door
/// leaves none on the other, whose request resets with `H3_REQUEST_REJECTED` and is counted.
/// Break: places of requests per door.
#[tokio::test]
async fn the_requests_of_every_door_share_their_places() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let (certified, root) = certificate();
    let crypto = crate::tls::quic_config(certified).unwrap();
    let places = Places::new(Limits {
        requests: 1,
        ..Limits::default()
    });
    let probe = Probe::default();
    let first = door(probe.router(), &places, Arc::clone(&crypto));
    let second = door(probe.router(), &places, crypto);
    let client = Client::of(&root);
    let holder = client.connect(first.address).await.unwrap();
    let held = tokio::spawn(async move { ask(&holder, "POST", "/gated").await });
    assert!(crate::testing::within(AT_MOST, || probe.entered() == 1).await);
    let other = client.connect(second.address).await.unwrap();
    assert_eq!(get(&other, "/count").await, Err(REQUEST_REJECTED));
    shows(
        &metrics,
        r#"dns_api_quic_refused_total{reason="requests"} 1"#,
    )
    .await;
    probe.gate.notify_waiters();
    assert_eq!(held.await.unwrap(), Ok(b"opened".to_vec()));
    assert_eq!(probe.counted(), 0);
}

/// A new certificate serves the next handshake, and a connection that is open keeps the one that
/// it has and still answers. Break: an install that does not reach the endpoint.
#[tokio::test]
async fn a_new_certificate_serves_the_next_handshake() {
    let (old, old_root) = certificate();
    let (new, new_root) = certificate();
    let places = Places::default();
    let mut served = door(
        Probe::default().router(),
        &places,
        crate::tls::quic_config(old).unwrap(),
    );
    let client = Client::new(
        "127.0.0.1:0",
        &[old_root.clone(), new_root.clone()],
        false,
        None,
    );
    let leaf = |connection: &quinn::Connection| {
        connection
            .peer_identity()
            .unwrap()
            .downcast::<Vec<CertificateDer<'static>>>()
            .unwrap()[0]
            .clone()
    };
    let before = client.connect(served.address).await.unwrap();
    assert_eq!(leaf(&before), old_root);
    served
        .live
        .install(Some(crate::tls::quic_config(new).unwrap()));
    let after = client.connect(served.address).await.unwrap();
    assert_eq!(leaf(&after), new_root);
    assert_eq!(get(&before, "/count").await, Ok(b"counted".to_vec()));
    assert_eq!(get(&after, "/count").await, Ok(b"counted".to_vec()));
    // With no certificate, quinn takes no handshake: it refuses an attempt or leaves it unanswered.
    served.live.install(None);
    let connecting = client.endpoint.connect(served.address, NAME).unwrap();
    let ended = tokio::time::timeout(Duration::from_secs(1), connecting).await;
    assert!(ended.is_err() || ended.is_ok_and(|ended| ended.is_err()));
}

/// A stop takes no new handshake, gives a request in flight its whole answer, closes the
/// connection with `H3_NO_ERROR`, and ends. Once the door and its `Live` are gone, the port is
/// free. Break: a stop that keeps serving handshakes, or that drops the request.
#[tokio::test]
async fn a_stop_drains_and_frees_the_port() {
    let (certified, root) = certificate();
    let probe = Probe::default();
    let places = Places::default();
    let mut served = door(
        probe.router(),
        &places,
        crate::tls::quic_config(certified).unwrap(),
    );
    let client = Client::of(&root);
    let connection = client.connect(served.address).await.unwrap();
    let asking = connection.clone();
    let held = tokio::spawn(async move { ask(&asking, "POST", "/gated").await });
    assert!(crate::testing::within(AT_MOST, || probe.entered() == 1).await);

    let _ = served.stop.take().unwrap().send(());
    // No new handshake once the stop runs. quinn answers an attempt that finds no configuration
    // with a refusal, or not at all.
    let start = std::time::Instant::now();
    loop {
        let late = Client::of(&root);
        let connecting = late.endpoint.connect(served.address, NAME).unwrap();
        match tokio::time::timeout(Duration::from_millis(500), connecting).await {
            Err(_) | Ok(Err(_)) => break,
            Ok(Ok(late)) => late.close(quinn::VarInt::from_u32(0), b""),
        }
        assert!(
            start.elapsed() < AT_MOST,
            "the stopped door kept taking handshakes"
        );
    }
    probe.gate.notify_waiters();
    assert_eq!(held.await.unwrap(), Ok(b"opened".to_vec()));
    assert_eq!(closed_with(&connection).await, NO_ERROR);
    tokio::time::timeout(AT_MOST, &mut served.task)
        .await
        .expect("the door ended within its deadline")
        .unwrap();
    let address = served.address;
    drop(served);
    let start = std::time::Instant::now();
    while std::net::UdpSocket::bind(address).is_err() {
        assert!(
            start.elapsed() < AT_MOST,
            "the port of the door stayed taken"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A connection that sends PINGs alone closes at the idle of the application and gives back the
/// seat of its peer: with a cap of one, the next connection of the same address is served.
/// Break: no idle of the application, and the seat stays taken.
#[tokio::test]
async fn an_idle_connection_gives_back_its_seat() {
    let (certified, root) = certificate();
    let places = Places::new(Limits {
        per_peer: 1,
        idle: Duration::from_millis(300),
        ..Limits::default()
    });
    let served = door(
        Probe::default().router(),
        &places,
        crate::tls::quic_config(certified).unwrap(),
    );
    let pinging = Client::new(
        "127.0.0.1:0",
        std::slice::from_ref(&root),
        false,
        Some(Duration::from_millis(50)),
    );
    let first = pinging.connect(served.address).await.unwrap();
    assert_eq!(closed_with(&first).await, NO_ERROR);
    let client = Client::of(&root);
    let start = std::time::Instant::now();
    let second = loop {
        match client.connect(served.address).await {
            Ok(connection) => break connection,
            Err(error) => assert!(refused(&error), "{error:?}"),
        }
        assert!(start.elapsed() < AT_MOST, "the seat never came back");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(get(&second, "/count").await, Ok(b"counted".to_vec()));
}

/// The socket of a door on IPv6 is IPv6 only, so no IPv4 client reaches it in the mapped form. On
/// a socket of both families, which a door never opens, a peer in that form is ignored and
/// counted. Break: no `set_only_v6`, or no check of the mapped form.
#[tokio::test]
async fn a_peer_in_the_mapped_form_is_ignored() {
    // On the wildcard, where the kernel reports the option as set: on a named address it reports
    // it set whatever the bind asked. No door binds the wildcard, which the configuration refuses.
    let Ok(bound) = bind("[::]:0".parse().unwrap()) else {
        return;
    };
    assert!(socket2::SockRef::from(&bound.socket).only_v6().unwrap());
    drop(bound);

    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let socket = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None).unwrap();
    socket.set_only_v6(false).unwrap();
    socket
        .bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())
        .unwrap();
    let both = Bound {
        socket: socket.into(),
    };
    let port = both.address().unwrap().port();
    let (certified, root) = certificate();
    let live = Live::start(both, Some(crate::tls::quic_config(certified).unwrap())).unwrap();
    let (_stop, stopping) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(serve_app(
        live.accepting(),
        Door::Console,
        Probe::default().router(),
        Places::default(),
        |_| false,
        async move {
            let _ = stopping.await;
        },
    ));
    let client = Client::of(&root);
    let connecting = client
        .endpoint
        .connect(SocketAddr::from(([127, 0, 0, 1], port)), NAME)
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(1), connecting)
            .await
            .is_err(),
        "a peer in the mapped form was answered"
    );
    // A client sends its first packet more than once, and each is ignored and counted.
    shows(&metrics, r#"dns_api_forged_peers_total{door="console"}"#).await;
    drop(live);
}

/// A proven address takes the seat of its peer before its handshake, so one client cannot fill the
/// places of every door with handshakes: with a cap of one and a Retry for every attempt, a
/// handshake that stalls holds the one seat, a second attempt of the same address is refused, and
/// another address is served. Break: the seat taken after the handshake alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_handshake_holds_the_seat_of_its_peer() {
    let (certified, root) = certificate();
    let crypto = crate::tls::quic_config(certified).unwrap();
    let places = Places::new(Limits {
        per_peer: 1,
        retry_at: 0,
        ..Limits::default()
    });
    let first = door(Probe::default().router(), &places, Arc::clone(&crypto));
    let stalling = Client::of(&root);
    let (release, hold) = std::sync::mpsc::channel();
    *stalling.checking.hold.lock().unwrap() = Some(hold);
    let connecting = stalling.endpoint.connect(first.address, NAME).unwrap();
    let stalled = tokio::spawn(connecting);
    let start = std::time::Instant::now();
    while stalling.checking.checked() == 0 {
        assert!(
            start.elapsed() < AT_MOST,
            "the handshake never reached the verifier"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let second = Client::of(&root);
    let error = second.connect(first.address).await.unwrap_err();
    assert!(refused(&error), "{error:?}");
    if std::net::UdpSocket::bind("[::1]:0").is_ok() {
        let other = door_at(
            "[::1]:0",
            Probe::default().router(),
            &places,
            Some(crypto),
            |_| false,
        );
        let client = Client::new("[::1]:0", std::slice::from_ref(&root), false, None);
        let connection = client.connect(other.address).await.unwrap();
        assert_eq!(get(&connection, "/count").await, Ok(b"counted".to_vec()));
    }
    let _ = release.send(());
    assert!(stalled.await.unwrap().is_ok());
}

/// The budget counts the connections that quinn still holds after their close: with a budget of
/// one, a client that connects, asks and closes in a loop never finds quinn holding two
/// connections, because the next attempt is refused until the last one drained. Break: a budget
/// of the places alone, which come back when the task of a connection ends.
#[tokio::test]
async fn a_closed_connection_counts_until_quinn_drops_it() {
    let (certified, root) = certificate();
    let places = Places::new(Limits {
        connections: 1,
        ..Limits::default()
    });
    let served = door(
        Probe::default().router(),
        &places,
        crate::tls::quic_config(certified).unwrap(),
    );
    let endpoint = served.live.endpoint.clone();
    let most = Arc::new(AtomicUsize::new(0));
    let sampling = {
        let most = Arc::clone(&most);
        tokio::spawn(async move {
            loop {
                most.fetch_max(endpoint.open_connections(), Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
    };
    let client = Client::of(&root);
    let mut refusals = 0;
    for _ in 0..10 {
        let start = std::time::Instant::now();
        let connection = loop {
            match client.connect(served.address).await {
                Ok(connection) => break connection,
                Err(error) => {
                    assert!(refused(&error), "{error:?}");
                    refusals += 1;
                }
            }
            assert!(start.elapsed() < AT_MOST, "the budget never came back");
        };
        assert_eq!(get(&connection, "/count").await, Ok(b"counted".to_vec()));
        connection.close(quinn::VarInt::from_u32(0), b"");
    }
    sampling.abort();
    assert_eq!(
        most.load(Ordering::SeqCst),
        1,
        "quinn held two connections at once"
    );
    assert!(
        refusals > 0,
        "no attempt met a connection that drained, so the test proves nothing"
    );
}

/// The gauge of the handshakes ends at the count, also when handshakes start and end on many
/// threads at once: it is set under the lock of the count. In each of many rounds, eight threads
/// start and end one handshake together, and the gauge reads 0 once all of them ended. Break: a
/// gauge set after the lock, which a later write of a stale count can win.
#[test]
fn the_gauge_of_the_handshakes_follows_its_count() {
    const THREADS: usize = 8;
    const ROUNDS: usize = 3_000;
    let recorder = Arc::new(metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder());
    let metrics = recorder.handle();
    let count = Arc::new(Mutex::new(0_usize));
    let start = Arc::new(std::sync::Barrier::new(THREADS + 1));
    let end = Arc::new(std::sync::Barrier::new(THREADS + 1));
    let threads: Vec<_> = (0..THREADS)
        .map(|_| {
            let (recorder, count) = (Arc::clone(&recorder), Arc::clone(&count));
            let (start, end) = (Arc::clone(&start), Arc::clone(&end));
            std::thread::spawn(move || {
                metrics::with_local_recorder(&*recorder, || {
                    for _ in 0..ROUNDS {
                        start.wait();
                        drop(Counted::new(
                            &count,
                            Some(crate::telemetry::QUIC_HANDSHAKES),
                        ));
                        end.wait();
                    }
                });
            })
        })
        .collect();
    let mut stale = 0;
    for _ in 0..ROUNDS {
        start.wait();
        end.wait();
        if !metrics.render().contains("dns_api_quic_handshakes 0\n") {
            stale += 1;
        }
    }
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(*count.lock().unwrap(), 0);
    assert_eq!(
        stale, 0,
        "the gauge kept a stale count after {stale} rounds"
    );
}

/// The count of the threshold of a Retry is looked at and taken under one lock: in each of many
/// rounds, eight threads reserve at once against a threshold of four, and exactly four succeed.
/// Break: a look at the count and a take after it, apart, which lets more than four through.
#[test]
fn the_threshold_is_reserved_under_its_lock() {
    const THREADS: usize = 8;
    const ROUNDS: usize = 2_000;
    let places = Places::new(Limits {
        retry_at: 4,
        ..Limits::default()
    });
    let taken = Arc::new(AtomicUsize::new(0));
    let start = Arc::new(std::sync::Barrier::new(THREADS + 1));
    let end = Arc::new(std::sync::Barrier::new(THREADS + 1));
    let threads: Vec<_> = (0..THREADS)
        .map(|_| {
            let (places, taken) = (places.clone(), Arc::clone(&taken));
            let (start, end) = (Arc::clone(&start), Arc::clone(&end));
            std::thread::spawn(move || {
                for _ in 0..ROUNDS {
                    start.wait();
                    let reserved = places.reserve_unproven();
                    if reserved.is_some() {
                        taken.fetch_add(1, Ordering::SeqCst);
                    }
                    end.wait();
                    drop(reserved);
                    end.wait();
                }
            })
        })
        .collect();
    let mut past = 0;
    for _ in 0..ROUNDS {
        start.wait();
        end.wait();
        if taken.swap(0, Ordering::SeqCst) != 4 {
            past += 1;
        }
        end.wait();
    }
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(past, 0, "{past} rounds let other than four through");
    assert_eq!(places.pressing_now(), 0);
}

/// The close of the process reaches a door that stopped and still drains: a request held on it
/// keeps its drain for 10 seconds, and [`Places::close`] ends its connection with `H3_NO_ERROR`
/// at once. Break: a close of the doors that serve alone.
#[tokio::test]
async fn the_close_of_the_process_reaches_a_door_that_drains() {
    let (certified, root) = certificate();
    let probe = Probe::default();
    let places = Places::default();
    let mut served = door(
        probe.router(),
        &places,
        crate::tls::quic_config(certified).unwrap(),
    );
    let client = Client::of(&root);
    let connection = client.connect(served.address).await.unwrap();
    let asking = connection.clone();
    let _held = tokio::spawn(async move { ask(&asking, "POST", "/gated").await });
    assert!(crate::testing::within(AT_MOST, || probe.entered() == 1).await);
    let _ = served.stop.take().unwrap().send(());
    // The door drains: it waits for the held request, up to 10 seconds.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        connection.close_reason().is_none(),
        "the drain closed the connection"
    );
    let closing = std::time::Instant::now();
    tokio::time::timeout(AT_MOST, places.close()).await.unwrap();
    assert_eq!(closed_with(&connection).await, NO_ERROR);
    assert!(
        closing.elapsed() < Duration::from_secs(5),
        "the close waited for the drain: {:?}",
        closing.elapsed()
    );
}
