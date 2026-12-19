//! The chain of resumptions of DoQ and DoH3 as rustls and quinn run it. A ticket is sealed only
//! after a valid Finished of the client. An attempt starts on the configuration of its accept.
//! Each connection has a view of the ticket keys of its own. And what a configuration per
//! connection costs, printed and not held.

use super::*;
use rustls::client::{ClientSessionMemoryCache, ClientSessionStore, Resumption};
use rustls::pki_types::ServerName;
use rustls::quic::{Connection, Version};
use std::sync::atomic::AtomicUsize;

/// The sessions of a client, with a count of the TLS 1.3 tickets it received.
#[derive(Debug)]
struct Received {
    inner: ClientSessionMemoryCache,
    tickets: AtomicUsize,
}

impl Received {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: ClientSessionMemoryCache::new(16),
            tickets: AtomicUsize::new(0),
        })
    }

    fn tickets(&self) -> usize {
        self.tickets.load(Ordering::SeqCst)
    }
}

impl ClientSessionStore for Received {
    fn set_kx_hint(&self, name: ServerName<'static>, group: rustls::NamedGroup) {
        self.inner.set_kx_hint(name, group);
    }
    fn kx_hint(&self, name: &ServerName<'_>) -> Option<rustls::NamedGroup> {
        self.inner.kx_hint(name)
    }
    fn set_tls12_session(
        &self,
        name: ServerName<'static>,
        value: rustls::client::Tls12ClientSessionValue,
    ) {
        self.inner.set_tls12_session(name, value);
    }
    fn tls12_session(
        &self,
        name: &ServerName<'_>,
    ) -> Option<rustls::client::Tls12ClientSessionValue> {
        self.inner.tls12_session(name)
    }
    fn remove_tls12_session(&self, name: &ServerName<'static>) {
        self.inner.remove_tls12_session(name);
    }
    fn insert_tls13_ticket(
        &self,
        name: ServerName<'static>,
        value: rustls::client::Tls13ClientSessionValue,
    ) {
        self.tickets.fetch_add(1, Ordering::SeqCst);
        self.inner.insert_tls13_ticket(name, value);
    }
    fn take_tls13_ticket(
        &self,
        name: &ServerName<'static>,
    ) -> Option<rustls::client::Tls13ClientSessionValue> {
        self.inner.take_tls13_ticket(name)
    }
}

/// The TLS of a QUIC client of DoQ that trusts `root` and keeps its tickets in `store`.
fn tls_client(
    root: rustls::pki_types::CertificateDer<'static>,
    store: Arc<Received>,
) -> Arc<rustls::ClientConfig> {
    let mut tls =
        (*testing::client_of_versions(root, &[Protocol::Doq.alpn()], &[&rustls::version::TLS13]))
            .clone();
    tls.resumption = Resumption::store(store);
    Arc::new(tls)
}

/// The QUIC TLS of a client of `tls` and of a server of `server`, in memory, as quinn starts them.
fn pair(tls: &Arc<rustls::ClientConfig>, server: Arc<rustls::ServerConfig>) -> [Connection; 2] {
    let client = rustls::quic::ClientConnection::new(
        Arc::clone(tls),
        Version::V1,
        testing::server_name(),
        b"client parameters".to_vec(),
    )
    .unwrap();
    let server =
        rustls::quic::ServerConnection::new(server, Version::V1, b"server parameters".to_vec())
            .unwrap();
    [Connection::Client(client), Connection::Server(server)]
}

/// What `from` has to send, one piece for each key of QUIC, as quinn sends them.
fn pieces(from: &mut Connection) -> Vec<Vec<u8>> {
    let mut pieces = Vec::new();
    loop {
        let mut piece = Vec::new();
        let changed = from.write_hs(&mut piece);
        if piece.is_empty() && changed.is_none() {
            return pieces;
        }
        if !piece.is_empty() {
            pieces.push(piece);
        }
    }
}

/// Move what `from` has to send into `to`. Whether anything moved.
fn flight(from: &mut Connection, to: &mut Connection) -> bool {
    let pieces = pieces(from);
    for piece in &pieces {
        to.read_hs(piece).unwrap();
    }
    !pieces.is_empty()
}

/// rustls seals the tickets of a connection only after it read a valid Finished of the client, on
/// the configuration of a connection. Each case is a client that offers a ticket. While the
/// Finished of the client has not reached the server, nothing is sealed. A valid Finished seals 2,
/// and both reach the client. A Finished with one octet changed fails, and nothing is sealed.
///
/// Break: the view seals at its first open, before the Finished. The first count of 0 fails.
#[test]
fn a_ticket_is_sealed_only_after_a_valid_finished() {
    let (certified, root) = testing::another_certified();
    let keys = TicketKeys::new();
    let crypto = crypto_with(
        certified,
        Protocol::Doq,
        &keys,
        crate::tls::ClientOffer::Off,
    )
    .unwrap();
    let store = Received::new();
    let tls = tls_client(root, Arc::clone(&store));
    let tickets = keys.tickets();
    let sealed = || tickets.seen().sealed.len();

    let [mut client, mut server] = pair(&tls, crypto.connection());
    while flight(&mut client, &mut server) | flight(&mut server, &mut client) {}
    assert_eq!(store.tickets(), 2, "the client holds no ticket");

    // Up to the Finished of the client, which waits.
    let staged = || {
        let [mut client, mut server] = pair(&tls, crypto.connection());
        let opened = tickets.seen().opened;
        assert!(flight(&mut client, &mut server));
        assert!(flight(&mut server, &mut client));
        assert_eq!(tickets.seen().opened, opened + 1, "no ticket was offered");
        let finished = pieces(&mut client);
        assert!(!finished.is_empty(), "the client wrote no Finished");
        (client, server, finished)
    };

    let before = sealed();
    let (mut client, mut server, finished) = staged();
    assert_eq!(sealed(), before, "a ticket was sealed before the Finished");
    for piece in &finished {
        server.read_hs(piece).unwrap();
    }
    assert_eq!(sealed(), before + 2, "a valid Finished");
    let received = store.tickets();
    assert!(flight(&mut server, &mut client));
    assert_eq!(
        store.tickets(),
        received + 2,
        "the tickets reached the client"
    );

    let before = sealed();
    let (_client, mut server, mut finished) = staged();
    let piece = finished.last_mut().unwrap();
    let last = piece.len() - 1;
    piece[last] ^= 1;
    let read: Result<(), rustls::Error> =
        finished.iter().try_for_each(|piece| server.read_hs(piece));
    assert!(read.is_err(), "a changed Finished was read");
    assert_eq!(sealed(), before, "a changed Finished");
}

/// Connect `client` to `address`, in a task of its own, so the test can take the attempt.
fn attempt(
    client: &quinn::Endpoint,
    address: std::net::SocketAddr,
) -> tokio::task::JoinHandle<Result<quinn::Connection, quinn::ConnectionError>> {
    tokio::spawn(client.connect(address, "example.test").unwrap())
}

/// What a test changes on the endpoint while an attempt waits.
#[derive(Debug, Clone, Copy)]
enum Change {
    /// An install of a new configuration.
    Install,
    /// A retune, which installs a new configuration with new limits.
    Retune,
    /// An install of none, as when every slot empties.
    Clear,
}

/// An endpoint of DoQ on `crypto` that runs the accept loop, with `places`.
fn admitting(crypto: Arc<Crypto>, places: &Places) -> (Live, SocketAddr) {
    let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address();
    let live = Live::start(bound, Protocol::Doq, TUNING, Some(crypto)).unwrap();
    tokio::spawn(accept_loop(
        live.accepting(),
        Protocol::Doq,
        DnsService::new(),
        places.clone(),
        |connection: quinn::Connection, admission| async move {
            connection.closed().await;
            drop(admission);
        },
    ));
    (live, address)
}

/// Wait on a thread of its own until the attempt reached its hold.
async fn reached(arrived: std::sync::mpsc::Receiver<()>) {
    tokio::task::spawn_blocking(move || arrived.recv_timeout(Duration::from_secs(5)))
        .await
        .unwrap()
        .expect("the attempt reached its hold");
}

/// An attempt that waits in the queue of quinn starts on the configuration that the endpoint
/// serves at its accept, not on the one of its first packet: the attempt waits at the hold right
/// before the last load, the test installs, retunes or clears, and then lets it go. A client that
/// trusts the second certificate alone finishes on the second configuration, and the first starts
/// no session. After a clear, the attempt is refused.
///
/// Breaks: `admit` calls `accept`, not `accept_with`. `admit` loads the configuration before the
/// hold. `Live::install` skips the store of the configuration. `Live::retune` skips it.
/// `Live::install` of none skips it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_attempt_starts_on_the_configuration_at_its_accept() {
    for change in [Change::Install, Change::Retune, Change::Clear] {
        let (one, _) = testing::another_certified();
        let (two, two_root) = testing::another_certified();
        let first = crypto(one, Protocol::Doq).unwrap();
        let second = crypto(two, Protocol::Doq).unwrap();
        let places = Places::new(Limits::SERVED);
        let (mut live, address) = admitting(Arc::clone(&first), &places);
        let (arrived, go) = places.hold_at(Point::Accept);

        let trusting_two = client(two_root, Protocol::Doq);
        let waiting = attempt(&trusting_two, address);
        reached(arrived).await;
        match change {
            Change::Install => live.install(Some(Arc::clone(&second))),
            Change::Retune => live.retune(
                Tuning {
                    max_streams: 7,
                    ..TUNING
                },
                Some(Arc::clone(&second)),
            ),
            Change::Clear => live.install(None),
        }
        go.send(()).unwrap();
        let connected = tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .unwrap()
            .unwrap();
        match change {
            Change::Install | Change::Retune => {
                let connection = connected.unwrap_or_else(|error| {
                    panic!("{change:?}: the waiting attempt kept the old configuration: {error}")
                });
                assert_eq!(
                    (first.started(), second.started()),
                    (0, 1),
                    "{change:?}: the waiting attempt started on the old configuration"
                );
                connection.close(quinn::VarInt::from_u32(0), b"");
            }
            Change::Clear => {
                let error = connected.expect_err("a cleared endpoint served the attempt");
                assert!(refused(&error), "{change:?}: {error:?}");
                assert_eq!(first.started(), 0, "{change:?}");
            }
        }
        live.accepting().close(quinn::VarInt::from_u32(0), b"");
    }
}

/// An attempt from an address that nothing proved, on an endpoint at its threshold of a Retry,
/// that waits while every slot empties gets no Retry: it is refused. The clear comes before the
/// threshold, and after the threshold sent the attempt to a Retry. The control keeps the
/// configuration, and the attempt gets its Retry and connects.
///
/// Break: the Retry skips its check of an empty configuration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attempt_on_an_endpoint_with_no_configuration_gets_no_retry() {
    for (clear, point) in [
        (true, Point::Threshold),
        (true, Point::Retry),
        (false, Point::Retry),
    ] {
        let (one, one_root) = testing::another_certified();
        let first = crypto(one, Protocol::Doq).unwrap();
        let places = Places::new(Limits {
            handshakes: 0,
            ..Limits::SERVED
        });
        let (mut live, address) = admitting(first, &places);
        let (arrived, go) = places.hold_at(point);

        let trusting_one = client(one_root, Protocol::Doq);
        let waiting = attempt(&trusting_one, address);
        reached(arrived).await;
        if clear {
            live.install(None);
        }
        go.send(()).unwrap();
        let connected = tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .unwrap()
            .unwrap();
        if clear {
            let error = connected.expect_err("a cleared endpoint served the attempt");
            assert!(refused(&error), "{point:?}: {error:?}");
            assert_eq!(
                places.retries_now(),
                0,
                "{point:?}: a cleared endpoint sent a Retry"
            );
        } else {
            connected
                .expect("the control connects after its Retry")
                .close(quinn::VarInt::from_u32(0), b"");
            assert_eq!(places.retries_now(), 1, "the control got no Retry");
        }
        live.accepting().close(quinn::VarInt::from_u32(0), b"");
    }
}

/// A caller that gives the endpoint a configuration with connection migration on: the copy of the
/// accept loop holds it with migration off, as quinn's does, so `accept_with` cannot turn it on.
///
/// Break: `endpoint_counted` stores the configuration of the caller before `fixed`.
#[tokio::test]
async fn the_configuration_of_the_accept_keeps_migration_off() {
    let (certified, _) = testing::another_certified();
    let mut config = server_config(
        crypto(certified, Protocol::Doq).unwrap(),
        TUNING,
        Protocol::Doq,
    );
    config.migration(true);
    assert!(
        format!("{config:?}").contains("migration: true"),
        "the control"
    );
    let listening = bind("127.0.0.1:0".parse().unwrap())
        .unwrap()
        .endpoint(Some(config))
        .unwrap();
    let kept = format!("{:?}", listening.current.load().expect("a configuration"));
    assert!(kept.contains("migration: false"), "{kept}");
    listening.close(quinn::VarInt::from_u32(0), b"");
}

/// A client of DoQ that trusts `root`, with a store of tickets of its own.
fn ticketed_client(root: rustls::pki_types::CertificateDer<'static>) -> quinn::Endpoint {
    let tls = tls_client(root, Received::new());
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    endpoint
}

/// Wait up to five seconds until `ready` holds.
async fn until(ready: impl Fn() -> bool) {
    for _ in 0..500 {
        if ready() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Two connections in flight at once, through quinn and the real `start_session`, each seal in the
/// chain of their own. Client X holds a ticket of a chain that began 11 hours ago. Its first seal
/// waits at a hook. While it waits, client Y makes a full handshake, and its two seals begin a chain
/// at their own moment. Then X goes on, and its two seals keep the chain of 11 hours ago. The
/// configuration started one session for each.
///
/// Break: `Crypto` keeps one view and hands it to each connection. Y seals in the chain of X.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overlapping_connections_each_have_their_own_view() {
    let (certified, root) = testing::another_certified();
    let keys = TicketKeys::new();
    let crypto = crypto_with(
        certified,
        Protocol::Doq,
        &keys,
        crate::tls::ClientOffer::Off,
    )
    .unwrap();
    let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address();
    let live = Live::start(bound, Protocol::Doq, TUNING, Some(Arc::clone(&crypto))).unwrap();
    tokio::spawn(accept_loop(
        live.accepting(),
        Protocol::Doq,
        DnsService::new(),
        Places::default(),
        |connection: quinn::Connection, admission| async move {
            connection.closed().await;
            drop(admission);
        },
    ));
    let tickets = Arc::clone(keys.tickets());
    let sealed = || tickets.seen().sealed.clone();

    let x = ticketed_client(root.clone());
    let first = x.connect(address, "example.test").unwrap().await.unwrap();
    until(|| sealed().len() >= 2).await;
    // The tickets leave the server before the client stores them.
    tokio::time::sleep(Duration::from_millis(100)).await;
    first.close(quinn::VarInt::from_u32(0), b"");
    // Each seal of a full handshake begins a chain at its own moment, so the two of X differ by the
    // time between them, and X offers one of the two.
    let began = sealed();

    tickets.advance(Duration::from_secs(11 * 3600));
    let started = crypto.started();
    let (reached, reached_here) = std::sync::mpsc::channel();
    let (go, going) = std::sync::mpsc::channel();
    *tickets.hold() = Some(crate::tickets::Hold { reached, go: going });
    let resuming = {
        let x = x.clone();
        tokio::spawn(async move { x.connect(address, "example.test").unwrap().await })
    };
    let came =
        tokio::task::spawn_blocking(move || reached_here.recv_timeout(Duration::from_secs(5)))
            .await
            .unwrap();
    assert!(came.is_ok(), "the seal of X never reached the hook");

    let y = ticketed_client(root);
    let fresh = y.connect(address, "example.test").unwrap().await.unwrap();
    until(|| sealed().len() >= 4).await;
    assert_eq!(sealed().len(), 4, "X sealed while it was held");
    go.send(()).unwrap();
    let again = tokio::time::timeout(Duration::from_secs(5), resuming)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    until(|| sealed().len() >= 6).await;

    let all = sealed();
    assert_eq!(all.len(), 6);
    for own in &all[2..4] {
        assert!(
            began[1].age_at(*own) >= Duration::from_secs(11 * 3600),
            "Y sealed in the chain of X"
        );
    }
    assert_eq!(all[4], all[5], "X sealed in two chains");
    assert!(began.contains(&all[4]), "X lost its chain");
    assert_eq!(crypto.started(), started + 2, "one session each");
    again.close(quinn::VarInt::from_u32(0), b"");
    fresh.close(quinn::VarInt::from_u32(0), b"");
    live.accepting().close(quinn::VarInt::from_u32(0), b"");
}

/// The cost of a configuration per connection, printed and not held. `M1=view` and
/// `M1=template` give the resident size of 20000 QUIC server connections of rustls, started from
/// the configuration of a connection or from the template, in octets a connection. None of them
/// read a ClientHello, so each holds its configuration, as a handshake in flight does. rustls drops
/// the configuration when the handshake ends. Each case runs in a process of its own, because a
/// freed connection stays in the resident size. `M1=time` gives the time of the configuration of
/// one connection, as `start_session` builds it, with its `Arc`, beside the time of one full
/// handshake in memory. Run with `M1=view cargo test --release -p server --lib
/// measure_a_configuration_per_connection -- --ignored --nocapture`, and so on.
#[test]
#[ignore = "a measurement, not a check"]
fn measure_a_configuration_per_connection() {
    fn resident() -> usize {
        let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
        let pages: usize = statm.split_whitespace().nth(1).unwrap().parse().unwrap();
        pages * 4096
    }
    let (certified, root) = testing::another_certified();
    let keys = TicketKeys::new();
    let crypto = crypto_with(
        certified,
        Protocol::Doq,
        &keys,
        crate::tls::ClientOffer::Off,
    )
    .unwrap();
    let case = std::env::var("M1").unwrap_or_default();
    match case.as_str() {
        "view" | "template" => {
            const COUNT: usize = 20_000;
            let template = Arc::clone(crypto.template());
            let before = resident();
            let held: Vec<rustls::quic::ServerConnection> = (0..COUNT)
                .map(|_| {
                    let config = if case == "view" {
                        crypto.connection()
                    } else {
                        Arc::clone(&template)
                    };
                    rustls::quic::ServerConnection::new(config, Version::V1, vec![0; 64]).unwrap()
                })
                .collect();
            let after = resident();
            println!(
                "{case}: {:.0} octets a connection",
                (after - before) as f64 / COUNT as f64
            );
            drop(held);
        }
        "time" => {
            const BUILDS: u32 = 100_000;
            let begun = std::time::Instant::now();
            for _ in 0..BUILDS {
                let built = QuicServerConfig::try_from(crypto.connection()).unwrap();
                std::hint::black_box(Arc::new(built));
            }
            let build = begun.elapsed() / BUILDS;
            const HANDSHAKES: u32 = 1_000;
            let tls = testing::client_of_versions(
                root,
                &[Protocol::Doq.alpn()],
                &[&rustls::version::TLS13],
            );
            let mut tls = (*tls).clone();
            tls.resumption = Resumption::disabled();
            let tls = Arc::new(tls);
            let begun = std::time::Instant::now();
            for _ in 0..HANDSHAKES {
                let [mut client, mut server] = pair(&tls, crypto.connection());
                while flight(&mut client, &mut server) | flight(&mut server, &mut client) {}
            }
            let full = begun.elapsed() / HANDSHAKES;
            println!("time: {build:?} a configuration, {full:?} a full handshake in memory");
        }
        _ => println!("set M1 to view, template or time"),
    }
}

/// A `Live` made over an endpoint that serves no configuration gives quinn the configuration that
/// it gets, as well as the accept loop, so a client connects. With the copy of the accept loop
/// alone, quinn refuses the first packet.
///
/// Break: `Live::new` stores the configuration of the accept loop alone.
#[tokio::test]
async fn a_live_over_an_empty_endpoint_serves_its_configuration_to_quinn_too() {
    let (certified, root) = testing::another_certified();
    let config = server_config(
        crypto(certified, Protocol::Doq).unwrap(),
        TUNING,
        Protocol::Doq,
    );
    let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address();
    let listening = bound.endpoint(None).unwrap();
    let live = Live::new(listening, Protocol::Doq, TUNING, Some(config));
    tokio::spawn(accept_loop(
        live.accepting(),
        Protocol::Doq,
        DnsService::new(),
        Places::new(Limits::SERVED),
        |connection: quinn::Connection, admission| async move {
            connection.closed().await;
            drop(admission);
        },
    ));
    assert!(
        connects(root, address).await,
        "quinn and the accept loop serve other configurations"
    );
    live.accepting().close(quinn::VarInt::from_u32(0), b"");
}

/// An attempt from an address that a Retry proved, which waits in the queue while every slot
/// empties, is refused before it takes the permit of its client. So five such attempts leave the
/// budget of accepted connections of the client, five for a cap of one open connection, whole,
/// and the next attempt after a new install connects.
///
/// Break: `admit` skips its first check of an empty configuration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cleared_endpoint_takes_no_permit_of_a_proven_client() {
    let service = DnsService::new();
    service.reload(
        tadoru_core::Revision::new(1),
        pipeline::Settings {
            rates: tadoru_core::RateLimits::off().with_connections(1),
            ..pipeline::Settings::default()
        },
    );
    let (one, one_root) = testing::another_certified();
    let first = crypto(one, Protocol::Doq).unwrap();
    let places = Places::new(Limits {
        handshakes: 0,
        ..Limits::SERVED
    });
    let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address();
    let mut live = Live::start(bound, Protocol::Doq, TUNING, Some(Arc::clone(&first))).unwrap();
    tokio::spawn(accept_loop(
        live.accepting(),
        Protocol::Doq,
        service,
        places.clone(),
        |connection: quinn::Connection, admission| async move {
            connection.closed().await;
            drop(admission);
        },
    ));
    let trusting_one = client(one_root.clone(), Protocol::Doq);
    for round in 0..5 {
        let (arrived, go) = places.hold_at(Point::Proven);
        let waiting = attempt(&trusting_one, address);
        reached(arrived).await;
        live.install(None);
        go.send(()).unwrap();
        let connected = tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .unwrap()
            .unwrap();
        let error = connected.expect_err("a cleared endpoint served the attempt");
        assert!(refused(&error), "{round}: {error:?}");
        live.install(Some(Arc::clone(&first)));
    }
    let last = tokio::time::timeout(Duration::from_secs(5), attempt(&trusting_one, address))
        .await
        .unwrap()
        .unwrap()
        .expect("the refused attempts spent the permits of the client");
    last.close(quinn::VarInt::from_u32(0), b"");
    live.accepting().close(quinn::VarInt::from_u32(0), b"");
}
