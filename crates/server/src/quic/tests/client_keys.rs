//! Client certificates of DoQ on real quinn endpoints over loopback: the close of a client whose
//! key does not match its certificate, and a chain at its bound that resumes while a relay sends
//! the flight of its tickets last datagram first.

use std::sync::atomic::AtomicUsize;

use rustls::pki_types::CertificateDer;
use tokio::sync::mpsc;

use super::*;
use crate::testing::{Identity, Showing, Tickets, client_showing};

/// The bound of every wait of these tests on the real clock.
const BOUND: Duration = Duration::from_secs(5);

/// `future`, which must end within [`BOUND`].
async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(BOUND, future)
        .await
        .expect("it ended within 5 seconds")
}

/// A DoQ endpoint of `crypto` on loopback, which sends the outcome of the handshake of each
/// connection it accepts: the connection, which the test holds open, or the error.
fn accepting(
    crypto: Arc<Crypto>,
) -> (
    SocketAddr,
    mpsc::UnboundedReceiver<Result<quinn::Connection, quinn::ConnectionError>>,
    quinn::Endpoint,
) {
    accepting_on(server_config(crypto, TUNING, Protocol::Doq))
}

/// [`accepting`] on the quinn configuration `config`.
fn accepting_on(
    config: quinn::ServerConfig,
) -> (
    SocketAddr,
    mpsc::UnboundedReceiver<Result<quinn::Connection, quinn::ConnectionError>>,
    quinn::Endpoint,
) {
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let address = endpoint.local_addr().unwrap();
    let (sender, received) = mpsc::unbounded_channel();
    let accepting = endpoint.clone();
    tokio::spawn(async move {
        while let Some(incoming) = accepting.accept().await {
            let sender = sender.clone();
            tokio::spawn(async move {
                let _ = sender.send(incoming.await);
            });
        }
    });
    (address, received, endpoint)
}

/// A quinn client of the TLS `tls`, with a CRYPTO buffer of `buffer` octets where given, and the
/// default of quinn, 16 KiB, where not.
fn client_of(tls: Arc<rustls::ClientConfig>, buffer: Option<usize>) -> quinn::Endpoint {
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut config = quinn::ClientConfig::new(Arc::new(quic));
    if let Some(buffer) = buffer {
        let mut transport = quinn::TransportConfig::default();
        transport.crypto_buffer_size(buffer);
        config.transport_config(Arc::new(transport));
    }
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(config);
    client
}

/// The pin of the leaf that the client of `connection` showed, as the DoQ listener reads it.
fn pin_of(connection: &quinn::Connection) -> Option<dns_proto::KeyPin> {
    client_key(connection)
}

/// The code of the TLS alert `alert` as a QUIC connection closes with it (RFC 9001 section 4.8).
fn alert_code(alert: u8) -> u64 {
    0x100 + u64::from(alert)
}

/// A client that shows a certificate whose key it does not hold: the server refuses the
/// signature of its CertificateVerify and closes with the alert `decrypt_error`, and the client,
/// whose own handshake can end first, sees that close. The control shows its own key and is
/// served with its pin.
///
/// Break: the TLS 1.3 check of the signature passes all.
#[tokio::test]
async fn a_certificate_whose_key_the_client_does_not_hold_closes_the_quic_connection() {
    let (certified, root) = testing::another_certified();
    let crypto = crypto_with(
        certified,
        Protocol::Doq,
        &TicketKeys::new(),
        ClientOffer::On,
    )
    .unwrap();
    let (address, mut accepted, _endpoint) = accepting(crypto);
    let own = Identity::new();
    let forged = Identity::new().with_key_of(&own);
    let tls = |identity: &Identity| {
        client_showing(
            root.clone(),
            &[b"doq"],
            &[&rustls::version::TLS13],
            &Showing::new(Some(identity.certified())),
            &Tickets::new(),
        )
    };

    let client = client_of(tls(&forged), None);
    let closed = match bounded(client.connect(address, "example.test").unwrap()).await {
        Ok(connection) => bounded(connection.closed()).await,
        Err(error) => error,
    };
    let quinn::ConnectionError::ConnectionClosed(close) = closed else {
        panic!("the client was not closed by the server: {closed:?}")
    };
    assert_eq!(u64::from(close.error_code), alert_code(51));
    let served = bounded(accepted.recv()).await.unwrap();
    let Err(quinn::ConnectionError::TransportError(error)) = served else {
        panic!("the server took the connection: {served:?}")
    };
    assert_eq!(u64::from(error.code), alert_code(51));

    let client = client_of(tls(&own), None);
    let _connection = bounded(client.connect(address, "example.test").unwrap())
        .await
        .unwrap();
    let served = bounded(accepted.recv()).await.unwrap().unwrap();
    assert_eq!(pin_of(&served), Some(own.pin()));
}

/// How long the flight of the tickets has been whole: no datagram to the client for this long.
const QUIET: Duration = Duration::from_millis(200);

/// A relay on loopback between one client and a server, which holds back the flight of the
/// tickets of the first connection and sends it last datagram first.
struct Relay {
    address: SocketAddr,
    /// The datagrams of the flight that it held and sent last first.
    held: Arc<AtomicUsize>,
    /// Told by the test to let the datagrams after the flight go.
    open: Arc<tokio::sync::Notify>,
    task: tokio::task::JoinHandle<()>,
}

/// A [`Relay`] to `server`. It sends each datagram to the server at once, and each datagram to the
/// client at once until `sealed` says that the server sealed the two tickets of the first
/// connection. From then on it holds the datagrams to the client until none came for [`QUIET`],
/// and sends those last first. Then it holds every later datagram to the client until the test
/// opens it. So where the client takes both tickets before the test opens the relay, the flight
/// that it held was the whole flight of the tickets, and the datagram of its last CRYPTO offset
/// reached the client before the datagram of its offset 0.
async fn holding_tickets(server: SocketAddr, sealed: impl Fn() -> usize + Send + 'static) -> Relay {
    let front = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let back = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    back.connect(server).await.unwrap();
    let address = front.local_addr().unwrap();
    let held = Arc::new(AtomicUsize::new(0));
    let open = Arc::new(tokio::sync::Notify::new());
    let (counted, opened) = (Arc::clone(&held), Arc::clone(&open));
    let task = tokio::spawn(async move {
        enum State {
            Forwarding,
            Holding(Vec<Vec<u8>>, tokio::time::Instant),
            Gated(Vec<Vec<u8>>),
            Open,
        }
        let mut state = State::Forwarding;
        let mut client = None;
        let (mut up, mut down) = (vec![0; 65_536], vec![0; 65_536]);
        loop {
            let quiet_until = match &state {
                State::Holding(_, last) => Some(*last + QUIET),
                _ => None,
            };
            let gated = matches!(state, State::Gated(_));
            tokio::select! {
                Ok((length, from)) = front.recv_from(&mut up) => {
                    client = Some(from);
                    let _ = back.send(&up[..length]).await;
                }
                Ok(length) = back.recv(&mut down) => {
                    let Some(client) = client else { continue };
                    let datagram = down[..length].to_vec();
                    state = match state {
                        State::Forwarding if sealed() < 2 => {
                            let _ = front.send_to(&datagram, client).await;
                            State::Forwarding
                        }
                        State::Forwarding => {
                            State::Holding(vec![datagram], tokio::time::Instant::now())
                        }
                        State::Holding(mut flight, _) => {
                            flight.push(datagram);
                            State::Holding(flight, tokio::time::Instant::now())
                        }
                        State::Gated(mut later) => {
                            later.push(datagram);
                            State::Gated(later)
                        }
                        State::Open => {
                            let _ = front.send_to(&datagram, client).await;
                            State::Open
                        }
                    };
                }
                () = tokio::time::sleep_until(quiet_until.unwrap_or_else(tokio::time::Instant::now)),
                    if quiet_until.is_some() =>
                {
                    let State::Holding(flight, _) = std::mem::replace(&mut state, State::Open) else {
                        continue;
                    };
                    counted.store(flight.len(), Ordering::SeqCst);
                    if let Some(client) = client {
                        for datagram in flight.iter().rev() {
                            let _ = front.send_to(datagram, client).await;
                        }
                    }
                    state = State::Gated(Vec::new());
                }
                () = opened.notified(), if gated => {
                    let State::Gated(later) = std::mem::replace(&mut state, State::Open) else {
                        continue;
                    };
                    if let Some(client) = client {
                        for datagram in &later {
                            let _ = front.send_to(datagram, client).await;
                        }
                    }
                }
            }
        }
    });
    Relay {
        address,
        held,
        open,
        task,
    }
}

/// A quinn configuration of `crypto` whose first congestion window holds a whole flight of tickets,
/// so the server sends the two tickets of a chain at its bound in one burst.
fn sending_in_one_burst(crypto: Arc<Crypto>) -> quinn::ServerConfig {
    let mut config = server_config(crypto, TUNING, Protocol::Doq);
    let mut reno = quinn::congestion::NewRenoConfig::default();
    reno.initial_window(1 << 20);
    let mut transport = quinn::TransportConfig::default();
    transport.congestion_controller_factory(Arc::new(reno));
    config.transport_config(Arc::new(transport));
    config
}

/// A chain at its bound of 7,168 octets resumes on a client with the CRYPTO buffer of 16 KiB that
/// quinn has by default, while the whole flight of its two tickets reaches the client last
/// datagram first, so the last CRYPTO offset arrives before offset 0. The client takes both
/// tickets from that flight alone, before the relay lets any later datagram go, and the
/// connection stays open. The second connection takes a ticket and is not asked for the
/// certificate, so it resumed, with the same pin. The control is the same run on a client with a
/// buffer of 8 KiB: the tail of the flight passes it, and that client closes the connection with
/// CRYPTO_BUFFER_EXCEEDED. The bound itself is held in memory, by
/// `two_tickets_of_a_chain_at_its_bound_fit_in_16_kib` and by
/// `a_chain_over_its_bound_fails_the_handshake`.
///
/// Breaks: DoQ seals no ticket; `quic::client_key` gives no pin.
#[tokio::test]
async fn a_chain_at_its_bound_resumes_over_datagrams_out_of_order() {
    let made = Identity::new();
    let leaf = made.chain[0].len();
    let identity = made.with_above(vec![CertificateDer::from(vec![0x30; 7_168 - 6 - leaf])]);
    for buffer in [None, Some(8 * 1024)] {
        let (certified, root) = testing::another_certified();
        let keys = TicketKeys::new();
        let crypto = crypto_with(certified, Protocol::Doq, &keys, ClientOffer::On).unwrap();
        let (server, mut accepted, _endpoint) = accepting_on(sending_in_one_burst(crypto));
        let sealing = Arc::clone(keys.of(ClientOffer::On));
        let relay = holding_tickets(server, move || sealing.seen().sealed.len()).await;
        let resolver = Showing::new(Some(identity.certified()));
        let tickets = Tickets::new();
        let tls = client_showing(
            root,
            &[b"doq"],
            &[&rustls::version::TLS13],
            &resolver,
            &tickets,
        );
        let client = client_of(tls, buffer);

        let first = bounded(client.connect(relay.address, "example.test").unwrap())
            .await
            .unwrap();
        let served = bounded(accepted.recv()).await.unwrap().unwrap();
        assert_eq!(pin_of(&served), Some(identity.pin()), "{buffer:?}");
        if buffer.is_some() {
            let closed = bounded(first.closed()).await;
            let quinn::ConnectionError::TransportError(error) = closed else {
                panic!("the small buffer took the tickets: {closed:?}")
            };
            assert_eq!(
                error.code,
                quinn::TransportErrorCode::CRYPTO_BUFFER_EXCEEDED
            );
            assert!(
                relay.held.load(Ordering::SeqCst) > 1,
                "the relay held no flight"
            );
            relay.task.abort();
            continue;
        }
        bounded(async {
            while tickets.received() < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(
            relay.held.load(Ordering::SeqCst) > 1,
            "the relay sent the tickets in order"
        );
        assert_eq!(
            first.close_reason(),
            None,
            "the tickets closed the connection"
        );
        relay.open.notify_one();
        first.close(quinn::VarInt::from_u32(0), b"");

        let second = bounded(client.connect(relay.address, "example.test").unwrap())
            .await
            .unwrap();
        let served = bounded(accepted.recv()).await.unwrap().unwrap();
        assert_eq!(tickets.taken(), 1, "the ticket was not offered");
        assert_eq!(
            resolver.asks().len(),
            1,
            "the second connection was asked again"
        );
        assert_eq!(pin_of(&served), Some(identity.pin()));
        second.close(quinn::VarInt::from_u32(0), b"");
        relay.task.abort();
    }
}

/// An attempt that waits in the queue of quinn while the endpoint turns to a configuration that
/// asks for a client certificate, with new ticket keys, meets that offer at its accept. The client
/// offers the ticket of a connection before the change, and the endpoint asks it for its
/// certificate: a full handshake, so the ticket did not resume.
///
/// Breaks: `admit` calls `accept`, not `accept_with`. `Live::install` skips the store of the
/// configuration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_attempt_meets_the_offer_of_its_accept() {
    let (certified, root) = testing::another_certified();
    let off = crypto_with(
        certified.clone(),
        Protocol::Doq,
        &TicketKeys::new(),
        ClientOffer::Off,
    )
    .unwrap();
    let on = crypto_with(
        certified,
        Protocol::Doq,
        &TicketKeys::new(),
        ClientOffer::On,
    )
    .unwrap();
    let places = Places::new(Limits::SERVED);
    let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address();
    let mut live = Live::start(bound, Protocol::Doq, TUNING, Some(off)).unwrap();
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
    let identity = Identity::made(|_| {});
    let showing = Showing::new(Some(identity.certified()));
    let kept = Tickets::new();
    let tls = client_showing(root, &[b"doq"], &[&rustls::version::TLS13], &showing, &kept);
    let client = client_of(tls, None);

    let first = bounded(client.connect(address, "example.test").unwrap())
        .await
        .unwrap();
    bounded(async {
        while kept.received() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    first.close(quinn::VarInt::from_u32(0), b"");
    assert!(showing.asks().is_empty(), "the endpoint of `Off` asked");

    let (arrived, go) = places.hold_at(Point::Accept);
    let waiting = tokio::spawn(client.connect(address, "example.test").unwrap());
    tokio::task::spawn_blocking(move || arrived.recv_timeout(BOUND))
        .await
        .unwrap()
        .expect("the attempt reached its hold");
    live.install(Some(on));
    go.send(()).unwrap();
    let second = bounded(waiting).await.unwrap().unwrap();
    assert!(
        kept.taken() >= 1,
        "the client offered no ticket, so the test proves nothing"
    );
    assert_eq!(
        showing.asks().len(),
        1,
        "the waiting attempt resumed, or met no request for a certificate"
    );
    second.close(quinn::VarInt::from_u32(0), b"");
    live.accepting().close(quinn::VarInt::from_u32(0), b"");
}
