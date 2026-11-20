//! The places of the QUIC listeners while connections close and open in a loop: each place, permit
//! of a client and unit of the threshold of a Retry comes back only once quinn dropped the
//! connection and every task that holds it ended (task 20b of
//! `11-console-parity/07-web-service.md`, reviews DQ-P-001 to DQ-P-006).
//!
//! On loopback a closed connection drains in a few milliseconds, so the tests reach an endpoint
//! through a [`Relay`] that delays each datagram. The drain is three probe timeouts of the round
//! trip that quinn measures, so it lasts about a second. The tests read the drivers of quinn that
//! hold places ([`Drivers`]), whose most is kept where it rises, and wait for the places
//! themselves, which come back after the driver.

use super::*;

/// The longest any wait of these tests takes.
const AT_MOST: Duration = Duration::from_secs(20);

/// A relay of UDP between one client and an endpoint: each datagram goes on after `delay`, and past
/// `to_client` of them none goes on to the client at all.
struct Relay {
    address: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Relay {
    /// A relay on IPv4 loopback to `door`.
    async fn to(door: SocketAddr, delay: Duration) -> Self {
        Self::passing(door, delay, usize::MAX).await
    }

    /// [`Relay::to`], which passes no more than `to_client` datagrams to the client.
    async fn passing(door: SocketAddr, delay: Duration, to_client: usize) -> Self {
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let address = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut client = None;
            let mut passed = 0;
            let mut buffer = vec![0_u8; 65_536];
            while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
                let to = match from == door {
                    true => match client {
                        Some(client) if passed < to_client => {
                            passed += 1;
                            client
                        }
                        _ => continue,
                    },
                    false => {
                        client = Some(from);
                        door
                    }
                };
                let datagram = buffer[..length].to_vec();
                let socket = Arc::clone(&socket);
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = socket.send_to(&datagram, to).await;
                });
            }
        });
        Self { address, task }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// An endpoint of a test that serves `protocol` on `bind`, with the places `places`, its drivers
/// counted in `drivers`. Each connection is held until the client closes it.
struct Served {
    address: SocketAddr,
    root: rustls::pki_types::CertificateDer<'static>,
    listening: Listening,
    task: tokio::task::JoinHandle<()>,
}

/// An endpoint of `protocol` on `bind`, served by the accept loop with `places`, whose drivers that
/// hold places count in `drivers`.
fn served_on(
    bind: &str,
    protocol: Protocol,
    places: &Places,
    drivers: &Drivers,
    service: DnsService,
) -> Served {
    served_with(
        bind,
        protocol,
        places,
        drivers,
        service,
        |connection, admission| async move {
            connection.closed().await;
            drop(admission);
        },
    )
}

/// [`served_on`], with `serve` for each connection.
fn served_with<F, Fut>(
    bind_on: &str,
    protocol: Protocol,
    places: &Places,
    drivers: &Drivers,
    service: DnsService,
    serve: F,
) -> Served
where
    F: Fn(quinn::Connection, Admission) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (certified, root) = testing::another_certified();
    let config = server_config(crypto(certified, protocol).unwrap(), TUNING, protocol);
    let bound = bind(bind_on.parse().unwrap()).unwrap();
    let address = bound.address();
    let listening = bound.endpoint_counted(Some(config), drivers).unwrap();
    let task = tokio::spawn(accept_loop(
        listening.clone(),
        protocol,
        service,
        places.clone(),
        serve,
    ));
    Served {
        address,
        root,
        listening,
        task,
    }
}

/// A service whose limits of a client are off, because every relay is `127.0.0.1`.
fn open_service() -> DnsService {
    service_capped(0)
}

/// A service that holds each client address to `open` connections at once, or none where it is 0.
fn service_capped(open: u16) -> DnsService {
    let service = DnsService::new();
    service.reload(
        1,
        pipeline::Settings {
            rates: tadoru_core::RateLimits::off().with_connections(open),
            ..pipeline::Settings::default()
        },
    );
    service
}

/// Whether `done` holds within [`AT_MOST`], read every few milliseconds.
async fn within(done: impl Fn() -> bool) -> bool {
    let start = std::time::Instant::now();
    while !done() {
        if start.elapsed() > AT_MOST {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    true
}

/// A connection to `address` through `client`, under the deadline of one attempt.
async fn attempt(
    client: &quinn::Endpoint,
    address: SocketAddr,
) -> Result<quinn::Connection, quinn::ConnectionError> {
    let connecting = client.connect(address, "example.test").unwrap();
    tokio::time::timeout(AT_MOST, connecting)
        .await
        .expect("the attempt ends one way or the other")
}

/// A connection to `address` through `client`, once the listeners stop refusing it.
async fn connected_after_refusals(
    client: &quinn::Endpoint,
    address: SocketAddr,
) -> quinn::Connection {
    let start = std::time::Instant::now();
    loop {
        match attempt(client, address).await {
            Ok(connection) => return connection,
            Err(error) => assert!(refused(&error), "{error:?}"),
        }
        assert!(start.elapsed() < AT_MOST, "the listeners kept refusing");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// The application code that a client closes its connections with in these tests.
fn bye() -> quinn::VarInt {
    quinn::VarInt::from_u32(0)
}

/// Eight clients that connect and close in a loop through relays of 50 ms, against a budget of
/// four: the drivers of quinn that hold places never pass four, reach four, and some attempt is
/// refused, so the bound was pressed. Every place and the gauge come back to 0 after. Break: a
/// driver that holds no places, so a place comes back with the task of its connection: the most
/// passes four.
#[test]
fn churn_keeps_what_quinn_holds_within_the_budget() {
    let tally = testing::Tally::default();
    counted(&tally, async {
        let places = Places::new(Limits {
            connections: 4,
            ..Limits::SERVED
        });
        let drivers = Drivers::default();
        let served = served_on(
            "127.0.0.1:0",
            Protocol::Doq,
            &places,
            &drivers,
            open_service(),
        );
        let mut churners = Vec::new();
        for _ in 0..8 {
            let relay = Relay::to(served.address, Duration::from_millis(50)).await;
            let client = client(served.root.clone(), Protocol::Doq);
            churners.push(tokio::spawn(async move {
                for _ in 0..2 {
                    let connection = connected_after_refusals(&client, relay.address).await;
                    connection.close(bye(), b"");
                }
                // The relay outlives the last close, so the drain of the server meets its packets.
                tokio::time::sleep(Duration::from_millis(200)).await;
                drop(relay);
            }));
        }
        for churner in churners {
            tokio::time::timeout(AT_MOST * 2, churner)
                .await
                .expect("the churn ends")
                .unwrap();
        }
        assert!(
            drivers.most() <= 4,
            "quinn held {} connections",
            drivers.most()
        );
        assert_eq!(drivers.most(), 4, "the budget was never full");
        assert!(
            within(|| places.held_now() == 0).await,
            "a place never came back"
        );
        assert_eq!(tally.unlabelled_gauge(QUIC_CONNECTIONS_HELD), 0.0);
    });
    assert!(tally.of(telemetry::QUIC_REFUSED, "reason", "budget") > 0);
}

/// The task of a connection that started a task with [`Admission::holding`] and ended keeps the
/// place of the connection after quinn dropped it, until that task ends. Break: a `holding` that
/// holds nothing.
#[test]
fn a_guard_keeps_the_place_after_the_driver_ended() {
    let tally = testing::Tally::default();
    counted(&tally, async {
        let places = Places::new(Limits::SERVED);
        let drivers = Drivers::default();
        let gate = Arc::new(tokio::sync::Notify::new());
        let served = served_with(
            "127.0.0.1:0",
            Protocol::Doq,
            &places,
            &drivers,
            open_service(),
            {
                let gate = Arc::clone(&gate);
                move |connection: quinn::Connection, admission: Admission| {
                    let gate = Arc::clone(&gate);
                    async move {
                        tokio::spawn(admission.holding(async move {
                            let _ = tokio::time::timeout(AT_MOST, gate.notified()).await;
                        }));
                        connection.closed().await;
                    }
                }
            },
        );
        let client = client(served.root.clone(), Protocol::Doq);
        let connection = attempt(&client, served.address).await.unwrap();
        connection.close(bye(), b"");
        assert!(within(|| drivers.most() == 1 && drivers.now() == 0).await);
        assert_eq!(
            places.held_now(),
            1,
            "the place came back while a task held it"
        );
        gate.notify_one();
        assert!(
            within(|| places.held_now() == 0).await,
            "the place never came back"
        );
    });
}

/// An accept that quinn started with no driver that takes the places closes that connection and
/// latches every endpoint of the places: a new attempt on another endpoint is refused before its
/// accept, and so is one on an endpoint started later, with one `ERROR` line in all. Break: no
/// latch, so the other endpoint admits.
// The hook is in a build with debug assertions alone.
#[cfg(debug_assertions)]
#[test]
fn an_untracked_accept_closes_the_doors_of_every_endpoint() {
    let tally = testing::Tally::default();
    let logged = testing::logged();
    counted(&tally, async {
        let places = Places::new(Limits::SERVED);
        let drivers = Drivers::default();
        let first = served_on(
            "127.0.0.1:0",
            Protocol::Doq,
            &places,
            &drivers,
            open_service(),
        );
        first.listening.tracking.skip.store(true, Ordering::SeqCst);
        let second = served_on(
            "127.0.0.1:0",
            Protocol::Doq,
            &places,
            &drivers,
            open_service(),
        );
        let client = client(first.root.clone(), Protocol::Doq);
        assert!(attempt(&client, first.address).await.is_err());
        assert!(within(|| tally.of(telemetry::QUIC_REFUSED, "reason", "untracked") == 1).await);
        let other = super::client(second.root.clone(), Protocol::Doq);
        let refusal = attempt(&other, second.address).await.unwrap_err();
        assert!(refused(&refusal), "{refusal:?}");
        let third = served_on(
            "127.0.0.1:0",
            Protocol::Doq,
            &places,
            &drivers,
            open_service(),
        );
        let late = super::client(third.root.clone(), Protocol::Doq);
        let refusal = attempt(&late, third.address).await.unwrap_err();
        assert!(refused(&refusal), "{refusal:?}");
        assert_eq!(places.held_now(), 0);
    });
    assert_eq!(tally.of(telemetry::QUIC_REFUSED, "reason", "untracked"), 3);
    assert_eq!(logged.count("cannot see when quinn drops a connection"), 1);
}

/// Each end of an attempt gives back each of its counts once, beside a control connection that
/// stays and holds one of the two seats of its client (review DQ-X-104). Every attempt proves its
/// address first (a threshold of 0). The ends: an accept that quinn refuses, a handshake past its deadline, a loop
/// aborted while a handshake runs, and a task of a connection cancelled before its first poll.
/// After each one the counts read the control's alone, and its client has its other seat back.
/// Break: a failed accept that leaks its places (q9 of v1).
#[test]
fn each_end_returns_each_count_once() {
    let tally = testing::Tally::default();
    counted(&tally, async {
        let places = Places::new(Limits {
            handshakes: 0,
            handshake_timeout: Duration::from_millis(300),
            ..Limits::SERVED
        });
        let drivers = Drivers::default();
        let service = service_capped(2);
        let local = "127.0.0.1".parse().unwrap();
        let control = served_on(
            "127.0.0.1:0",
            Protocol::Doq,
            &places,
            &drivers,
            service.clone(),
        );
        let near = client(control.root.clone(), Protocol::Doq);
        let _kept = attempt(&near, control.address).await.unwrap();
        let only_control = || {
            places.held_now() == 1 && places.pressing_now() == 0 && service.admits_connection(local)
        };
        assert!(within(&only_control).await);

        // A client that offers the token of HTTP/3 alone, after its Retry, fails inside the
        // accept of quinn, which starts no driver.
        let wrong = client(control.root.clone(), Protocol::Http3);
        assert!(attempt(&wrong, control.address).await.is_err());
        assert!(
            within(&only_control).await,
            "an accept that failed kept a count"
        );
        assert_eq!(drivers.most(), 1, "the failed attempt reached a driver");

        // A handshake that stalls after its Retry ends at its deadline, and quinn drops it after.
        let silent = Relay::passing(control.address, Duration::ZERO, 1).await;
        let stalled = client(control.root.clone(), Protocol::Doq);
        let _stalling = stalled.connect(silent.address, "example.test").unwrap();
        assert!(within(|| places.held_now() == 2).await);
        assert!(
            within(|| tally.of(telemetry::QUIC_HANDSHAKE_FAILURES, "reason", "timeout") == 1).await
        );
        assert!(
            within(&only_control).await,
            "a handshake past its deadline kept a count"
        );

        // A loop aborted while a handshake of its runs, as a reload retires a listener.
        let retired = served_on(
            "127.0.0.1:0",
            Protocol::Doq,
            &places,
            &drivers,
            service.clone(),
        );
        let silent = Relay::passing(retired.address, Duration::ZERO, 1).await;
        let stalled = client(retired.root.clone(), Protocol::Doq);
        let _stalling = stalled.connect(silent.address, "example.test").unwrap();
        assert!(within(|| places.held_now() == 2).await);
        retired.listening.close(Protocol::Doq.no_error(), b"");
        retired.task.abort();
        assert!(within(&only_control).await, "an aborted loop kept a count");

        // A task of a connection that the loop cancels before the runtime polls it once.
        places.abort_next();
        let silent = Relay::passing(control.address, Duration::ZERO, 1).await;
        let cancelled = client(control.root.clone(), Protocol::Doq);
        let _cancelled = cancelled.connect(silent.address, "example.test").unwrap();
        assert!(
            within(|| !places.abort_next.load(Ordering::SeqCst)).await,
            "no task was cancelled"
        );
        // Its places stay with the driver, which quinn ends once it dropped the connection.
        assert!(within(|| places.held_now() == 2).await);
        assert!(
            within(&only_control).await,
            "a task cancelled before its first poll kept a count"
        );
        drop(_kept);
    });
}

/// A handler that gives its admission back while it still holds the connection, as `doq::serve`
/// and `http3::serve` do at their end, keeps the place: once quinn dropped the connection, the
/// place is still held while the handler runs, and comes back at the cancel of its task, as at a
/// retire (review DQ-X-101). Break: `serve` run with no outer `Holding`: the place comes back
/// with the admission.
#[test]
fn a_handler_that_gives_back_its_admission_keeps_the_place() {
    let tally = testing::Tally::default();
    counted(&tally, async {
        let places = Places::new(Limits::SERVED);
        let drivers = Drivers::default();
        let served = served_with(
            "127.0.0.1:0",
            Protocol::Doq,
            &places,
            &drivers,
            open_service(),
            |connection: quinn::Connection, admission: Admission| async move {
                drop(admission);
                // The connection and its state stay with the handler.
                tokio::time::sleep(AT_MOST).await;
                drop(connection);
            },
        );
        let client = client(served.root.clone(), Protocol::Doq);
        let connection = attempt(&client, served.address).await.unwrap();
        connection.close(bye(), b"");
        assert!(within(|| drivers.most() == 1 && drivers.now() == 0).await);
        assert_eq!(
            places.held_now(),
            1,
            "the place came back while the handler held the connection"
        );
        served.task.abort();
        assert!(
            within(|| places.held_now() == 0).await,
            "the cancel of the handler kept the place"
        );
    });
}

/// Two accepts that both found the latch clear, on two endpoints whose drivers take no places,
/// close both connections and log one `ERROR` line between them, because the latch is set with one
/// swap (reviews DQ-A-104, DQ-Y-101). It runs on a runtime of several threads, and both loops meet
/// after their read of the latch and before their accept, so both reach the accept. Break: a store
/// of the latch and a line from each loop.
#[cfg(debug_assertions)]
#[test]
fn two_untracked_accepts_at_once_log_one_error() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let places = Places::new(Limits::SERVED);
        places.meet_at(Point::Accept, Meet::of(2));
        let drivers = Drivers::default();
        let left = served_on(
            "127.0.0.1:0",
            Protocol::Doq,
            &places,
            &drivers,
            open_service(),
        );
        let right = served_on(
            "127.0.0.1:0",
            Protocol::Doq,
            &places,
            &drivers,
            open_service(),
        );
        for served in [&left, &right] {
            served.listening.tracking.skip.store(true, Ordering::SeqCst);
        }
        let (one, two) = (
            client(left.root.clone(), Protocol::Doq),
            client(right.root.clone(), Protocol::Doq),
        );
        let (first, second) =
            tokio::join!(attempt(&one, left.address), attempt(&two, right.address),);
        assert!(first.is_err() && second.is_err(), "{first:?} {second:?}");
        assert_eq!(
            places.errors_now(),
            1,
            "the latch logged once per loop, or never"
        );
        assert_eq!(
            places.untracked_accepts_now(),
            2,
            "both accepts did not reach the latch clear, so the test proves nothing"
        );
        assert_eq!(places.held_now(), 0);
    });
}
