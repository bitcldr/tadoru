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

/// A relay of UDP between one client and an endpoint: each datagram goes on after `delay`. The
/// datagrams to the client wait while the relay holds them, and past `to_client` of them none goes
/// on at all.
struct Relay {
    address: SocketAddr,
    open: tokio::sync::watch::Sender<bool>,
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
        let (open, gate) = tokio::sync::watch::channel(true);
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
                let mut gate = gate.clone();
                let held = to != door;
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    if held {
                        let _ = gate.wait_for(|open| *open).await;
                    }
                    let _ = socket.send_to(&datagram, to).await;
                });
            }
        });
        Self {
            address,
            open,
            task,
        }
    }

    /// Hold the datagrams to the client until [`Relay::release`].
    fn hold(&self) {
        self.open.send_replace(false);
    }

    /// Let the datagrams to the client go on.
    fn release(&self) {
        self.open.send_replace(true);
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

/// A client that never finishes a handshake with the endpoints of these tests, because it trusts
/// another root: it rejects the certificate after quinn accepted its attempt.
fn distrusting(protocol: Protocol) -> quinn::Endpoint {
    let (_, other) = testing::another_certified();
    client(other, protocol)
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

/// One proven client cannot fill the budget with handshakes: with a cap of two connections, four
/// attempts that prove their address with a Retry and then stall in their handshakes hold two
/// places, the other two are refused before their handshakes, and a control on another address
/// is served. Break: the permit taken after the handshake: four places held, and the control
/// refused for the budget.
#[test]
fn a_proven_peer_cannot_fill_the_budget_with_handshakes() {
    if !testing::ipv6_loopback() {
        return;
    }
    let tally = testing::Tally::default();
    counted(&tally, async {
        let places = Places::new(Limits {
            connections: 4,
            handshakes: 0,
            handshake_timeout: AT_MOST,
        });
        let drivers = Drivers::default();
        let service = service_capped(2);
        let served = served_on(
            "127.0.0.1:0",
            Protocol::Doq,
            &places,
            &drivers,
            service.clone(),
        );
        let mut stalled = Vec::new();
        for _ in 0..4 {
            // The Retry reaches the client, and nothing after it, so a proven handshake stalls.
            let relay = Relay::passing(served.address, Duration::ZERO, 1).await;
            let client = client(served.root.clone(), Protocol::Doq);
            let connecting = client.connect(relay.address, "example.test").unwrap();
            stalled.push((relay, client, connecting));
        }
        let settled = within(|| {
            let refused = tally.of(telemetry::QUIC_REFUSED, "reason", "client");
            tally.unlabelled(telemetry::QUIC_RETRIES) == 4
                && places.held_now() + usize::try_from(refused).unwrap() == 4
        })
        .await;
        assert!(
            settled,
            "the four attempts did not all prove themselves and land"
        );
        assert_eq!(tally.of(telemetry::QUIC_REFUSED, "reason", "client"), 2);
        assert_eq!(places.held_now(), 2);
        assert_eq!(drivers.now(), 2, "the two handshakes are not stalled");
        let control = served_on("[::1]:0", Protocol::Doq, &places, &drivers, service);
        let near = client_on("[::1]:0", control.root.clone(), Protocol::Doq);
        assert!(
            attempt(&near, control.address).await.is_ok(),
            "the control was not served"
        );
        assert_eq!(tally.of(telemetry::QUIC_REFUSED, "reason", "budget"), 0);
        drop(stalled);
    });
}

/// A client at a cap of one that connects and closes in a loop through a relay of 100 ms never
/// has two connections in quinn: its next attempt is refused while the last one drains. Every
/// attempt proves its address first (a threshold of 0), so each takes its permit before its
/// handshake; an unproven one would be held by the threshold instead. A control on another address
/// is served after. Break: a driver that holds no places: two.
#[test]
fn a_churning_peer_holds_no_more_than_its_cap() {
    if !testing::ipv6_loopback() {
        return;
    }
    let tally = testing::Tally::default();
    counted(&tally, async {
        let places = Places::new(Limits {
            handshakes: 0,
            ..Limits::SERVED
        });
        let drivers = Drivers::default();
        let service = service_capped(1);
        let served = served_on(
            "127.0.0.1:0",
            Protocol::Doq,
            &places,
            &drivers,
            service.clone(),
        );
        let relay = Relay::to(served.address, Duration::from_millis(100)).await;
        let churner = client(served.root.clone(), Protocol::Doq);
        for _ in 0..3 {
            let connection = connected_after_refusals(&churner, relay.address).await;
            connection.close(bye(), b"");
        }
        assert_eq!(drivers.most(), 1, "the client held more than its cap");
        assert!(tally.of(telemetry::QUIC_REFUSED, "reason", "client") > 0);
        let control = served_on("[::1]:0", Protocol::Doq, &places, &drivers, service);
        let near = client_on("[::1]:0", control.root.clone(), Protocol::Doq);
        assert!(
            attempt(&near, control.address).await.is_ok(),
            "the control was not served"
        );
    });
}

/// A proven handshake that fails after quinn accepted it keeps the permit of its client until
/// quinn drops the connection: the next attempt of the address is refused while the permit is
/// taken, and served once it and the place came back. Break: a driver that holds no places.
#[test]
fn a_proven_handshake_that_fails_keeps_its_seat_until_quinn_drops_it() {
    let tally = testing::Tally::default();
    counted(&tally, async {
        let places = Places::new(Limits {
            handshakes: 0,
            ..Limits::SERVED
        });
        let drivers = Drivers::default();
        let service = service_capped(1);
        let served = served_on(
            "127.0.0.1:0",
            Protocol::Doq,
            &places,
            &drivers,
            service.clone(),
        );
        let relay = Relay::to(served.address, Duration::from_millis(100)).await;
        assert!(
            attempt(&distrusting(Protocol::Doq), relay.address)
                .await
                .is_err()
        );
        assert!(
            within(|| tally.of(telemetry::QUIC_HANDSHAKE_FAILURES, "reason", "protocol") == 1)
                .await
        );
        assert!(drivers.most() >= 1, "the failure came before the accept");
        let local = "127.0.0.1".parse().unwrap();
        let second = Relay::to(served.address, Duration::from_millis(100)).await;
        let client = client(served.root.clone(), Protocol::Doq);
        let refused_now = attempt(&client, second.address).await.unwrap_err();
        assert!(refused(&refused_now), "{refused_now:?}");
        assert!(
            !service.admits_connection(local),
            "the permit came back before the check, so the test proves nothing"
        );
        assert!(within(|| service.admits_connection(local) && places.held_now() == 0).await);
        assert!(attempt(&client, second.address).await.is_ok());
    });
    assert!(tally.of(telemetry::QUIC_REFUSED, "reason", "client") >= 1);
}

/// Handshakes from addresses that nothing proved, which fail after quinn accepted them, weigh on
/// the threshold of a Retry until quinn drops them: with a threshold of two, a third unproven
/// attempt gets a Retry while both drain. Break: the unit of the threshold that comes back at the
/// end of the handshake: no Retry.
#[test]
fn failed_unproven_handshakes_hold_the_threshold_of_a_retry() {
    let tally = testing::Tally::default();
    counted(&tally, async {
        let places = Places::new(Limits {
            handshakes: 2,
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
        let first = Relay::to(served.address, Duration::from_millis(200)).await;
        let second = Relay::to(served.address, Duration::from_millis(200)).await;
        let (left, right) = (distrusting(Protocol::Doq), distrusting(Protocol::Doq));
        let (one, two) = tokio::join!(
            attempt(&left, first.address),
            attempt(&right, second.address),
        );
        assert!(one.is_err() && two.is_err());
        assert!(
            within(|| tally.of(telemetry::QUIC_HANDSHAKE_FAILURES, "reason", "protocol") == 2)
                .await
        );
        assert!(drivers.most() >= 2, "a failure came before the accept");
        assert_eq!(
            places.pressing_now(),
            2,
            "the failed attempts left the threshold"
        );
        let client = client(served.root.clone(), Protocol::Doq);
        assert!(attempt(&client, served.address).await.is_ok());
        assert_eq!(tally.unlabelled(telemetry::QUIC_RETRIES), 1);
        assert_eq!(
            places.retries_now(),
            1,
            "the count of a test strays from the metric"
        );
    });
}

/// Attempts from addresses that nothing proved, whose handshake succeeds and whose client then has
/// no permit left, because a TCP connection took the last one meanwhile, close with the code of
/// excessive load and weigh on the threshold of a Retry until quinn drops them: a third unproven
/// attempt gets a Retry while both drain (review DQ-P-002). Break: the unit of the threshold that
/// comes back at the end of the handshake: no Retry.
#[test]
fn an_attempt_refused_after_its_handshake_stays_in_the_threshold() {
    if !testing::ipv6_loopback() {
        return;
    }
    let tally = testing::Tally::default();
    counted(&tally, async {
        let places = Places::new(Limits {
            handshakes: 2,
            ..Limits::SERVED
        });
        let drivers = Drivers::default();
        let service = service_capped(1);
        let served = served_on(
            "127.0.0.1:0",
            Protocol::Doq,
            &places,
            &drivers,
            service.clone(),
        );
        let first = Relay::to(served.address, Duration::from_millis(100)).await;
        let second = Relay::to(served.address, Duration::from_millis(100)).await;
        first.hold();
        second.hold();
        let (one, two) = (
            client(served.root.clone(), Protocol::Doq),
            client(served.root.clone(), Protocol::Doq),
        );
        let one = tokio::spawn({
            let address = first.address;
            async move { attempt(&one, address).await }
        });
        let two = tokio::spawn({
            let address = second.address;
            async move { attempt(&two, address).await }
        });
        assert!(
            within(|| places.held_now() == 2).await,
            "the attempts were not admitted"
        );
        // The charge of a TCP connection from the same address takes the one permit.
        let tcp = service.admit_connection("127.0.0.1".parse().unwrap());
        assert!(
            tcp.is_some(),
            "an attempt took the permit before its handshake"
        );
        first.release();
        second.release();
        for task in [one, two] {
            // The close can come with the end of the handshake, so the client sees it either way.
            let closed = match task.await.unwrap() {
                Ok(connection) => tokio::time::timeout(AT_MOST, connection.closed())
                    .await
                    .unwrap(),
                Err(error) => error,
            };
            assert!(
                matches!(&closed, quinn::ConnectionError::ApplicationClosed(close)
                    if close.error_code == Protocol::Doq.excessive_load()),
                "{closed:?}"
            );
        }
        assert_eq!(
            places.pressing_now(),
            2,
            "the refused attempts left the threshold"
        );
        let control = served_on("[::1]:0", Protocol::Doq, &places, &drivers, service);
        let near = client_on("[::1]:0", control.root.clone(), Protocol::Doq);
        assert!(attempt(&near, control.address).await.is_ok());
        assert_eq!(tally.unlabelled(telemetry::QUIC_RETRIES), 1);
        drop(tcp);
    });
}

/// A proven attempt takes the permit of its client before its handshake, which a TCP connection of
/// the same address then cannot take, and an unproven attempt in its handshake takes none, so the
/// TCP connection gets it. Break 1: an unproven attempt that takes its permit before the
/// handshake. Break 2: a proven one that takes it after.
#[test]
fn seats_are_shared_with_tcp_and_spent_by_proven_attempts_alone() {
    let tally = testing::Tally::default();
    counted(&tally, async {
        let local = "127.0.0.1".parse().unwrap();
        for (proven, threshold) in [(true, 0), (false, 64)] {
            let places = Places::new(Limits {
                handshakes: threshold,
                ..Limits::SERVED
            });
            let drivers = Drivers::default();
            let service = service_capped(1);
            let served = served_on(
                "127.0.0.1:0",
                Protocol::Doq,
                &places,
                &drivers,
                service.clone(),
            );
            // A proven attempt gets its Retry and nothing after it; an unproven one gets nothing.
            let relay = Relay::passing(served.address, Duration::ZERO, usize::from(proven)).await;
            let client = client(served.root.clone(), Protocol::Doq);
            let _connecting = client.connect(relay.address, "example.test").unwrap();
            assert!(
                within(|| drivers.now() == 1).await,
                "the attempt never reached its handshake"
            );
            let tcp = service.admit_connection(local);
            assert_eq!(tcp.is_none(), proven, "proven: {proven}");
        }
    });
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
/// stays, with counted seats: every attempt proves its address (a threshold of 0), so each takes
/// the permit of its client before its handshake, out of a cap of two that the control holds one of
/// (review DQ-X-104). The ends: an accept that quinn refuses, a handshake past its deadline, a loop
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
        assert!(within(|| places.held_now() == 2 && !service.admits_connection(local)).await);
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
        assert!(within(|| places.held_now() == 2 && !service.admits_connection(local)).await);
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
        assert!(within(|| places.held_now() == 2 && !service.admits_connection(local)).await);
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

/// A listener that a reload retires keeps the places of its connections until quinn drops them:
/// its endpoint closes and its loop is aborted, as `tadoru` retires a listener, and a new listener
/// on the same places refuses an attempt while the old connection drains, then serves it.
/// Break: places of its own for each loop, so the new listener admits at once.
#[test]
fn a_retired_listener_keeps_its_places_until_quinn_drops_them() {
    let tally = testing::Tally::default();
    counted(&tally, async {
        let places = Places::new(Limits {
            connections: 1,
            ..Limits::SERVED
        });
        let drivers = Drivers::default();
        let first = served_on(
            "127.0.0.1:0",
            Protocol::Doq,
            &places,
            &drivers,
            open_service(),
        );
        let relay = Relay::to(first.address, Duration::from_millis(200)).await;
        let client = client(first.root.clone(), Protocol::Doq);
        let _connection = attempt(&client, relay.address).await.unwrap();
        first.listening.close(Protocol::Doq.no_error(), b"");
        first.task.abort();
        let second = served_on(
            "127.0.0.1:0",
            Protocol::Doq,
            &places,
            &drivers,
            open_service(),
        );
        let other = super::client(second.root.clone(), Protocol::Doq);
        let refusal = attempt(&other, second.address).await.unwrap_err();
        assert!(refused(&refusal), "{refusal:?}");
        assert_eq!(
            places.held_now(),
            1,
            "the place came back before the refusal, so the test proves nothing"
        );
        assert!(
            within(|| places.held_now() == 0).await,
            "the place never came back"
        );
        assert!(attempt(&other, second.address).await.is_ok());
    });
    assert!(tally.of(telemetry::QUIC_REFUSED, "reason", "budget") >= 1);
}

/// A DoQ and a DoH3 endpoint on one set of places hold no more than its budget together, while
/// four clients of each connect and close in a loop: the drivers of both never pass four, reach
/// four, and some attempt is refused. Break: places of its own for each loop: past four.
#[test]
fn doq_and_doh3_endpoints_share_one_budget() {
    let tally = testing::Tally::default();
    counted(&tally, async {
        let places = Places::new(Limits {
            connections: 4,
            ..Limits::SERVED
        });
        let drivers = Drivers::default();
        let doq = served_on(
            "127.0.0.1:0",
            Protocol::Doq,
            &places,
            &drivers,
            open_service(),
        );
        let doh3 = served_on(
            "127.0.0.1:0",
            Protocol::Http3,
            &places,
            &drivers,
            open_service(),
        );
        let mut churners = Vec::new();
        for (served, protocol) in [(&doq, Protocol::Doq), (&doh3, Protocol::Http3)] {
            for _ in 0..4 {
                let relay = Relay::to(served.address, Duration::from_millis(50)).await;
                let client = client(served.root.clone(), protocol);
                churners.push(tokio::spawn(async move {
                    for _ in 0..2 {
                        let connection = connected_after_refusals(&client, relay.address).await;
                        connection.close(bye(), b"");
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    drop(relay);
                }));
            }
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
    });
    assert!(tally.of(telemetry::QUIC_REFUSED, "reason", "budget") > 0);
}

/// Two loops that reach the threshold of a Retry together cannot both pass it: with a threshold
/// of one, two unproven attempts on two endpoints meet before their take, and while the admitted
/// one stalls in its handshake, one attempt alone holds the threshold and the other gets Retries
/// (review DQ-P-003, DQ-X-102). The relays pass nothing to the clients, so neither handshake ends
/// and no Retry is answered. It runs on a runtime of several threads, so each loop runs on its
/// own. Break: a look at the threshold before the meeting and a take with no bound after it, as
/// two counts that race: both are admitted.
#[test]
fn two_loops_cannot_pass_the_threshold_together() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let places = Places::new(Limits {
            handshakes: 1,
            ..Limits::SERVED
        });
        places.meet_at(Point::Threshold, Meet::of(2));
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
        let mut stalled = Vec::new();
        for served in [&left, &right] {
            let relay = Relay::passing(served.address, Duration::ZERO, 0).await;
            let client = client(served.root.clone(), Protocol::Doq);
            let connecting = client.connect(relay.address, "example.test").unwrap();
            stalled.push((relay, client, connecting));
        }
        assert!(
            within(|| places.retries_now() >= 1 && drivers.now() == 1).await,
            "both passed the threshold together, or neither did: {} drivers, {} Retries",
            drivers.now(),
            places.retries_now()
        );
        assert_eq!(places.pressing_now(), 1);
        assert_eq!(places.held_now(), 1);
        drop(stalled);
    });
}

/// The control of task 20c: a DoQ connection whose task is aborted, as at a reload, still closes
/// with 0, which is `DOQ_NO_ERROR`, from the drop of its last handle. The guard of DoH3 changes
/// nothing for DoQ.
#[test]
fn an_aborted_doq_connection_closes_with_doq_no_error() {
    let tally = testing::Tally::default();
    counted(&tally, async {
        let places = Places::new(Limits::SERVED);
        let drivers = Drivers::default();
        let served = served_on(
            "127.0.0.1:0",
            Protocol::Doq,
            &places,
            &drivers,
            open_service(),
        );
        let client = client(served.root.clone(), Protocol::Doq);
        let connection = attempt(&client, served.address).await.unwrap();
        // The server holds the connection in its task once its own side of the handshake ended.
        assert!(within(|| places.held_now() == 1 && places.pressing_now() == 0).await);
        served.task.abort();
        let closed = tokio::time::timeout(AT_MOST, connection.closed())
            .await
            .expect("the close reaches the client within its deadline");
        assert!(
            matches!(&closed, quinn::ConnectionError::ApplicationClosed(close)
                if close.error_code == Protocol::Doq.no_error()),
            "{closed:?}"
        );
    });
}
