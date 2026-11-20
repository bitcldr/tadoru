//! The places of the UDP doors while connections close and open in a loop, and after a door
//! stopped: each place, seat and count of an unproven attempt comes back only once quinn dropped
//! the connection (task 20a, reviews HD-Y-101 to HD-Y-103, DB-P-001 to DB-P-006).
//!
//! On loopback a closed connection drains in a few milliseconds, so the tests reach the door
//! through a [`Relay`] that delays each datagram. The drain is three probe timeouts of the round
//! trip that quinn measures, so it lasts about a second or more. The tests count the drivers of
//! quinn that hold places ([`Tracking::drivers`]), which end with the state of their connection,
//! rather than the slab of the endpoint, which quinn empties a turn later (review DB-P-004).

use super::*;

/// A relay of UDP between one client and a door: each datagram goes on after `delay`, and none
/// once it is silenced. The datagrams to the client wait while the relay holds them.
struct Relay {
    address: SocketAddr,
    silent: Arc<AtomicBool>,
    open: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Relay {
    /// A relay on IPv4 loopback to `door`.
    async fn to(door: SocketAddr, delay: Duration) -> Self {
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let address = socket.local_addr().unwrap();
        let silent = Arc::new(AtomicBool::new(false));
        let (open, gate) = tokio::sync::watch::channel(true);
        let task = tokio::spawn({
            let silent = Arc::clone(&silent);
            async move {
                let mut client = None;
                let mut buffer = vec![0_u8; 65_536];
                while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
                    let to = match from == door {
                        true => match client {
                            Some(client) => client,
                            None => continue,
                        },
                        false => {
                            client = Some(from);
                            door
                        }
                    };
                    let datagram = buffer[..length].to_vec();
                    let (socket, silent) = (Arc::clone(&socket), Arc::clone(&silent));
                    let mut gate = gate.clone();
                    let held = to != door;
                    tokio::spawn(async move {
                        tokio::time::sleep(delay).await;
                        if held {
                            let _ = gate.wait_for(|open| *open).await;
                        }
                        if !silent.load(Ordering::SeqCst) {
                            let _ = socket.send_to(&datagram, to).await;
                        }
                    });
                }
            }
        });
        Self {
            address,
            silent,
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

    /// Drop every datagram from now on, those that wait for their delay included.
    fn silence(&self) {
        self.silent.store(true, Ordering::SeqCst);
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A door on IPv4 loopback, as `door`, whose drivers that hold places count in `drivers`.
fn door_counting(
    app: axum::Router,
    places: &Places,
    crypto: Arc<QuicServerConfig>,
    drivers: &Arc<AtomicUsize>,
) -> Served {
    let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let live = Live::start_counting(bound, Some(crypto), Arc::clone(drivers)).unwrap();
    let address = live.address().unwrap();
    let (stop, stopping) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(serve_app(
        live.accepting(),
        Door::Console,
        app,
        places.clone(),
        |_| false,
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

/// A task that records the most of `count` until it is aborted, every millisecond.
fn sampled(
    count: impl Fn() -> usize + Send + 'static,
) -> (Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let most = Arc::new(AtomicUsize::new(0));
    let task = tokio::spawn({
        let most = Arc::clone(&most);
        async move {
            loop {
                most.fetch_max(count(), Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    });
    (most, task)
}

/// A connection to `address` through `client`, once the doors stop refusing it, with the count of
/// the refusals before it.
async fn connected_after_refusals(
    client: &Client,
    address: SocketAddr,
) -> (quinn::Connection, usize) {
    let start = std::time::Instant::now();
    let mut refusals = 0;
    loop {
        match client.connect(address).await {
            Ok(connection) => return (connection, refusals),
            Err(error) => {
                assert!(refused(&error), "{error:?}");
                refusals += 1;
            }
        }
        assert!(start.elapsed() < AT_MOST * 3, "the doors kept refusing");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Two doors that admit at once, while the connections before them drain, never hold more
/// connections in quinn than the budget of both: eight clients on two doors with a budget of
/// four connect, ask and close in a loop, and the drivers of both endpoints never pass four.
/// The budget was full at some point and some attempt was refused, so the bound was pressed.
/// Break: a place that comes back when the task of its connection ends: the drivers pass four
/// (review HD-Y-101).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_doors_admit_within_one_budget_while_predecessors_drain() {
    let (certified, root) = certificate();
    let crypto = crate::tls::quic_config(certified).unwrap();
    let places = Places::new(Limits {
        connections: 4,
        ..Limits::default()
    });
    // One count of the drivers of both doors, read at one instant (review DB-X-104).
    let drivers = Arc::new(AtomicUsize::new(0));
    let first = door_counting(
        Probe::default().router(),
        &places,
        Arc::clone(&crypto),
        &drivers,
    );
    let second = door_counting(Probe::default().router(), &places, crypto, &drivers);
    let (most, sampling) = {
        let drivers = Arc::clone(&drivers);
        sampled(move || drivers.load(Ordering::SeqCst))
    };
    let refusals = Arc::new(AtomicUsize::new(0));
    let mut clients = tokio::task::JoinSet::new();
    for index in 0..8 {
        let address = match index % 2 {
            0 => first.address,
            _ => second.address,
        };
        let (root, refusals) = (root.clone(), Arc::clone(&refusals));
        clients.spawn(async move {
            let relay = Relay::to(address, Duration::from_millis(25)).await;
            let client = Client::of(&root);
            for _ in 0..3 {
                let (connection, refused) = connected_after_refusals(&client, relay.address).await;
                refusals.fetch_add(refused, Ordering::SeqCst);
                assert_eq!(get(&connection, "/count").await, Ok(b"counted".to_vec()));
                connection.close(quinn::VarInt::from_u32(0), b"");
            }
            // The close reaches the door before the client goes, or its place would wait for the
            // idle timeout of QUIC.
            tokio::time::timeout(AT_MOST, client.endpoint.wait_idle())
                .await
                .expect("the client closed within its deadline");
        });
    }
    while let Some(ended) = clients.join_next().await {
        ended.unwrap();
    }
    sampling.abort();
    assert_eq!(
        most.load(Ordering::SeqCst),
        4,
        "quinn held more than the budget, or the budget was never full"
    );
    assert!(
        refusals.load(Ordering::SeqCst) > 0,
        "no attempt was refused"
    );
}

/// A door that stops keeps the places of its connections until quinn drops them, while its port
/// is free at once. With a budget of one, a handshake whose client went silent backs off its
/// timers; the door stops, its port binds again, and a second door on the same places refuses a
/// client while the first endpoint still drives the closed handshake. It serves that client once
/// the driver ended. Break: a place that comes back when the task ends, or when the door leaves
/// the registry: the second door admits at once (review HD-Y-102).
#[tokio::test]
async fn a_stopped_door_keeps_its_places_until_quinn_drops_them() {
    let (certified, root) = certificate();
    let crypto = crate::tls::quic_config(certified).unwrap();
    let places = Places::new(Limits {
        connections: 1,
        drain: Duration::from_millis(200),
        ..Limits::default()
    });
    let mut first = door(Probe::default().router(), &places, Arc::clone(&crypto));
    let relay = Relay::to(first.address, Duration::from_millis(100)).await;
    let stalling = Client::of(&root);
    let stalled = tokio::spawn(stalling.endpoint.connect(relay.address, NAME).unwrap());
    let tracked = Arc::clone(&first.live.tracking);
    // The door accepts at the first Initial; its answer still waits in the relay, and goes nowhere.
    assert!(crate::testing::within(AT_MOST, || tracked.drivers() == 1).await);
    relay.silence();

    let _ = first.stop.take().unwrap().send(());
    tokio::time::timeout(AT_MOST, &mut first.task)
        .await
        .expect("the door ended within its deadline")
        .unwrap();
    let address = first.address;
    drop(first);
    let start = std::time::Instant::now();
    while std::net::UdpSocket::bind(address).is_err() {
        assert!(
            start.elapsed() < AT_MOST,
            "the port of the door stayed taken"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        tracked.drivers(),
        1,
        "the closed handshake drained before the check, so the test proves nothing"
    );
    assert_eq!(places.held_now(), 1);
    let second = door(Probe::default().router(), &places, crypto);
    let client = Client::of(&root);
    let error = client.connect(second.address).await.unwrap_err();
    assert!(refused(&error), "{error:?}");

    let (connection, _) = connected_after_refusals(&client, second.address).await;
    assert_eq!(tracked.drivers(), 0);
    assert_eq!(get(&connection, "/count").await, Ok(b"counted".to_vec()));
    stalled.abort();
}

/// A peer that connects and closes in a loop holds no more connections in quinn than its cap,
/// because its seat stays taken until quinn dropped its last connection. With a cap of one, the
/// drivers of its door never pass one, some attempt was refused, and another peer on `[::1]` is
/// served during the churn. Break: a seat that comes back when the task ends: two drivers
/// (review HD-Y-103).
#[tokio::test]
async fn a_churning_peer_holds_no_more_than_its_cap() {
    let (certified, root) = certificate();
    let crypto = crate::tls::quic_config(certified).unwrap();
    let places = Places::new(Limits {
        per_peer: 1,
        connections: 8,
        ..Limits::default()
    });
    let first = door(Probe::default().router(), &places, Arc::clone(&crypto));
    let tracked = Arc::clone(&first.live.tracking);
    let (most, sampling) = sampled(move || tracked.drivers());
    let relay = Relay::to(first.address, Duration::from_millis(50)).await;
    let client = Client::of(&root);
    let mut refusals = 0;
    for round in 0..4 {
        let (connection, refused) = connected_after_refusals(&client, relay.address).await;
        refusals += refused;
        assert_eq!(get(&connection, "/count").await, Ok(b"counted".to_vec()));
        connection.close(quinn::VarInt::from_u32(0), b"");
        if round == 1 {
            // The control, while the connection of the churning peer drains.
            if let Ok(six) = std::net::UdpSocket::bind("[::1]:0") {
                drop(six);
                let other = door_at(
                    "[::1]:0",
                    Probe::default().router(),
                    &places,
                    Some(Arc::clone(&crypto)),
                    |_| false,
                );
                let control = Client::new("[::1]:0", std::slice::from_ref(&root), false, None);
                let connection = control.connect(other.address).await.unwrap();
                assert_eq!(get(&connection, "/count").await, Ok(b"counted".to_vec()));
            } else {
                eprintln!("no [::1] here, so the control peer is skipped");
            }
        }
    }
    sampling.abort();
    assert_eq!(
        most.load(Ordering::SeqCst),
        1,
        "quinn held two connections of one peer"
    );
    assert!(
        refusals > 0,
        "no attempt met a connection that drained, so the test proves nothing"
    );
}

/// A proven handshake that fails keeps the seat of its peer until quinn drops it. With a cap of
/// one and a Retry for every unproven address, a client that trusts another root fails its
/// handshake; the next attempt of the same address is refused while the failed one drains, and
/// served after. Break: a seat that comes back when the task ends (review HD-Y-103).
#[tokio::test]
async fn a_proven_handshake_that_fails_keeps_its_seat_until_quinn_drops_it() {
    let (certified, root) = certificate();
    let (_, other_root) = certificate();
    let places = Places::new(Limits {
        per_peer: 1,
        retry_at: 0,
        ..Limits::default()
    });
    let first = door(
        Probe::default().router(),
        &places,
        crate::tls::quic_config(certified).unwrap(),
    );
    let tracked = Arc::clone(&first.live.tracking);
    let relay = Relay::to(first.address, Duration::from_millis(100)).await;
    let failing = Client::of(&other_root);
    let error = failing.connect(relay.address).await.unwrap_err();
    assert!(!refused(&error), "{error:?}");
    // The door learns of the failure a delay of the relay later, and its task ends.
    assert!(crate::testing::within(AT_MOST, || places.pressing_now() == 0).await);
    assert_eq!(
        tracked.drivers(),
        1,
        "the failed handshake drained before the check, so the test proves nothing"
    );
    let client = Client::of(&root);
    let error = client.connect(first.address).await.unwrap_err();
    assert!(refused(&error), "{error:?}");
    let (connection, _) = connected_after_refusals(&client, first.address).await;
    assert_eq!(get(&connection, "/count").await, Ok(b"counted".to_vec()));
}

/// A place returns only once quinn dropped its connection, after its task ended, which is the
/// reliance of [`tracking`] on quinn. A connection closes at the idle of the application, and its
/// task ends with the close; when the client sees the close, a delay of the relay later, the place,
/// its gauge and the driver are all still there. Then the place returns, with the driver gone, and
/// quinn holds nothing. A quinn that spawned its driver elsewhere fails here, because the door then
/// refuses every attempt. Break: a place that comes back with the task.
#[tokio::test]
async fn a_place_returns_once_quinn_dropped_the_connection() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let (certified, root) = certificate();
    let places = Places::new(Limits {
        idle: Duration::from_millis(300),
        ..Limits::default()
    });
    let first = door(
        Probe::default().router(),
        &places,
        crate::tls::quic_config(certified).unwrap(),
    );
    let tracked = Arc::clone(&first.live.tracking);
    let relay = Relay::to(first.address, Duration::from_millis(100)).await;
    let client = Client::of(&root);
    let connection = client.connect(relay.address).await.unwrap();
    assert_eq!(get(&connection, "/count").await, Ok(b"counted".to_vec()));
    assert_eq!(closed_with(&connection).await, NO_ERROR);
    assert_eq!(tracked.drivers(), 1, "the drain ended before the check");
    assert_eq!(places.held_now(), 1);
    shows(&metrics, "dns_api_quic_connections_held 1").await;
    assert!(crate::testing::within(AT_MOST, || places.held_now() == 0).await);
    assert_eq!(tracked.drivers(), 0);
    shows(&metrics, "dns_api_quic_connections_held 0").await;
    let endpoint = first.live.endpoint.clone();
    assert!(crate::testing::within(AT_MOST, || endpoint.open_connections() == 0).await);
}

/// Where an accept starts a connection whose driver took no places, as a quinn would that spawns
/// it elsewhere, the door closes it, and refuses every later attempt before its accept, so no
/// connection escapes the budget. Both count as `untracked`, and no place stays taken. Break: no
/// latch, and the second attempt is served (review DB-P-006).
#[cfg(debug_assertions)]
#[tokio::test]
async fn an_accept_that_quinn_does_not_track_refuses_every_attempt() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let (certified, root) = certificate();
    let places = Places::default();
    let first = door(
        Probe::default().router(),
        &places,
        crate::tls::quic_config(certified).unwrap(),
    );
    first.live.tracking.skip.store(true, Ordering::SeqCst);
    let client = Client::of(&root);
    assert!(client.connect(first.address).await.is_err());
    let error = client.connect(first.address).await.unwrap_err();
    assert!(refused(&error), "{error:?}");
    shows(
        &metrics,
        r#"dns_api_quic_refused_total{reason="untracked"} 2"#,
    )
    .await;
    assert_eq!(places.held_now(), 0);
    assert_eq!(places.pressing_now(), 0);
}

/// Attempts from an address that nothing proved, whose handshakes fail after their accept, press
/// on the threshold of a Retry until quinn drops them. With a threshold of two, two clients that
/// trust another root fail; quinn still drives both, and the next unproven attempt gets a Retry
/// before it is served. Break: the count of an unproven attempt that ends with its handshake: no
/// Retry (review DB-P-005, plan Q3).
#[tokio::test]
async fn failed_unproven_handshakes_press_on_the_threshold() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let (certified, root) = certificate();
    let (_, other_root) = certificate();
    let places = Places::new(Limits {
        retry_at: 2,
        ..Limits::default()
    });
    let first = door(
        Probe::default().router(),
        &places,
        crate::tls::quic_config(certified).unwrap(),
    );
    let tracked = Arc::clone(&first.live.tracking);
    let mut relays = Vec::new();
    for _ in 0..2 {
        let relay = Relay::to(first.address, Duration::from_millis(100)).await;
        let failing = Client::of(&other_root);
        assert!(failing.connect(relay.address).await.is_err());
        relays.push(relay);
    }
    assert!(
        tracked.drivers() >= 2,
        "the failed handshakes drained before the check, so the test proves nothing"
    );
    assert_eq!(places.pressing_now(), 2);
    assert!(!metrics.render().contains("dns_api_quic_retries_total"));
    let client = Client::of(&root);
    let connection = client.connect(first.address).await.unwrap();
    assert_eq!(get(&connection, "/count").await, Ok(b"counted".to_vec()));
    shows(&metrics, "dns_api_quic_retries_total 1").await;
}

/// Attempts that nothing proved and that find the seat of their address taken after their
/// handshake close with `H3_EXCESSIVE_LOAD`, and press on the threshold of a Retry until quinn
/// drops them, so one address holds no more places than its cap and the threshold. With a cap of
/// one and a threshold of three, three attempts of one address are held in their handshake by
/// their relays; a fourth gets a Retry, is proven and takes the seat; the three then end their
/// handshakes and are closed. While quinn drives them, they still press on the threshold, so once
/// the seat is free again the next attempt of the address gets a Retry first. Break: the count of
/// an unproven attempt that ends with its handshake: no second Retry (review DB-P-001).
#[tokio::test]
async fn seatless_attempts_press_on_the_threshold_until_quinn_drops_them() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let (certified, root) = certificate();
    let places = Places::new(Limits {
        per_peer: 1,
        retry_at: 3,
        ..Limits::default()
    });
    let first = door(
        Probe::default().router(),
        &places,
        crate::tls::quic_config(certified).unwrap(),
    );
    let tracked = Arc::clone(&first.live.tracking);
    let mut held = Vec::new();
    for _ in 0..3 {
        let relay = Relay::to(first.address, Duration::from_millis(100)).await;
        relay.hold();
        let client = Client::of(&root);
        let connecting = client.endpoint.connect(relay.address, NAME).unwrap();
        held.push((relay, client, tokio::spawn(connecting)));
    }
    assert!(crate::testing::within(AT_MOST, || places.pressing_now() == 3).await);

    let seated = Client::of(&root);
    let connection = seated.connect(first.address).await.unwrap();
    shows(&metrics, "dns_api_quic_retries_total 1").await;
    let mut ended = Vec::new();
    for (relay, client, connecting) in held {
        relay.release();
        // Its handshake ends, and the door closes it, as its seat is taken.
        let closed = tokio::time::timeout(AT_MOST, connecting)
            .await
            .expect("the handshake ended within its deadline")
            .unwrap()
            .unwrap();
        ended.push((relay, client, closed));
    }
    shows(&metrics, r#"dns_api_quic_refused_total{reason="client"} 3"#).await;
    assert_eq!(places.pressing_now(), 3);
    connection.close(quinn::VarInt::from_u32(0), b"");
    assert!(crate::testing::within(AT_MOST, || tracked.drivers() <= 3).await);
    assert_eq!(
        tracked.drivers(),
        3,
        "the closed attempts drained before the check, so the test proves nothing"
    );

    let next = Client::of(&root);
    let connection = next.connect(first.address).await.unwrap();
    assert_eq!(get(&connection, "/count").await, Ok(b"counted".to_vec()));
    shows(&metrics, "dns_api_quic_retries_total 2").await;
}

/// Two doors that admit unproven attempts at once cannot both pass the threshold of a Retry:
/// with a threshold of four, twenty-four attempts on two doors arrive together through relays
/// that hold every datagram to their clients, so no Retry reaches a client and every attempt that
/// a door admitted stays in its handshake. The drivers of both doors, in one count, end at four.
/// Break: a look at the count and a later take, apart (review DB-X-102). The race is short, so
/// the unit test `the_threshold_is_reserved_under_its_lock` holds the same rule for certain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_doors_admit_no_more_unproven_attempts_than_the_threshold() {
    let (certified, root) = certificate();
    let crypto = crate::tls::quic_config(certified).unwrap();
    let places = Places::new(Limits {
        retry_at: 4,
        ..Limits::default()
    });
    let drivers = Arc::new(AtomicUsize::new(0));
    let first = door_counting(
        Probe::default().router(),
        &places,
        Arc::clone(&crypto),
        &drivers,
    );
    let second = door_counting(Probe::default().router(), &places, crypto, &drivers);
    let (most, sampling) = {
        let drivers = Arc::clone(&drivers);
        sampled(move || drivers.load(Ordering::SeqCst))
    };
    let mut held = Vec::new();
    for index in 0..24 {
        let address = match index % 2 {
            0 => first.address,
            _ => second.address,
        };
        let relay = Relay::to(address, Duration::ZERO).await;
        relay.hold();
        let client = Client::of(&root);
        let connecting = client.endpoint.connect(relay.address, NAME).unwrap();
        held.push((relay, client, tokio::spawn(connecting)));
    }
    assert!(crate::testing::within(AT_MOST, || drivers.load(Ordering::SeqCst) == 4).await);
    // Every attempt reached a door: each one that was not admitted got a Retry, which waits in its
    // relay.
    tokio::time::sleep(Duration::from_millis(200)).await;
    sampling.abort();
    assert_eq!(
        most.load(Ordering::SeqCst),
        4,
        "the doors admitted past the threshold"
    );
    assert_eq!(places.pressing_now(), 4);
    for (_relay, _client, connecting) in held {
        connecting.abort();
    }
}

/// A request whose task drops later than its connection keeps the places of the connection until
/// it dropped: a request is held in its route, its client closes the connection, the drop of the
/// route stalls, and quinn drops the connection meanwhile; the place stays taken until the drop of
/// the request ends. Break: a request task that holds nothing of the connection: the place comes
/// back while the request still holds its streams (review DB-X-101).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_that_drops_late_keeps_the_place_of_its_connection() {
    /// A value that waits in its drop until the test lets it go.
    struct Stall {
        gate: Option<std::sync::mpsc::Receiver<()>>,
        dropping: Arc<AtomicBool>,
    }
    impl Drop for Stall {
        fn drop(&mut self) {
            self.dropping.store(true, Ordering::SeqCst);
            if let Some(gate) = self.gate.take() {
                let _ = gate.recv_timeout(AT_MOST);
            }
        }
    }
    let (certified, root) = certificate();
    let places = Places::default();
    let entered = Arc::new(AtomicBool::new(false));
    let dropping = Arc::new(AtomicBool::new(false));
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let gate = Arc::new(Mutex::new(Some(gate)));
    let app = {
        let (entered, dropping) = (Arc::clone(&entered), Arc::clone(&dropping));
        axum::Router::new().route(
            "/stall",
            axum::routing::post(move || {
                let (entered, dropping) = (Arc::clone(&entered), Arc::clone(&dropping));
                let gate = gate.lock().unwrap().take();
                async move {
                    let _stall = Stall { gate, dropping };
                    entered.store(true, Ordering::SeqCst);
                    std::future::pending::<()>().await;
                    "never"
                }
            }),
        )
    };
    let served = door(app, &places, crate::tls::quic_config(certified).unwrap());
    let tracked = Arc::clone(&served.live.tracking);
    let client = Client::of(&root);
    let connection = client.connect(served.address).await.unwrap();
    let asking = connection.clone();
    let _asked = tokio::spawn(async move { ask(&asking, "POST", "/stall").await });
    assert!(crate::testing::within(AT_MOST, || entered.load(Ordering::SeqCst)).await);
    connection.close(quinn::VarInt::from_u32(0), b"");
    assert!(crate::testing::within(AT_MOST, || dropping.load(Ordering::SeqCst)).await);
    assert!(
        crate::testing::within(AT_MOST, || tracked.drivers() == 0).await,
        "quinn kept the connection"
    );
    assert_eq!(
        places.held_now(),
        1,
        "the place came back before its request dropped"
    );
    let _ = release.send(());
    assert!(crate::testing::within(AT_MOST, || places.held_now() == 0).await);
}
