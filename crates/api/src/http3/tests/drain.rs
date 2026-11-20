//! The end of a connection of HTTP/3: the GOAWAY and its boundary, the drain, the idle of the
//! application, the places of the requests, and the peer that leaves `api_trust` (task 20 of
//! `11-console-parity/07-web-service.md`, reviews HD-P-001 to HD-P-003).

use std::sync::atomic::AtomicBool;

use super::*;

/// The frame type of GOAWAY (RFC 9114 section 7.2.6).
const GOAWAY: u64 = 0x07;

/// A shared state whose stop the test fires, and the sender that fires it.
fn stoppable() -> (Shared, tokio::sync::watch::Sender<Option<Instant>>) {
    let (stop, closing) = tokio::sync::watch::channel(None);
    let shared = Shared {
        closing,
        ..shared()
    };
    (shared, stop)
}

/// A door on IPv4 loopback whose connections share `shared`.
fn door_of(
    app: axum::Router,
    waits: Waits,
    shared: Shared,
) -> (SocketAddr, CertificateDer<'static>) {
    door_sharing(
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
        app,
        waits,
        shared,
    )
}

/// The control stream that the server opened on `connection`, past its type.
async fn control_of(connection: &quinn::Connection) -> quinn::RecvStream {
    tokio::time::timeout(AT_MOST, async {
        loop {
            let mut recv = connection.accept_uni().await.unwrap();
            let mut kind = [0_u8; 1];
            recv.read_exact(&mut kind).await.unwrap();
            if kind[0] == 0x00 {
                return recv;
            }
        }
    })
    .await
    .expect("a control stream within its deadline")
}

/// The ID that the first GOAWAY on `control` carries, within [`AT_MOST`].
async fn goaway_of(control: &mut quinn::RecvStream) -> u64 {
    tokio::time::timeout(AT_MOST, async {
        let mut read = Vec::new();
        loop {
            let mut rest = read.as_slice();
            while let Some((kind, after)) = varint_at(rest) {
                let Some((length, after)) = varint_at(after) else {
                    break;
                };
                let length = usize::try_from(length).unwrap();
                if after.len() < length {
                    break;
                }
                if kind == GOAWAY {
                    return varint_at(&after[..length]).unwrap().0;
                }
                rest = &after[length..];
            }
            let chunk = control.read_chunk(1024, true).await.unwrap();
            read.extend_from_slice(&chunk.expect("the control stream ended").bytes);
        }
    })
    .await
    .expect("a GOAWAY within its deadline")
}

/// A deadline of a stop past every bound of these tests, so the drain keeps its own.
fn far() -> Instant {
    Instant::now() + Duration::from_secs(600)
}

/// The ID of a request stream that the client opened as its `index`th, from 0.
fn request_id(index: u64) -> u64 {
    index * 4
}

/// A handler that panics.
async fn panics() -> &'static str {
    panic!("a handler of a test panics")
}

/// A stop of the door while a write is held: the GOAWAY names the first request that the
/// connection did not take, past every request that it took, so a client sends again no request
/// that ran. A request opened after it never reaches the router, and the held write answers once.
/// Break: `h3.shutdown(0)`, whose GOAWAY names the last request taken, the held write here, which
/// a client may then send again (review HD-P-001).
#[tokio::test]
async fn the_goaway_of_a_stop_names_the_first_request_not_taken() {
    let probe = Probe::default();
    let (shared, stop) = stoppable();
    let (address, root) = door_of(probe.router(), Waits::SERVED, shared);
    let connection = raw(address, root, 3, 1_250_000).await;
    let mut control = control_of(&connection).await;

    // Stream 0: a write that the route holds until its gate opens.
    let (mut held_send, mut held_recv) = connection.open_bi().await.unwrap();
    assert_eq!(held_send.id().index(), 0);
    held_send
        .write_all(&head("POST", "/gated", &[("content-length", "0")]))
        .await
        .unwrap();
    held_send.finish().unwrap();
    assert!(within(|| probe.entered() == 1).await, "the write never ran");
    // Stream 4: a read, answered, so the connection took two requests.
    let answer = answered_by_hand(&connection, &head("GET", "/count", &[])).await;
    assert_eq!(body_of(&answer), b"counted");

    stop.send(Some(far())).unwrap();
    assert_eq!(
        goaway_of(&mut control).await,
        request_id(2),
        "the GOAWAY does not name the first request not taken"
    );

    // Stream 8, past the boundary: the router never sees it.
    let (mut late_send, mut late_recv) = connection.open_bi().await.unwrap();
    late_send
        .write_all(&head("GET", "/count", &[]))
        .await
        .unwrap();
    late_send.finish().unwrap();

    probe.gate.notify_waiters();
    let read = tokio::time::timeout(AT_MOST, held_recv.read_to_end(1 << 20));
    let held = read
        .await
        .expect("the held answer within its deadline")
        .unwrap();
    assert_eq!(body_of(&held), b"opened");
    assert_eq!(closed_with(&connection).await, NO_ERROR);
    assert!(late_recv.read_to_end(1 << 20).await.is_err());
    assert_eq!(probe.entered(), 1, "the held write ran twice");
    assert_eq!(
        probe.counted(),
        1,
        "a request past the GOAWAY reached the router"
    );
}

/// A connection that took no request names stream 0 in its GOAWAY: nothing ran, so a client can
/// send every request again.
#[tokio::test]
async fn the_goaway_of_a_connection_that_took_nothing_names_stream_0() {
    let (shared, stop) = stoppable();
    let (address, root) = door_of(Probe::default().router(), Waits::SERVED, shared);
    let connection = raw(address, root, 3, 1_250_000).await;
    let mut control = control_of(&connection).await;
    stop.send(Some(far())).unwrap();
    assert_eq!(goaway_of(&mut control).await, 0);
    assert_eq!(closed_with(&connection).await, NO_ERROR);
}

/// A quiet client, which sends no GOAWAY and no request, does not hold the stop until the bound of
/// the drain: the connection closes as soon as it has no request. Break: wait for `accept` to give
/// `None`, which only a GOAWAY of the client makes it do, and the close comes at the bound
/// (review HD-P-002).
#[tokio::test]
async fn a_stop_does_not_wait_for_a_quiet_client() {
    let (shared, stop) = stoppable();
    let waits = Waits {
        drain: Duration::from_secs(60),
        ..Waits::SERVED
    };
    let (address, root) = door_of(Probe::default().router(), waits, shared);
    let connection = raw(address, root, 3, 1_250_000).await;
    // The setup of the server has run once its control stream arrives.
    let _control = control_of(&connection).await;
    stop.send(Some(far())).unwrap();
    assert_eq!(closed_with(&connection).await, NO_ERROR);
}

/// A request that the router never answers does not hold the drain past its bound: the connection
/// closes at its 300 ms, with a tolerance for the GOAWAY to go out and for a loaded machine.
/// Break: a drain of 5 seconds (review HD-X-105).
#[tokio::test]
async fn a_drain_ends_at_its_bound() {
    let probe = Probe::default();
    let (shared, stop) = stoppable();
    let waits = Waits {
        drain: Duration::from_millis(300),
        ..Waits::SERVED
    };
    let (address, root) = door_of(probe.router(), waits, shared);
    let connection = raw(address, root, 3, 1_250_000).await;
    let (mut send, _recv) = connection.open_bi().await.unwrap();
    send.write_all(&head("GET", "/hold", &[])).await.unwrap();
    send.finish().unwrap();
    assert!(within(|| probe.entered() == 1).await);
    let stopped = std::time::Instant::now();
    stop.send(Some(far())).unwrap();
    assert_eq!(closed_with(&connection).await, NO_ERROR);
    let took = stopped.elapsed();
    assert!(
        took >= Duration::from_millis(300),
        "the drain ended before its bound: {took:?}"
    );
    assert!(
        took < Duration::from_secs(3),
        "the drain ran past its bound: {took:?}"
    );
    assert!(
        within(|| probe.dropped() == 1).await,
        "the handler outlived the drain"
    );
}

/// A peer that sends PINGs alone keeps the idle timer of QUIC from firing, and the idle of the
/// application closes it. Break: no idle of the application, and the connection stays open
/// (review HD-P-003).
#[tokio::test]
async fn pings_alone_do_not_keep_a_connection() {
    let waits = Waits {
        idle: Duration::from_millis(500),
        ..Waits::SERVED
    };
    let (address, root) = door(Probe::default().router(), waits);
    let (connection, _) = raw_with(address, root, |transport| {
        transport
            .max_concurrent_uni_streams(quinn::VarInt::from_u32(3))
            .keep_alive_interval(Some(Duration::from_millis(50)));
    })
    .await;
    assert_eq!(closed_with(&connection).await, NO_ERROR);
}

/// A request in flight holds a connection past its idle, and the idle starts again once the last
/// request ends: another request is served past the idle, the held answer arrives whole, then the
/// connection closes. Break: an idle that runs while a request is in flight drains the connection,
/// and the request past it is never taken.
#[tokio::test]
async fn a_request_in_flight_holds_the_idle() {
    let probe = Probe::default();
    let waits = Waits {
        idle: Duration::from_millis(300),
        ..Waits::SERVED
    };
    let (address, root) = door(probe.router(), waits);
    let connection = raw(address, root, 3, 1_250_000).await;
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&head("POST", "/gated", &[("content-length", "0")]))
        .await
        .unwrap();
    send.finish().unwrap();
    assert!(within(|| probe.entered() == 1).await);
    tokio::time::sleep(Duration::from_secs(1)).await;
    // Past its idle, the connection still takes a request: it did not drain.
    let answer = answered_by_hand(&connection, &head("GET", "/count", &[])).await;
    assert_eq!(body_of(&answer), b"counted");
    probe.gate.notify_waiters();
    let read = tokio::time::timeout(AT_MOST, recv.read_to_end(1 << 20));
    let answer = read.await.expect("an answer within its deadline").unwrap();
    assert_eq!(body_of(&answer), b"opened");
    assert_eq!(closed_with(&connection).await, NO_ERROR);
}

/// A request that panics is reaped when it ends, so the idle starts again at once. Break: reap only
/// at the next accept, and the set of requests never empties, so the idle never fires
/// (review HD-P-002).
#[tokio::test]
async fn a_request_that_panics_is_reaped_at_once() {
    let waits = Waits {
        idle: Duration::from_millis(300),
        ..Waits::SERVED
    };
    let app = Probe::default()
        .router()
        .route("/panic", axum::routing::get(panics));
    let (address, root) = door(app, waits);
    let connection = raw(address, root, 3, 1_250_000).await;
    let (mut send, _recv) = connection.open_bi().await.unwrap();
    send.write_all(&head("GET", "/panic", &[])).await.unwrap();
    send.finish().unwrap();
    assert_eq!(closed_with(&connection).await, NO_ERROR);
}

/// Past the places of every request, a request resets with `H3_REQUEST_REJECTED` and never
/// reaches the router. It counts as no abandoned head: 250 refusals on one connection,
/// past twice its 100 streams, leave it open, and it serves once a place is free. Break: take the
/// place before the take of the stream, and the connection closes with `H3_EXCESSIVE_LOAD` after
/// 200 (decision 814, Q1).
#[tokio::test]
async fn a_request_past_every_place_is_rejected_and_abandons_nothing() {
    let probe = Probe::default();
    let shared = Shared {
        requests: Arc::new(tokio::sync::Semaphore::new(1)),
        ..shared()
    };
    let (address, root) = door_of(probe.router(), Waits::SERVED, shared);
    let holder = raw(address, root.clone(), 3, 1_250_000).await;
    let (mut held_send, mut held_recv) = holder.open_bi().await.unwrap();
    held_send
        .write_all(&head("POST", "/gated", &[("content-length", "0")]))
        .await
        .unwrap();
    held_send.finish().unwrap();
    assert!(within(|| probe.entered() == 1).await);

    let connection = raw(address, root, 3, 1_250_000).await;
    for _ in 0..250 {
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(&head("GET", "/count", &[])).await.unwrap();
        send.finish().unwrap();
        // The stop of the send half can come after the client finished it, so its code is not
        // certain; the reset of the answer is.
        assert_eq!(reset_of(&mut recv).await, REQUEST_REJECTED);
    }
    assert_eq!(probe.counted(), 0, "a refused request reached the router");
    assert!(
        connection.close_reason().is_none(),
        "the refusals closed it"
    );

    probe.gate.notify_waiters();
    let read = tokio::time::timeout(AT_MOST, held_recv.read_to_end(1 << 20));
    assert!(read.await.expect("the held answer").is_ok());
    // The held request keeps its place until the server knows that the client has the whole
    // answer, a moment after the client read it.
    assert!(served_soon(&connection).await, "the place never came back");
    assert_eq!(probe.counted(), 1);
}

/// Whether a `GET /count` on `connection` is answered within [`AT_MOST`], asked again while it
/// resets with `H3_REQUEST_REJECTED`.
async fn served_soon(connection: &quinn::Connection) -> bool {
    let start = std::time::Instant::now();
    while start.elapsed() < AT_MOST {
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(&head("GET", "/count", &[])).await.unwrap();
        send.finish().unwrap();
        match recv.read_to_end(1 << 20).await {
            Ok(answer) => return body_of(&answer) == b"counted",
            Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(code)))
                if code.into_inner() == REQUEST_REJECTED =>
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(other) => panic!("{other:?}"),
        }
    }
    false
}

/// The place of a request comes back however the request ends: after a panic, and after a reset
/// of the client. Break: a place given back only at the end of an answer.
#[tokio::test]
async fn the_place_of_a_request_comes_back_after_a_panic_and_a_reset() {
    let probe = Probe::default();
    let app = probe.router().route("/panic", axum::routing::get(panics));
    let shared = Shared {
        requests: Arc::new(tokio::sync::Semaphore::new(1)),
        ..shared()
    };
    let (address, root) = door_of(app, Waits::SERVED, shared);
    let connection = raw(address, root, 3, 1_250_000).await;

    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&head("GET", "/panic", &[])).await.unwrap();
    send.finish().unwrap();
    assert!(recv.read_to_end(1 << 20).await.is_err());
    assert!(
        served_soon(&connection).await,
        "the place of a panic never came back"
    );

    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&head("GET", "/hold", &[])).await.unwrap();
    assert!(within(|| probe.entered() == 1).await);
    send.reset(quinn::VarInt::from_u32(0x10c)).unwrap();
    recv.stop(quinn::VarInt::from_u32(0x10c)).unwrap();
    assert!(within(|| probe.dropped() == 1).await);
    assert!(
        served_soon(&connection).await,
        "the place of a reset never came back"
    );
}

/// A peer that opened exempt and left `api_trust` gets its next request refused with
/// `H3_REQUEST_REJECTED`, and the GOAWAY names that request, which never ran. Break: a GOAWAY past
/// the refused request, which says that it ran.
#[tokio::test]
async fn a_peer_that_left_api_trust_is_refused_and_drained() {
    let probe = Probe::default();
    let trusted = Arc::new(AtomicBool::new(true));
    let exempt: crate::tcp::Exempt = {
        let trusted = Arc::clone(&trusted);
        Arc::new(move |_| trusted.load(Ordering::SeqCst))
    };
    let shared = Shared {
        exempt: Some(exempt),
        ..shared()
    };
    let (address, root) = door_of(probe.router(), Waits::SERVED, shared);
    let connection = raw(address, root, 3, 1_250_000).await;
    let mut control = control_of(&connection).await;
    let answer = answered_by_hand(&connection, &head("GET", "/count", &[])).await;
    assert_eq!(body_of(&answer), b"counted");

    trusted.store(false, Ordering::SeqCst);
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    assert_eq!(send.id().index(), 1);
    send.write_all(&head("GET", "/count", &[])).await.unwrap();
    send.finish().unwrap();
    assert_eq!(reset_of(&mut recv).await, REQUEST_REJECTED);
    assert_eq!(goaway_of(&mut control).await, request_id(1));
    assert_eq!(closed_with(&connection).await, NO_ERROR);
    assert_eq!(probe.counted(), 1);
}

/// One peer holds no more requests at once than its cap, on every connection, so it cannot take
/// every place of the doors: with a cap of one, a request held on one connection leaves none for a
/// second connection of the same address, which resets with `H3_REQUEST_REJECTED`. A peer that
/// opened exempt has no cap of its own. Break: no cap of a peer, or a cap for an exempt peer
/// (review HD-A-102).
#[tokio::test]
async fn one_peer_holds_no_more_requests_than_its_cap() {
    for exempt in [false, true] {
        let probe = Probe::default();
        let shared = Shared {
            peer_requests: crate::tcp::Peers::new(1),
            exempt: exempt.then(|| Arc::new(|_| true) as crate::tcp::Exempt),
            ..shared()
        };
        let (address, root) = door_of(probe.router(), Waits::SERVED, shared);
        let holder = raw(address, root.clone(), 3, 1_250_000).await;
        let (mut held_send, mut held_recv) = holder.open_bi().await.unwrap();
        held_send
            .write_all(&head("POST", "/gated", &[("content-length", "0")]))
            .await
            .unwrap();
        held_send.finish().unwrap();
        assert!(within(|| probe.entered() == 1).await);

        let other = raw(address, root, 3, 1_250_000).await;
        let (mut send, mut recv) = other.open_bi().await.unwrap();
        send.write_all(&head("GET", "/count", &[])).await.unwrap();
        send.finish().unwrap();
        if exempt {
            let read = tokio::time::timeout(AT_MOST, recv.read_to_end(1 << 20));
            let answer = read.await.expect("an answer within its deadline").unwrap();
            assert_eq!(body_of(&answer), b"counted", "an exempt peer met a cap");
        } else {
            assert_eq!(reset_of(&mut recv).await, REQUEST_REJECTED);
            assert_eq!(
                probe.counted(),
                0,
                "a request past the cap reached the router"
            );
        }
        probe.gate.notify_waiters();
        let read = tokio::time::timeout(AT_MOST, held_recv.read_to_end(1 << 20));
        assert!(read.await.expect("the held answer").is_ok());
        assert!(
            served_soon(&other).await,
            "the place of the peer never came back"
        );
    }
}

/// At the stop of its door, a drain ends by the deadline that the door shares, not by its own
/// bound after the GOAWAY: with a drain of 10 seconds and a held request, a deadline 200 ms away
/// closes the connection with `H3_NO_ERROR` within a second. A door that dropped its sender gives
/// no deadline, and the drain keeps its own bound. Break: a drain that ignores the deadline
/// (review HD-Y-104, DB-P-012).
#[tokio::test]
async fn a_closing_drain_ends_by_the_deadline_of_its_door() {
    let probe = Probe::default();
    let (shared, stop) = stoppable();
    let (address, root) = door_of(probe.router(), Waits::SERVED, shared);
    let connection = raw(address, root, 3, 1_250_000).await;
    let (mut send, _recv) = connection.open_bi().await.unwrap();
    send.write_all(&head("GET", "/hold", &[])).await.unwrap();
    send.finish().unwrap();
    assert!(within(|| probe.entered() == 1).await);
    let stopped = std::time::Instant::now();
    stop.send(Some(Instant::now() + Duration::from_millis(200)))
        .unwrap();
    assert_eq!(closed_with(&connection).await, NO_ERROR);
    let took = stopped.elapsed();
    assert!(
        took < Duration::from_secs(1),
        "the drain ran past the deadline of its door: {took:?}"
    );
}

/// A door that dropped its sender stopped with no deadline: the drain keeps its own bound of
/// 300 ms, rather than ending at once or never. Break: a deadline of now for a dropped sender.
#[tokio::test]
async fn a_drain_with_no_deadline_keeps_its_own_bound() {
    let probe = Probe::default();
    let (shared, stop) = stoppable();
    let waits = Waits {
        drain: Duration::from_millis(300),
        ..Waits::SERVED
    };
    let (address, root) = door_of(probe.router(), waits, shared);
    let connection = raw(address, root, 3, 1_250_000).await;
    let (mut send, _recv) = connection.open_bi().await.unwrap();
    send.write_all(&head("GET", "/hold", &[])).await.unwrap();
    send.finish().unwrap();
    assert!(within(|| probe.entered() == 1).await);
    let stopped = std::time::Instant::now();
    drop(stop);
    assert_eq!(closed_with(&connection).await, NO_ERROR);
    let took = stopped.elapsed();
    assert!(
        took >= Duration::from_millis(300),
        "the drain ended before its bound: {took:?}"
    );
    assert!(
        took < Duration::from_secs(3),
        "the drain ran past its bound: {took:?}"
    );
}

/// A door that stops while a connection already drains for another reason still ends it by the
/// deadline of its stop: a peer that left `api_trust` holds a request, so its drain waits up to
/// 10 seconds, and a stop 200 ms away closes it with `H3_NO_ERROR` within a second. Break: a
/// drain that stops looking at the door once it began (review DB-X-103).
#[tokio::test]
async fn a_stop_during_another_drain_ends_it_by_its_deadline() {
    let probe = Probe::default();
    let trusted = Arc::new(AtomicBool::new(true));
    let exempt: crate::tcp::Exempt = {
        let trusted = Arc::clone(&trusted);
        Arc::new(move |_| trusted.load(Ordering::SeqCst))
    };
    let (stop, closing) = tokio::sync::watch::channel(None);
    let shared = Shared {
        exempt: Some(exempt),
        closing,
        ..shared()
    };
    let (address, root) = door_of(probe.router(), Waits::SERVED, shared);
    let connection = raw(address, root, 3, 1_250_000).await;
    let mut control = control_of(&connection).await;
    let (mut send, _recv) = connection.open_bi().await.unwrap();
    send.write_all(&head("GET", "/hold", &[])).await.unwrap();
    send.finish().unwrap();
    assert!(within(|| probe.entered() == 1).await);
    trusted.store(false, Ordering::SeqCst);
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&head("GET", "/count", &[])).await.unwrap();
    send.finish().unwrap();
    assert_eq!(reset_of(&mut recv).await, REQUEST_REJECTED);
    assert_eq!(goaway_of(&mut control).await, request_id(1));
    // The drain waits for the held request now.
    let stopped = std::time::Instant::now();
    stop.send(Some(Instant::now() + Duration::from_millis(200)))
        .unwrap();
    assert_eq!(closed_with(&connection).await, NO_ERROR);
    let took = stopped.elapsed();
    assert!(
        took < Duration::from_secs(1),
        "the drain ran past the deadline of its door: {took:?}"
    );
}

/// A door that stops while the setup of HTTP/3 waits ends the setup by the deadline of its stop,
/// with `H3_NO_ERROR`, rather than at the 10 seconds of a setup with `H3_EXCESSIVE_LOAD`: the
/// client gives the server no unidirectional stream, so the setup cannot end. Break: a setup that
/// does not look at the door (review DB-X-103).
#[tokio::test]
async fn a_stop_during_the_setup_ends_it_by_its_deadline() {
    let (shared, stop) = stoppable();
    let (address, root) = door_of(Probe::default().router(), Waits::SERVED, shared);
    let connection = raw(address, root, 0, 1_250_000).await;
    let stopped = std::time::Instant::now();
    stop.send(Some(Instant::now() + Duration::from_millis(200)))
        .unwrap();
    assert_eq!(closed_with(&connection).await, NO_ERROR);
    let took = stopped.elapsed();
    assert!(
        took < Duration::from_secs(1),
        "the setup ran past the deadline of its door: {took:?}"
    );
}

/// A setup whose own deadline and the door's both passed before it ran blames the door, with
/// `H3_NO_ERROR`, because the published deadline is read before the bound is made: with a setup of
/// zero and a stop published in the past, ten connections in a row each close with `H3_NO_ERROR`.
/// Break: no read of the published stop, and the timer of the setup can win the race with the
/// watch, which closes with `H3_EXCESSIVE_LOAD` about half the time (review DB-Y-102).
#[tokio::test]
async fn a_setup_past_both_deadlines_blames_the_door() {
    let (shared, stop) = stoppable();
    let waits = Waits {
        setup: Duration::ZERO,
        ..Waits::SERVED
    };
    let past = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .expect("a second after the start of the clock");
    stop.send(Some(past)).unwrap();
    let (address, root) = door_of(Probe::default().router(), waits, shared);
    for _ in 0..10 {
        let connection = raw(address, root.clone(), 0, 1_250_000).await;
        assert_eq!(closed_with(&connection).await, NO_ERROR);
    }
}
