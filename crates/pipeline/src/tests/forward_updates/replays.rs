//! The replays and the resends of held updates in flight, through the query path, with the fakes
//! of the parent module.

use super::bounds::wait_for;
use super::*;
use crate::update::forward::hooks::{Held, Point};

/// A hold of the TSIG step of `service` at `at`, for the first update with the ID of `wire`. Its
/// drop releases the held task, so a test that fails still lets it go.
fn hold(service: &DnsService, at: Point, wire: &[u8]) -> Held {
    let id = u16::from_be_bytes([wire[0], wire[1]]);
    service.inner.forwards.holds.set(at, id)
}

/// The wait of a test for the task that `held` holds, off the runtime, since the step does not
/// yield.
async fn arrived(held: Held) -> Held {
    let (held, came) = tokio::task::spawn_blocking(move || {
        let came = held.arrived();
        (held, came)
    })
    .await
    .expect("the wait");
    assert!(came, "the held task came to its hold");
    held
}

/// A held resend that waits between its entry in the book of admissions and its check never turns
/// its first copy away. The first copy, checked while the resend waits, goes once, and the resend
/// then meets it in flight and gets no answer. Break: the admission reads the book of admissions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resend_that_waits_before_its_check_leaves_the_first_its_forward() {
    let primary = fake(Box::new(|_, request| {
        vec![(Duration::from_millis(400), answered(request, 0))]
    }))
    .await;
    let service = service(&Secondary::of(vec![primary.address]));
    let (wire, _) = signed(update(), HELD);
    let held = hold(&service, Point::BeforeJudge, &wire);
    let resend = {
        let (service, wire) = (service.clone(), wire.clone());
        tokio::spawn(async move { ask(&service, &wire, ctx(Transport::Udp)).await })
    };
    let held = arrived(held).await;
    let first = {
        let (service, wire) = (service.clone(), wire.clone());
        tokio::spawn(async move { ask(&service, &wire, ctx(Transport::Udp)).await })
    };
    wait_for(|| !primary.got().is_empty()).await;
    drop(held);
    let (response, _) = resend.await.expect("the resend");
    assert_eq!(response, Response::Drop, "the resend");
    let (_, out) = first.await.expect("the first");
    assert_eq!(rcode(&out), Rcode::NOERROR, "the first copy");
    assert_eq!(primary.got().len(), 1);
}

/// The endpoint of a client has one source. A peer of a link with another scope, and the same
/// address with another port, are other clients, whose copy of a held update in flight gets a
/// signed SERVFAIL. Behind a proxy, the endpoint is the address and port that the proxy names: a
/// resend through another connection of the proxy is a resend, and another named port is another
/// client. Break: drop the scope, join the named address with the port of the proxy.
#[tokio::test]
async fn a_client_is_its_endpoint_by_one_source() {
    let primary = silent().await;
    let secondary = Secondary::of(vec![primary.address]);
    let service = service_of(&secondary, 1000, Duration::from_millis(1500), keys());
    let running = service.settings();
    service.reload(
        Revision::new(2),
        Settings {
            proxy_protocol_from: nets(&["203.0.113.0/24"]),
            ..running
        },
    );
    let at = |text: &str| ctx(Transport::Udp).with_client(peer(text.parse().expect("a peer")));
    let behind = |proxy: &str, client: &str| {
        let named: SocketAddr = client.parse().expect("a client");
        at(proxy)
            .with_relays(Relays::Ip {
                proxy_header: true,
                http: None,
            })
            .with_client_address(named.ip())
            .expect("a client")
            .with_client_port(named.port())
    };
    let cases = [
        (
            "[fe80::1%2]:53535",
            at("[fe80::1%2]:53535"),
            at("[fe80::1%3]:53535"),
            false,
        ),
        (
            "192.0.2.1:53535",
            at("192.0.2.1:53535"),
            at("192.0.2.1:53536"),
            false,
        ),
        (
            "a proxy, another connection",
            behind("203.0.113.10:40000", "198.51.100.7:5000"),
            behind("203.0.113.10:40001", "198.51.100.7:5000"),
            true,
        ),
        (
            "a proxy, another named port",
            behind("203.0.113.10:40000", "198.51.100.7:5000"),
            behind("203.0.113.10:40000", "198.51.100.7:5001"),
            false,
        ),
    ];
    for (case, from, again, resend) in cases {
        let (wire, _) = signed(update(), HELD);
        let first = {
            let (service, wire) = (service.clone(), wire.clone());
            tokio::spawn(async move { ask(&service, &wire, from).await })
        };
        let heard = primary.got().len() + 1;
        wait_for(|| primary.got().len() >= heard).await;
        let (response, out) = ask(&service, &wire, again).await;
        match resend {
            true => assert_eq!(response, Response::Drop, "{case}: a resend"),
            false => {
                assert_eq!(rcode(&out), Rcode::SERVFAIL, "{case}: another client");
                assert_eq!(
                    tsig_error(&out),
                    Some(wire_tsig::TsigError::NOERROR),
                    "{case}: signed"
                );
            }
        }
        let _ = first.await;
        assert_eq!(primary.got().len(), heard, "{case}: one send");
    }
}

/// A copy of a held update from another endpoint that comes while the first copy has passed its
/// check and is not yet in flight meets that first copy: a signed SERVFAIL, not BADTIME. The first
/// then goes once. Break: a replay meets the updates in flight alone.
#[tokio::test]
async fn a_copy_before_the_booking_of_its_first_gets_a_servfail() {
    let primary = answering(0).await;
    let service = service(&Secondary::of(vec![primary.address]));
    let (wire, _) = signed(update(), HELD);
    let barrier = Arc::new(Barrier::new(2));
    hooks::AFTER_STEP.with(|held| *held.borrow_mut() = Some(Arc::clone(&barrier)));
    let first = {
        let (service, wire) = (service.clone(), wire.clone());
        tokio::spawn(async move { ask(&service, &wire, ctx(Transport::Udp)).await })
    };
    tokio::task::yield_now().await;
    hooks::AFTER_STEP.with(|held| *held.borrow_mut() = None);
    let (_, out) = ask(
        &service,
        &wire,
        ctx_at("192.0.2.2", LISTENER, Transport::Udp),
    )
    .await;
    assert_eq!(rcode(&out), Rcode::SERVFAIL, "the copy");
    assert_eq!(tsig_error(&out), Some(wire_tsig::TsigError::NOERROR));
    barrier.wait().await;
    let (_, out) = first.await.expect("the first");
    assert_eq!(rcode(&out), Rcode::NOERROR, "the first copy");
    assert_eq!(primary.got().len(), 1);
}

/// Two replays of a held update whose forward ended each get the BADTIME of the replay book, also
/// where one waits before its check: a replay takes no place in the book of admissions, so it is
/// no first copy for the other. Break: a replay takes a place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_replays_after_their_forward_each_get_badtime() {
    let primary = answering(0).await;
    let service = service(&Secondary::of(vec![primary.address]));
    let (wire, _) = signed(update(), HELD);
    let (_, out) = ask(&service, &wire, ctx(Transport::Udp)).await;
    assert_eq!(rcode(&out), Rcode::NOERROR, "the forward");
    let hold = hold(&service, Point::BeforeJudge, &wire);
    let held = {
        let (service, wire) = (service.clone(), wire.clone());
        tokio::spawn(async move { ask(&service, &wire, ctx(Transport::Udp)).await })
    };
    let hold = arrived(hold).await;
    let (_, out) = ask(&service, &wire, ctx(Transport::Udp)).await;
    assert_eq!(
        tsig_error(&out),
        Some(wire_tsig::TsigError::BADTIME),
        "the second replay"
    );
    drop(hold);
    let (_, out) = held.await.expect("the held replay");
    assert_eq!(
        tsig_error(&out),
        Some(wire_tsig::TsigError::BADTIME),
        "the held replay"
    );
    assert_eq!(primary.got().len(), 1);
}

/// A replay that comes while the request that passed is in the step of its check, between the
/// moment the replay book took it and its place in the book of admissions, waits for that step,
/// then meets it: a resend of its client gets no answer, and a copy from another endpoint a signed
/// SERVFAIL. The step holds the lock of the book there. The first goes once. Break: take the place
/// in a second step after the check.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_replay_at_the_handoff_of_its_first_meets_it() {
    let cases = [
        ("the same endpoint", ctx(Transport::Udp), true),
        (
            "another endpoint",
            ctx_at("192.0.2.2", LISTENER, Transport::Udp),
            false,
        ),
    ];
    for (case, again, resend) in cases {
        let primary = fake(Box::new(|_, request| {
            vec![(Duration::from_millis(300), answered(request, 0))]
        }))
        .await;
        let service = service(&Secondary::of(vec![primary.address]));
        let (wire, _) = signed(update(), HELD);
        let held = hold(&service, Point::InStep, &wire);
        let first = {
            let (service, wire) = (service.clone(), wire.clone());
            tokio::spawn(async move { ask(&service, &wire, ctx(Transport::Udp)).await })
        };
        let held = arrived(held).await;
        // The first holds the lock of the book from its check to its place, so a replay cannot
        // come between the two.
        assert!(
            service.inner.forwards.is_locked(),
            "{case}: the step holds the lock"
        );
        let coming = hold(&service, Point::BeforeJudge, &wire);
        let replay = {
            let (service, wire) = (service.clone(), wire.clone());
            tokio::spawn(async move { ask(&service, &wire, again).await })
        };
        drop(arrived(coming).await);
        drop(held);
        let (response, out) = replay.await.expect("the replay");
        match resend {
            true => assert_eq!(response, Response::Drop, "{case}: {out:?}"),
            false => {
                assert_eq!(rcode(&out), Rcode::SERVFAIL, "{case}");
                assert_eq!(
                    tsig_error(&out),
                    Some(wire_tsig::TsigError::NOERROR),
                    "{case}: signed"
                );
            }
        }
        let (_, out) = first.await.expect("the first");
        assert_eq!(rcode(&out), Rcode::NOERROR, "{case}: the first copy");
        assert_eq!(primary.got().len(), 1, "{case}: one send");
    }
}

/// An update that does not forward takes no place in the book of admissions, so a copy of it from
/// another endpoint keeps the BADTIME of the replay book while the first waits after its step: an
/// update of a zone that this server is the primary of goes to the applier. Break: every signed
/// update takes a place.
#[tokio::test]
async fn a_copy_of_an_update_that_does_not_forward_keeps_its_badtime() {
    let primary = answering(0).await;
    let service = service(&Secondary::of(vec![primary.address]));
    let (wire, _) = signed(update_of(PRIMARY_ZONE, true), HELD);
    let barrier = Arc::new(Barrier::new(2));
    hooks::AFTER_STEP.with(|held| *held.borrow_mut() = Some(Arc::clone(&barrier)));
    let first = {
        let (service, wire) = (service.clone(), wire.clone());
        tokio::spawn(async move { ask(&service, &wire, ctx(Transport::Udp)).await })
    };
    tokio::task::yield_now().await;
    hooks::AFTER_STEP.with(|held| *held.borrow_mut() = None);
    let (_, out) = ask(
        &service,
        &wire,
        ctx_at("192.0.2.2", LISTENER, Transport::Udp),
    )
    .await;
    assert_eq!(
        tsig_error(&out),
        Some(wire_tsig::TsigError::BADTIME),
        "the copy"
    );
    barrier.wait().await;
    let _ = first.await.expect("the first");
    assert!(primary.got().is_empty(), "nothing went to a primary");
}

/// A resend with a new signature, from the same client with the same ID, passes its check and
/// takes a place in the book of admissions. Where its first copy waits after its step, the resend
/// is admitted and reaches the primary, and the first then meets it in flight and gets no answer.
/// The primary answers once the first returned, so one forward goes. Break: the admission checks a
/// resend against the book of admissions too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fresh_resend_goes_while_its_first_waits_after_its_step() {
    // A primary that answers each update once the test says so.
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("a socket"));
    let address = socket.local_addr().expect("an address");
    let got = Arc::new(Mutex::new(Vec::new()));
    let answer = Arc::new(tokio::sync::Notify::new());
    {
        let (got, answer) = (Arc::clone(&got), Arc::clone(&answer));
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 65_536];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let request = buffer[..len].to_vec();
                got.lock().expect("the log").push(request.clone());
                let (socket, answer) = (Arc::clone(&socket), Arc::clone(&answer));
                tokio::spawn(async move {
                    answer.notified().await;
                    let _ = socket.send_to(&answered(&request, 0), from).await;
                });
            }
        });
    }
    let heard = || got.lock().expect("the log").len();
    let service = service(&Secondary::of(vec![address]));
    let body = update();
    let (wire, _) = signed(body.clone(), HELD);
    let mut fresh = body;
    TsigAsked::sign(
        &mut fresh,
        Arc::new(tsig_key(HELD, SECRET)),
        crate::tsig::unix_now() + 1,
    )
    .expect("a signature");
    assert_ne!(wire, fresh, "a new signature");
    let held = hold(&service, Point::AfterStep, &wire);
    let first = {
        let (service, wire) = (service.clone(), wire.clone());
        tokio::spawn(async move { ask(&service, &wire, ctx(Transport::Udp)).await })
    };
    let held = arrived(held).await;
    let resend = {
        let (service, fresh) = (service.clone(), fresh.clone());
        tokio::spawn(async move { ask(&service, &fresh, ctx(Transport::Udp)).await })
    };
    wait_for(|| heard() == 1).await;
    drop(held);
    let (response, _) = first.await.expect("the first");
    assert_eq!(response, Response::Drop, "the first, which met its resend");
    answer.notify_waiters();
    let (_, out) = resend.await.expect("the resend");
    assert_eq!(rcode(&out), Rcode::NOERROR, "the resend");
    assert_eq!(heard(), 1, "one forward");
}
