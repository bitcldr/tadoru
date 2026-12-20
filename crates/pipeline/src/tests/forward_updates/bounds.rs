//! The bounds of the forwards of updates, through the query path, with the fakes of the parent
//! module.

use super::*;

/// The cap: 64 forwards to a silent primary, then one more, which gets SERVFAIL with no socket and
/// no send. A socket budget of 2 with two forwards in flight: the third takes no socket. A stranger
/// past its bar takes no socket either. Break: no cap, the charge after the reservation.
#[tokio::test]
async fn the_cap_and_the_budget_bound_the_forwards() {
    let primary = silent().await;
    let secondary = Secondary::of(vec![primary.address]);
    let service = service_of(&secondary, 1000, Duration::from_secs(3), keys());
    let mut flights = Vec::new();
    for _ in 0..crate::update::book::MAX_FORWARDS {
        let service = service.clone();
        let (wire, _) = signed(update(), HELD);
        flights.push(tokio::spawn(async move {
            ask(&service, &wire, ctx(Transport::Udp)).await
        }));
    }
    wait_for(|| primary_heard(&primary) >= crate::update::book::MAX_FORWARDS).await;
    let budget = budget_of(&service);
    let taken = budget.in_flight();
    let (wire, _) = signed(update(), HELD);
    let (_, out) = ask(&service, &wire, ctx(Transport::Udp)).await;
    assert_eq!(rcode(&out), Rcode::SERVFAIL);
    assert_eq!(budget.in_flight(), taken, "the 65th took no socket");
    for flight in flights {
        flight.abort();
    }

    let small = silent().await;
    let service = service_of(
        &Secondary::of(vec![small.address]),
        2,
        Duration::from_secs(3),
        keys(),
    );
    let mut flights = Vec::new();
    for _ in 0..2 {
        let service = service.clone();
        let (wire, _) = signed(update(), HELD);
        flights.push(tokio::spawn(async move {
            ask(&service, &wire, ctx(Transport::Udp)).await
        }));
    }
    wait_for(|| primary_heard(&small) >= 2).await;
    let (wire, _) = signed(update(), HELD);
    let (_, out) = ask(&service, &wire, ctx(Transport::Udp)).await;
    assert_eq!(rcode(&out), Rcode::SERVFAIL);
    assert_eq!(small.got().len(), 2);
    for flight in flights {
        flight.abort();
    }
}

/// How many requests `fake` got.
fn primary_heard(fake: &Fake) -> usize {
    fake.got().len()
}

/// Wait until `done` holds, for 5 seconds at most.
pub(super) async fn wait_for(done: impl Fn() -> bool) {
    let until = std::time::Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(std::time::Instant::now() < until, "the wait ran out");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// The socket budget of the walk client of `service`.
fn budget_of(service: &DnsService) -> resolver::SocketBudget {
    service
        .settings()
        .stub_base()
        .expect("a walk")
        .client()
        .budget()
        .clone()
}

/// A stranger over UDP past its bar takes no socket and sends nothing, and an admitted one is
/// charged once. A foreign update past the bar counts its TSIG outcome `badkey`, since it went
/// nowhere. Break: the charge after the reservation, the charge twice, no TSIG outcome of a drop
/// by the table.
#[test]
fn a_stranger_is_charged_once_before_its_socket() {
    let tally = Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let primary = answering(0).await;
            let secondary = Secondary::of(vec![primary.address]);
            let service = service_of(&secondary, 16, Duration::from_secs(2), keys());
            let running = service.settings();
            service.reload(
                Revision::new(2),
                Settings {
                    recursion: allowing(nets(&["198.51.100.0/24"])),
                    rates: tadoru_core::RateLimits::off().with_strangers(1, 1000),
                    ..running
                },
            );
            let budget = budget_of(&service);
            let (wire, asked) = signed(update(), HELD);
            let (_, out) = ask(&service, &wire, ctx(Transport::Udp)).await;
            asked
                .check_reply(&out, crate::tsig::unix_now())
                .expect("the answer");
            assert_eq!(primary.got().len(), 1);
            let (wire, _) = signed(update(), HELD);
            let (response, _) = ask(&service, &wire, ctx(Transport::Udp)).await;
            assert_eq!(response, Response::Drop);
            assert_eq!(primary.got().len(), 1, "past the bar, no send");
            let (wire, _) = signed(update(), FOREIGN);
            let (response, _) = ask(&service, &wire, ctx(Transport::Udp)).await;
            assert_eq!(response, Response::Drop, "a foreign update past the bar");
            assert_eq!(primary.got().len(), 1, "past the bar, no foreign send");
            assert_eq!(budget.in_flight(), 0);
        });
    });
    assert_eq!(tally.of(telemetry::UPDATE_FORWARDS, "outcome=answered"), 1);
    assert_eq!(tally.of(telemetry::UPDATE_FORWARDS, "outcome=unsent"), 2);
    assert_eq!(tally.of(telemetry::TSIG_REQUESTS, "outcome=badkey"), 1);
}

/// A fake that sends each forward back to the service: the second arrival is a copy of an update
/// in flight, and goes nowhere. A held forward comes back signed by [`PRIMARY`], which a rule with
/// `from` of the fake names, so the rule lets it through to the book. Break: drop the book.
#[tokio::test]
async fn a_forward_that_comes_back_goes_nowhere() {
    for foreign in [false, true] {
        let back = Arc::new(Mutex::new(None::<DnsService>));
        let answers = Arc::new(Mutex::new(Vec::new()));
        let (into, kept) = (Arc::clone(&back), Arc::clone(&answers));
        let (sender, mut received) = mpsc::unbounded_channel::<Vec<u8>>();
        let looping = fake(Box::new(move |_, request| {
            let _ = sender.send(request.to_vec());
            Vec::new()
        }))
        .await;
        let mut secondary = Secondary::of(vec![looping.address]);
        secondary.rules = Some(vec![
            rule(&[], &[HELD]),
            rule(&["127.0.0.0/8"], &[PRIMARY]),
            rule(&["192.0.2.0/24", "127.0.0.0/8"], &[]),
        ]);
        let service = service_of(&secondary, 16, Duration::from_millis(800), keys());
        *into.lock().expect("the service") = Some(service.clone());
        let relay = tokio::spawn(async move {
            while let Some(request) = received.recv().await {
                let service = back
                    .lock()
                    .expect("the service")
                    .clone()
                    .expect("a service");
                let (_, out) = ask(
                    &service,
                    &request,
                    ctx_at("127.0.0.1", LISTENER, Transport::Udp),
                )
                .await;
                kept.lock().expect("the answers").push(out);
            }
        });
        let wire = match foreign {
            true => signed(update(), FOREIGN).0,
            false => signed(update(), HELD).0,
        };
        let (_, _) = ask(&service, &wire, ctx(Transport::Udp)).await;
        relay.abort();
        let answers = answers.lock().expect("the answers").clone();
        assert_eq!(looping.got().len(), 1, "foreign {foreign}: one send");
        assert_eq!(answers.len(), 1, "foreign {foreign}");
        match foreign {
            true => assert_eq!(tsig_error(&answers[0]), Some(wire_tsig::TsigError::BADKEY)),
            false => assert_eq!(rcode(&answers[0]), Rcode::SERVFAIL),
        }
    }
}

/// Two copies of one foreign update from two addresses, with other IDs and other MAC lengths, let
/// go at once after the gates: one goes, and the other is a copy of it. Break: check and insert in
/// two steps, a book keyed on the literal MAC.
#[tokio::test]
async fn two_copies_at_once_go_once() {
    let primary = silent().await;
    let mut secondary = Secondary::of(vec![primary.address]);
    secondary.rules = Some(vec![rule(&["192.0.2.0/24"], &[])]);
    let service = service_of(&secondary, 16, Duration::from_millis(600), keys());
    let (wire, _) = signed(update(), FOREIGN);
    let mut copy = wire.clone();
    copy[..2].copy_from_slice(&[0x99, 0x99]);
    cut_mac(&mut copy, 16);
    let barrier = Arc::new(Barrier::new(2));
    hooks::AFTER_GATES.with(|held| *held.borrow_mut() = Some(Arc::clone(&barrier)));
    let (first, second) = tokio::join!(
        ask(
            &service,
            &wire,
            ctx_at("192.0.2.1", LISTENER, Transport::Udp)
        ),
        ask(
            &service,
            &copy,
            ctx_at("192.0.2.2", LISTENER, Transport::Udp)
        ),
    );
    hooks::AFTER_GATES.with(|held| *held.borrow_mut() = None);
    assert_eq!(primary.got().len(), 1);
    let errors = [tsig_error(&first.1), tsig_error(&second.1)];
    assert!(
        errors.contains(&Some(wire_tsig::TsigError::BADKEY)),
        "{errors:?}"
    );
}

/// A primary that is a listener of this service gets nothing, and the next one answers. Once the
/// listener closes, the first primary gets the next forward. Break: drop the check, read the list
/// once.
#[tokio::test]
async fn a_primary_that_is_a_listener_gets_nothing() {
    let first = answering(0).await;
    let second = answering(0).await;
    let service = service(&Secondary::of(vec![first.address, second.address]));
    let (publish, listeners) = watch::channel::<Arc<[DnsListener]>>(Arc::from(Vec::new()));
    service.know_listeners(listeners);
    publish.send_replace(Arc::from(vec![DnsListener {
        address: first.address,
        transport: tadoru_core::Transport::Udp,
    }]));
    let (_, out) = ask(&service, &signed(update(), HELD).0, ctx(Transport::Udp)).await;
    assert_eq!(rcode(&out), Rcode::NOERROR);
    assert!(first.got().is_empty());
    assert_eq!(second.got().len(), 1);
    publish.send_replace(Arc::from(Vec::new()));
    let (_, out) = ask(&service, &signed(update(), HELD).0, ctx(Transport::Udp)).await;
    assert_eq!(rcode(&out), Rcode::NOERROR);
    assert_eq!(first.got().len(), 1);
}

/// The resend of a client while its forward is in flight gets no answer, for a held update, which
/// the replay book of the TSIG step meets first and counts `replayed`, and for a foreign one, which
/// counts `badkey`, also at a full cap. The same update from another address is a copy: a signed
/// SERVFAIL for the held one, which the replay book met, and BADKEY for the foreign one, each
/// counted `looped`. A replay that no forward holds keeps its BADTIME. Break: answer the BADTIME,
/// look up after the cap, count no TSIG outcome of a resend.
#[test]
fn a_resend_while_in_flight_gets_no_answer() {
    let tally = Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let primary = silent().await;
            let secondary = Secondary::of(vec![primary.address]);
            let service = service_of(&secondary, 1000, Duration::from_millis(1500), keys());
            for key in [HELD, FOREIGN] {
                let (wire, _) = signed(update(), key);
                let first = {
                    let (service, wire) = (service.clone(), wire.clone());
                    tokio::spawn(async move { ask(&service, &wire, ctx(Transport::Udp)).await })
                };
                let heard = primary.got().len() + 1;
                wait_for(|| primary.got().len() >= heard).await;
                let (response, _) = ask(&service, &wire, ctx(Transport::Udp)).await;
                assert_eq!(response, Response::Drop, "{key}: the resend");
                let (_, out) = ask(
                    &service,
                    &wire,
                    ctx_at("192.0.2.2", LISTENER, Transport::Udp),
                )
                .await;
                match key {
                    HELD => {
                        assert_eq!(rcode(&out), Rcode::SERVFAIL, "{key}: another address");
                        assert_eq!(tsig_error(&out), Some(wire_tsig::TsigError::NOERROR));
                    }
                    _ => assert_eq!(
                        tsig_error(&out),
                        Some(wire_tsig::TsigError::BADKEY),
                        "{key}: another address"
                    ),
                }
                let _ = first.await;
                assert_eq!(primary.got().len(), heard, "{key}: one send");
            }
            let (wire, _) = signed(update(), HELD);
            let _ = ask(&service, &wire, ctx(Transport::Tcp)).await;
            let (_, out) = ask(&service, &wire, ctx(Transport::Tcp)).await;
            assert_eq!(
                tsig_error(&out),
                Some(wire_tsig::TsigError::BADTIME),
                "a replay"
            );

            let mut flights = Vec::new();
            let mut first = None;
            for n in 0..crate::update::book::MAX_FORWARDS {
                let (wire, _) = signed(update(), FOREIGN);
                if n == 0 {
                    first = Some(wire.clone());
                }
                let service = service.clone();
                flights.push(tokio::spawn(async move {
                    ask(&service, &wire, ctx(Transport::Udp)).await
                }));
            }
            let heard = primary.got().len() + crate::update::book::MAX_FORWARDS;
            wait_for(|| primary.got().len() >= heard).await;
            let first = first.expect("a first");
            let (response, _) = ask(&service, &first, ctx(Transport::Udp)).await;
            assert_eq!(response, Response::Drop, "at a full cap");
            for flight in flights {
                flight.abort();
            }
        });
    });
    assert_eq!(tally.of(telemetry::UPDATE_FORWARDS, "outcome=duplicate"), 3);
    assert_eq!(tally.of(telemetry::UPDATE_FORWARDS, "outcome=looped"), 2);
    // The held resend and the held copy, which the replay book refused, and the replay over TCP.
    assert_eq!(tally.of(telemetry::TSIG_REQUESTS, "outcome=replayed"), 3);
    // The foreign resend, the foreign copy and the resend at a full cap. The forwards that went
    // count `forwarded`.
    assert_eq!(tally.of(telemetry::TSIG_REQUESTS, "outcome=badkey"), 3);
}

/// A future dropped inside the exchange, after the update went, writes one row with SERVFAIL and
/// the source `forwarded`, counts the update `forwarded` and the outcome `unknown`, and gives back
/// the socket and the place of the cap. Break: no row on a drop, the state set after the write.
#[test]
fn a_dropped_forward_writes_one_row() {
    let tally = Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let dir = tempfile::tempdir().expect("a directory");
    let log = query_log(dir.path());
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let primary = silent().await;
            let secondary = Secondary::of(vec![primary.address]);
            let service = service_of(&secondary, 16, Duration::from_secs(3), keys())
                .with_query_log(log.log.clone());
            let (wire, _) = signed(update(), HELD);
            let gone = tokio::time::timeout(
                Duration::from_millis(300),
                ask(&service, &wire, ctx(Transport::Udp)),
            )
            .await;
            assert!(gone.is_err(), "the future dropped");
            assert_eq!(primary.got().len(), 1);
            assert_eq!(budget_of(&service).in_flight(), 0);
        });
    });
    let rows = wait_for_rows(&log.store, 1);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].rcode, Rcode::SERVFAIL.value());
    assert_eq!(rows[0].source, query_log::Source::Forwarded);
    assert_eq!(tally.of(telemetry::UPDATE_FORWARDS, "outcome=unknown"), 1);
    assert_eq!(tally.of(telemetry::UPDATES, "result=forwarded"), 1);
}

/// A forward keeps the key set that the TSIG step read: a set published after the step, with
/// another secret for [`PRIMARY`], does not sign it. Break: load the set again in the forward.
#[tokio::test]
async fn a_forward_keeps_the_key_set_of_its_step() {
    let primary = answering(0).await;
    let keys = keys();
    let service = service_of(
        &Secondary::of(vec![primary.address]),
        16,
        Duration::from_secs(2),
        Arc::clone(&keys),
    );
    let barrier = Arc::new(Barrier::new(2));
    hooks::AFTER_STEP.with(|held| *held.borrow_mut() = Some(Arc::clone(&barrier)));
    let (wire, asked) = signed(update(), HELD);
    let flight = {
        let service = service.clone();
        tokio::spawn(async move { ask(&service, &wire, ctx(Transport::Udp)).await })
    };
    tokio::task::yield_now().await;
    let mut later = TsigKeys::new();
    later.add(tsig_key(HELD, SECRET)).expect("room");
    later.add(tsig_key(PRIMARY, OTHER_SECRET)).expect("room");
    keys.store(Arc::new(later));
    barrier.wait().await;
    let (_, out) = flight.await.expect("the forward");
    hooks::AFTER_STEP.with(|held| *held.borrow_mut() = None);
    assert_eq!(rcode(&out), Rcode::NOERROR);
    asked
        .check_reply(&out, crate::tsig::unix_now())
        .expect("signed");
}

/// A forward writes the row of its arrival, with its stamp: an off and an on of `store_names` and
/// of `store_clients` while the forward waits for its primary drop the zone and the client of its
/// row, on the answer and on a drop of its future alike. A forward that arrives after the on keeps
/// both. Break: build the row of a forward when it ends, in place of `Pending::forwarded`.
#[test]
fn a_forward_that_waits_through_an_off_keeps_no_name_and_no_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let dir = tempfile::tempdir().expect("a directory");
    let log = query_log(dir.path());
    let off = query_log::Privacy {
        store_names: false,
        store_clients: false,
    };
    runtime.block_on(async {
        let primary = fake(Box::new(|_, request| {
            vec![(Duration::from_millis(400), answered(request, 0))]
        }))
        .await;
        let secondary = Secondary::of(vec![primary.address]);
        let service = service_of(&secondary, 16, Duration::from_secs(3), keys())
            .with_query_log(log.log.clone());
        let waiting = {
            let service = service.clone();
            let (wire, _) = signed(update(), HELD);
            tokio::spawn(async move { ask(&service, &wire, ctx(Transport::Udp)).await })
        };
        wait_for(|| primary.got().len() == 1).await;
        log.store.set_privacy(off);
        log.store.set_privacy(query_log::Privacy::STORE_ALL);
        let (_, out) = waiting.await.expect("the forward");
        assert_eq!(rcode(&out), Rcode::NOERROR);

        let (wire, _) = signed(update(), HELD);
        let dropped = {
            let service = service.clone();
            tokio::spawn(async move { ask(&service, &wire, ctx(Transport::Udp)).await })
        };
        wait_for(|| primary.got().len() == 2).await;
        log.store.set_privacy(off);
        log.store.set_privacy(query_log::Privacy::STORE_ALL);
        dropped.abort();
        let _ = dropped.await;

        let (wire, _) = signed(update(), HELD);
        let (_, out) = ask(&service, &wire, ctx(Transport::Udp)).await;
        assert_eq!(rcode(&out), Rcode::NOERROR);
    });
    let rows = wait_for_rows(&log.store, 3);
    assert_eq!(rows.len(), 3, "{rows:?}");
    let by_rcode = |rcode: Rcode| {
        rows.iter()
            .filter(|row| row.rcode == rcode.value())
            .collect::<Vec<_>>()
    };
    let answered_rows = by_rcode(Rcode::NOERROR);
    let dropped_rows = by_rcode(Rcode::SERVFAIL);
    assert_eq!(
        (answered_rows.len(), dropped_rows.len()),
        (2, 1),
        "{rows:?}"
    );
    let waited = answered_rows
        .iter()
        .find(|row| row.name.is_none())
        .expect("the row of the forward that waited");
    assert_eq!(waited.client, None, "{rows:?}");
    assert_eq!(dropped_rows[0].name, None, "{rows:?}");
    assert_eq!(dropped_rows[0].client, None, "{rows:?}");
    let after = answered_rows
        .iter()
        .find(|row| row.name.is_some())
        .expect("the row of the forward after the on");
    assert_eq!(after.name.as_deref(), Some("example.test."));
    assert_eq!(after.client, Some(CLIENT.parse().expect("an address")));
    for row in &rows {
        assert_eq!(row.source, query_log::Source::Forwarded, "{rows:?}");
    }
}

/// A TCP listener of this service at the address of a TCP primary gets no forward over TCP, and the
/// next primary answers. A UDP listener at that address does not stop a forward over TCP. Break:
/// map the way TCP to the transport UDP in the check of listeners.
#[tokio::test]
async fn a_tcp_listener_gets_no_forward_over_tcp() {
    let first = tcp_fake(Box::new(|_, request| {
        vec![(Duration::ZERO, answered(request, 0))]
    }))
    .await;
    let second = tcp_fake(Box::new(|_, request| {
        vec![(Duration::ZERO, answered(request, 0))]
    }))
    .await;
    let service = service(&Secondary::of(vec![first.address, second.address]));
    let (publish, listeners) = watch::channel::<Arc<[DnsListener]>>(Arc::from(vec![DnsListener {
        address: first.address,
        transport: tadoru_core::Transport::Tcp,
    }]));
    service.know_listeners(listeners);
    let (_, out) = ask(&service, &signed(update(), HELD).0, ctx(Transport::Tcp)).await;
    assert_eq!(rcode(&out), Rcode::NOERROR);
    assert!(first.got().is_empty());
    assert_eq!(second.got().len(), 1);
    publish.send_replace(Arc::from(vec![DnsListener {
        address: first.address,
        transport: tadoru_core::Transport::Udp,
    }]));
    let (_, out) = ask(&service, &signed(update(), HELD).0, ctx(Transport::Tcp)).await;
    assert_eq!(rcode(&out), Rcode::NOERROR);
    assert_eq!(first.got().len(), 1);
}

/// A forward whose future drops while its TCP connect stalls sent nothing, held and foreign: one
/// row each with SERVFAIL and the source `forwarded`, the update counted `failed`, and the outcome
/// `unsent`. The foreign one counts its TSIG outcome `badkey` at the drop. Break: the guard of a
/// drop counts `unknown` and `forwarded` whatever the delivery says, or counts no TSIG outcome.
#[test]
fn a_forward_dropped_before_its_send_counts_unsent() {
    let tally = Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let dir = tempfile::tempdir().expect("a directory");
    let log = query_log(dir.path());
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let (stalled, _listener, _fill) = stalled().await;
            let secondary = Secondary::of(vec![stalled]);
            let service = service_of(&secondary, 16, Duration::from_secs(10), keys())
                .with_query_log(log.log.clone());
            for key in [HELD, FOREIGN] {
                let (wire, _) = signed(update(), key);
                let gone = tokio::time::timeout(
                    Duration::from_millis(300),
                    ask(&service, &wire, ctx(Transport::Tcp)),
                )
                .await;
                assert!(gone.is_err(), "{key}: the future dropped");
            }
        });
    });
    let rows = wait_for_rows(&log.store, 2);
    assert_eq!(rows.len(), 2);
    for row in &rows {
        assert_eq!(row.rcode, Rcode::SERVFAIL.value());
        assert_eq!(row.source, query_log::Source::Forwarded);
    }
    assert_eq!(tally.of(telemetry::UPDATE_FORWARDS, "outcome=unsent"), 2);
    assert_eq!(tally.of(telemetry::UPDATES, "result=failed"), 2);
    assert_eq!(tally.of(telemetry::UPDATE_FORWARDS, "outcome=unknown"), 0);
    assert_eq!(tally.of(telemetry::TSIG_REQUESTS, "outcome=badkey"), 1);
    assert_eq!(tally.of(telemetry::TSIG_REQUESTS, "outcome=forwarded"), 0);
}

/// A foreign update over UDP from a stranger that the full socket budget turns away gets its
/// BADKEY, and is charged once: the table of strangers took its one answer at the admission, so a
/// second charge at the refusal would drop it. Its TSIG outcome is `badkey`, since it went nowhere.
/// Break: charge the refusal again.
#[test]
fn a_foreign_stranger_at_a_full_budget_is_charged_once() {
    let tally = Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let primary = answering(0).await;
            let secondary = Secondary::of(vec![primary.address]);
            let service = service_of(&secondary, 0, Duration::from_secs(2), keys());
            let running = service.settings();
            service.reload(
                Revision::new(2),
                Settings {
                    recursion: allowing(nets(&["198.51.100.0/24"])),
                    rates: tadoru_core::RateLimits::off().with_strangers(1, 1000),
                    ..running
                },
            );
            let (wire, _) = signed(update(), FOREIGN);
            let (response, out) = ask(&service, &wire, ctx(Transport::Udp)).await;
            assert_eq!(response, Response::Answered);
            assert_eq!(tsig_error(&out), Some(wire_tsig::TsigError::BADKEY));
            assert!(primary.got().is_empty());
        });
    });
    assert_eq!(tally.of(telemetry::UPDATE_FORWARDS, "outcome=unsent"), 1);
    assert_eq!(tally.of(telemetry::TSIG_REQUESTS, "outcome=badkey"), 1);
    assert_eq!(tally.of(telemetry::TSIG_REQUESTS, "outcome=forwarded"), 0);
}

/// Two clients behind one address send the same update with the same ID while the first is in
/// flight: from another port, and signed by another key. Each is a second client, not a resend:
/// it gets BADKEY and counts `looped`, and one update goes. Break: tell a resend by the address
/// alone.
#[test]
fn two_clients_behind_one_address_are_two_clients() {
    let tally = Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let primary = silent().await;
            let secondary = Secondary::of(vec![primary.address]);
            let service = service_of(&secondary, 16, Duration::from_millis(800), keys());
            let update = update();
            let (wire, _) = signed(update.clone(), FOREIGN);
            let first = {
                let (service, wire) = (service.clone(), wire.clone());
                tokio::spawn(async move { ask(&service, &wire, ctx(Transport::Udp)).await })
            };
            wait_for(|| primary.got().len() == 1).await;
            let other_port = QueryContext::new(
                peer(SocketAddr::new(CLIENT.parse().expect("an address"), 53536)),
                LISTENER.parse().expect("a listener"),
                Transport::Udp,
                dns_proto::Edns::DEFAULT_PAYLOAD_SIZE,
                Relays::PLAIN,
            );
            let (response, out) = ask(&service, &wire, other_port).await;
            assert_eq!(response, Response::Answered, "another port");
            assert_eq!(tsig_error(&out), Some(wire_tsig::TsigError::BADKEY));
            let (other_key, _) = signed(update, "other.foreign.");
            let (response, out) = ask(&service, &other_key, ctx(Transport::Udp)).await;
            assert_eq!(response, Response::Answered, "another key");
            assert_eq!(tsig_error(&out), Some(wire_tsig::TsigError::BADKEY));
            let _ = first.await;
            assert_eq!(primary.got().len(), 1);
        });
    });
    assert_eq!(tally.of(telemetry::UPDATE_FORWARDS, "outcome=looped"), 2);
    assert_eq!(tally.of(telemetry::UPDATE_FORWARDS, "outcome=duplicate"), 0);
}

/// With 63 forwards in flight, an update and its resend let go at once after the gates: one takes
/// the last permit and goes, and the other is a resend with no answer, never the BADKEY of a full
/// cap. Break: take the permit of the cap before the check of a resend.
#[tokio::test]
async fn a_resend_at_the_last_permit_is_a_resend() {
    let primary = silent().await;
    let secondary = Secondary::of(vec![primary.address]);
    let service = service_of(&secondary, 1000, Duration::from_secs(2), keys());
    let mut flights = Vec::new();
    for _ in 0..crate::update::book::MAX_FORWARDS - 1 {
        let service = service.clone();
        let (wire, _) = signed(update(), FOREIGN);
        flights.push(tokio::spawn(async move {
            ask(&service, &wire, ctx(Transport::Udp)).await
        }));
    }
    wait_for(|| primary.got().len() == crate::update::book::MAX_FORWARDS - 1).await;
    let (wire, _) = signed(update(), FOREIGN);
    let barrier = Arc::new(Barrier::new(2));
    hooks::AFTER_GATES.with(|held| *held.borrow_mut() = Some(Arc::clone(&barrier)));
    let (first, second) = tokio::join!(
        ask(&service, &wire, ctx(Transport::Udp)),
        ask(&service, &wire, ctx(Transport::Udp)),
    );
    hooks::AFTER_GATES.with(|held| *held.borrow_mut() = None);
    let responses = [first.0, second.0];
    assert!(responses.contains(&Response::Drop), "{responses:?}");
    assert_eq!(primary.got().len(), crate::update::book::MAX_FORWARDS);
    for flight in flights {
        flight.abort();
    }
}

/// A resend of a held update that comes while its first copy is past the TSIG step and not yet in
/// flight gets no answer: the replay book refuses it, and the book of admissions holds the first.
/// The first then goes. Break: enter a held update in the book of admissions only at its
/// admission.
#[tokio::test]
async fn a_held_resend_before_the_admission_of_its_first_gets_no_answer() {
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
    let (response, _) = ask(&service, &wire, ctx(Transport::Udp)).await;
    assert_eq!(response, Response::Drop, "the resend");
    barrier.wait().await;
    let (_, out) = first.await.expect("the first");
    assert_eq!(rcode(&out), Rcode::NOERROR);
    assert_eq!(primary.got().len(), 1);
}

/// A foreign update whose one primary is a listener of this service goes nowhere: SERVFAIL, the
/// outcome `unsent`, and the TSIG outcome `badkey`, not `forwarded`. A foreign reply of BADVERS,
/// whose code needs the OPT record, counts as BADVERS. Break: count `forwarded` at the admission,
/// read the code of a relayed reply from its header alone.
#[test]
fn the_counts_of_a_foreign_forward_follow_what_went() {
    let tally = Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let mine = silent().await;
            let skipping = service(&Secondary::of(vec![mine.address]));
            let (_publish, listeners) =
                watch::channel::<Arc<[DnsListener]>>(Arc::from(vec![DnsListener {
                    address: mine.address,
                    transport: tadoru_core::Transport::Udp,
                }]));
            skipping.know_listeners(listeners);
            let (_, out) = ask(&skipping, &signed(update(), FOREIGN).0, ctx(Transport::Udp)).await;
            assert_eq!(rcode(&out), Rcode::SERVFAIL);
            assert!(mine.got().is_empty());

            let badvers = fake(Box::new(|_, request| {
                let mut out = request[..2].to_vec();
                out.extend_from_slice(&[0xa8, 0, 0, 1, 0, 0, 0, 0, 0, 1]);
                name(SECONDARY).write(&mut out);
                out.extend_from_slice(&[0, 6, 0, 1, 0, 0, 0x29, 0x04, 0xd0, 0x01, 0, 0, 0, 0, 0]);
                let asked = wire_tsig::find(request)
                    .expect("a record")
                    .expect("a record");
                let record = wire_tsig::Tsig::new(
                    name(FOREIGN),
                    name("hmac-sha256."),
                    crate::tsig::unix_now(),
                    300,
                    asked.record().original_id(),
                )
                .expect("a record")
                .with_mac(vec![0xab; 32]);
                wire_tsig::append(&mut out, &record).expect("a record");
                vec![(Duration::ZERO, out)]
            }))
            .await;
            let relaying = service(&Secondary::of(vec![badvers.address]));
            let (_, out) = ask(&relaying, &signed(update(), FOREIGN).0, ctx(Transport::Udp)).await;
            assert_eq!(rcode(&out), Rcode::BADVERS);
        });
    });
    assert_eq!(tally.of(telemetry::TSIG_REQUESTS, "outcome=badkey"), 1);
    assert_eq!(tally.of(telemetry::TSIG_REQUESTS, "outcome=forwarded"), 1);
    assert_eq!(
        tally.of(telemetry::RESPONSES, "transport=udp,rcode=BADVERS"),
        1
    );
}
