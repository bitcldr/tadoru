//! The life of a link of a try over encrypted primaries: its place and its connection go back
//! before each call of the applier, its close never runs in the last minute of the try, its
//! sessions resume at the next try, a revision ends the try at its next send, and the stop of the
//! task leaves no send behind. With no clients, an encrypted try ends before the key and the book,
//! and the key and the copy of a try hold over TLS as over TCP.

use std::sync::atomic::Ordering;

use resolver::testing::xot::CLOSE_WAIT;
use tokio::time::Instant;

use super::super::attempt::{Channel, Linked, Way};
use super::primary::{Answer, Tsig};
use super::xot::*;
use super::*;

/// A zone over one entry of QUIC loads by its link, and the try reads `quic` as its transport.
/// While the load waits at its call of the applier, both places of the primary are free, though
/// quinn can still hold the socket. The same over TLS reads `tls`. No datagram of QUIC shows the
/// apex, and no guard of the other protocol heard anything. On the real clock, as quinn needs.
/// Breaks: the transport fixed to `tls`; the place held to the end of the try (1 free).
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn a_quic_entry_loads_and_its_place_goes_back_before_the_load() {
    let (authority, clients) = trusted();
    let source = source(10).await;
    let quic = QuicPrimary::start(ip(2), &source, dot(&authority)).await;
    let tls = TlsPrimary::start(ip(3), &source, dot(&authority)).await;
    for (entry, address, transport) in [
        (quic.entry(), quic.relay.address, "quic"),
        (tls.entry(), tls.relay.address, "tls"),
    ] {
        // The task has no clients, so its own tries end at once and send nothing.
        let running = started(&[("copy.test", encrypted(&[entry], ""))]);
        running.tries_end(1, Duration::from_secs(60)).await;
        assert!(running.last("copy.test").2.contains("tls-unserved"));
        let held = running.shared.hooks.before_load.lock().unwrap();
        let loads = running.shared.hooks.loads.load(Ordering::SeqCst);
        let trying = direct(
            &running,
            resolver::UpstreamClient::new(),
            clients.clone(),
            Way::Checked,
        );
        until_stopped("the load at its call of the applier", || {
            running.shared.hooks.loads.load(Ordering::SeqCst) == loads + 1
        })
        .await;
        assert_eq!(free(&running.shared.places, address), 2, "{transport}");
        drop(held);
        let (tried, _) = trying.await.unwrap();
        assert_eq!(tried.outcome, CopyOutcome::Loaded, "{}", tried.detail());
        assert_eq!(tried.transport, Some(transport));
        assert_eq!(tried.primary, Some(address));
    }
    let datagrams = quic.relay.datagrams();
    assert!(!datagrams.is_empty());
    assert!(
        !datagrams
            .iter()
            .any(|datagram| shows(datagram, "copy.test"))
    );
    assert_eq!((quic.relay.tcp(), tls.relay.udp()), (0, 0));
}

/// The place and the link go back before each call of the applier: while the load waits at its
/// call, and while a check at the serial of the copy waits at its call, both places of the primary
/// are free and the fake saw the close-notify of the client. The same at the ZONEMD verification
/// of a whole AXFR, which runs before any call, and at the verification of a copy that an IXFR
/// built. Breaks: the close after the load (no clean close, 1 free); the release in the load
/// alone (1 free at the check); the release after the build (1 free at the verification); the
/// release before the build of a whole answer alone (1 free at the verification of the IXFR).
#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)]
async fn the_link_goes_back_before_each_call_of_the_applier() {
    let (authority, clients) = trusted();
    let source = source(10).await;
    source.set("copy.test", |served| {
        served.zonemd = super::primary::Digest::Good(zone::zonemd::HashAlgorithm::Sha384);
    });
    let primary = TlsPrimary::start(ip(2), &source, dot(&authority)).await;
    let address = primary.relay.address;
    let hooks = |running: &Running| Arc::clone(&running.shared);
    let text = encrypted(&[primary.entry()], "zonemd = \"require\"\n");
    let _still = Still::hold();
    let running = started_xot(&[("copy.test", text)], clients);
    let shared = hooks(&running);
    let verifying = shared.hooks.before_verification.lock().unwrap();
    let loading = shared.hooks.before_load.lock().unwrap();
    until_stopped("the verification of the AXFR", || {
        shared.hooks.verifications.load(Ordering::SeqCst) == 1
    })
    .await;
    until_stopped("the end of the connection", || {
        primary.fake.seen_now().len() == 1
    })
    .await;
    assert_eq!(free(&shared.places, address), 2, "at the verification");
    assert!(primary.fake.seen_now()[0].clean_close, "no close-notify");
    drop(verifying);
    until_stopped("the load at its call", || {
        shared.hooks.loads.load(Ordering::SeqCst) == 1
    })
    .await;
    assert_eq!(free(&shared.places, address), 2, "at the load");
    drop(loading);
    ended_held(&running, 1).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);

    let checking = shared.hooks.before_check.lock().unwrap();
    past_the_next_check(&running).await;
    until_stopped("the check at its call", || {
        shared.hooks.checks.load(Ordering::SeqCst) == 1
    })
    .await;
    until_stopped("the end of the second connection", || {
        primary.fake.seen_now().len() == 2
    })
    .await;
    assert_eq!(free(&shared.places, address), 2, "at the check");
    assert!(primary.fake.seen_now()[1].clean_close, "no close-notify");
    drop(checking);
    ended_held(&running, 2).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Current);

    source.set("copy.test", |served| {
        served.serial = 11;
        served.ixfr = super::primary::Ixfr::Differences(vec![(10, 11)]);
    });
    let verifying = shared.hooks.before_verification.lock().unwrap();
    past_the_next_check(&running).await;
    until_stopped("the verification of the IXFR", || {
        shared.hooks.verifications.load(Ordering::SeqCst) == 2
    })
    .await;
    until_stopped("the end of the third connection", || {
        primary.fake.seen_now().len() == 3
    })
    .await;
    assert_eq!(
        free(&shared.places, address),
        2,
        "at the verification of the IXFR"
    );
    assert!(primary.fake.seen_now()[2].clean_close, "no close-notify");
    drop(verifying);
    ended_held(&running, 3).await;
    // The copy of the IXFR keeps the ZONEMD record of serial 10, so its verification refuses it,
    // and the AXFR on a new link to the primary loads.
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Axfr),
        "{detail}"
    );
}

/// The time of `running` in force for a try that started at `started`: its end.
fn end_of(started: Instant) -> Instant {
    started + TRY_LIMIT
}

/// The close of a link and the last minute of a try, under a paused clock that only the test
/// moves, with a fake that holds back its own close-notify. (a) The control: the load waits for
/// the bound of a close. (b) A transfer that ends 30 seconds before the end of the try drops its
/// link with no close-notify, and the load comes with no advance. (c) A transfer that ends half a
/// second before the last minute closes, and the close ends at the last minute. Breaks: in (b) no
/// check of the last minute, with a close to the end of the try (a clean close); in (c) a close to
/// the end of the try (no load at the last minute).
#[tokio::test(start_paused = true)]
async fn a_close_never_runs_in_the_last_minute_of_the_try() {
    for case in ["control", "late", "early"] {
        let (authority, clients) = trusted();
        let source = source(10).await;
        let mut setup = dot(&authority);
        let hold = setup.hold_close();
        let primary = TlsPrimary::start(ip(2), &source, setup).await;
        let still = Still::hold();
        let started = Instant::now();
        let text = encrypted(&[primary.entry()], "");
        let running = started_xot(&[("copy.test", text)], clients);
        let shared = Arc::clone(&running.shared);
        let transfer = shared.hooks.before_transfer.lock().await;
        soon("the transfer at its hook", || {
            shared.hooks.transfer_calls.load(Ordering::SeqCst) == 1
        })
        .await;
        let reserve = end_of(started) - Duration::from_secs(60);
        match case {
            "late" => {
                let at = end_of(started) - Duration::from_secs(30);
                tokio::time::advance(at - Instant::now()).await;
            }
            "early" => {
                let at = reserve - Duration::from_millis(500);
                tokio::time::advance(at - Instant::now()).await;
            }
            _ => {}
        }
        drop(transfer);
        let loads = || shared.hooks.loads.load(Ordering::SeqCst);
        match case {
            "late" => {
                soon("the load", || loads() == 1).await;
                soon("the end of the connection", || {
                    primary.fake.seen_now().len() == 1
                })
                .await;
                assert!(!primary.fake.seen_now()[0].clean_close, "a close-notify");
            }
            _ => {
                soon("the close-notify of the client", || {
                    primary
                        .fake
                        .seen_now()
                        .first()
                        .is_some_and(|seen| seen.clean_close)
                })
                .await;
                assert_eq!(loads(), 0, "{case}: the load came before the close");
                let wait = match case {
                    "early" => Duration::from_millis(502),
                    _ => CLOSE_WAIT + Duration::from_millis(2),
                };
                tokio::time::advance(wait).await;
                soon("the load after the close", || loads() == 1).await;
            }
        }
        drop((still, hold));
    }
}

/// The second try of a zone resumes the session of the first, through the TLS that the task
/// keeps for the zone. Break: the end of a try drops its TLS (a full handshake).
#[tokio::test(start_paused = true)]
async fn the_next_try_resumes_the_session() {
    let (authority, clients) = trusted();
    let source = source(10).await;
    let primary = TlsPrimary::start(ip(2), &source, dot(&authority)).await;
    let _still = Still::hold();
    let running = started_xot(&[("copy.test", encrypted(&[primary.entry()], ""))], clients);
    ended_held(&running, 1).await;
    past_the_next_check(&running).await;
    ended_held(&running, 2).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Current);
    soon("the end of both connections", || {
        primary.fake.seen_now().len() == 2
    })
    .await;
    let kinds: Vec<String> = primary
        .fake
        .seen_now()
        .iter()
        .map(|seen| format!("{:?}", seen.kind))
        .collect();
    assert_eq!(kinds, ["Some(Full)", "Some(Resumed)"]);
}

/// A revision that changes the pins while a try waits before its transfer from A ends the try at
/// its next send: A saw the SOA query alone, the detail names A alone, with the words of the
/// revision, and B hears nothing. Break: the end of a revision read as a failure of the primary
/// (B is asked).
#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)]
async fn a_revision_during_a_try_ends_it_at_its_next_send() {
    let (authority, clients) = trusted();
    let source = source(10).await;
    let a = TlsPrimary::start(ip(2), &source, dot(&authority)).await;
    let b = TlsPrimary::start(ip(3), &source, dot(&authority)).await;
    let entries = [a.entry(), b.entry()];
    let _still = Still::hold();
    let running = started_xot(&[("copy.test", encrypted(&entries, ""))], clients);
    let shared = Arc::clone(&running.shared);
    let transfer = shared.hooks.before_transfer.lock().await;
    soon("the transfer at its hook", || {
        shared.hooks.transfer_calls.load(Ordering::SeqCst) == 1
    })
    .await;
    // The task follows the revision only once the test lets its read go, so no try of the new
    // revision starts before the end of this one is read.
    let reading = shared.hooks.before_read.lock().unwrap();
    let pin = dns_proto::KeyPin::new([7; 32]);
    running.revise(
        "pins",
        Payload::ReplaceFile {
            path: meta_path("copy.test"),
            content: encrypted(&entries, &format!("primary_pins = [\"{pin}\"]\n")),
        },
    );
    drop(transfer);
    ended_held(&running, 1).await;
    drop(reading);
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    assert_eq!(
        detail,
        format!(
            "{}: a revision changed how the zone asks its primaries, so nothing more went out",
            a.relay.address
        )
    );
    assert_eq!(b.relay.accepts(), 0, "B was asked");
    soon("the end of A's connection", || a.fake.seen_now().len() == 1).await;
    assert_eq!(a.fake.seen_now()[0].queries.len(), 1);
    assert_eq!(running.served("copy.test").0, None);
}

/// Once the stop of the task returns, no socket of a try sends: a try over QUIC waits before its
/// transfer, the relay of the primary goes still, and the stop sends nothing more, also in the half
/// second after it, though quinn closes the connection of the dropped link. The stop fenced the
/// sends of the clients once. On the real clock, as quinn needs. Breaks: a gate with no flag of
/// the stop (the close goes out); no fence in the stop (no fence counted).
#[tokio::test]
async fn the_stop_of_the_task_leaves_no_send() {
    let (authority, clients) = trusted();
    let source = source(10).await;
    let quic = QuicPrimary::start(ip(2), &source, dot(&authority)).await;
    let zones = [("copy.test", encrypted(&[quic.entry()], ""))];
    let (_dir, _manager, _live, watching) =
        super::stop::watching_over(&zones, Some(clients.clone()));
    let shared = Arc::clone(&watching.shared);
    let transfer = shared.hooks.before_transfer.lock().await;
    let end = std::time::Instant::now() + Duration::from_secs(10);
    while shared.hooks.transfer_calls.load(Ordering::SeqCst) == 0 {
        assert!(std::time::Instant::now() < end, "no transfer");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let mut still = quic.relay.count();
    loop {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let now = quic.relay.count();
        if now == still {
            break;
        }
        assert!(
            std::time::Instant::now() < end,
            "the relay never went still"
        );
        still = now;
    }
    tokio::time::timeout(Duration::from_secs(10), watching.stop())
        .await
        .expect("the stop did not return");
    assert_eq!(clients.fences_for_tests(), 1, "no fence");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(quic.relay.count(), still, "a send after the stop began");
    drop(transfer);
}

/// With no clients, a try of an encrypted zone whose key the set lacks ends with `tls-unserved`,
/// before the key and before the read of its copy. Breaks: the key first (`tsig-no-key`); the
/// read of the copy first (one read).
#[tokio::test(start_paused = true)]
async fn with_no_clients_the_try_ends_before_the_key_and_the_book() {
    let entry = String::from("tls://primary.test:853 (127.0.0.2)");
    let text = encrypted(&[entry], &format!("primary_key = \"{KEY}\"\n"));
    let running = started(&[("copy.test", text)]);
    running.tries_end(1, Duration::from_secs(60)).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    assert!(detail.starts_with("tls-unserved: "), "{detail}");
    assert_eq!(running.shared.hooks.proof_reads.load(Ordering::SeqCst), 0);
}

/// The key of a try holds over TLS as over TCP. (a) A zone that signs loads, and each query that
/// the primary took was signed. (b) A key that the set lacks fails the try with `tsig-no-key`
/// before any dial. (c) A transfer whose messages come unsigned fails the primary with the reason
/// of TSIG. Breaks: no key on the queries of a link (the primary drops them); the link before the
/// check of the key (a dial); a fault of TSIG of a transfer read as other words (no reason).
#[tokio::test(start_paused = true)]
async fn the_key_of_a_try_holds_over_tls() {
    let (authority, clients) = trusted();
    let source = source(10).await;
    source.keyed(Tsig {
        keys: keys(),
        drops_unsigned: true,
        ..Tsig::default()
    });
    let primary = TlsPrimary::start(ip(2), &source, dot(&authority)).await;
    let text = encrypted(&[primary.entry()], &format!("primary_key = \"{KEY}\"\n"));
    let served = Arc::new(arc_swap::ArcSwap::from_pointee(keys()));
    let zones = [("copy.test", text)];
    let still = Still::hold();
    let running = started_over(&zones, |_, _| {}, Some(served), Some(clients.clone()));
    ended_held(&running, 1).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Loaded, "{detail}");
    let signed = source.signed();
    assert!(!signed.is_empty(), "no query");
    assert!(signed.iter().all(|&signed| signed), "{signed:?}");

    source.set_tsig(|tsig| tsig.answer = Answer::UnsignedOverTcp);
    source.set("copy.test", |served| served.serial = 11);
    past_the_next_check(&running).await;
    ended_held(&running, 2).await;
    drop(still);
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    let reason = format!("{}: tsig-unsigned: ", primary.relay.address);
    assert!(detail.starts_with(&reason), "{detail}");

    let lacking = Arc::new(arc_swap::ArcSwap::from_pointee(tadoru_core::TsigKeys::new()));
    let other = TlsPrimary::start(ip(3), &source, dot(&authority)).await;
    let text = encrypted(&[other.entry()], &format!("primary_key = \"{KEY}\"\n"));
    let running = started_over(
        &[("copy.test", text)],
        |_, _| {},
        Some(lacking),
        Some(clients),
    );
    running.tries_end(1, Duration::from_secs(60)).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    assert!(detail.starts_with("tsig-no-key: "), "{detail}");
    assert_eq!(other.relay.accepts(), 0, "a dial with no key");
}

/// A copy that the key in force did not sign is unproven, so the next try asks for a whole
/// transfer signed under the key, with no SOA query first. The zone loads over TLS with no key,
/// a revision names the key, and the first query of the next connection is an AXFR, signed, which
/// loads serial 11.
/// Break: an unproven copy asked in the way of its try (an SOA query first).
#[tokio::test(start_paused = true)]
async fn an_unproven_copy_asks_a_signed_axfr_first() {
    let (authority, clients) = trusted();
    let source = source(10).await;
    let primary = TlsPrimary::start(ip(2), &source, dot(&authority)).await;
    let entries = [primary.entry()];
    let served = Arc::new(arc_swap::ArcSwap::from_pointee(keys()));
    let zones = [("copy.test", encrypted(&entries, ""))];
    let _still = Still::hold();
    let running = started_over(&zones, |_, _| {}, Some(served), Some(clients));
    ended_held(&running, 1).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    source.keyed(Tsig {
        keys: keys(),
        ..Tsig::default()
    });
    source.set("copy.test", |served| served.serial = 11);
    let asked = source.asked_of("copy.test").len();
    let content = encrypted(&entries, &format!("primary_key = \"{KEY}\"\n"));
    let path = meta_path("copy.test");
    running.revise("keyed", Payload::ReplaceFile { path, content });
    ended_held(&running, 2).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Axfr),
        "{detail}"
    );
    let later = source.asked_of("copy.test")[asked..].to_vec();
    assert_eq!(
        later.first(),
        Some(&("tls", dns_proto::RecordType::AXFR)),
        "{later:?}"
    );
    assert_eq!(source.signed().first(), Some(&true));
}

/// A try with a channel that the read of the task did not give makes no dial over TLS, and ends
/// with the words of the revision. Break: a gate of a link that does not read the turn (a dial).
#[tokio::test(start_paused = true)]
async fn an_unread_channel_makes_no_dial() {
    let (authority, clients) = trusted();
    let source = source(10).await;
    let primary = TlsPrimary::start(ip(2), &source, dot(&authority)).await;
    let running = started(&[("copy.test", encrypted(&[primary.entry()], ""))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    let (zone, snapshot) = (zone_id("copy.test"), running.live.snapshot());
    let secondary = running
        .manager
        .zones()
        .secondaries(&snapshot)
        .unwrap()
        .into_iter()
        .find(|secondary| secondary.id() == &zone)
        .unwrap();
    let mut linked = Linked {
        clients: Some(clients),
        ..Linked::default()
    };
    let tried = crate::secondary::attempt::attempt_linked(
        Arc::clone(&running.shared),
        resolver::UpstreamClient::new(),
        zone,
        (1, 0, 0, Channel::unread()),
        crate::secondary::Definition::of(&secondary),
        Way::Whole,
        Ok(None),
        &mut linked,
    )
    .await;
    assert_eq!(tried.outcome, CopyOutcome::Failed);
    assert_eq!(
        tried.detail(),
        format!(
            "{}: a revision changed how the zone asks its primaries, so nothing more went out",
            primary.relay.address
        )
    );
    assert_eq!(primary.relay.accepts(), 0, "a dial");
}

/// Where the socket budget is full at the new link after a refused copy, the new link fails the
/// primary at once and waits for no place. Over QUIC, `quic://A` alone, with a client whose budget
/// has one place. The test waits until the socket of the first try gave its place back. A copy of
/// an IXFR that this side refused, with each transfer held at its call: the second call is the
/// AXFR, before its new link. Once quinn gave the place of the old socket back, the test takes the
/// one place itself. The try then fails A with the words of the budget within 5 seconds, and no
/// datagram came from a new port at the relay. With no place taken, the new link loads from A.
/// On the real clock, as quinn needs, and each try is bounded. Breaks: a new link that tries again
/// until the end of the try (no end within 5 seconds); a full budget read as a revision (the words
/// of a revision); a new link with a client of no budget (a new port at the relay).
#[tokio::test]
async fn a_new_link_at_a_full_socket_budget_fails_the_primary_at_once() {
    let (authority, clients) = trusted();
    let source = source(10).await;
    let quic = QuicPrimary::start(ip(2), &source, dot(&authority)).await;
    let running = started(&[("copy.test", encrypted(&[quic.entry()], ""))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    let budget = resolver::SocketBudget::new(1);
    let client = || resolver::UpstreamClient::new().with_budget(budget.clone());
    let (tried, _) = joined(direct(&running, client(), clients.clone(), Way::Checked)).await;
    assert_eq!(tried.outcome, CopyOutcome::Loaded, "{}", tried.detail());
    soon("the place of the socket of the first try back", || {
        budget.in_flight() == 0
    })
    .await;
    let hooks = &running.shared.hooks;
    let address = quic.relay.address;
    // The system can give the port of a closed socket to the next one, and two links then count as
    // one. So the test holds the port of each link that closed.
    let mut held_ports = Vec::new();
    let mut hold_ports = || {
        for from in quic.relay.sources().into_iter().skip(held_ports.len()) {
            // A port that another process took in between is not free either.
            held_ports.push(std::net::UdpSocket::bind(from).ok());
        }
    };
    hold_ports();
    for (serial, full, connections) in [(12, true, 2), (13, false, 4)] {
        source.set("copy.test", |served| {
            served.serial = serial;
            served.ixfr = super::primary::Ixfr::Deleting(5);
        });
        let calls = hooks.transfer_calls.load(Ordering::SeqCst);
        let held = hooks.before_transfer.lock().await;
        let trying = direct(&running, client(), clients.clone(), Way::Checked);
        soon("the IXFR at its call", || {
            hooks.transfer_calls.load(Ordering::SeqCst) == calls + 1
        })
        .await;
        drop(held);
        let held = hooks.before_transfer.lock().await;
        soon("the AXFR at its call", || {
            hooks.transfer_calls.load(Ordering::SeqCst) == calls + 2
        })
        .await;
        soon("the place of the old socket back", || {
            budget.in_flight() == 0
        })
        .await;
        hold_ports();
        let place = full.then(|| resolver::testing::xot::hold_place(&budget).expect("a place"));
        assert_eq!(budget.in_flight(), usize::from(full));
        drop(held);
        let ended = tokio::time::timeout(Duration::from_secs(5), trying).await;
        let (tried, _) = ended.expect("the try waited at a full budget").unwrap();
        drop(place);
        let detail = tried.detail();
        let ports = quic.relay.sources().len();
        assert_eq!(ports, connections, "the sockets of the links: {detail}");
        match full {
            true => {
                assert_eq!(tried.outcome, CopyOutcome::Failed, "{detail}");
                let words = format!("{address}: all 1 query sockets are in use");
                assert!(detail.ends_with(&words), "{detail}");
            }
            false => {
                assert_eq!(
                    (tried.outcome, tried.transfer, tried.primary),
                    (CopyOutcome::Loaded, CopyTransferKind::Axfr, Some(address)),
                    "{detail}"
                );
            }
        }
        assert_eq!(quic.fake.seen(connections).await.len(), connections);
    }
}
