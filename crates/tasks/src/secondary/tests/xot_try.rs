//! A try over encrypted primaries: an entry that fails moves the try to the next one and never to
//! plain DNS, no octet of a client shows the zone in clear, a NOTIFY from an encrypted primary
//! puts its entries first, and each reason of a failed link reads in the detail.

use std::net::SocketAddrV6;

use dns_proto::RecordType;
use resolver::testing::xot::{Authority, CONNECT_WAIT, Cert, Clients, Setup, TLS12, self_signed};
use resolver::xot::XotClients;
use tadoru_core::EncryptedPrimary;
use tokio::time::Instant;

use super::super::notified::{entries_first, primary_at, sender_first};
use super::xot::*;
use super::*;

/// (The task line, under a paused clock that only the test moves.) Entry A takes the connect and
/// never ends its handshake. The try fails A with `tls-connect` at the wait of a connect counted
/// from its dial, and B loads the copy over TLS. B's dial comes at that instant, within the tick
/// of the timer. No guard of UDP heard anything, each connection starts as TLS, and no octet shows
/// the apex. Breaks: a plain SOA check after a failed link (the guard of A counts, or the try
/// waits on the plain check); a failed link that ends the try (B gets no dial); a wait of 9
/// seconds in place of the wait of a connect (B's dial is 2 ms early); the time of the try alone
/// (B gets no dial).
#[tokio::test(start_paused = true)]
async fn a_try_that_fails_tls_moves_to_the_next_entry_and_never_to_plain_dns() {
    let (authority, clients) = trusted();
    let mute = TcpRelay::start(ip(2), None).await;
    let source = source(10).await;
    let working = TlsPrimary::start(ip(3), &source, dot(&authority)).await;
    let still = Still::hold();
    let entries = [mute.entry(), working.entry()];
    let running = started_xot(&[("copy.test", encrypted(&entries, ""))], clients);
    soon("the dial of A", || mute.accepts() == 1).await;
    let dialed = mute.accepted()[0].at;
    let edge = dialed + CONNECT_WAIT - Duration::from_millis(2);
    tokio::time::advance(edge - Instant::now()).await;
    // A sign that the try ran at this instant: the nudge wakes its handshake, and the count of the
    // polls grows once that poll is over. Only then do the counts below say anything.
    let hooks = &running.shared.hooks;
    let polls = hooks.polls.load(Ordering::SeqCst);
    mute.accepted()[0].nudge();
    soon("a poll of the try at the edge", || {
        hooks.polls.load(Ordering::SeqCst) > polls
    })
    .await;
    assert_eq!(hooks.link_ends.load(Ordering::SeqCst), 0, "A ended early");
    assert_eq!(working.relay.accepts(), 0, "B was dialed early");
    tokio::time::advance(Duration::from_millis(3)).await;
    soon("the dial of B", || working.relay.accepts() == 1).await;
    let at = working.relay.accepted()[0].at;
    assert!(
        at >= dialed + CONNECT_WAIT && at <= dialed + CONNECT_WAIT + Duration::from_millis(1),
        "B was dialed {:?} after A",
        at - dialed
    );
    ended_held(&running, 1).await;
    drop(still);
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Axfr),
        "{detail}"
    );
    let words = "tls-connect, the connect and the handshake of TLS did not end in time";
    let expected = format!(
        "{} gave serial 10 by AXFR; before it {}: {words}",
        working.relay.address, mute.address
    );
    assert_eq!(detail, expected);
    assert_eq!((mute.udp(), working.relay.udp()), (0, 0), "a plain query");
    encrypted_on_the_wire(&mute);
    encrypted_on_the_wire(&working.relay);
    let over_tls = vec![("tls", RecordType::SOA), ("tls", RecordType::AXFR)];
    assert_eq!(source.asked_of("copy.test"), over_tls);
}

/// An entry whose certificate is outside the roots fails with `tls-certificate`, over TLS and over
/// QUIC, and the next entry over TLS loads. On the real clock, as quinn needs. The relay of the
/// QUIC entry kept each datagram of the client, and none shows the apex, while the fake of B saw
/// the SOA query and the AXFR in the clear. The guards of TCP and UDP heard nothing. Breaks: plain
/// UDP to an entry after its failed link (a guard counts, or the datagrams show the apex); plain
/// TCP to the QUIC entry (its guard of TCP counts).
#[tokio::test]
async fn an_entry_outside_the_roots_fails_and_shows_nothing_in_clear() {
    let (authority, clients) = trusted();
    let outside = Setup::dot(self_signed(&[NAME]).certified());
    let refused = source(10).await;
    let quic = QuicPrimary::start(ip(2), &refused, outside).await;
    let tls_outside = TlsPrimary::start(
        ip(3),
        &refused,
        Setup::dot(self_signed(&[NAME]).certified()),
    )
    .await;
    let source = source(10).await;
    let working = TlsPrimary::start(ip(4), &source, dot(&authority)).await;
    let entries = [quic.entry(), tls_outside.entry(), working.entry()];
    let running = started_xot(&[("copy.test", encrypted(&entries, ""))], clients);
    running.tries_end(1, Duration::from_secs(60)).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Loaded, "{detail}");
    for failed in [quic.relay.address, tls_outside.relay.address] {
        let words =
            format!("{failed}: tls-certificate, the certificate of the primary was refused");
        assert!(detail.contains(&words), "{detail}");
    }
    assert!(
        detail.starts_with(&working.relay.address.to_string()),
        "{detail}"
    );
    assert!(quic.relay.count() > 0, "the QUIC entry heard nothing");
    for datagram in quic.relay.datagrams() {
        assert!(!shows(&datagram, "copy.test"), "the apex in clear");
    }
    assert!(refused.asked_of("copy.test").is_empty());
    assert_eq!(quic.relay.tcp(), 0, "plain TCP to the QUIC entry");
    for relay in [&tls_outside.relay, &working.relay] {
        assert_eq!(relay.udp(), 0, "plain UDP to a TLS entry");
        encrypted_on_the_wire(relay);
    }
    let over_tls = vec![("tls", RecordType::SOA), ("tls", RecordType::AXFR)];
    assert_eq!(source.asked_of("copy.test"), over_tls);
}

/// (The task line.) A NOTIFY over UDP from the host of an encrypted primary starts a try over
/// TLS that asks that primary first. A gave serial 10 at the first try. B holds 11, and a NOTIFY
/// from B, from a port of its own, gets NOERROR. The next try asks B first and loads 11 from it,
/// and A hears nothing more. Breaks: no order by the sender (A answers 10, so the copy is
/// current); the early end of an encrypted try (nothing loads).
#[tokio::test(start_paused = true)]
async fn a_notify_from_an_encrypted_primary_starts_a_try_over_tls() {
    let (authority, clients) = trusted();
    let (first, second) = (source(10).await, source(11).await);
    let a = TlsPrimary::start(ip(2), &first, dot(&authority)).await;
    let b = TlsPrimary::start(ip(3), &second, dot(&authority)).await;
    let entries = [a.entry(), b.entry()];
    let _still = Still::hold();
    let running = started_xot(&[("copy.test", encrypted(&entries, ""))], clients);
    ended_held(&running, 1).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Loaded, "{detail}");
    assert!(detail.starts_with(&a.relay.address.to_string()), "{detail}");
    assert_eq!(b.relay.accepts(), 0);

    let from = SocketAddr::new(b.relay.address.ip(), 40_000);
    assert!(running.notify("copy.test", from, None).await, "no NOERROR");
    ended_held(&running, 2).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Ixfr),
        "{detail}"
    );
    assert_eq!(
        detail,
        format!("{} gave serial 11 by IXFR", b.relay.address)
    );
    assert_eq!((a.relay.accepts(), b.relay.accepts()), (1, 1));
    assert!(b.relay.accepted()[0].order > a.relay.accepted()[0].order);
    assert_eq!((a.relay.udp(), b.relay.udp()), (0, 0), "a plain query");
    assert_eq!(running.served("copy.test"), (Some(11), None));
}

/// A NOTIFY from the host of B puts each entry at that host first, in the order of the file,
/// whatever its port: B over TLS, whose certificate is outside the roots, then B over QUIC, which
/// loads 11. A, first in the file, hears nothing more. On the real clock, as quinn needs. Break:
/// no entry moves for the sender (A answers 10, so the copy is current).
#[tokio::test]
async fn a_notify_puts_each_entry_of_its_host_first() {
    let (authority, clients) = trusted();
    let (first, second) = (source(10).await, source(11).await);
    let a = TlsPrimary::start(ip(2), &first, dot(&authority)).await;
    let outside = Setup::dot(self_signed(&[NAME]).certified());
    let b_tls = TlsPrimary::start(ip(3), &second, outside).await;
    let b_quic = QuicPrimary::start(ip(3), &second, dot(&authority)).await;
    let entries = [a.entry(), b_tls.entry(), b_quic.entry()];
    let running = started_xot(&[("copy.test", encrypted(&entries, ""))], clients);
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    let from = SocketAddr::new(b_tls.relay.address.ip(), 40_000);
    assert!(running.notify("copy.test", from, None).await, "no NOERROR");
    running.tries_end(2, Duration::from_secs(60)).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Loaded, "{detail}");
    let loaded = format!("{} gave serial 11 by IXFR", b_quic.relay.address);
    assert!(detail.starts_with(&loaded), "{detail}");
    let refused = format!("{}: tls-certificate, ", b_tls.relay.address);
    assert!(detail.contains(&refused), "{detail}");
    assert_eq!((a.relay.accepts(), b_tls.relay.accepts()), (1, 1));
}

/// A NOTIFY from the host of B, whose entry writes its address in the mapped IPv6 form, asks B
/// first: the zone names the sender by its IPv4 form, and the task takes the entry at that host.
/// A gave serial 10 at the first try, and B loads 11 by IXFR. Break: the sender kept only where
/// it equals a primary whole (A answers 10 and the copy is current).
#[tokio::test(start_paused = true)]
async fn a_notify_asks_first_the_entry_of_its_host_in_the_mapped_form() {
    let (authority, clients) = trusted();
    let (first, second) = (source(10).await, source(11).await);
    let a = TlsPrimary::start(ip(2), &first, dot(&authority)).await;
    let b = TlsPrimary::start(ip(3), &second, dot(&authority)).await;
    let port = b.relay.address.port();
    let mapped = format!("tls://{NAME}:{port} (::ffff:{})", b.relay.address.ip());
    let _still = Still::hold();
    let running = started_xot(
        &[("copy.test", encrypted(&[a.entry(), mapped], ""))],
        clients,
    );
    ended_held(&running, 1).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    let from = SocketAddr::new(b.relay.address.ip(), 40_000);
    assert!(running.notify("copy.test", from, None).await, "no NOERROR");
    ended_held(&running, 2).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Loaded, "{detail}");
    assert!(detail.ends_with("gave serial 11 by IXFR"), "{detail}");
    assert_eq!((a.relay.accepts(), b.relay.accepts()), (1, 1));
}

/// A NOTIFY from B waits while a try runs, and a revision then moves B to another port of its
/// host. A NOTIFY from A after it does not take B's place: the sender that waits is the primary at
/// its host, now at its new port, so the next try asks B there first and loads 11. Break: a sender
/// that waits kept only at its old port (A answers 10 and the copy is current).
#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)]
async fn a_sender_that_waits_keeps_its_place_when_its_port_moves() {
    let (authority, clients) = trusted();
    let (first, second) = (source(10).await, source(11).await);
    let a = TlsPrimary::start(ip(2), &first, dot(&authority)).await;
    let b = TlsPrimary::start(ip(3), &second, dot(&authority)).await;
    let moved = TlsPrimary::start(ip(3), &second, dot(&authority)).await;
    let _still = Still::hold();
    let running = started_xot(
        &[("copy.test", encrypted(&[a.entry(), b.entry()], ""))],
        clients,
    );
    ended_held(&running, 1).await;
    let shared = Arc::clone(&running.shared);
    let ending = shared.hooks.hold_try_end.lock().await;
    past_the_next_check(&running).await;
    soon("the second try of A", || a.relay.accepts() == 2).await;
    let turns = || shared.hooks.turns.load(Ordering::SeqCst);
    let before = turns();
    let from_b = SocketAddr::new(b.relay.address.ip(), 40_000);
    assert!(
        running.notify("copy.test", from_b, None).await,
        "no NOERROR"
    );
    soon("the turn that takes the NOTIFY", || turns() > before).await;
    let follows = shared.hooks.follows.load(Ordering::SeqCst);
    let text = encrypted(&[a.entry(), moved.entry()], "");
    running.revise(
        "moved",
        Payload::ReplaceFile {
            path: meta_path("copy.test"),
            content: text,
        },
    );
    soon("the revision followed", || {
        shared.hooks.follows.load(Ordering::SeqCst) > follows
    })
    .await;
    let before = turns();
    let from_a = SocketAddr::new(a.relay.address.ip(), 40_000);
    assert!(
        running.notify("copy.test", from_a, None).await,
        "no NOERROR"
    );
    soon("the turn that takes the NOTIFY", || turns() > before).await;
    drop(ending);
    ended_held(&running, 3).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Loaded, "{detail}");
    assert_eq!(
        detail,
        format!("{} gave serial 11 by IXFR", moved.relay.address)
    );
    assert_eq!(b.relay.accepts(), 0);
}

/// An entry as the zone writes it, read.
fn entry_of(text: &str) -> EncryptedPrimary {
    EncryptedPrimary::parse(text).unwrap()
}

/// Each reason of a link that failed reads in the detail as the primary once, the reason and its
/// words. Breaks: words that name the primary (the address twice); each link failure as words of
/// its own (no reason).
#[tokio::test(start_paused = true)]
async fn each_failed_link_reads_with_its_reason() {
    let (authority, clients) = trusted();
    let pin = dns_proto::KeyPin::new([7; 32]);
    let with = |change: fn(&mut Setup)| {
        let mut setup = dot(&authority);
        change(&mut setup);
        setup
    };
    let cases: [(&str, Setup, String); 5] = [
        (
            "tls-pin",
            dot(&authority),
            format!("primary_pins = [\"{pin}\"]\n"),
        ),
        (
            "tls-no-identity",
            dot(&authority),
            String::from("primary_client_certificate = true\n"),
        ),
        (
            "tls-client-certificate",
            with(|setup| setup.clients = Clients::Required),
            String::new(),
        ),
        ("tls-alpn", with(|setup| setup.alpn = None), String::new()),
        (
            "tls-handshake",
            with(|setup| setup.versions = TLS12),
            String::new(),
        ),
    ];
    for (reason, setup, more) in cases {
        let source = source(10).await;
        let primary = TlsPrimary::start(ip(2), &source, setup).await;
        let text = encrypted(&[primary.entry()], &more);
        let still = Still::hold();
        let running = started_xot(&[("copy.test", text)], clients.clone());
        ended_held(&running, 1).await;
        drop(still);
        let (outcome, _, detail, _) = running.last("copy.test");
        assert_eq!(outcome, CopyOutcome::Failed, "{reason}: {detail}");
        let address = primary.relay.address.to_string();
        assert!(
            detail.starts_with(&format!("{address}: {reason}, ")),
            "{reason}: {detail}"
        );
        assert_eq!(detail.matches(&address).count(), 1, "{detail}");
        assert!(source.asked_of("copy.test").is_empty(), "{reason}");
        if reason == "tls-no-identity" {
            assert_eq!(primary.relay.accepts(), 0, "a dial with no identity");
        }
        assert_eq!(primary.relay.udp(), 0);
    }
}

/// The entries at the host of the sender go first, in the order of the file, by the host as a zone
/// matches the sender of a NOTIFY and never by the port: `tls://B:853` and `quic://B:8853` both
/// move. An entry in the mapped IPv6 form moves for its IPv4 sender, and a global IPv6 sender with
/// a scope id moves its entry, as the zone drops that scope (no entry is link-local). A sender is
/// the first primary at its host. The plain order asks a repeated sender once. Breaks: a match by
/// the whole address (the QUIC entry of B stays behind A); no canonical form (the mapped entry
/// stays, and so does the scoped one); the plain helper changed to keep each repeat.
#[test]
fn the_entries_of_the_sender_go_first_by_its_host() {
    let a = entry_of("tls://primary.test:853 (127.0.0.2)");
    let b_tls = entry_of("tls://primary.test:853 (127.0.0.3)");
    let b_quic = entry_of("quic://primary.test:8853 (127.0.0.3)");
    let entries = [a.clone(), b_tls.clone(), b_quic.clone()];
    let from_b = SocketAddr::from(([127, 0, 0, 3], 40_000));
    assert_eq!(
        entries_first(&entries, Some(from_b)),
        vec![b_tls, b_quic, a.clone()]
    );
    assert_eq!(entries_first(&entries, None), entries.to_vec());
    let elsewhere = SocketAddr::from(([127, 0, 0, 9], 853));
    assert_eq!(entries_first(&entries, Some(elsewhere)), entries.to_vec());
    let six =
        |ip: &str, scope| SocketAddr::V6(SocketAddrV6::new(ip.parse().unwrap(), 853, 0, scope));
    let global = entry_of("tls://primary.test:853 (2001:db8::3)");
    let mixed = [a.clone(), global.clone()];
    assert_eq!(
        entries_first(&mixed, Some(six("2001:db8::3", 2))),
        vec![global, a.clone()]
    );
    let mapped = entry_of("tls://primary.test:853 (::ffff:127.0.0.3)");
    let mixed = [a.clone(), mapped.clone()];
    assert_eq!(
        entries_first(&mixed, Some(from_b)),
        vec![mapped.clone(), a.clone()]
    );
    let primaries = [*a.address(), *mapped.address()];
    assert_eq!(primary_at(&primaries, from_b), Some(*mapped.address()));
    assert_eq!(primary_at(&primaries, elsewhere), None);
    let (x, y, z) = (
        SocketAddr::from(([127, 0, 0, 2], 53)),
        SocketAddr::from(([127, 0, 0, 3], 53)),
        SocketAddr::from(([127, 0, 0, 4], 53)),
    );
    assert_eq!(sender_first(&[y, x, z, x], Some(x)), vec![x, y, z]);
}

/// The lines of a zone that shows the client identity and waits an hour before a retry, so only a
/// wake of the identity can start its next try.
const WAITS: &str = "primary_client_certificate = true\nmin_retry = 3600\nmax_retry = 7200\n";

/// A task of `copy.test` over the entry of `primary`, with `more`, whose identity wake is the one of
/// the test.
fn waking(
    primary: &TlsPrimary,
    more: &str,
    clients: &XotClients,
) -> (Running, tokio::sync::watch::Sender<u64>) {
    let (wake, watched) = tokio::sync::watch::channel(0);
    let text = encrypted(&[primary.entry()], more);
    let running = started_over(
        &[("copy.test", text)],
        move |hooks, _| *hooks.identity_wake.lock().unwrap() = Some(watched),
        None,
        Some(clients.clone()),
    );
    (running, wake)
}

/// A fake of DoT that shows a leaf of `authority` and asks for a client certificate.
fn asking(authority: &Authority) -> Setup {
    let mut setup = dot(authority);
    setup.clients = Clients::Asked;
    setup
}

/// Show `key` to `clients`, and move the wake, as the binary does at a show of a key.
fn show(clients: &XotClients, wake: &tokio::sync::watch::Sender<u64>, key: &Cert) {
    clients.show(Some(key.certified()));
    wake.send_modify(|value| *value += 1);
}

/// No further try ends within a short wait with the clock held.
async fn no_more_tries(running: &Running, count: usize) {
    for _ in 0..100 {
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(3));
    }
    assert_eq!(running.ended(), count, "a try more");
}

/// (Under a paused clock.) A zone that shows the client identity with no key in force fails
/// `tls-no-identity` and dials nothing, and its retry is an hour away. A show of a key and its wake
/// start its next try at once, with no time passing, and the try shows the pin of the key. Break:
/// the task ignores the identity wake (no second try).
#[tokio::test(start_paused = true)]
async fn a_key_shown_starts_at_once_a_zone_that_waited_for_it() {
    let (authority, clients) = trusted();
    let source = source(10).await;
    let primary = TlsPrimary::start(ip(2), &source, asking(&authority)).await;
    let still = Still::hold();
    let (running, wake) = waking(&primary, WAITS, &clients);
    ended_held(&running, 1).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed, "{detail}");
    assert!(detail.contains("tls-no-identity"), "{detail}");
    assert_eq!(primary.relay.accepts(), 0, "a dial with no identity");
    let key = self_signed(&["client.test"]);
    show(&clients, &wake, &key);
    ended_held(&running, 2).await;
    drop(still);
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Loaded, "{detail}");
    assert_eq!(primary.fake.seen(1).await[0].client_pin, Some(key.pin()));
}

/// (Under a paused clock.) A key shown while a try that failed for want of one is held at its
/// end brings one more try at once, which loads. Break: no check of the wake at the end of a
/// try (the zone waits for a show that already came).
#[tokio::test(start_paused = true)]
async fn a_key_shown_during_the_try_brings_one_more_try() {
    let (authority, clients) = trusted();
    let source = source(10).await;
    let primary = TlsPrimary::start(ip(2), &source, asking(&authority)).await;
    let still = Still::hold();
    let (running, wake) = {
        let (wake, watched) = tokio::sync::watch::channel(0);
        let text = encrypted(&[primary.entry()], WAITS);
        let running = started_over(
            &[("copy.test", text)],
            move |hooks, _| {
                *hooks.identity_wake.lock().unwrap() = Some(watched);
            },
            None,
            Some(clients.clone()),
        );
        (running, wake)
    };
    let ending = running.shared.hooks.hold_try_end.lock().await;
    soon("the try failed its link", || {
        running.shared.hooks.link_ends.load(Ordering::SeqCst) >= 1
    })
    .await;
    let key = self_signed(&["client.test"]);
    show(&clients, &wake, &key);
    no_more_tries(&running, 0).await;
    drop(ending);
    ended_held(&running, 2).await;
    drop(still);
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Loaded, "{detail}");
}

/// (Under a paused clock.) A wake starts nothing for a zone that did not wait for the key: one
/// that shows no client certificate and fails for another reason, here a pin of another key.
/// Break: a wake makes each zone due (a try more).
#[tokio::test(start_paused = true)]
async fn a_wake_starts_nothing_for_a_zone_that_did_not_wait_for_the_key() {
    let (authority, clients) = trusted();
    let source = source(10).await;
    let primary = TlsPrimary::start(ip(2), &source, asking(&authority)).await;
    let still = Still::hold();
    let more = format!(
        "primary_pins = [\"{}\"]\nmin_retry = 3600\nmax_retry = 7200\n",
        dns_proto::KeyPin::new([7; 32])
    );
    let (running, wake) = waking(&primary, &more, &clients);
    ended_held(&running, 1).await;
    let (_, _, detail, _) = running.last("copy.test");
    assert!(detail.contains("tls-pin"), "{detail}");
    show(&clients, &wake, &self_signed(&["client.test"]));
    no_more_tries(&running, 1).await;
    drop(still);
}

/// (Under a paused clock.) A zone waited for the key, and the wake starts its try, which is
/// held at its end after it loaded. A second wake while it is held brings no further try: the try
/// started after the first show, so it read the key. Break: a wake makes each zone due (a try
/// more after the second wake).
#[tokio::test(start_paused = true)]
async fn a_try_that_works_during_a_wake_gets_no_extra_try() {
    let (authority, clients) = trusted();
    let source = source(10).await;
    let primary = TlsPrimary::start(ip(2), &source, asking(&authority)).await;
    let still = Still::hold();
    let (running, wake) = waking(&primary, WAITS, &clients);
    ended_held(&running, 1).await;
    let ending = running.shared.hooks.hold_try_end.lock().await;
    show(&clients, &wake, &self_signed(&["client.test"]));
    soon("the second try linked", || primary.relay.accepts() >= 1).await;
    show(&clients, &wake, &self_signed(&["client.test"]));
    drop(ending);
    ended_held(&running, 2).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Loaded, "{detail}");
    no_more_tries(&running, 2).await;
    drop(still);
}

/// (Under a paused clock.) A revision moves the channel of the zone while its try, which then
/// fails `tls-no-identity`, is held at its end: the try of the old channel arms no wake, and the
/// zone tries for its revision alone. The revision turns the client certificate off, so its try
/// loads with none, and a later wake starts no extra try.
#[tokio::test(start_paused = true)]
async fn a_try_of_an_old_channel_arms_no_wake() {
    let (authority, clients) = trusted();
    let source = source(10).await;
    let primary = TlsPrimary::start(ip(2), &source, asking(&authority)).await;
    let still = Still::hold();
    let (running, wake) = waking(&primary, WAITS, &clients);
    let ending = running.shared.hooks.hold_try_end.lock().await;
    soon("the try failed its link", || {
        running.shared.hooks.link_ends.load(Ordering::SeqCst) >= 1
    })
    .await;
    running.revise(
        "uncertified",
        Payload::ReplaceFile {
            path: meta_path("copy.test"),
            content: encrypted(&[primary.entry()], "min_retry = 3600\nmax_retry = 7200\n"),
        },
    );
    soon("the follow of the revision", || {
        running.shared.hooks.follows.load(Ordering::SeqCst) >= 2
    })
    .await;
    drop(ending);
    ended_held(&running, 2).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Loaded, "{detail}");
    assert_eq!(primary.fake.seen(1).await[0].client_pin, None);
    show(&clients, &wake, &self_signed(&["client.test"]));
    no_more_tries(&running, 2).await;
    drop(still);
}

/// (Under a paused clock.) A try that misses the key at A, and links to B with a key shown
/// meanwhile, arms no wake when B fails: a link went out. The test holds both places of B, so the
/// try waits for B after A failed for want of a key. It shows a key, lets the places go, and B,
/// which shows a key that the pins do not hold, fails `tls-pin`. No try more follows. Break: arm
/// where any link failed for want of a key (a try more at once).
#[tokio::test(start_paused = true)]
async fn a_try_that_sent_at_b_after_a_show_arms_no_wake() {
    let (authority, clients) = trusted();
    let source = source(10).await;
    let (a_leaf, b_leaf) = (authority.issue(&[NAME]), authority.issue(&[NAME]));
    let setup = |leaf: &Cert| {
        let mut setup = Setup::dot(leaf.certified());
        setup.clients = Clients::Asked;
        setup
    };
    let a = TlsPrimary::start(ip(2), &source, setup(&a_leaf)).await;
    let b = TlsPrimary::start(ip(3), &source, setup(&b_leaf)).await;
    let still = Still::hold();
    let (wake, watched) = tokio::sync::watch::channel(0);
    let text = encrypted(
        &[a.entry(), b.entry()],
        &format!("primary_pins = [\"{}\"]\n{WAITS}", a_leaf.pin()),
    );
    let running = started_over(
        &[("copy.test", text)],
        move |hooks, _| *hooks.identity_wake.lock().unwrap() = Some(watched),
        None,
        Some(clients.clone()),
    );
    let until = Instant::now() + Duration::from_secs(3600);
    let places = &running.shared.places;
    let held = [
        places
            .take(b.relay.address, until)
            .await
            .expect("a place of B"),
        places
            .take(b.relay.address, until)
            .await
            .expect("a place of B"),
    ];
    soon("the link to A ended", || {
        running.shared.hooks.link_ends.load(Ordering::SeqCst) >= 1
    })
    .await;
    assert_eq!(a.relay.accepts(), 0, "a dial of A with no identity");
    show(&clients, &wake, &self_signed(&["client.test"]));
    no_more_tries(&running, 0).await;
    drop(held);
    ended_held(&running, 1).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed, "{detail}");
    assert!(detail.contains("tls-no-identity"), "{detail}");
    assert!(detail.contains("tls-pin"), "{detail}");
    assert_eq!(b.relay.accepts(), 1, "B was not dialed");
    no_more_tries(&running, 1).await;
    drop(still);
}
