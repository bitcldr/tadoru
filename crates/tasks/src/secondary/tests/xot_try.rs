//! A try over encrypted primaries: an entry that fails moves the try to the next one and never to
//! plain DNS, no octet of a client shows the zone in clear, a NOTIFY from an encrypted primary
//! puts its entries first, each reason of a failed link reads in the detail, and a refusal fails
//! the primary with no AXFR after it.

use std::net::SocketAddrV6;

use dns_proto::{Rcode, RecordType};
use resolver::testing::xot::{CONNECT_WAIT, Clients, Setup, TLS12, self_signed};
use tadoru_core::EncryptedPrimary;
use tokio::time::Instant;

use super::super::notified::{entries_first, primary_at, sender_first};
use super::xot::*;
use super::*;

/// Each connection of `relay` starts with the header of a record of TLS, and none shows the apex.
fn encrypted_on_the_wire(relay: &TcpRelay) {
    for accepted in relay.accepted() {
        let octets = accepted.octets();
        assert_eq!(octets.get(..2), Some(&[0x16, 0x03][..]), "not TLS");
        assert!(!shows(&octets, "copy.test"), "the apex in clear");
    }
}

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

/// (The task line.) A refusal fails the primary, with no AXFR after it, and B loads. A gave serial
/// 10 at the first try. Then, each in a try of its own while B holds the serial of A: (a) A
/// answers the IXFR REFUSED in one whole first frame; (b) A answers an IXFR whose differences do
/// not apply to the copy; (c) A refuses the SOA query. A's connection of each try saw no AXFR: 2
/// queries in (a) and (b), and 1 in (c). The detail names the refusal or the fault for A. Break:
/// let the loop of a plain try ask the AXFR after an answer that gave no copy (in (a) A sees an
/// AXFR as its third query and loads).
#[tokio::test(start_paused = true)]
async fn a_refusal_fails_the_primary_with_no_axfr() {
    let (authority, clients) = trusted();
    let (first, second) = (source(10).await, source(10).await);
    let a = TlsPrimary::start(ip(2), &first, dot(&authority)).await;
    let b = TlsPrimary::start(ip(3), &second, dot(&authority)).await;
    let entries = [a.entry(), b.entry()];
    let _still = Still::hold();
    let running = started_xot(&[("copy.test", encrypted(&entries, ""))], clients);
    ended_held(&running, 1).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    let cases: [Refusal; 3] = [
        (
            "answered the IXFR with REFUSED",
            11,
            |served| {
                served.ixfr_code = Some(Rcode::REFUSED);
            },
            2,
        ),
        (
            "the differences of an IXFR do not apply to the copy",
            12,
            |served| {
                served.ixfr_code = None;
                served.ixfr = super::primary::Ixfr::Deleting(5);
            },
            2,
        ),
        (
            "refused the SOA query over the link",
            13,
            |served| {
                served.ixfr = super::primary::Ixfr::Whole;
                served.refused = true;
            },
            1,
        ),
    ];
    for (at, (words, serial, change, queries)) in cases.into_iter().enumerate() {
        first.set("copy.test", |served| {
            served.serial = serial;
            change(served);
        });
        second.set("copy.test", |served| served.serial = serial);
        past_the_next_check(&running).await;
        ended_held(&running, at + 2).await;
        let (outcome, _, detail, _) = running.last("copy.test");
        assert_eq!(outcome, CopyOutcome::Loaded, "{words}: {detail}");
        assert!(
            detail.starts_with(&b.relay.address.to_string()),
            "{words}: {detail}"
        );
        let failed = format!("{}: {words}", a.relay.address);
        assert!(detail.contains(&failed), "{detail}");
        assert_eq!(a.relay.accepts(), at + 2, "{words}");
        soon("the end of A's connection", || {
            a.fake.seen_now().len() == at + 2
        })
        .await;
        let seen = a.fake.seen_now();
        assert_eq!(seen[at + 1].queries.len(), queries, "{words}");
        assert_eq!(running.served("copy.test"), (Some(serial), None));
    }
    let asked = first.asked_of("copy.test");
    assert_eq!(
        asked
            .iter()
            .filter(|(_, qtype)| *qtype == RecordType::AXFR)
            .count(),
        1,
        "A was asked an AXFR after its first: {asked:?}"
    );
}

/// A refusal of A: its words, the serial of both primaries, the change of A, and the queries
/// that A's connection saw.
type Refusal = (&'static str, u32, fn(&mut Served), usize);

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
