//! The fallbacks of a try over TLS and QUIC: the AXFR on the same link after an IXFR refused in
//! one whole first frame, the transfer on the same link after a refused SOA query, and the AXFR on
//! one new link to the same entry after a copy of an IXFR that this side refused. The detail keeps
//! each refusal that the try passed by, with its Extended DNS Error, and the log does not count it
//! as a failure of signatures. No fallback asks over plain DNS or another primary. A new link that
//! fails, that a revision stops or that gets no place ends that primary, with no second new link,
//! and counts its transfer as a plain transfer counts its socket.

use std::sync::atomic::Ordering;

use config::Payload;
use dns_proto::{Rcode, RecordType};

use super::super::attempt::Way;
use super::primary::{Answer, Ixfr, Tsig};
use super::xot::*;
use super::*;

/// The text of the Extended DNS Error of each refusal, with a character outside ASCII.
const TEXT: &str = "no transfer from here, \u{e9}";

/// The words of [`TEXT`] in a detail: the code with its name, and the text escaped.
const SHOWN: &str = "the Extended DNS Error 18 (Prohibited): no transfer from here, \\xc3\\xa9";

/// The AXFR of the SOA, the AXFR, and the like, as `asked_of` lists them over TLS.
fn over_tls(types: &[RecordType]) -> Vec<(&'static str, RecordType)> {
    types.iter().map(|&qtype| ("tls", qtype)).collect()
}

/// No octet of a client of `relay` went in clear, and its guard of UDP heard nothing.
fn never_plain(relay: &TcpRelay) {
    assert_eq!(relay.udp(), 0, "plain UDP to a TLS entry");
    encrypted_on_the_wire(relay);
}

/// An IXFR answered REFUSED in one whole first frame, with an Extended DNS Error, asks the AXFR
/// on the same link: one accept, and three queries on it. The copy loads by AXFR, and the detail
/// keeps the refusal with the code and the escaped text of its error. Break: a new link for the
/// AXFR (2 accepts in the try).
#[tokio::test(start_paused = true)]
async fn a_refused_ixfr_asks_the_axfr_on_the_same_link() {
    let (authority, clients) = trusted();
    let source = source(10).await;
    let a = TlsPrimary::start(ip(2), &source, dot(&authority)).await;
    let _still = Still::hold();
    let running = started_xot(&[("copy.test", encrypted(&[a.entry()], ""))], clients);
    ended_held(&running, 1).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    source.set("copy.test", |served| {
        served.serial = 11;
        served.ixfr_code = Some(Rcode::REFUSED);
        served.extended = Some((18, TEXT));
    });
    past_the_next_check(&running).await;
    ended_held(&running, 2).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Axfr),
        "{detail}"
    );
    let address = a.relay.address;
    let expected = format!(
        "{address} gave serial 11 by AXFR; before it {address}: answered the IXFR with REFUSED, \
         with {SHOWN}"
    );
    assert_eq!(detail, expected);
    assert_eq!(a.relay.accepts(), 2, "a new link for the AXFR");
    soon("the end of the second connection", || {
        a.fake.seen_now().len() == 2
    })
    .await;
    assert_eq!(a.fake.seen_now()[1].queries.len(), 3);
    let asked = [
        RecordType::SOA,
        RecordType::AXFR,
        RecordType::SOA,
        RecordType::IXFR,
        RecordType::AXFR,
    ];
    assert_eq!(source.asked_of("copy.test"), over_tls(&asked));
    assert_eq!(running.served("copy.test"), (Some(11), None));
    never_plain(&a.relay);
}

/// The same over QUIC: the AXFR goes on a new stream of the same connection, so the fake saw one
/// connection with three streams, and no datagram shows the apex. On the real clock, as quinn
/// needs. Break: a new link for the AXFR (two connections).
#[tokio::test]
async fn a_refused_ixfr_over_quic_asks_the_axfr_on_the_same_connection() {
    let (authority, clients) = trusted();
    let source = source(10).await;
    let quic = QuicPrimary::start(ip(2), &source, dot(&authority)).await;
    // The task has no clients, so its own tries end at once and send nothing.
    let running = started(&[("copy.test", encrypted(&[quic.entry()], ""))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    let client = resolver::UpstreamClient::new;
    let (tried, _) = joined(direct(&running, client(), clients.clone(), Way::Checked)).await;
    assert_eq!(tried.outcome, CopyOutcome::Loaded, "{}", tried.detail());
    source.set("copy.test", |served| {
        served.serial = 11;
        served.ixfr_code = Some(Rcode::REFUSED);
        served.extended = Some((18, TEXT));
    });
    let (tried, _) = joined(direct(&running, client(), clients, Way::Checked)).await;
    assert_eq!(
        (tried.outcome, tried.transfer, tried.serial),
        (
            CopyOutcome::Loaded,
            CopyTransferKind::Axfr,
            Some(dns_proto::Serial::new(11))
        ),
        "{}",
        tried.detail()
    );
    let refusal = format!("answered the IXFR with REFUSED, with {SHOWN}");
    assert!(tried.detail().ends_with(&refusal), "{}", tried.detail());
    let seen = quic.fake.seen(2).await;
    assert_eq!(seen.len(), 2, "a new connection for the AXFR");
    assert_eq!(seen[1].queries.len(), 3);
    let datagrams = quic.relay.datagrams();
    assert!(!datagrams.is_empty());
    assert!(
        !datagrams
            .iter()
            .any(|datagram| shows(datagram, "copy.test"))
    );
    assert_eq!(quic.relay.tcp(), 0, "plain TCP to the QUIC entry");
}

/// A copy that this side refused asks the AXFR on one new link to the same entry, and never a
/// third. Entries A and B, the copy at 10 from A. (a) A answers an IXFR whose differences do not
/// apply to the copy. A takes a second connection, which carries the AXFR alone, and the copy
/// loads from A, with the refused copy in the detail. B gets nothing. (b) The same, where A closes
/// its side with its close-notify after the IXFR, as a primary with a short idle timeout does. A
/// zone with A alone loads in the form of (b) too. Each connection is TLS, with nothing in clear.
/// Breaks: the AXFR on the link of the IXFR, kept through the build (one connection in (a), and B
/// loads in (b)); no new link (B loads); a second new link, where the new link asks the IXFR again
/// (a third connection); the AXFR over plain DNS to the entry (the apex in clear at the relay).
#[tokio::test(start_paused = true)]
async fn a_refused_copy_loads_over_one_new_link_to_the_same_entry() {
    let (authority, clients) = trusted();
    let (first, second) = (source(10).await, source(10).await);
    let a = TlsPrimary::start(ip(2), &first, dot(&authority)).await;
    let b = TlsPrimary::start(ip(3), &second, dot(&authority)).await;
    let _still = Still::hold();
    let entries = [a.entry(), b.entry()];
    let running = started_xot(&[("copy.test", encrypted(&entries, ""))], clients.clone());
    ended_held(&running, 1).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    let address = a.relay.address;
    for (at, (serial, closes)) in [(12, None), (13, Some(RecordType::IXFR))]
        .into_iter()
        .enumerate()
    {
        first.set("copy.test", |served| {
            served.serial = serial;
            served.ixfr = Ixfr::Deleting(5);
            served.closes_after = closes;
        });
        second.set("copy.test", |served| served.serial = serial);
        past_the_next_check(&running).await;
        ended_held(&running, at + 2).await;
        let (outcome, transfer, detail, _) = running.last("copy.test");
        assert_eq!(
            (outcome, transfer),
            (CopyOutcome::Loaded, CopyTransferKind::Axfr),
            "{closes:?}: {detail}"
        );
        let expected = format!(
            "{address} gave serial {serial} by AXFR; before it {address}: the differences of an \
             IXFR do not apply to the copy: "
        );
        assert!(detail.starts_with(&expected), "{closes:?}: {detail}");
        let connections = 1 + 2 * (at + 1);
        assert_eq!(a.relay.accepts(), connections, "{closes:?}");
        soon("the end of the connections of A", || {
            a.fake.seen_now().len() == connections
        })
        .await;
        let seen = a.fake.seen_now();
        let (ixfr, axfr) = (&seen[connections - 2], &seen[connections - 1]);
        assert_eq!(
            (ixfr.queries.len(), axfr.queries.len()),
            (2, 1),
            "{closes:?}"
        );
        assert_eq!(running.served("copy.test"), (Some(serial), None));
    }
    assert_eq!(b.relay.accepts(), 0, "B was asked");
    never_plain(&a.relay);

    let lone = source(10).await;
    let only = TlsPrimary::start(ip(4), &lone, dot(&authority)).await;
    let running = started_xot(&[("copy.test", encrypted(&[only.entry()], ""))], clients);
    ended_held(&running, 1).await;
    lone.set("copy.test", |served| {
        served.serial = 12;
        served.ixfr = Ixfr::Deleting(5);
        served.closes_after = Some(RecordType::IXFR);
    });
    past_the_next_check(&running).await;
    ended_held(&running, 2).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Loaded, "{detail}");
    assert_eq!(running.served("copy.test"), (Some(12), None));
    assert_eq!(only.relay.accepts(), 3);
    never_plain(&only.relay);
}

/// An IXFR refused in one whole first frame, after which A closes the link: the link is still
/// open by its own state, so the AXFR goes on it and fails at its I/O, and the try moves to B with
/// no second dial of A. Each transfer is held at its call: the second call is the AXFR of A, while
/// B has no accept, and the relay of A then records the octets of the AXFR after A closed. Breaks:
/// a new link to A after the failure (A takes 2 connections in the try); the refused IXFR as a
/// failure of A (the second call is at B).
#[tokio::test(start_paused = true)]
async fn a_refused_ixfr_whose_link_closed_fails_at_its_next_send() {
    let (authority, clients) = trusted();
    let (first, second) = (source(10).await, source(10).await);
    let a = TlsPrimary::start(ip(2), &first, dot(&authority)).await;
    let b = TlsPrimary::start(ip(3), &second, dot(&authority)).await;
    let _still = Still::hold();
    let entries = [a.entry(), b.entry()];
    let running = started_xot(&[("copy.test", encrypted(&entries, ""))], clients);
    ended_held(&running, 1).await;
    first.set("copy.test", |served| {
        served.serial = 11;
        served.ixfr_code = Some(Rcode::REFUSED);
        served.closes_after = Some(RecordType::IXFR);
    });
    second.set("copy.test", |served| served.serial = 11);
    let hooks = &running.shared.hooks;
    let calls = hooks.transfer_calls.load(Ordering::SeqCst);
    let held = hooks.before_transfer.lock().await;
    past_the_next_check(&running).await;
    soon("the IXFR of A at its call", || {
        hooks.transfer_calls.load(Ordering::SeqCst) == calls + 1
    })
    .await;
    drop(held);
    let held = hooks.before_transfer.lock().await;
    soon("the second transfer at its call", || {
        hooks.transfer_calls.load(Ordering::SeqCst) == calls + 2
    })
    .await;
    assert_eq!(b.relay.accepts(), 0, "the second transfer went to B");
    soon("the close of A", || a.fake.seen_now().len() == 2).await;
    let before = a.relay.accepted()[1].octets().len();
    drop(held);
    let held = hooks.before_transfer.lock().await;
    soon("the transfer of B at its call", || {
        hooks.transfer_calls.load(Ordering::SeqCst) == calls + 3
    })
    .await;
    // A query is padded to 128 octets, so more than a close alert of TLS went out.
    soon("the AXFR on the closed link at the relay of A", || {
        a.relay.accepted()[1].octets().len() > before + 100
    })
    .await;
    drop(held);
    ended_held(&running, 2).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Loaded, "{detail}");
    assert!(detail.starts_with(&b.relay.address.to_string()), "{detail}");
    let refusal = format!("{}: answered the IXFR with REFUSED", a.relay.address);
    assert!(detail.contains(&refusal), "{detail}");
    assert_eq!(a.relay.accepts(), 2, "a second dial of A");
    assert_eq!(b.relay.accepts(), 1);
    never_plain(&a.relay);
}

/// An IXFR whose answer starts and then says REFUSED in a later frame leaves the link broken: A
/// fails once, in words that name REFUSED, with no AXFR and no new link, and B loads. Breaks: the
/// AXFR after it on the broken link (the words of a broken link in place of REFUSED); a new link
/// for that AXFR (A takes 2 connections in the try).
#[tokio::test(start_paused = true)]
async fn a_refusal_in_a_later_frame_fails_the_primary_with_no_new_link() {
    let (authority, clients) = trusted();
    let (first, second) = (source(10).await, source(10).await);
    let a = TlsPrimary::start(ip(2), &first, dot(&authority)).await;
    let b = TlsPrimary::start(ip(3), &second, dot(&authority)).await;
    let _still = Still::hold();
    let entries = [a.entry(), b.entry()];
    let running = started_xot(&[("copy.test", encrypted(&entries, ""))], clients);
    ended_held(&running, 1).await;
    first.set("copy.test", |served| {
        served.serial = 11;
        served.ixfr = Ixfr::RefusedLater;
    });
    second.set("copy.test", |served| served.serial = 11);
    past_the_next_check(&running).await;
    ended_held(&running, 2).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Loaded, "{detail}");
    assert!(detail.starts_with(&b.relay.address.to_string()), "{detail}");
    let failures: Vec<&str> = detail
        .split("; ")
        .filter(|failure| failure.contains(&a.relay.address.to_string()))
        .collect();
    assert_eq!(failures.len(), 1, "{detail}");
    assert!(failures[0].contains("REFUSED"), "{detail}");
    assert!(!failures[0].contains("earlier exchange"), "{detail}");
    assert_eq!(a.relay.accepts(), 2, "a new link to A");
    soon("the end of A's connection", || a.fake.seen_now().len() == 2).await;
    assert_eq!(a.fake.seen_now()[1].queries.len(), 2);
    never_plain(&a.relay);
}

/// A refused SOA query, with an Extended DNS Error, asks the transfer on the same link. With no
/// copy, the AXFR loads. With the copy at the serial of the primary, the answer of the SOA alone
/// to the IXFR is the check, so the copy is current. With the primary ahead and its IXFR refused
/// too, the AXFR loads on the same link, and the detail keeps both refusals. Each try takes one
/// connection, and each detail names the code and the escaped text. Breaks: the refused SOA as a
/// failure of the primary (nothing loads, and the copy is not current); no note of a refusal that
/// the try passed by (no code 18 in the detail).
#[tokio::test(start_paused = true)]
async fn a_refused_soa_query_asks_the_transfer_on_the_same_link() {
    let (authority, clients) = trusted();
    let source = source(10).await;
    source.set("copy.test", |served| {
        served.soa_refused = true;
        served.extended = Some((18, TEXT));
        served.ixfr = Ixfr::Alone(10);
    });
    let a = TlsPrimary::start(ip(2), &source, dot(&authority)).await;
    let address = a.relay.address;
    let refused = format!("{address}: refused the SOA query over the link, with {SHOWN}");
    let _still = Still::hold();
    let running = started_xot(&[("copy.test", encrypted(&[a.entry()], ""))], clients);
    ended_held(&running, 1).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Axfr),
        "{detail}"
    );
    assert_eq!(
        detail,
        format!("{address} gave serial 10 by AXFR; before it {refused}")
    );

    past_the_next_check(&running).await;
    ended_held(&running, 2).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Current, "{detail}");
    assert_eq!(
        detail,
        format!("{address} holds serial 10, so the copy is current; before it {refused}")
    );

    source.set("copy.test", |served| {
        served.serial = 11;
        served.ixfr_code = Some(Rcode::REFUSED);
    });
    past_the_next_check(&running).await;
    ended_held(&running, 3).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Axfr),
        "{detail}"
    );
    assert_eq!(
        detail,
        format!(
            "{address} gave serial 11 by AXFR; before it {refused}; {address}: answered the IXFR \
             with REFUSED, with {SHOWN}"
        )
    );
    assert_eq!(a.relay.accepts(), 3, "one connection for each try");
    let asked = [
        RecordType::SOA,
        RecordType::AXFR,
        RecordType::SOA,
        RecordType::IXFR,
        RecordType::SOA,
        RecordType::IXFR,
        RecordType::AXFR,
    ];
    assert_eq!(source.asked_of("copy.test"), over_tls(&asked));
    never_plain(&a.relay);
}

/// A refused SOA query, then an IXFR whose MAC is bad: the try fails, the line of the bad
/// signature warns, and the line of the failed refresh is at debug, since the refusal that the
/// try passed by is no failure of its own. Break: the refusal counted among the failures of the
/// try (the line of the failed refresh warns).
#[tokio::test(start_paused = true)]
async fn a_passed_refusal_is_no_failure_of_signatures() {
    let kept = crate::aname::testing::Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::DEBUG));
    let (authority, clients) = trusted();
    let source = source(10).await;
    source.keyed(Tsig {
        keys: keys(),
        drops_unsigned: true,
        ..Tsig::default()
    });
    let a = TlsPrimary::start(ip(2), &source, dot(&authority)).await;
    let text = encrypted(&[a.entry()], &format!("primary_key = \"{KEY}\"\n"));
    let served = Arc::new(arc_swap::ArcSwap::from_pointee(keys()));
    let _still = Still::hold();
    let running = started_over(
        &[("copy.test", text)],
        |_, _| {},
        Some(served),
        Some(clients),
    );
    ended_held(&running, 1).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    source.set("copy.test", |served| {
        served.serial = 11;
        served.soa_refused = true;
    });
    let hooks = &running.shared.hooks;
    let calls = hooks.transfer_calls.load(Ordering::SeqCst);
    let held = hooks.before_transfer.lock().await;
    past_the_next_check(&running).await;
    soon("the IXFR after the refused SOA query", || {
        hooks.transfer_calls.load(Ordering::SeqCst) == calls + 1
    })
    .await;
    source.set_tsig(|tsig| tsig.answer = Answer::BadMac);
    drop(held);
    ended_held(&running, 2).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed, "{detail}");
    let address = a.relay.address;
    assert!(
        detail.starts_with(&format!(
            "{address}: refused the SOA query over the link; {address}: tsig-"
        )),
        "{detail}"
    );
    let log = kept.text();
    assert!(
        log.contains("WARN tadoru::secondary: a peer answered without a valid signature"),
        "{log}"
    );
    assert!(
        log.contains("DEBUG tadoru::secondary: a refresh of a secondary zone failed"),
        "{log}"
    );
    assert!(
        !log.contains("WARN tadoru::secondary: a refresh of a secondary zone failed"),
        "{log}"
    );
}

/// After a refused SOA query and an answer of the SOA alone to the IXFR, the link and its place
/// went back before the check waits at its call of the applier: both places are free, and the
/// fake saw the close-notify of the client. Break: the link of the IXFR kept to the end of the
/// try (1 free).
#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)]
async fn the_link_goes_back_before_the_check_after_a_refused_soa_query() {
    let (authority, clients) = trusted();
    let source = source(10).await;
    source.set("copy.test", |served| {
        served.soa_refused = true;
        served.ixfr = Ixfr::Alone(10);
    });
    let a = TlsPrimary::start(ip(2), &source, dot(&authority)).await;
    let _still = Still::hold();
    let running = started_xot(&[("copy.test", encrypted(&[a.entry()], ""))], clients);
    ended_held(&running, 1).await;
    let shared = Arc::clone(&running.shared);
    let checking = shared.hooks.before_check.lock().unwrap();
    past_the_next_check(&running).await;
    until_stopped("the check at its call", || {
        shared.hooks.checks.load(Ordering::SeqCst) == 1
    })
    .await;
    until_stopped("the end of the second connection", || {
        a.fake.seen_now().len() == 2
    })
    .await;
    assert_eq!(free(&shared.places, a.relay.address), 2, "at the check");
    assert!(a.fake.seen_now()[1].clean_close, "no close-notify");
    drop(checking);
    ended_held(&running, 2).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Current);
}

/// A recorder of the metrics, the default of the thread of the test while it lives.
struct Counted {
    handle: metrics_exporter_prometheus::PrometheusHandle,
    _local: ::metrics::LocalRecorderGuard<'static>,
}

impl Counted {
    fn new() -> Self {
        // The recorder lives to the end of the test run, so the guard can borrow it.
        let builder = metrics_exporter_prometheus::PrometheusBuilder::new();
        let recorder: &'static _ = Box::leak(Box::new(builder.build_recorder()));
        Self {
            handle: recorder.handle(),
            _local: ::metrics::set_default_local_recorder(recorder),
        }
    }

    /// Every series of the transfers in, as the exporter writes them, in sorted order.
    fn transfers(&self) -> Vec<String> {
        let text = self.handle.render();
        let series = text
            .lines()
            .filter(|line| line.starts_with("dns_secondary_transfers_total{"));
        let mut series: Vec<String> = series.map(String::from).collect();
        series.sort();
        series
    }
}

/// The series of the transfers of a try that loaded by AXFR, then a try whose IXFR gave a copy
/// that this side refused, and no transfer after it.
const LOADED_THEN_REFUSED: [&str; 2] = [
    "dns_secondary_transfers_total{kind=\"axfr\",transport=\"tls\",outcome=\"ok\"} 1",
    "dns_secondary_transfers_total{kind=\"ixfr\",transport=\"tls\",outcome=\"build\"} 1",
];

/// Entries A and B, the copy at 12 from A, and A ahead at 13 with an IXFR whose differences do not
/// apply: the try of A held at the call of its AXFR, which comes before its new link. Each
/// transfer is held at its call, and the guard that the test gets holds the AXFR.
async fn at_the_new_link<'r>(
    running: &'r Running,
    first: &Primary,
    second: &Primary,
) -> tokio::sync::MutexGuard<'r, ()> {
    ended_held(running, 1).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    first.set("copy.test", |served| {
        served.serial = 13;
        served.ixfr = Ixfr::Deleting(5);
    });
    second.set("copy.test", |served| served.serial = 13);
    let hooks = &running.shared.hooks;
    let calls = hooks.transfer_calls.load(Ordering::SeqCst);
    let held = hooks.before_transfer.lock().await;
    past_the_next_check(running).await;
    soon("the IXFR of A at its call", || {
        hooks.transfer_calls.load(Ordering::SeqCst) == calls + 1
    })
    .await;
    drop(held);
    let held = hooks.before_transfer.lock().await;
    soon("the AXFR of A at its call", || {
        hooks.transfer_calls.load(Ordering::SeqCst) == calls + 2
    })
    .await;
    held
}

/// A new link after a refused copy that fails moves the try to the next entry, and the entry
/// gets no third dial. Entries A and B: at the AXFR of A, before its new link, the relay of A
/// closes each new connection once its first octets came, so the handshake of the new link fails.
/// A took two connections in the try, and B loads. Break: one more dial of A after its new link
/// failed (A takes three connections in the try).
#[tokio::test(start_paused = true)]
async fn a_failed_new_link_moves_to_the_next_entry_with_no_third_dial() {
    let (authority, clients) = trusted();
    let (first, second) = (source(10).await, source(10).await);
    let a = TlsPrimary::start(ip(2), &first, dot(&authority)).await;
    let b = TlsPrimary::start(ip(3), &second, dot(&authority)).await;
    let _still = Still::hold();
    let entries = [a.entry(), b.entry()];
    let running = started_xot(&[("copy.test", encrypted(&entries, ""))], clients);
    let held = at_the_new_link(&running, &first, &second).await;
    assert_eq!(a.relay.accepts(), 2);
    a.relay.cut();
    drop(held);
    ended_held(&running, 2).await;
    assert_eq!(a.relay.accepts(), 3, "dials of A in the try");
    let (outcome, _, detail, _) = running.last("copy.test");
    let address = a.relay.address;
    assert_eq!(outcome, CopyOutcome::Loaded, "{detail}");
    let loaded = format!("{} gave serial 13 by IXFR; before it ", b.relay.address);
    assert!(detail.starts_with(&loaded), "{detail}");
    let refused = format!("{address}: the differences of an IXFR do not apply to the copy: ");
    assert!(detail.contains(&refused), "{detail}");
    let failures = detail.matches(&address.to_string()).count();
    assert_eq!(failures, 2, "the refused copy and the new link: {detail}");
    assert_eq!(b.relay.accepts(), 1);
    assert_eq!(running.served("copy.test"), (Some(13), None));
    never_plain(&a.relay);
}

/// A revision between the copy that this side refused and the new link ends the try at the gate
/// of that link: other pins published while the AXFR of A waits at its call. The relay of A gets
/// no new connection, the try ends with the words of a revision, B is not asked, and no transfer
/// counts for the AXFR, which nothing sent. Breaks: a gate that always passes at the new link (a
/// third connection of A); a transfer counted for a new link that a revision stopped before its
/// place (an AXFR in the series).
#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)]
async fn a_revision_before_the_new_link_ends_the_try_with_no_dial() {
    let counted = Counted::new();
    let (authority, clients) = trusted();
    let (first, second) = (source(10).await, source(10).await);
    let a = TlsPrimary::start(ip(2), &first, dot(&authority)).await;
    let b = TlsPrimary::start(ip(3), &second, dot(&authority)).await;
    let _still = Still::hold();
    let entries = [a.entry(), b.entry()];
    let running = started_xot(&[("copy.test", encrypted(&entries, ""))], clients);
    let held = at_the_new_link(&running, &first, &second).await;
    // The task follows the revision only once the test lets its read go, so no try of the new
    // revision starts before the end of this one is read.
    let reading = running.shared.hooks.before_read.lock().unwrap();
    let pin = dns_proto::KeyPin::new([7; 32]);
    let content = encrypted(&entries, &format!("primary_pins = [\"{pin}\"]\n"));
    let path = meta_path("copy.test");
    running.revise("pins", Payload::ReplaceFile { path, content });
    drop(held);
    ended_held(&running, 2).await;
    drop(reading);
    assert_eq!(a.relay.accepts(), 2, "a new link after the revision");
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed, "{detail}");
    let address = a.relay.address;
    let withdrawn = format!(
        "{address}: a revision changed how the zone asks its primaries, so nothing more went out"
    );
    assert!(detail.ends_with(&withdrawn), "{detail}");
    assert_eq!(b.relay.accepts(), 0, "B was asked");
    assert_eq!(counted.transfers(), LOADED_THEN_REFUSED);
}

/// A new link after a refused copy that gets no place of its primary in the time of the try sent
/// nothing, so it counts no transfer, as a plain transfer with no place counts none. A alone: at
/// the AXFR of A, the test takes both places of A, and the clock moves past the end of the try.
/// The try fails A for want of a place, with no new connection. Break: a transfer counted for the
/// new link with no place (an AXFR in the series).
#[tokio::test(start_paused = true)]
async fn a_new_link_with_no_place_counts_no_transfer() {
    let counted = Counted::new();
    let (authority, clients) = trusted();
    let (first, second) = (source(10).await, source(10).await);
    let a = TlsPrimary::start(ip(2), &first, dot(&authority)).await;
    let _still = Still::hold();
    let running = started_xot(&[("copy.test", encrypted(&[a.entry()], ""))], clients);
    let held = at_the_new_link(&running, &first, &second).await;
    let (places, until) = (
        &running.shared.places,
        tokio::time::Instant::now() + TRY_LIMIT,
    );
    let _taken = [
        places.take(a.relay.address, until).await.unwrap(),
        places.take(a.relay.address, until).await.unwrap(),
    ];
    drop(held);
    tokio::time::advance(TRY_LIMIT).await;
    ended_held(&running, 2).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed, "{detail}");
    let words = format!(
        "{}: no place of a transfer from the primary came free in the time of the try",
        a.relay.address
    );
    assert!(detail.ends_with(&words), "{detail}");
    assert_eq!(a.relay.accepts(), 2, "a new link with no place");
    assert_eq!(counted.transfers(), LOADED_THEN_REFUSED);
}

/// A new link that failed counts its transfer as a plain transfer counts its socket: a revision,
/// a full socket budget, a source of no address of the family of the primary and a bind of this
/// side are `local`, a wait that ran out is `timeout`, a failure of TLS with a reason that starts with `tls-` is `tls`, and any other failure of the primary or of its
/// connection is `stream`. Break: a full socket budget counted as `stream`.
#[test]
fn a_failed_link_counts_its_class_as_a_plain_transfer_does() {
    use crate::secondary::meters::Ended;
    use resolver::UpstreamError;
    use resolver::xot::LinkFailed;
    let primary: SocketAddr = "192.0.2.1:853".parse().unwrap();
    let address = tadoru_core::Destination::Address(primary);
    let socket = |kind: std::io::ErrorKind| UpstreamError::Socket {
        address: address.clone(),
        source: std::io::Error::from(kind),
    };
    let cases = [
        (LinkFailed::Withdrawn { primary }, Ended::Local),
        (
            LinkFailed::Socket(UpstreamError::NoSocketsLeft { limit: 1 }),
            Ended::Local,
        ),
        (
            LinkFailed::Socket(UpstreamError::NoSource {
                address: address.clone(),
            }),
            Ended::Local,
        ),
        (
            LinkFailed::Socket(socket(std::io::ErrorKind::AddrInUse)),
            Ended::Local,
        ),
        (
            LinkFailed::Socket(UpstreamError::TimedOut {
                address: address.clone(),
            }),
            Ended::Timeout,
        ),
        (
            LinkFailed::Socket(socket(std::io::ErrorKind::ConnectionReset)),
            Ended::Stream,
        ),
        (LinkFailed::Refused { primary }, Ended::Tls),
        (LinkFailed::Pin { primary }, Ended::Tls),
    ];
    for (failed, ended) in cases {
        let class = crate::secondary::attempt::link_class(&failed);
        assert_eq!(class, ended, "{failed}");
    }
}
