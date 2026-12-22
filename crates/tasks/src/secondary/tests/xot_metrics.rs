//! The metric of the transfers in, over TLS and QUIC: each transfer counts once with the
//! `transport` of its link, and a link that fails for a reason of TLS counts the outcome `tls`.
//! A link or a check that fails before the transfer counts no transfer.

use std::sync::atomic::Ordering;

use resolver::xot::LinkFailed;

use super::super::attempt::Way;
use super::metrics::Meters;
use super::primary::Ixfr;
use super::xot::*;
use super::*;
use crate::secondary::attempt::link_class;
use crate::secondary::attempt::linked::transfer_turn;
use crate::secondary::meters::Ended;
use resolver::UpstreamError;
use resolver::xot::XotTransferFailed;

/// A copy that loads over TLS counts `tls` with `ok`, and over QUIC `quic` with `ok`, each once,
/// and no series of `tcp`. Breaks: the label fixed to `tcp`; the label fixed to the scheme of
/// the first entry.
#[tokio::test(start_paused = true)]
async fn each_transport_counts_its_own_transfer() {
    let meters = Meters::new();
    let (authority, clients) = trusted();
    let source = source(10).await;
    let tls = TlsPrimary::start(ip(2), &source, dot(&authority)).await;
    let _still = Still::hold();
    let running = started_xot(&[("copy.test", encrypted(&[tls.entry()], ""))], clients);
    ended_held(&running, 1).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    assert_eq!(meters.over("tls", "axfr", "ok"), 1);
    assert_eq!(
        meters.every_transfer().len(),
        1,
        "{:?}",
        meters.every_transfer()
    );
    assert_eq!(meters.tries("loaded"), 1);
}

/// The same over QUIC, on the real clock that quinn needs.
#[tokio::test]
async fn a_transfer_over_quic_counts_quic() {
    let meters = Meters::new();
    let (authority, clients) = trusted();
    let source = source(10).await;
    let quic = QuicPrimary::start(ip(2), &source, dot(&authority)).await;
    let running = started_xot(&[("copy.test", encrypted(&[quic.entry()], ""))], clients);
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    assert_eq!(meters.over("quic", "axfr", "ok"), 1);
    assert_eq!(
        meters.every_transfer().len(),
        1,
        "{:?}",
        meters.every_transfer()
    );
}

/// An IXFR whose differences do not apply asks the AXFR on one new link, and a refused dial of
/// that new link counts `tls` (the reason `tls-handshake`):
/// the IXFR counts `build`, the AXFR counts `tls`, both over `tls`, and the try fails. Breaks: the
/// failure of the new link as `stream` (no `tls`); no count of the transfer (no `axfr` with
/// `tls`); no count of the try (no `failed`).
#[tokio::test(start_paused = true)]
async fn a_refused_new_link_counts_the_outcome_tls() {
    let meters = Meters::new();
    let (authority, clients) = trusted();
    let source = source(10).await;
    let a = TlsPrimary::start(ip(2), &source, dot(&authority)).await;
    let _still = Still::hold();
    let running = started_xot(&[("copy.test", encrypted(&[a.entry()], ""))], clients);
    ended_held(&running, 1).await;
    source.set("copy.test", |served| {
        served.serial = 12;
        served.ixfr = Ixfr::Deleting(5);
    });
    let hooks = &running.shared.hooks;
    let calls = hooks.transfer_calls.load(Ordering::SeqCst);
    let held = hooks.before_transfer.lock().await;
    past_the_next_check(&running).await;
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
    a.relay.refuse_new().await;
    drop(held);
    ended_held(&running, 2).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Failed);
    assert_eq!(meters.over("tls", "ixfr", "build"), 1);
    assert_eq!(meters.over("tls", "axfr", "tls"), 1);
    assert_eq!(meters.over("tls", "axfr", "ok"), 1);
    assert_eq!(
        meters.every_transfer().len(),
        3,
        "{:?}",
        meters.every_transfer()
    );
    assert_eq!(meters.tries("failed"), 1);
}

/// A link that fails before its transfer, here on a pin that matches no key, counts no transfer,
/// and the try counts `failed`. Break: a transfer counted for the failed link.
#[tokio::test(start_paused = true)]
async fn a_link_that_fails_before_the_transfer_counts_no_transfer() {
    let meters = Meters::new();
    let (authority, clients) = trusted();
    let source = source(10).await;
    let a = TlsPrimary::start(ip(2), &source, dot(&authority)).await;
    let pin = dns_proto::KeyPin::new([7; 32]);
    let more = format!("primary_pins = [\"{pin}\"]\n");
    let _still = Still::hold();
    let running = started_xot(&[("copy.test", encrypted(&[a.entry()], &more))], clients);
    ended_held(&running, 1).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Failed);
    assert!(
        meters.every_transfer().is_empty(),
        "{:?}",
        meters.every_transfer()
    );
    assert_eq!(meters.tries("failed"), 1);
}

/// The outcome of a failed link: each reason that starts with `tls-` counts `tls`, a fault of QUIC
/// itself counts `stream`, and a revision counts `local`. Breaks: `quic-protocol` as `tls`; no
/// `tls`.
#[test]
fn a_link_failure_counts_tls_for_a_reason_of_tls_alone() {
    let primary = "192.0.2.1:853".parse().unwrap();
    let cases = [
        (LinkFailed::Pin { primary }, Ended::Tls),
        (
            LinkFailed::Certificate {
                primary,
                category: "expired",
            },
            Ended::Tls,
        ),
        (
            LinkFailed::QuicProtocol {
                primary,
                reason: "an ID that is not 0",
            },
            Ended::Stream,
        ),
        (LinkFailed::Withdrawn { primary }, Ended::Local),
        (LinkFailed::Broken { primary }, Ended::Stream),
    ];
    for (failed, ended) in cases {
        assert_eq!(link_class(&failed), ended, "{failed}");
    }
}

/// A try over two entries: A over TLS, whose IXFR builds no copy and whose new link is refused,
/// then B over QUIC, which loads, by IXFR. Each transfer counts the transport of its own entry: the IXFR and
/// the refused AXFR of A `tls`, the transfer of B `quic`. On the real clock, as quinn needs. Break: the
/// label fixed to the scheme of the first entry (the transfer of B counts `tls`).
#[tokio::test]
async fn a_try_over_two_entries_counts_the_transport_of_each() {
    let meters = Meters::new();
    let (authority, clients) = trusted();
    let (first, second) = (source(10).await, source(10).await);
    let a = TlsPrimary::start(ip(2), &first, dot(&authority)).await;
    let b = QuicPrimary::start(ip(3), &second, dot(&authority)).await;
    let running = started(&[("copy.test", encrypted(&[a.entry(), b.entry()], ""))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    let client = resolver::UpstreamClient::new;
    let (tried, _) = direct(&running, client(), clients.clone(), Way::Checked)
        .await
        .unwrap();
    assert_eq!(tried.outcome, CopyOutcome::Loaded, "{}", tried.detail());
    assert_eq!(meters.over("tls", "axfr", "ok"), 1);
    for source in [&first, &second] {
        source.set("copy.test", |served| served.serial = 12);
    }
    first.set("copy.test", |served| served.ixfr = Ixfr::Deleting(5));
    let hooks = &running.shared.hooks;
    let calls = hooks.transfer_calls.load(Ordering::SeqCst);
    let held = hooks.before_transfer.lock().await;
    let attempt = direct(&running, client(), clients, Way::Checked);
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
    a.relay.refuse_new().await;
    drop(held);
    let (tried, _) = attempt.await.unwrap();
    assert_eq!(tried.outcome, CopyOutcome::Loaded, "{}", tried.detail());
    assert_eq!(meters.over("tls", "ixfr", "build"), 1);
    assert_eq!(meters.over("tls", "axfr", "tls"), 1);
    assert_eq!(
        meters.over("quic", "ixfr", "ok") + meters.over("quic", "axfr", "ok"),
        1,
        "{:?}",
        meters.every_transfer()
    );
    assert_eq!(
        meters.every_transfer().len(),
        4,
        "{:?}",
        meters.every_transfer()
    );
}

/// The turn of a transfer whose link failed: a failure of TLS of the link counts `tls`, and a socket
/// that broke counts `stream`. Break: each failed link of a transfer counted `stream`.
#[test]
fn a_transfer_whose_link_failed_counts_by_the_failure() {
    let primary: std::net::SocketAddr = "192.0.2.1:853".parse().unwrap();
    let address = tadoru_core::Destination::Address(primary);
    let lost = UpstreamError::ConnectionLost { address };
    for (failed, ended) in [
        (LinkFailed::Pin { primary }, Ended::Tls),
        (LinkFailed::Socket(lost), Ended::Stream),
    ] {
        let (_, counted) = transfer_turn(XotTransferFailed::Link(failed));
        assert_eq!(counted, ended);
    }
}
