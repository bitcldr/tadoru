//! The verdict of the TSIG step in the path of a NOTIFY, by the table of each transport: a
//! response gets nothing; an encrypted transport gets REFUSED; a sender that the zone does not
//! allow gets nothing over UDP and REFUSED over TCP; an allowed sender gets an unsigned refusal
//! over TCP alone and a signed one on both; and a NOTIFY that passed goes on to its commit.

use std::sync::Arc;

use arc_swap::ArcSwap;
use dns_proto::tsig::TsigError;
use tadoru_core::TsigAlgorithm;
use tadoru_core::tsig::Replays;

use super::*;
use crate::telemetry;
use crate::tests::tsig::{Fault, Tally, counted, held, key, now, refusal_of, signed_by};

/// [`serving`] of [`standard`] with the key set of the TSIG tests and its book.
fn keyed() -> (DnsService, NotifyWake, Arc<Replays>) {
    let (service, wake) = serving(standard());
    let book = Arc::new(Replays::new());
    let service = service.with_tsig(Arc::new(ArcSwap::from_pointee(held())), Arc::clone(&book));
    (service, wake, book)
}

/// A NOTIFY of `corp.test` from its primary, with an OPT record.
fn notify() -> Vec<u8> {
    Ask::of("corp.test").with_opt().bytes()
}

/// What `service` gives `query` from `sender` over `transport`.
async fn of(
    service: &DnsService,
    query: &[u8],
    sender: &str,
    transport: Transport,
) -> (Response, Vec<u8>) {
    sent(service, query, ctx(sender, transport)).await
}

/// The NOTIFY rows of the matrix of the step, from the primary, in its profile, over UDP and TCP.
/// An unsigned refusal (FORMERR, BADKEY, BADSIG) gets no answer over UDP and goes out over TCP. A
/// signed refusal (BADTIME, BADTRUNC) goes out on both. A refused NOTIFY commits nothing, counts as
/// a NOTIFY query as it does today, and counts `refused`. A replay and a full book pass, since the
/// book does not take a NOTIFY: each copy gets NOERROR and commits. Break: an unsigned refusal of a
/// NOTIFY goes out over UDP. Break: the book takes a NOTIFY.
#[test]
fn a_notify_meets_each_fault_by_its_transport() {
    for transport in [Transport::Udp, Transport::Tcp] {
        for fault in Fault::ALL {
            let tally = Tally::default();
            counted(&tally, async {
                let (service, wake, _) = keyed();
                let (response, out) = of(&service, &fault.of(notify()), PRIMARY, transport).await;
                let (code, error, signed) = fault.refusal();
                let cell = format!("{transport:?} {fault:?}");
                match transport.is_datagram() && !signed {
                    true => assert_eq!(response, Response::Drop, "{cell}"),
                    false => {
                        assert_eq!(response, Response::Answered, "{cell}");
                        assert_eq!(refusal_of(&out), (code, error, signed), "{cell}");
                    }
                }
                untouched(&wake);
            });
            assert_eq!(
                tally.of(telemetry::QUERIES, ""),
                1,
                "{transport:?} {fault:?}: a refused NOTIFY counts as a query"
            );
            assert_eq!(
                tally.of(telemetry::NOTIFY_RECEIVED, "result=refused"),
                1,
                "{transport:?} {fault:?}"
            );
        }
        let tally = Tally::default();
        counted(&tally, passing_cells(transport));
        // Two copies of the replay, and the request of the full book where it runs.
        let accepted = 2 + u64::from(cfg!(debug_assertions));
        assert_eq!(
            tally.of(telemetry::NOTIFY_RECEIVED, "result=accepted"),
            accepted
        );
    }
}

/// The passing cells of the NOTIFY rows: a replay inside the window, and a full book.
async fn passing_cells(transport: Transport) {
    let (service, wake, book) = keyed();
    let ours = key(crate::tests::tsig::KEY, TsigAlgorithm::HmacSha256);
    let query = signed_by(notify(), &ours, now());
    for copy in 0..2 {
        let (response, out) = of(&service, &query, PRIMARY, transport).await;
        assert_eq!(response, Response::Answered, "{transport:?} copy {copy}");
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
    }
    assert_eq!(wake.pending(), 1, "a replay of a NOTIFY commits");
    assert!(book.is_empty(), "the book takes no NOTIFY");
    #[cfg(debug_assertions)]
    {
        let (service, wake, book) = keyed();
        crate::tests::tsig::fill(&book);
        let (response, out) = of(&service, &query, PRIMARY, transport).await;
        assert_eq!(response, Response::Answered, "{transport:?} full book");
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
        assert_eq!(wake.pending(), 1);
    }
}

/// A NOTIFY with QR set gets no answer on any transport, whatever its record holds, and counts
/// `malformed` in `dns_notify_received_total` as it did before the step. Break: the step drops the
/// count of the NOTIFY path.
#[test]
fn a_notify_with_qr_set_counts_malformed() {
    let tally = Tally::default();
    counted(&tally, async {
        let (service, wake, _) = keyed();
        for transport in [Transport::Udp, Transport::Tcp, Transport::Tls] {
            let mut response = Fault::BadMac.of(notify());
            response[2] |= 0x80;
            let (answered, _) = of(&service, &response, PRIMARY, transport).await;
            assert_eq!(answered, Response::Drop, "{transport:?}");
        }
        untouched(&wake);
    });
    assert_eq!(tally.of(telemetry::NOTIFY_RECEIVED, "result=malformed"), 3);
    assert_eq!(tally.of(telemetry::MALFORMED, ""), 3);
}

/// The other rows of the table: over DoT every verdict gets REFUSED with no TSIG record; a sender
/// that the zone does not allow gets nothing over UDP and REFUSED with no record over TCP, for a
/// refusal of the step too; a NOTIFY that passed gets NOERROR. A versioned NOTIFY with BADKEY from
/// the primary gets its refusal over TCP before BADVERS, and BADVERS over DoT. Break: a refusal of
/// the step answers an encrypted NOTIFY.
#[tokio::test]
async fn the_table_of_a_notify_by_transport() {
    let (service, wake, _) = keyed();
    let ours = key(crate::tests::tsig::KEY, TsigAlgorithm::HmacSha256);
    for fault in [Fault::UnknownKey, Fault::Stale] {
        let query = fault.of(notify());
        let (response, out) = of(&service, &query, PRIMARY, Transport::Tls).await;
        assert_eq!(response, Response::Answered);
        assert_eq!(
            refusal_of(&out),
            (Rcode::REFUSED, None, false),
            "{fault:?} over DoT"
        );
        let (response, _) = of(&service, &query, STRANGER, Transport::Udp).await;
        assert_eq!(response, Response::Drop, "{fault:?} from a stranger");
        let (response, out) = of(&service, &query, STRANGER, Transport::Tcp).await;
        assert_eq!(response, Response::Answered);
        assert_eq!(refusal_of(&out), (Rcode::REFUSED, None, false), "{fault:?}");
    }
    untouched(&wake);
    let (response, out) = of(
        &service,
        &signed_by(notify(), &ours, now()),
        PRIMARY,
        Transport::Tls,
    )
    .await;
    assert_eq!(response, Response::Answered);
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::REFUSED);
    let versioned = Fault::UnknownKey.of(Ask {
        opt: Some((0, 1)),
        ..Ask::of("corp.test")
    }
    .bytes());
    let (_, out) = of(&service, &versioned, PRIMARY, Transport::Tcp).await;
    assert_eq!(
        refusal_of(&out),
        (Rcode::NOTAUTH, Some(TsigError::BADKEY), false),
        "the refusal before BADVERS"
    );
    let (_, out) = of(&service, &versioned, PRIMARY, Transport::Tls).await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::BADVERS);
    let (response, out) = of(
        &service,
        &signed_by(notify(), &ours, now()),
        PRIMARY,
        Transport::Udp,
    )
    .await;
    assert_eq!(response, Response::Answered);
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
    assert_eq!(wake.pending(), 1);
}

/// A signed refusal of a NOTIFY over UDP to a sender outside the recursion list meets the table of
/// strangers: up to the bar each goes out, past it none does. The primary of these tests is outside
/// the recursion list. Break: the NOTIFY path skips the charge.
#[tokio::test]
async fn a_signed_refusal_of_a_notify_meets_the_table_of_strangers() {
    let mut settings = settings_of(standard());
    settings.rates = tadoru_core::RateLimits::new(1, Vec::new()).with_strangers(1, 0);
    settings.rate_window = crate::rate::Window::of_minutes(60);
    let (notifies, _wake) = Notifies::new();
    let service = DnsService::new()
        .built_with(settings)
        .with_notifies(notifies)
        .with_tsig(
            Arc::new(ArcSwap::from_pointee(held())),
            Arc::new(Replays::new()),
        );
    let query = Fault::Stale.of(notify());
    for sent in 0..61 {
        let (response, out) = of(&service, &query, PRIMARY, Transport::Udp).await;
        match sent < 60 {
            true => {
                assert_eq!(response, Response::Answered, "{sent}");
                assert_eq!(
                    refusal_of(&out),
                    (Rcode::NOTAUTH, Some(TsigError::BADTIME), true)
                );
            }
            false => assert_eq!(response, Response::Drop, "{sent}"),
        }
    }
}

/// A signed NOTIFY passes the one exit of the entry point, on each path that answers it: the
/// NOERROR of its commit over UDP and TCP, the REFUSED of a sender that the zone does not allow
/// over TCP, and the REFUSED over DoT. Each answer checks at the client. Over UDP, past the bar of
/// the table of strangers, the signed NOERROR goes out no more. Break: the route of a NOTIFY
/// returns before the exit, and the NOTIFY path skips the charge of a signed answer.
#[tokio::test]
async fn a_signed_notify_is_signed_on_each_path() {
    let ours = key(crate::tests::tsig::KEY, TsigAlgorithm::HmacSha256);
    let check = |mut unsigned: Vec<u8>| {
        let asked = tadoru_core::tsig::TsigAsked::sign(&mut unsigned, Arc::clone(&ours), now())
            .expect("a signature");
        (unsigned, asked)
    };
    let (service, wake, _) = keyed();
    for (sender, transport, rcode) in [
        (PRIMARY, Transport::Udp, Rcode::NOERROR),
        (PRIMARY, Transport::Tcp, Rcode::NOERROR),
        (STRANGER, Transport::Tcp, Rcode::REFUSED),
        (PRIMARY, Transport::Tls, Rcode::REFUSED),
    ] {
        let (query, asked) = check(notify());
        let (response, out) = of(&service, &query, sender, transport).await;
        assert_eq!(response, Response::Answered, "{sender} {transport:?}");
        let without = asked
            .check_reply(&out, now())
            .unwrap_or_else(|fault| panic!("{sender} {transport:?}: {fault:?}"));
        assert_eq!(Message::parse(&without).unwrap().rcode(), rcode);
    }
    assert_eq!(wake.pending(), 1);
    let mut settings = settings_of(standard());
    settings.rates = tadoru_core::RateLimits::new(1, Vec::new()).with_strangers(1, 0);
    let (notifies, _wake) = Notifies::new();
    let limited = DnsService::new()
        .built_with(settings)
        .with_notifies(notifies)
        .with_tsig(
            Arc::new(ArcSwap::from_pointee(held())),
            Arc::new(Replays::new()),
        );
    let (query, _) = check(notify());
    let (first, _) = of(&limited, &query, PRIMARY, Transport::Udp).await;
    assert_eq!(first, Response::Answered);
    let (query, _) = check(notify());
    let (second, out) = of(&limited, &query, PRIMARY, Transport::Udp).await;
    assert_eq!(second, Response::Drop, "past the bar");
    assert!(out.is_empty());
}
