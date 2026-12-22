//! The waits of a link and of its exchanges, read at each step: before the dial, before the link
//! is given, before each write and flush, after each frame, and before each result. tokio polls a future that is ready before its
//! timer, so a wait that passed while a step was ready would not stop it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use rustls::RootCertStore;
use tokio::time::Instant;

use super::exchange::{LIMITS, Primary, answer, apex, coded, soa, soa_data, whole};
use super::fake::{Fake, Reply, Setup, self_signed};
use super::{NAME, UNTIL, by_name, open, zone_policy};
use crate::check_soa::CheckFailed;
use crate::transfer::TransferFailed;
use crate::xot::hooks::{BEFORE_FRAME, BEFORE_GIVEN, BEFORE_RESULT, HOLDS, Holds};
use crate::xot::{
    LinkFailed, SharedGate, XotAsk, XotCheckFailed, XotClients, XotTransferFailed, ZoneTls,
};
use crate::{UpstreamClient, UpstreamError};

/// A link whose wait passed before the dial connects nowhere.
///
/// Break: no read of the wait before the dial.
#[tokio::test]
async fn a_wait_that_passed_before_the_dial_connects_nowhere() {
    let leaf = self_signed(&[NAME]);
    let fake = Fake::start(Setup::dot(leaf.certified())).await;
    let entry = by_name(NAME, &fake);
    let policy = zone_policy(&entry, &[leaf.pin()], false);
    let clients = XotClients::new(Arc::new(RootCertStore::empty()));
    let mut zone = ZoneTls::new(&clients, policy.clone()).unwrap();
    let gate = open();
    let failed = UpstreamClient::new()
        .link(&clients, &mut zone, &policy, &entry, Instant::now(), &gate)
        .await;
    assert!(
        matches!(failed, Err(LinkFailed::Connect { .. })),
        "{failed:?}"
    );
    fake.none_accepted().await;
}

/// A link whose handshake ended after its wait gives no link. The hook before the link is given
/// holds the link, its handshake done, until the wait passed, so only the last read of the wait
/// can refuse it.
///
/// Break: no read of the wait before the link is given.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handshake_that_ends_past_the_wait_gives_no_link() {
    let leaf = self_signed(&[NAME]);
    let fake = Fake::start(Setup::dot(leaf.certified())).await;
    let entry = by_name(NAME, &fake);
    let policy = zone_policy(&entry, &[leaf.pin()], false);
    let clients = XotClients::new(Arc::new(RootCertStore::empty()));
    let mut zone = ZoneTls::new(&clients, policy.clone()).unwrap();
    let until = Instant::now() + Duration::from_secs(2);
    let given = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&given);
    let held: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        let left = until.saturating_duration_since(Instant::now());
        std::thread::sleep(left + Duration::from_millis(20));
    });
    let gate = open();
    let failed = BEFORE_GIVEN
        .scope(
            held,
            UpstreamClient::new().link(&clients, &mut zone, &policy, &entry, until, &gate),
        )
        .await;
    assert_eq!(
        given.load(Ordering::SeqCst),
        1,
        "the handshake did not end within its wait"
    );
    assert!(
        matches!(failed, Err(LinkFailed::Connect { .. })),
        "{failed:?}"
    );
    let seen = fake.seen(1).await;
    assert!(seen[0].kind.is_some(), "the handshake did not end");
}

/// A query whose wait passed sends nothing, though the stream could take it at once.
///
/// Break: no read of the wait before a send.
#[tokio::test]
async fn a_query_whose_wait_passed_sends_nothing() {
    let mut primary = Primary::start(|_, query| Reply::of(vec![answer(query, vec![soa(7)])])).await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let failed = link.check_soa(&apex(), None, Instant::now()).await;
    assert!(
        matches!(
            failed.as_ref().err().and_then(XotCheckFailed::check),
            Some(CheckFailed::Socket(UpstreamError::TimedOut { .. }))
        ),
        "{failed:?}"
    );
    drop(link);
    assert!(primary.fake.seen(1).await[0].queries.is_empty());
}

/// An answer that waited in a buffer past the wait is not taken, in a check and in the last
/// message of a transfer. The hook holds the thread past the wait before the read, so the read is
/// ready and the timer never fires.
///
/// Break: no read of the wait after a frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_read_past_its_wait_is_not_taken() {
    let mut primary = Primary::start(|index, query| match index {
        0 => Reply::of(vec![answer(query, vec![soa(7)])]),
        _ => Reply::of(whole(query)),
    })
    .await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let late: Arc<dyn Fn() + Send + Sync> =
        Arc::new(|| std::thread::sleep(Duration::from_millis(300)));
    let until = Instant::now() + Duration::from_millis(200);
    let failed = BEFORE_FRAME
        .scope(late, link.check_soa(&apex(), None, until))
        .await;
    assert!(
        matches!(
            failed.as_ref().err().and_then(XotCheckFailed::check),
            Some(CheckFailed::Socket(UpstreamError::TimedOut { .. }))
        ),
        "{failed:?}"
    );

    let mut primary = Primary::start(|_, query| Reply::of(whole(query))).await;
    let mut link = primary.link(&gate).await;
    let frames = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&frames);
    // The third frame is the last message of the zone.
    let late: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        if counted.fetch_add(1, Ordering::SeqCst) == 2 {
            std::thread::sleep(Duration::from_millis(300));
        }
    });
    let until = Instant::now() + Duration::from_millis(200);
    let failed = BEFORE_FRAME
        .scope(
            late,
            link.transfer(&apex(), XotAsk::Axfr, None, LIMITS, until),
        )
        .await;
    assert!(
        matches!(
            failed.as_ref().err().and_then(XotTransferFailed::transfer),
            Some(TransferFailed::Overran { .. })
        ),
        "{failed:?}"
    );
}

/// A query whose wait passes in its write is not flushed: the gate holds the poll of the write past
/// the wait and holds the TCP stream, so rustls keeps the records, and the next poll would let
/// them go. No octet of the query reaches the TCP stream.
///
/// Break: no read of the wait before the flush.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_query_whose_wait_passes_in_its_write_is_not_flushed() {
    let mut primary = Primary::start(|_, query| Reply::of(vec![answer(query, vec![soa(7)])])).await;
    let holds = Arc::new(Holds::default());
    let armed = Arc::new(AtomicBool::new(false));
    let polls = Arc::new(AtomicUsize::new(0));
    let (held, armed_gate, counted) = (Arc::clone(&holds), Arc::clone(&armed), Arc::clone(&polls));
    let gate: SharedGate = Arc::new(move || {
        if armed_gate.load(Ordering::SeqCst) {
            match counted.fetch_add(1, Ordering::SeqCst) {
                0 => {
                    held.hold_writes();
                    std::thread::sleep(Duration::from_millis(300));
                }
                _ => held.release(),
            }
        }
        true
    });
    let mut link = HOLDS.scope(Arc::clone(&holds), primary.link(&gate)).await;
    let before = holds.written();
    armed.store(true, Ordering::SeqCst);
    let failed = link
        .check_soa(&apex(), None, Instant::now() + Duration::from_millis(200))
        .await;
    assert!(
        matches!(
            failed.as_ref().err().and_then(XotCheckFailed::check),
            Some(CheckFailed::Socket(UpstreamError::TimedOut { .. }))
        ),
        "{failed:?}"
    );
    assert_eq!(
        holds.written(),
        before,
        "octets of the query reached the stream"
    );
    drop(link);
    assert!(primary.fake.seen(1).await[0].queries.is_empty());
}

/// A result that the wait outlasts after the last read is not given, and the link does not open
/// again: a whole SOA answer, a refused SOA query, a whole zone, and a refused IXFR. The hook holds
/// the thread past the wait after the last read.
///
/// Break: no read of the wait before a result or before the link opens again.
#[tokio::test]
async fn a_result_after_its_wait_is_not_given() {
    let late: Arc<dyn Fn() + Send + Sync> =
        Arc::new(|| std::thread::sleep(Duration::from_millis(300)));
    let short = || Instant::now() + Duration::from_millis(200);
    let gate = open();
    for refused in [false, true] {
        let mut primary = Primary::start(move |_, query| match refused {
            false => Reply::of(vec![answer(query, vec![soa(7)])]),
            true => Reply::of(vec![coded(query, dns_proto::Rcode::REFUSED, None)]),
        })
        .await;
        let mut link = primary.link(&gate).await;
        let failed = BEFORE_RESULT
            .scope(Arc::clone(&late), link.check_soa(&apex(), None, short()))
            .await;
        assert!(
            matches!(
                failed.as_ref().err().and_then(XotCheckFailed::check),
                Some(CheckFailed::Socket(UpstreamError::TimedOut { .. }))
            ),
            "{refused}: {failed:?}"
        );
        let again = link.check_soa(&apex(), None, Instant::now() + UNTIL).await;
        assert!(
            matches!(again, Err(XotCheckFailed::Link(LinkFailed::Broken { .. }))),
            "{again:?}"
        );
    }
    let copy = soa_data(5);
    for refused in [false, true] {
        let mut primary = Primary::start(move |_, query| match refused {
            false => Reply::of(whole(query)),
            true => Reply::of(vec![coded(query, dns_proto::Rcode::FORMERR, None)]),
        })
        .await;
        let mut link = primary.link(&gate).await;
        let ask = match refused {
            false => XotAsk::Axfr,
            true => XotAsk::Ixfr(&copy),
        };
        let failed = BEFORE_RESULT
            .scope(
                Arc::clone(&late),
                link.transfer(&apex(), ask, None, LIMITS, short()),
            )
            .await;
        assert!(
            matches!(
                failed.as_ref().err().and_then(XotTransferFailed::transfer),
                Some(TransferFailed::Overran { .. })
            ),
            "{refused}: {failed:?}"
        );
    }
}

/// Hold the only thread of the runtime from 100 ms to 400 ms after now, as a busy runtime does,
/// and call `ready` from another thread at 250 ms, while it is held. So an I/O that waits comes
/// ready only after a wait of 200 ms, and the next poll of its task is the first one after that
/// wait, with the I/O ready.
pub(super) fn busy_runtime(ready: impl FnOnce() + Send + 'static) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let late = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            ready();
        });
        std::thread::sleep(Duration::from_millis(300));
        late.join().unwrap();
    })
}

/// A write of a query that is pending, and comes ready only after its wait, sends nothing: the
/// wait is read at each poll before the stream. The TCP stream holds the flush, and lets it go
/// while the runtime is busy past the wait.
///
/// Break: an I/O of an exchange polled before its wait.
#[tokio::test]
async fn a_write_that_comes_ready_past_its_wait_sends_nothing() {
    let mut primary = Primary::start(|_, query| Reply::of(vec![answer(query, vec![soa(7)])])).await;
    let holds = Arc::new(Holds::default());
    let gate = open();
    let mut link = HOLDS.scope(Arc::clone(&holds), primary.link(&gate)).await;
    let before = holds.written();
    holds.hold_writes();
    let releasing = Arc::clone(&holds);
    let busy = busy_runtime(move || releasing.release_held());
    let failed = link
        .check_soa(&apex(), None, Instant::now() + Duration::from_millis(200))
        .await;
    busy.await.unwrap();
    assert!(
        matches!(
            failed.as_ref().err().and_then(XotCheckFailed::check),
            Some(CheckFailed::Socket(UpstreamError::TimedOut { .. }))
        ),
        "{failed:?}"
    );
    assert_eq!(
        holds.written(),
        before,
        "octets of the query reached the stream"
    );
    drop(link);
    assert!(primary.fake.seen(1).await[0].queries.is_empty());
}

/// A handshake whose first write is pending, and comes ready only after the wait of the connect,
/// sends no octet of TLS.
///
/// Break: the handshake polled before its wait.
#[tokio::test]
async fn a_handshake_write_that_comes_ready_past_its_wait_sends_nothing() {
    let mut primary = Primary::start(|_, query| Reply::of(vec![answer(query, vec![soa(7)])])).await;
    let holds = Arc::new(Holds::default());
    holds.hold_writes();
    let releasing = Arc::clone(&holds);
    let gate = open();
    let client = UpstreamClient::new();
    let busy = busy_runtime(move || releasing.release_held());
    let failed = HOLDS
        .scope(
            Arc::clone(&holds),
            client.link(
                &primary.clients,
                &mut primary.zone,
                &primary.policy,
                &primary.entry,
                Instant::now() + Duration::from_millis(200),
                &gate,
            ),
        )
        .await;
    busy.await.unwrap();
    assert!(
        matches!(failed, Err(LinkFailed::Connect { .. })),
        "{failed:?}"
    );
    assert_eq!(holds.written(), 0, "octets of TLS reached the stream");
}

/// A frame that reads past its wait over TLS is never judged: a frame of another ID would break
/// the link as stray, but it is late first.
///
/// Break: a read of a frame over TLS that is taken past its wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frame_read_past_its_wait_is_never_judged_over_tls() {
    let mut primary = Primary::start(|_, query| {
        let mut message = answer(query, vec![soa(7)]);
        message[0] ^= 0x80;
        Reply::of(vec![message])
    })
    .await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let late: Arc<dyn Fn() + Send + Sync> =
        Arc::new(|| std::thread::sleep(Duration::from_millis(300)));
    let failed = BEFORE_FRAME
        .scope(
            late,
            link.check_soa(&apex(), None, Instant::now() + Duration::from_millis(200)),
        )
        .await;
    assert!(
        matches!(
            failed.as_ref().err().and_then(XotCheckFailed::check),
            Some(CheckFailed::Socket(UpstreamError::TimedOut { .. }))
        ),
        "{failed:?}"
    );
}
