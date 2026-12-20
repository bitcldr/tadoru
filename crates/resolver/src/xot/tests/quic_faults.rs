//! The faults of a link over QUIC that need a fake with more control: a query stream that the
//! primary stops, octets after an answer, a stream that waits for credit, the errors of a stream
//! and of a closed connection, a revocation in the handshake, early data, and the waits.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::time::Instant;

use super::exchange::{LIMITS, answer, apex, coded, soa, until, whole};
use super::quic::{Primary, entry_of};
use super::quic_fake::{QuicOptions, QuicReply, UdpRelay};
use super::waits::busy_runtime;
use super::{NAME, open, zone_policy};
use crate::check_soa::CheckFailed;
use crate::xot::hooks::{
    AFTER_OPEN, BEFORE_CONNECT, BEFORE_FINISH, BEFORE_FRAME, BEFORE_RESULT, Holds, SENDS,
    STREAM_WRITES, SendHold,
};
use crate::xot::link::Carrier;
use crate::xot::{LinkFailed, SharedGate, XotAsk, XotCheckFailed, XotTransferFailed};
use crate::{UpstreamClient, UpstreamError};

/// The SOA answer of `query`, whole, with its FIN.
fn soa_answer(query: &[u8]) -> QuicReply {
    QuicReply::of(vec![answer(query, vec![soa(7)])])
}

/// The SOA answer of each query, whole, with its FIN.
fn answering(_: usize, query: &[u8]) -> QuicReply {
    soa_answer(query)
}

/// Hold the thread of the client until `ready`, then a little more, so the drivers of quinn on the
/// other threads take what the fake sent. The core of the thread moves to another thread, so a
/// task that this one woke still runs.
fn hold_until(ready: &AtomicBool) {
    tokio::task::block_in_place(|| {
        let waited = std::time::Instant::now();
        while !ready.load(Ordering::SeqCst) && waited.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(150));
    });
}

/// A primary that stops the query stream before its FIN, then answers it whole, gives no answer:
/// the stream may not have carried the whole query. The link is broken after.
///
/// Break: no look at the stop of the query stream before the answer is taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_query_stream_that_the_primary_stopped_gives_no_answer() {
    let mut primary = Primary::start(|_, query| QuicReply {
        stop: Some(9),
        ..soa_answer(query)
    })
    .await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let stopped = Arc::clone(&primary.fake.stopped);
    let hook: Arc<dyn Fn() + Send + Sync> = Arc::new(move || hold_until(&stopped));
    let failed = BEFORE_FINISH
        .scope(hook, link.check_soa(&apex(), None, until()))
        .await;
    match failed {
        Err(XotCheckFailed::Link(failed @ LinkFailed::Socket(_))) => assert!(
            failed
                .to_string()
                .contains("the primary stopped the query stream (code 9)"),
            "{failed}"
        ),
        other => panic!("{other:?}"),
    }
    let again = link.check_soa(&apex(), None, until()).await;
    assert!(
        matches!(again, Err(XotCheckFailed::Link(LinkFailed::Broken { .. }))),
        "{again:?}"
    );
}

/// One octet after a whole answer, with no FIN, breaks the protocol at once and closes the
/// connection with `DOQ_PROTOCOL_ERROR`, in a check and in a transfer. It never waits for the rest
/// of a frame.
///
/// Break: the end of an answer read as a whole frame.
#[tokio::test]
async fn an_octet_after_the_answer_breaks_the_protocol_at_once() {
    let trailing = |mut reply: QuicReply| {
        reply.raw = vec![0];
        reply.fin = false;
        reply
    };
    let mut primary = Primary::start(move |_, query| trailing(soa_answer(query))).await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let started = Instant::now();
    let failed = link.check_soa(&apex(), None, until()).await;
    assert!(
        matches!(
            failed,
            Err(XotCheckFailed::Link(LinkFailed::QuicProtocol {
                reason: "octets after the answer",
                ..
            }))
        ),
        "{failed:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    drop(link);
    assert_eq!(primary.fake.seen(1).await[0].close_code(), Some(2));

    let mut primary = Primary::start(move |_, query| trailing(QuicReply::of(whole(query)))).await;
    let mut link = primary.link(&gate).await;
    let failed = link
        .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
        .await;
    assert!(
        matches!(
            failed,
            Err(XotTransferFailed::Link(LinkFailed::QuicProtocol {
                reason: "octets after the answer",
                ..
            }))
        ),
        "{failed:?}"
    );
}

/// A revision while a query waits for the credit of a stream reads as one, not as the end of the
/// wait: the open of the stream asks the gate at each poll.
///
/// Break: an open of a stream that asks the gate only before it.
#[tokio::test]
async fn a_revision_while_a_stream_waits_for_credit_reads_as_withdrawn() {
    let options = QuicOptions {
        streams: Some(0),
        ..QuicOptions::default()
    };
    let mut primary = Primary::with_options(answering, |_| {}, options).await;
    let holding = Arc::new(AtomicBool::new(true));
    let held = Arc::clone(&holding);
    let gate: SharedGate = Arc::new(move || held.load(Ordering::SeqCst));
    let mut link = primary.link(&gate).await;
    let flip = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        holding.store(false, Ordering::SeqCst);
    };
    let short = Instant::now() + Duration::from_secs(1);
    let zone_apex = apex();
    let (failed, ()) = tokio::join!(link.check_soa(&zone_apex, None, short), flip);
    assert!(
        matches!(
            failed,
            Err(XotCheckFailed::Link(LinkFailed::Withdrawn { .. }))
        ),
        "{failed:?}"
    );
    assert_eq!(primary.fake.streams(), 0);
}

/// The map of the errors of a stream, as a gated stream gives them in its `io::Error`: a lost
/// connection by its cause, a stop of the query and a reset of the answer in fixed words with their
/// codes, and a stream that only closed left to the connection.
///
/// Break: a stop or a reset read as a lost connection.
#[test]
fn the_errors_of_a_stream_read_by_their_cause() {
    let primary = SocketAddr::from((Ipv4Addr::LOCALHOST, 853));
    let stopped = io::Error::from(quinn::WriteError::Stopped(quinn::VarInt::from_u32(5)));
    let failed = LinkFailed::of_stream_error(primary, &stopped).expect("a stop");
    assert!(
        failed
            .to_string()
            .contains("the primary stopped the query stream (code 5)"),
        "{failed}"
    );
    let reset = io::Error::from(quinn::ReadError::Reset(quinn::VarInt::from_u32(7)));
    let failed = LinkFailed::of_stream_error(primary, &reset).expect("a reset");
    assert!(
        failed
            .to_string()
            .contains("the primary reset the answer stream (code 7)"),
        "{failed}"
    );
    let lost = io::Error::from(quinn::ReadError::ConnectionLost(
        quinn::ConnectionError::TimedOut,
    ));
    assert!(matches!(
        LinkFailed::of_stream_error(primary, &lost),
        Some(LinkFailed::Socket(UpstreamError::TimedOut { .. }))
    ));
    let closed = io::Error::from(quinn::WriteError::ClosedStream);
    assert!(LinkFailed::of_stream_error(primary, &closed).is_none());
}

/// Behind a stream that only closed, the cause is the reason of the close of the connection: an
/// application close of the primary is a lost connection. A connection that is still open gives a
/// fault of this side.
///
/// Break: no look at the reason of the close behind a closed stream.
#[tokio::test]
async fn a_closed_stream_reads_the_reason_of_the_close() {
    let mut primary = Primary::start(|_, query| QuicReply {
        close: Some(0x174),
        ..soa_answer(query)
    })
    .await;
    let address = primary.fake.address;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let Carrier::Quic(quic) = &link.carrier else {
        panic!("a link over QUIC");
    };
    let connection = quic.connection.clone();
    let open = LinkFailed::of_closed(address, &connection);
    assert!(
        matches!(open, LinkFailed::Socket(UpstreamError::Socket { .. })),
        "{open:?}"
    );
    let _ = link.check_soa(&apex(), None, until()).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), connection.closed()).await;
    for failed in [
        LinkFailed::of_closed(address, &connection),
        LinkFailed::of_quic_io(address, io::Error::other("a closed stream"), &connection),
    ] {
        assert!(
            matches!(
                failed,
                LinkFailed::Socket(UpstreamError::ConnectionLost { .. })
            ),
            "{failed:?}"
        );
    }
}

/// A connect that quinn refuses before any datagram is a fault of this side, never a failure of
/// the handshake: a real endpoint that closed before the connect gives `EndpointStopping`, and the
/// map holds for a server name that quinn refuses too. A connect that the configuration drives
/// reaches neither: the parse of an entry refuses port 0 and an unspecified address, the name is
/// one that the parse took, and the endpoint of a try is its own and open.
///
/// Break: a refused connect mapped to a failure of the handshake.
#[tokio::test]
async fn a_connect_error_of_quinn_is_a_fault_of_this_side() {
    let primary = Primary::start(answering).await;
    let address = primary.fake.address;
    let endpoint = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    endpoint.close(quinn::VarInt::from_u32(0), b"");
    let config = quinn::ClientConfig::new(Arc::clone(&primary.zone.quic) as _);
    let stopping = match endpoint.connect_with(config, address, NAME) {
        Err(error @ quinn::ConnectError::EndpointStopping) => error,
        other => panic!("{:?}", other.err()),
    };
    for error in [
        stopping,
        quinn::ConnectError::InvalidServerName(String::from("-")),
    ] {
        let failed = LinkFailed::of_connect_error(address, &error);
        assert!(matches!(failed, LinkFailed::Socket(_)), "{failed:?}");
        assert_eq!(failed.reason(), None);
    }
}

/// A revision in the handshake: the relay drops the flight of the primary, the turn moves, and the
/// relay then lets the flight through. The client sends no Finished and no close after, and the
/// link reads as withdrawn.
///
/// Break: the handshake not gated, or the socket not gated.
#[tokio::test]
async fn a_revocation_in_the_handshake_sends_nothing_more() {
    let mut primary = Primary::start(answering).await;
    let relay = UdpRelay::start(primary.fake.address).await;
    primary.entry = entry_of(NAME, relay.address);
    primary.policy = zone_policy(&primary.entry, &[primary.leaf.pin()], false);
    relay.drop_down.store(true, Ordering::SeqCst);
    let holding = Arc::new(AtomicBool::new(true));
    let held = Arc::clone(&holding);
    let gate: SharedGate = Arc::new(move || held.load(Ordering::SeqCst));
    let short = Instant::now() + Duration::from_secs(6);
    let client = UpstreamClient::new();
    let linking = client.link(
        &primary.clients,
        &mut primary.zone,
        &primary.policy,
        &primary.entry,
        short,
        &gate,
    );
    let watch = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        holding.store(false, Ordering::SeqCst);
        let moved = Instant::now();
        relay.drop_down.store(false, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(3)).await;
        relay.sent_since(moved)
    };
    let (linked, sent) = tokio::join!(linking, watch);
    assert!(
        matches!(linked, Err(LinkFailed::Withdrawn { .. })),
        "{linked:?}"
    );
    // The client waits between its Initial and its first probe when the turn moves, so no send
    // holds the lock of the socket then, and nothing at all goes out after.
    assert_eq!(sent, 0, "{sent} datagrams after the revocation");
}

/// A resumed connection over QUIC sends no 0-RTT packet, to a fake whose tickets allow early
/// data: a relay reads the type of each long header of the client. The second link resumes: its
/// verifier checks no certificate.
///
/// Break: early data on for DoQ, with the query sent through `into_0rtt`.
#[tokio::test]
async fn a_resumed_connection_sends_no_early_data() {
    let options = QuicOptions {
        early: true,
        ..QuicOptions::default()
    };
    let mut primary = Primary::with_options(answering, |_| {}, options).await;
    let relay = UdpRelay::start(primary.fake.address).await;
    primary.entry = entry_of(NAME, relay.address);
    primary.policy = zone_policy(&primary.entry, &[primary.leaf.pin()], false);
    let gate = open();
    for _ in 0..2 {
        let mut link = primary.link(&gate).await;
        link.check_soa(&apex(), None, until()).await.unwrap();
        link.close(until()).await;
    }
    assert_eq!(primary.zone.doq_for_tests().verified_for_tests(), 1);
    assert_eq!(relay.early(), 0);
    assert_eq!(primary.fake.seen(2).await[1].queries.len(), 1);
}

/// The waits over QUIC: a link whose wait passed sends no datagram, and an answer or a FIN that
/// waited past the wait of the check is not taken. The hook holds the thread past the wait before
/// the read, so the read is ready and the timer never fires.
///
/// Break: no read of the wait after a frame or after the end of an answer over QUIC.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_waits_over_quic_are_read_at_each_step() {
    let mut primary = Primary::start(answering).await;
    let relay = UdpRelay::start(primary.fake.address).await;
    let started = Instant::now();
    let entry = entry_of(NAME, relay.address);
    let policy = zone_policy(&entry, &[primary.leaf.pin()], false);
    let gate = open();
    let failed = UpstreamClient::new()
        .link(
            &primary.clients,
            &mut primary.zone,
            &policy,
            &entry,
            Instant::now(),
            &gate,
        )
        .await;
    assert!(
        matches!(failed, Err(LinkFailed::Connect { .. })),
        "{failed:?}"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(relay.sent_since(started), 0);

    for late in [0, 1] {
        let mut link = primary.link(&gate).await;
        let frames = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&frames);
        // The read of the frame of the answer is the first, the read of its end the second.
        let hook: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            if counted.fetch_add(1, Ordering::SeqCst) == late {
                tokio::task::block_in_place(|| std::thread::sleep(Duration::from_millis(300)));
            }
        });
        let short = Instant::now() + Duration::from_millis(200);
        let failed = BEFORE_FRAME
            .scope(hook, link.check_soa(&apex(), None, short))
            .await;
        assert!(
            matches!(
                failed.as_ref().err().and_then(XotCheckFailed::check),
                Some(CheckFailed::Socket(UpstreamError::TimedOut { .. }))
            ),
            "{late}: {failed:?}"
        );
    }
}

/// A hook that lets the drivers of quinn run for a while, so what this side queued goes out.
fn drivers_run() -> Arc<dyn Fn() + Send + Sync> {
    Arc::new(|| tokio::task::block_in_place(|| std::thread::sleep(Duration::from_millis(100))))
}

/// Hold the thread past a wait of 200 ms, while the drivers of quinn go on.
fn past_the_wait() {
    tokio::task::block_in_place(|| std::thread::sleep(Duration::from_millis(300)));
}

/// A connect whose wait passes in the setup of the endpoint sends no datagram: the wait is read
/// once more before the connect.
///
/// Break: no read of the wait before the connect over QUIC.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connect_whose_wait_passes_in_the_setup_sends_nothing() {
    let mut primary = Primary::start(answering).await;
    let relay = UdpRelay::start(primary.fake.address).await;
    let started = Instant::now();
    primary.entry = entry_of(NAME, relay.address);
    primary.policy = zone_policy(&primary.entry, &[primary.leaf.pin()], false);
    let gate = open();
    let client = UpstreamClient::new();
    let short = Instant::now() + Duration::from_millis(200);
    let late: Arc<dyn Fn() + Send + Sync> = Arc::new(past_the_wait);
    let failed = BEFORE_CONNECT
        .scope(
            late,
            client.link(
                &primary.clients,
                &mut primary.zone,
                &primary.policy,
                &primary.entry,
                short,
                &gate,
            ),
        )
        .await;
    assert!(
        matches!(failed, Err(LinkFailed::Connect { .. })),
        "{failed:?}"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(relay.sent_since(started), 0);
}

/// A stream that opens past the wait of its query, as when the credit of the primary comes late,
/// carries no octet of the query: the wait is read after the open, and the guard of the query
/// resets the stream as it drops.
///
/// Break: no read of the wait between the open of a stream and its write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_that_opens_past_its_wait_carries_no_query() {
    let mut primary = Primary::start(answering).await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let before = primary.fake.stream_frames();
    let late: Arc<dyn Fn() + Send + Sync> = Arc::new(past_the_wait);
    let short = Instant::now() + Duration::from_millis(200);
    // A query written past the wait would go out here, where the drivers of quinn run, before the
    // read of the wait at the FIN and the reset of the guard.
    let failed = AFTER_OPEN
        .scope(
            late,
            BEFORE_FINISH.scope(drivers_run(), link.check_soa(&apex(), None, short)),
        )
        .await;
    assert!(
        matches!(
            failed.as_ref().err().and_then(XotCheckFailed::check),
            Some(CheckFailed::Socket(UpstreamError::TimedOut { .. }))
        ),
        "{failed:?}"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(link);
    let seen = primary.fake.seen(1).await;
    assert!(seen[0].queries.is_empty(), "{seen:?}");
    assert_eq!(seen[0].resets, [3], "{seen:?}");
    assert_eq!(
        primary.fake.stream_frames(),
        before,
        "STREAM frames of the query"
    );
}

/// A frame that reads past its wait is never judged: the frame of an ID of 1 would break the
/// protocol, but it is late first. The read at the end of the answer cannot hide this one.
///
/// Break: no read of the wait after a frame over QUIC, alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frame_read_past_its_wait_is_never_judged() {
    let mut primary = Primary::start(|_, query| {
        let mut message = answer(query, vec![soa(7)]);
        message[..2].copy_from_slice(&[0, 1]);
        QuicReply::of(vec![message])
    })
    .await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let late: Arc<dyn Fn() + Send + Sync> = Arc::new(past_the_wait);
    let short = Instant::now() + Duration::from_millis(200);
    let failed = BEFORE_FRAME
        .scope(late, link.check_soa(&apex(), None, short))
        .await;
    assert!(
        matches!(
            failed.as_ref().err().and_then(XotCheckFailed::check),
            Some(CheckFailed::Socket(UpstreamError::TimedOut { .. }))
        ),
        "{failed:?}"
    );
}

/// Over QUIC too, a result that the wait outlasts after the end of the answer is not given, and a
/// refusal does not open the link again.
///
/// Break: no read of the wait before a result or before the link opens again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_result_after_its_wait_is_not_given_over_quic() {
    let gate = open();
    for refused in [false, true] {
        let mut primary = Primary::start(move |_, query| match refused {
            false => soa_answer(query),
            true => QuicReply::of(vec![coded(query, dns_proto::Rcode::REFUSED, None)]),
        })
        .await;
        let mut link = primary.link(&gate).await;
        let late: Arc<dyn Fn() + Send + Sync> = Arc::new(past_the_wait);
        let short = Instant::now() + Duration::from_millis(200);
        let failed = BEFORE_RESULT
            .scope(late, link.check_soa(&apex(), None, short))
            .await;
        assert!(
            matches!(
                failed.as_ref().err().and_then(XotCheckFailed::check),
                Some(CheckFailed::Socket(UpstreamError::TimedOut { .. }))
            ),
            "{refused}: {failed:?}"
        );
        let again = link.check_soa(&apex(), None, until()).await;
        assert!(
            matches!(again, Err(XotCheckFailed::Link(LinkFailed::Broken { .. }))),
            "{again:?}"
        );
    }
}

/// A cancel while quinn holds a datagram of the query lets that datagram go at most, and no
/// STREAM frame after it: the socket under the gate answers `WouldBlock` and its poller
/// `Pending` while the test holds it, the test drops the exchange, then lets the socket write. The
/// fake takes 16 octets of a stream before it reads them, so the query needs more than one STREAM
/// frame, and the fake counts the STREAM frames that it takes. The control holds and lets go the
/// same way with no cancel, and the rest of the query follows in more STREAM frames.
///
/// Break: no reset of a query that drops early.
#[tokio::test]
async fn a_cancel_after_a_held_send_lets_one_stream_frame_go_at_most() {
    for cancelled in [true, false] {
        let options = QuicOptions {
            window: Some(16),
            ..QuicOptions::default()
        };
        let mut primary = Primary::with_options(answering, |_| {}, options).await;
        let gate = open();
        let hold = Arc::new(SendHold::default());
        let mut link = SENDS.scope(Arc::clone(&hold), primary.link(&gate)).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let before = primary.fake.stream_frames();
        hold.hold();
        let zone_apex = apex();
        let checking = link.check_soa(&zone_apex, None, until());
        let release = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            hold.release();
        };
        match cancelled {
            true => {
                let dropped = tokio::time::timeout(Duration::from_millis(300), checking).await;
                assert!(dropped.is_err(), "the held check ended: {dropped:?}");
                assert!(hold.blocked() > 0, "no send was held");
                release.await;
                tokio::time::sleep(Duration::from_millis(500)).await;
                let sent = primary.fake.stream_frames() - before;
                assert!(sent <= 1, "{sent} STREAM frames after the cancel");
            }
            false => {
                let (checked, ()) = tokio::join!(checking, release);
                assert!(checked.is_ok(), "{checked:?}");
                assert!(hold.blocked() > 0, "no send was held");
                let sent = primary.fake.stream_frames() - before;
                assert!(sent > 1, "{sent} STREAM frames with no cancel");
            }
        }
    }
}

/// A query whose wait passes after its write sends no FIN: the wait is read before the FIN, and
/// the guard of the query resets the stream with the code 3 in its place.
///
/// Break: no read of the wait before the FIN.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_query_whose_wait_passes_before_its_fin_sends_no_fin() {
    let mut primary = Primary::start(answering).await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let late: Arc<dyn Fn() + Send + Sync> = Arc::new(past_the_wait);
    let short = Instant::now() + Duration::from_millis(200);
    // A FIN sent past the wait would go out here, where the drivers of quinn run, before the read
    // of the wait after the frame and the reset of the guard.
    let failed = BEFORE_FINISH
        .scope(
            late,
            BEFORE_FRAME.scope(drivers_run(), link.check_soa(&apex(), None, short)),
        )
        .await;
    assert!(
        matches!(
            failed.as_ref().err().and_then(XotCheckFailed::check),
            Some(CheckFailed::Socket(UpstreamError::TimedOut { .. }))
        ),
        "{failed:?}"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(link);
    assert_eq!(primary.fake.seen(1).await[0].resets, [3]);
}

/// A write of a query over QUIC that is pending, and comes ready only after its wait, hands no
/// octet of the query to quinn, and the fake takes no STREAM frame: the wait is read at each poll
/// before the stream. The hook holds the write of the stream, and lets it go while the runtime is
/// busy past the wait.
///
/// Break: an I/O of an exchange over QUIC polled before its wait.
#[tokio::test]
async fn a_stream_write_that_comes_ready_past_its_wait_sends_nothing() {
    let mut primary = Primary::start(answering).await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let before = primary.fake.stream_frames();
    let holds = Arc::new(Holds::default());
    holds.hold_writes();
    let releasing = Arc::clone(&holds);
    let busy = busy_runtime(move || releasing.release_held());
    let short = Instant::now() + Duration::from_millis(200);
    let failed = STREAM_WRITES
        .scope(Arc::clone(&holds), link.check_soa(&apex(), None, short))
        .await;
    busy.await.unwrap();
    assert!(
        matches!(
            failed.as_ref().err().and_then(XotCheckFailed::check),
            Some(CheckFailed::Socket(UpstreamError::TimedOut { .. }))
        ),
        "{failed:?}"
    );
    assert_eq!(holds.written(), 0, "octets of the query reached quinn");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        primary.fake.stream_frames(),
        before,
        "STREAM frames of the query"
    );
    drop(link);
    assert!(primary.fake.seen(1).await[0].queries.is_empty());
}
