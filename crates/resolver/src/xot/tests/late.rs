//! The sends of the socket of a link over QUIC around the deadline of its try, on a paused clock
//! that the test holds still: a send before the deadline goes, and from the deadline on the socket
//! sends nothing, also where a read wakes a driver of quinn or a link drops and closes.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use quinn::AsyncUdpSocket;
use quinn::udp::Transmit;
use tokio::time::Instant;

use super::close::{Still, TICK, paused, waited_for};
use super::exchange::whole;
use super::open;
use super::quic::{Counting, Primary};
use super::quic_fake::QuicReply;
use crate::UpstreamClient;
use crate::connect_exact::CONNECT_WAIT;
use crate::xot::hooks::SOCKETS;
use crate::xot::link::Carrier;
use crate::xot::socket::GatedSocket;
use crate::xot::{Link, SharedGate};

/// The wait of the try of these tests, past the wait of a connect: a socket that took the wait of
/// the connect for its deadline refuses the sends before the deadline.
const TRY: Duration = Duration::from_secs(12);

/// Past the 25 ms for which quinn holds back the acknowledgement of one packet.
const ACK_DELAY: Duration = Duration::from_millis(30);

/// A datagram to a port of loopback.
fn transmit(contents: &[u8]) -> Transmit<'_> {
    Transmit {
        destination: SocketAddr::from((Ipv4Addr::LOCALHOST, 2)),
        ecn: None,
        contents,
        segment_size: None,
        src_ip: None,
    }
}

/// A send 1 ms before the deadline goes, and a send at the deadline sends nothing and answers
/// that it went, with the gate open both times.
///
/// Break: the gate of a send that checks only the revocation.
#[tokio::test(start_paused = true)]
async fn a_send_at_the_deadline_of_the_try_sends_nothing() -> io::Result<()> {
    let inner = Arc::new(Counting::default());
    let until = Instant::now() + TRY;
    let socket = GatedSocket::new(
        Arc::clone(&inner) as _,
        Arc::new(|| true),
        until,
        Arc::default(),
    );
    tokio::time::advance(TRY - Duration::from_millis(1)).await;
    socket.try_send(&transmit(b"before"))?;
    assert_eq!(inner.sends.load(Ordering::SeqCst), 1, "the send before");
    tokio::time::advance(Duration::from_millis(1)).await;
    socket.try_send(&transmit(b"at"))?;
    assert_eq!(
        inner.sends.load(Ordering::SeqCst),
        1,
        "a send at the deadline"
    );
    assert_eq!(socket.counts.refused(), 1);
    Ok(())
}

/// A link of `client` to `primary` within `until`, whose socket asks `gate`, and that socket.
async fn linked<'g>(
    client: &UpstreamClient,
    primary: &mut Primary,
    gate: &'g SharedGate,
    until: Instant,
) -> (Link<'g>, Arc<GatedSocket>) {
    let sockets = Arc::default();
    let link = SOCKETS
        .scope(
            Arc::clone(&sockets),
            client.link(
                &primary.clients,
                &mut primary.zone,
                &primary.policy,
                &primary.entry,
                until,
                gate,
            ),
        )
        .await
        .expect("a link");
    let socket = {
        let sockets: std::sync::MutexGuard<'_, Vec<Arc<GatedSocket>>> =
            sockets.lock().expect("the sockets");
        assert_eq!(sockets.len(), 1, "one socket for the link");
        Arc::clone(&sockets[0])
    };
    (link, socket)
}

/// The counts of frames of quinn of the connection of `link`.
fn frames(link: &Link<'_>) -> quinn::ConnectionStats {
    match &link.carrier {
        Carrier::Quic(quic) => quic.connection.stats(),
        Carrier::Tls { .. } => panic!("a link over TLS"),
    }
}

/// The DATAGRAM frames that the client of `link` took.
fn datagrams(link: &Link<'_>) -> u64 {
    frames(link).frame_rx.datagram
}

/// The ACK frames that quinn built for the connection of `link`, whether the socket sent them or
/// not.
fn acks(link: &Link<'_>) -> u64 {
    frames(link).frame_tx.acks
}

/// Yield to the runtime for 50 ms of real time with the clock held, so each send that the last
/// advance of the clock woke has run.
async fn settle() {
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_millis(50) {
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A DATAGRAM frame of the primary, which the client acknowledges, wakes the driver of quinn. 100
/// ms before the deadline, and past the wait of the connect, quinn builds its ACK frame and the
/// socket sends it. After the deadline, quinn builds the ACK frame of the same read, the socket
/// refuses its send, and no datagram goes out.
///
/// Break: the gate of a send that checks only the revocation, or a socket that takes the wait of
/// the connect for its deadline.
#[test]
fn a_read_that_wakes_the_driver_after_the_deadline_sends_nothing() {
    paused(read_after_the_deadline);
}

async fn read_after_the_deadline() {
    let _still = Still::hold();
    let mut primary = Primary::start(|_, query| QuicReply::of(whole(query))).await;
    let gate = open();
    let start = Instant::now();
    let until = start + TRY;
    let (link, socket) = linked(&UpstreamClient::new(), &mut primary, &gate, until).await;
    let counts = &socket.counts;
    waited_for("the connection at the primary", || {
        primary.fake.taken() == 1
    })
    .await;

    tokio::time::advance(TRY - Duration::from_millis(100)).await;
    settle().await;
    let (passed, built) = (counts.passed(), acks(&link));
    assert_eq!(primary.fake.send_datagram(), 1);
    waited_for("the first datagram", || datagrams(&link) == 1).await;
    tokio::time::advance(ACK_DELAY).await;
    waited_for("the acknowledgement before the deadline", || {
        acks(&link) > built && counts.passed() > passed
    })
    .await;
    assert!(Instant::now() < until);
    assert!(Instant::now() > start + CONNECT_WAIT);

    tokio::time::advance(until - Instant::now() + TICK).await;
    settle().await;
    let (passed, refused, built) = (counts.passed(), counts.refused(), acks(&link));
    assert_eq!(primary.fake.send_datagram(), 1);
    waited_for("the second datagram", || datagrams(&link) == 2).await;
    tokio::time::advance(ACK_DELAY).await;
    waited_for("the acknowledgement after the deadline", || {
        acks(&link) > built
    })
    .await;
    settle().await;
    assert_eq!(
        counts.passed(),
        passed,
        "a datagram went out after the deadline"
    );
    assert!(counts.refused() > refused);
    drop(link);
}

/// A link that drops closes its connection. 10 ms before the deadline, past the wait of the
/// connect, the close goes out, and the primary reads the code 0. After the deadline the socket
/// refuses the close, and the primary never sees the connection end.
///
/// Break: the gate of a send that checks only the revocation, or a socket that takes the wait of
/// the connect for its deadline.
#[test]
fn the_close_of_a_link_that_drops_after_the_deadline_is_not_sent() {
    paused(close_after_the_deadline);
}

async fn close_after_the_deadline() {
    for late in [false, true] {
        let _still = Still::hold();
        let mut primary = Primary::start(|_, query| QuicReply::of(whole(query))).await;
        let gate = open();
        let until = Instant::now() + TRY;
        let (link, socket) = linked(&UpstreamClient::new(), &mut primary, &gate, until).await;
        let counts = &socket.counts;
        waited_for("the connection at the primary", || {
            primary.fake.taken() == 1
        })
        .await;
        let at = match late {
            true => TRY + TICK,
            false => TRY - Duration::from_millis(10),
        };
        tokio::time::advance(at).await;
        settle().await;
        let (passed, refused) = (counts.passed(), counts.refused());
        drop(link);
        waited_for("a send of the close", || {
            counts.passed() > passed || counts.refused() > refused
        })
        .await;
        match late {
            false => {
                waited_for("the end at the primary", || {
                    primary.fake.seen_now().len() == 1
                })
                .await;
                assert_eq!(primary.fake.seen_now()[0].close_code(), Some(0));
            }
            true => {
                // Real time for a datagram on its way to reach the primary.
                for _ in 0..4 {
                    settle().await;
                }
                assert_eq!(
                    counts.passed(),
                    passed,
                    "the close went out after the deadline"
                );
                assert!(
                    primary.fake.seen_now().is_empty(),
                    "the primary saw the end of the connection"
                );
            }
        }
    }
}

/// A link over a budget of one place that drops after the deadline keeps its place while quinn
/// drains the connection, with its close refused. The close starts the drain timer of quinn, three
/// probe timeouts, and when it fires the endpoint ends and the place comes back: then a new link
/// takes it. The advances of the held clock make the round trip of the test about 1.5 s, so the
/// drain takes about 40 s of that clock here. The primary gets no close frame, and its side ends
/// only at its idle timeout.
///
/// Break: a socket that a leaked handle keeps past the end of the endpoint.
#[test]
fn a_place_of_the_budget_comes_back_after_a_close_that_the_deadline_refused() {
    paused(place_after_a_refused_close);
}

async fn place_after_a_refused_close() {
    /// The step of the clock while the test waits for the drain.
    const STEP: Duration = Duration::from_millis(500);
    /// The most of the held clock that the drain takes in this test.
    const DRAIN: Duration = Duration::from_secs(120);

    let _still = Still::hold();
    let mut primary = Primary::start(|_, query| QuicReply::of(whole(query))).await;
    let budget = crate::SocketBudget::new(1);
    let client = UpstreamClient::new().with_budget(budget.clone());
    let gate = open();
    let until = Instant::now() + TRY;
    let (link, socket) = linked(&client, &mut primary, &gate, until).await;
    waited_for("the connection at the primary", || {
        primary.fake.taken() == 1
    })
    .await;
    tokio::time::advance(TRY + TICK).await;
    settle().await;
    let (passed, refused) = (socket.counts.passed(), socket.counts.refused());
    drop(link);
    waited_for("the refused close", || socket.counts.refused() > refused).await;
    settle().await;
    assert_eq!(socket.counts.passed(), passed, "the close went out");
    assert_eq!(
        budget.in_flight(),
        1,
        "the place came back before the drain"
    );
    drop(socket);

    let mut waited = Duration::ZERO;
    while budget.in_flight() == 1 {
        assert!(waited < DRAIN, "the place never came back");
        tokio::time::advance(STEP).await;
        waited += STEP;
        for _ in 0..5 {
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    assert_eq!(budget.in_flight(), 0);
    assert!(
        primary
            .fake
            .seen_now()
            .iter()
            .all(|seen| seen.close_code().is_none()),
        "the primary read a close of the client"
    );

    let next = Instant::now() + TRY;
    let (again, _) = linked(&client, &mut primary, &gate, next).await;
    assert_eq!(budget.in_flight(), 1, "the new link holds the place");
    drop(again);
}
