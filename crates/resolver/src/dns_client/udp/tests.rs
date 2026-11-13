//! The tests of the attempt over UDP, against fake servers on loopback. Each test runs under a
//! watchdog of its own (review DU-P-007), and each reply is written octet by octet from the query that
//! the fake server read.

use std::future::Future;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::time::Duration;

use dns_proto::{Class, Name, RecordType};
use tadoru_core::destination::{DnsListener, Refusal, Unsendable};
use tadoru_core::{AttemptTime, ClientQuestion, ClientTarget, Transport};
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

use super::*;
use crate::SocketBudget;
use crate::dns_client::Broken;
use crate::dns_client::{AfterTruncation, ClientServer};
use crate::request::Recursion;

/// Run `test` on a runtime of its own, on a thread of its own, and fail where it does not end within
/// `seconds`. A loop that never yields, or a deadline that is not kept, then fails rather than
/// hanging the suite. `paused` starts the clock of the runtime paused.
pub(crate) fn watchdog<F>(seconds: u64, paused: bool, test: impl FnOnce() -> F + Send + 'static)
where
    F: Future<Output = ()>,
{
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(paused)
            .build()
            .unwrap();
        runtime.block_on(test());
        drop(runtime);
        let _ = done.send(());
    });
    match finished.recv_timeout(Duration::from_secs(seconds)) {
        Ok(()) => {}
        Err(RecvTimeoutError::Timeout) => panic!("the test did not end within {seconds} s"),
        Err(RecvTimeoutError::Disconnected) => panic!("the test failed: see its panic above"),
    }
}

/// A query of `www.Example.com` A IN, with no OPT record, to a plain server over UDP at `address`.
pub(crate) fn query_to(address: SocketAddr) -> ClientQuery {
    let target = ClientTarget::parse(&address.to_string(), None).unwrap();
    ClientQuery {
        question: ClientQuestion::new(
            Name::from_text("www.Example.com").unwrap(),
            RecordType::A,
            Class::IN,
        )
        .unwrap(),
        server: ClientServer::pinned(&target, address.ip()).unwrap(),
        recursion: Recursion::Desired,
        checking_disabled: false,
        edns: None,
        after_truncation: AfterTruncation::AskOverTcp,
        attempt_time: AttemptTime::DEFAULT,
    }
}

pub(crate) fn transports() -> Transports {
    Transports::new(SocketBudget::new(8))
}

pub(crate) fn soon(millis: u64) -> Instant {
    Instant::now() + Duration::from_millis(millis)
}

/// The reply to `query`, the octets of a query with one question and no other record: QR, RD and
/// RA, and one A record of `address`, owned by the question.
pub(crate) fn answer(query: &[u8], address: [u8; 4]) -> Vec<u8> {
    let mut out = query.to_vec();
    out[2..4].copy_from_slice(&[0x81, 0x80]);
    out[6..8].copy_from_slice(&[0, 1]);
    out.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4]);
    out.extend_from_slice(&address);
    out
}

/// The same reply with another ID.
pub(crate) fn other_id(reply: &[u8]) -> Vec<u8> {
    let mut out = reply.to_vec();
    out[1] ^= 0xff;
    out
}

/// The same reply to the question of type AAAA. The type of the question sits 4 octets past its
/// name, `www.Example.com` of 17 octets at 12, so at 29.
pub(crate) fn other_question(reply: &[u8]) -> Vec<u8> {
    let mut out = reply.to_vec();
    out[29..31].copy_from_slice(&[0, 28]);
    out
}

/// The reply to `query`, with a record of an unknown type in the additional section of the size
/// that makes the whole reply `length` octets.
pub(crate) fn answer_of_length(query: &[u8], length: usize, address: [u8; 4]) -> Vec<u8> {
    let mut out = answer(query, address);
    out[11] = 1;
    let fill = length - out.len() - 11;
    out.extend_from_slice(&[0, 3, 0xe7, 0, 1, 0, 0, 1, 44]);
    out.extend_from_slice(&(fill as u16).to_be_bytes());
    out.extend(std::iter::repeat_n(0u8, fill));
    assert_eq!(out.len(), length);
    out
}

/// A fake server that reads one query and answers it with what `reply` gives, datagram by datagram,
/// and tells the test the query and the address that it came from.
pub(crate) async fn serve(
    reply: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + 'static,
) -> (SocketAddr, oneshot::Receiver<(Vec<u8>, SocketAddr)>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let (heard, query) = oneshot::channel();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 512];
        let (length, peer) = socket.recv_from(&mut buffer).await.unwrap();
        let read = buffer[..length].to_vec();
        for datagram in reply(&read) {
            socket.send_to(&datagram, peer).await.unwrap();
        }
        let _ = heard.send((read, peer));
        // Stay open, so a later datagram reaches a socket rather than a closed port.
        std::future::pending::<()>().await;
    });
    (address, query)
}

/// A socket that nothing reads, which tells how many datagrams the kernel holds for it. It reads the
/// queue of the kernel itself, nonblocking, so a datagram that arrived is never missed for want of a
/// wake of tokio (review DU-P-003).
pub(crate) struct Silent(std::net::UdpSocket);

impl From<std::net::UdpSocket> for Silent {
    fn from(socket: std::net::UdpSocket) -> Self {
        socket.set_nonblocking(true).unwrap();
        Self(socket)
    }
}

impl Silent {
    pub(crate) fn bind() -> Self {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        Self(socket)
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.0.local_addr().unwrap()
    }

    /// Read every datagram that the kernel holds, and give their count.
    pub(crate) fn queued(&self) -> usize {
        let mut buffer = [0u8; 4097];
        let mut count = 0;
        loop {
            match self.0.recv(&mut buffer) {
                Ok(_) => count += 1,
                Err(error) if error.kind() == ErrorKind::WouldBlock => return count,
                Err(error) => panic!("{error}"),
            }
        }
    }
}

/// 127.0.0.2, where this machine holds it. Linux holds all of 127/8, so there the test needs it, and
/// only another system, such as macOS, skips it (review DU-A-007).
pub(crate) fn second_loopback() -> Option<IpAddr> {
    let address: IpAddr = "127.0.0.2".parse().unwrap();
    let held = std::net::UdpSocket::bind((address, 0)).is_ok();
    assert!(held || !cfg!(target_os = "linux"), "Linux holds 127.0.0.2");
    held.then_some(address)
}

// The answer and the drops.

/// An answer, with the time of the attempt: no handshake and no drop.
#[test]
fn an_answer_over_udp_comes_with_the_time_of_the_attempt() {
    watchdog(10, false, || async {
        let (server, _) = serve(|query| vec![answer(query, [192, 0, 2, 1])]).await;
        let deadline = soon(2000);
        let attempt = over_udp(&query_to(server), Gate::Local, &transports(), deadline).await;
        let AttemptOutcome::Answered(reply) = attempt.outcome() else {
            panic!("{attempt:?}");
        };
        assert_eq!(&reply.octets()[reply.octets().len() - 4..], &[192, 0, 2, 1]);
        assert_eq!(attempt.transport(), Transport::Udp);
        assert_eq!(attempt.handshake(), None);
        assert_eq!(attempt.dropped_datagrams(), 0);
        assert!(attempt.elapsed() > Duration::ZERO);
        assert!(attempt.elapsed() < Duration::from_millis(2000));
    });
}

/// A datagram with another ID and one with the right ID and another question come first. Each is
/// dropped and counted, and the real reply answers (review DC-A-007).
#[test]
fn datagrams_that_break_a_rule_are_dropped_before_the_answer() {
    watchdog(10, false, || async {
        let (server, _) = serve(|query| {
            let real = answer(query, [192, 0, 2, 7]);
            vec![other_id(&real), other_question(&real), real]
        })
        .await;
        let attempt = over_udp(&query_to(server), Gate::Local, &transports(), soon(2000)).await;
        let AttemptOutcome::Answered(reply) = attempt.outcome() else {
            panic!("{attempt:?}");
        };
        assert_eq!(&reply.octets()[reply.octets().len() - 4..], &[192, 0, 2, 7]);
        assert_eq!(attempt.dropped_datagrams(), 2);
    });
}

/// A datagram of 4097 octets is dropped: a reply of 4096 octets that reads, with one more octet, so a
/// reader of 4096 octets would take it. The reply of 4096 octets after it is the control that answers.
/// The A record of the answer starts at 33, so its address is at 45.
#[test]
fn a_datagram_of_4097_octets_is_dropped() {
    watchdog(10, false, || async {
        let (server, _) = serve(|query| {
            let mut long = answer_of_length(query, 4096, [198, 51, 100, 1]);
            long.push(0);
            vec![long, answer_of_length(query, 4096, [192, 0, 2, 1])]
        })
        .await;
        let attempt = over_udp(&query_to(server), Gate::Local, &transports(), soon(2000)).await;
        let AttemptOutcome::Answered(reply) = attempt.outcome() else {
            panic!("{attempt:?}");
        };
        assert_eq!(reply.octets().len(), 4096);
        assert_eq!(&reply.octets()[45..49], &[192, 0, 2, 1]);
        assert_eq!(attempt.dropped_datagrams(), 1);
    });
}

/// A datagram from another port of 127.0.0.1, and from 127.0.0.2 where the machine has it, with the
/// ID and the question of the query, never reaches the attempt, because its socket is connected
/// (review DU-P-002). It is not even counted, and the real reply answers.
#[test]
fn a_reply_from_another_peer_never_reaches_the_attempt() {
    watchdog(10, false, || async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = socket.local_addr().unwrap();
        let mut others = vec![UdpSocket::bind("127.0.0.1:0").await.unwrap()];
        if let Some(second) = second_loopback() {
            others.push(UdpSocket::bind((second, 0)).await.unwrap());
        }
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 512];
            let (length, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let forged = answer(&buffer[..length], [198, 51, 100, 1]);
            for other in &others {
                other.send_to(&forged, peer).await.unwrap();
            }
            let real = answer(&buffer[..length], [192, 0, 2, 9]);
            socket.send_to(&real, peer).await.unwrap();
            std::future::pending::<()>().await;
        });
        let attempt = over_udp(&query_to(server), Gate::Local, &transports(), soon(2000)).await;
        let AttemptOutcome::Answered(reply) = attempt.outcome() else {
            panic!("{attempt:?}");
        };
        assert_eq!(&reply.octets()[reply.octets().len() - 4..], &[192, 0, 2, 9]);
        assert_eq!(attempt.dropped_datagrams(), 0);
    });
}

// The deadline.

/// A server that sends nothing ends the attempt exactly at its deadline, on a paused clock.
#[test]
fn a_silent_server_times_out_at_the_deadline() {
    watchdog(10, true, || async {
        let silent = Silent::bind();
        let started = Instant::now();
        let deadline = started + Duration::from_millis(300);
        let attempt = over_udp(
            &query_to(silent.address()),
            Gate::Local,
            &transports(),
            deadline,
        )
        .await;
        assert_eq!(attempt.outcome(), &AttemptOutcome::Timeout(Timeout::Silent));
        assert_eq!(attempt.elapsed(), Duration::from_millis(300));
        assert_eq!(silent.queued(), 1, "the query left");
    });
}

/// A server that sends only datagrams that break a rule ends the attempt at its deadline, with their
/// count and the rule that the last one broke.
#[test]
fn a_server_of_bad_datagrams_times_out_naming_the_last_rule() {
    watchdog(10, false, || async {
        let (server, _) = serve(|query| {
            let real = answer(query, [192, 0, 2, 1]);
            vec![other_question(&real), other_id(&real)]
        })
        .await;
        let attempt = over_udp(&query_to(server), Gate::Local, &transports(), soon(400)).await;
        let AttemptOutcome::Timeout(Timeout::AfterDropped { count, last }) = attempt.outcome()
        else {
            panic!("{attempt:?}");
        };
        assert_eq!(count.get(), 2);
        assert!(matches!(last, Broken::Id { .. }), "{last:?}");
        assert_eq!(attempt.dropped_datagrams(), 2);
        assert!(attempt.outcome().to_string().contains("the ID"));
    });
}

/// A flood of datagrams that break a rule, from a thread of its own as fast as it can send, does not
/// keep the attempt past its deadline (review DU-P-001).
#[test]
fn a_flood_of_bad_datagrams_ends_at_the_deadline() {
    watchdog(20, false, || async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = socket.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let flooding = Arc::clone(&stop);
        let (to_flood, from_server) = std::sync::mpsc::channel::<(Vec<u8>, SocketAddr)>();
        let std_socket = socket.into_std().unwrap();
        std_socket.set_nonblocking(false).unwrap();
        let flooder = std::thread::spawn(move || {
            let mut buffer = vec![0u8; 512];
            let (length, peer) = std_socket.recv_from(&mut buffer).unwrap();
            let bad = other_id(&answer(&buffer[..length], [192, 0, 2, 1]));
            let _ = to_flood.send((bad.clone(), peer));
            while !flooding.load(Ordering::Relaxed) {
                let _ = std_socket.send_to(&bad, peer);
            }
        });
        let started = Instant::now();
        let attempt = over_udp(&query_to(server), Gate::Local, &transports(), soon(300)).await;
        stop.store(true, Ordering::Relaxed);
        flooder.join().unwrap();
        assert!(from_server.try_recv().is_ok(), "the flood ran");
        let AttemptOutcome::Timeout(Timeout::AfterDropped { count, .. }) = attempt.outcome() else {
            panic!("{attempt:?}");
        };
        assert!(count.get() >= 1);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    });
}

/// A reply that is ready only once the deadline has passed is no answer: the fake server sends it,
/// then holds the one thread of the runtime past the deadline, so the attempt sees the reply and the
/// deadline at the same poll (review DU-P-001).
#[test]
fn a_reply_ready_at_the_deadline_is_no_answer() {
    watchdog(10, false, || async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = socket.local_addr().unwrap();
        let deadline = soon(500);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 512];
            let (length, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let real = answer(&buffer[..length], [192, 0, 2, 1]);
            socket.send_to(&real, peer).await.unwrap();
            let past =
                (deadline + Duration::from_millis(100)).saturating_duration_since(Instant::now());
            std::thread::sleep(past);
            std::future::pending::<()>().await;
        });
        let attempt = over_udp(&query_to(server), Gate::Local, &transports(), deadline).await;
        assert_eq!(attempt.outcome(), &AttemptOutcome::Timeout(Timeout::Silent));
    });
}

/// A deadline that has passed opens no socket and sends nothing, and it comes before the budget: a
/// full budget still gives `timeout` with no time left.
#[test]
fn no_time_left_opens_no_socket() {
    watchdog(10, false, || async {
        let silent = Silent::bind();
        let budget = SocketBudget::new(1);
        let transports = Transports::new(budget.clone());
        let past = Instant::now();
        let attempt = over_udp(&query_to(silent.address()), Gate::Local, &transports, past).await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Timeout(Timeout::NoTimeLeft)
        );
        assert_eq!(silent.queued(), 0);
        let held = budget.acquire().unwrap();
        let attempt = over_udp(&query_to(silent.address()), Gate::Local, &transports, past).await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Timeout(Timeout::NoTimeLeft)
        );
        drop(held);
    });
}

// The budget and the gate.

/// A full budget gives `local`, and nothing is sent. Once the place is free, the same attempt
/// answers.
#[test]
fn a_full_socket_budget_is_local() {
    watchdog(10, false, || async {
        let silent = Silent::bind();
        let budget = SocketBudget::new(1);
        let transports = Transports::new(budget.clone());
        let held = budget.acquire().unwrap();
        let attempt = over_udp(
            &query_to(silent.address()),
            Gate::Local,
            &transports,
            soon(2000),
        )
        .await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Local(Local::NoSocketsLeft { limit: 1 })
        );
        assert_eq!(silent.queued(), 0);
        drop(held);
        let (server, _) = serve(|query| vec![answer(query, [192, 0, 2, 1])]).await;
        let attempt = over_udp(&query_to(server), Gate::Local, &transports, soon(2000)).await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
            "{attempt:?}"
        );
    });
}

/// The gate refuses before the budget is read: a full budget and a refused target give `refused`,
/// and nothing is sent. A UDP listener at the address of the server is the control that answers.
#[test]
fn the_gate_refuses_before_the_budget_and_any_socket() {
    watchdog(10, false, || async {
        let silent = Silent::bind();
        let budget = SocketBudget::new(1);
        let transports = Transports::new(budget.clone());
        let held = budget.acquire().unwrap();
        let none = watch::channel::<Arc<[DnsListener]>>(Arc::from(Vec::new())).1;
        let gate = Gate::Route {
            listeners: &none,
            nat64: &[],
        };
        let attempt = over_udp(&query_to(silent.address()), gate, &transports, soon(2000)).await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Refused {
                address: "127.0.0.1".parse().unwrap(),
                refusal: Refusal::Address(Unsendable::Loopback),
            }
        );
        assert_eq!(silent.queued(), 0);
        drop(held);
        let (server, _) = serve(|query| vec![answer(query, [192, 0, 2, 1])]).await;
        let bound = watch::channel::<Arc<[DnsListener]>>(Arc::from(vec![DnsListener {
            address: server,
            transport: Transport::Udp,
        }]))
        .1;
        let gate = Gate::Route {
            listeners: &bound,
            nat64: &[],
        };
        let attempt = over_udp(&query_to(server), gate, &transports, soon(2000)).await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
            "{attempt:?}"
        );
    });
}

/// The attempt holds its place while it waits, and gives it back when it is cancelled, at its
/// timeout and at an error of its socket (review DU-P-004).
#[test]
fn the_attempt_holds_its_place_until_it_ends() {
    watchdog(10, false, || async {
        let budget = SocketBudget::new(1);
        let transports = Transports::new(budget.clone());
        let (server, heard) = serve(|_| Vec::new()).await;
        let query = query_to(server);
        let waiting = {
            let transports = transports.clone();
            tokio::spawn(async move {
                over_udp(&query, Gate::Local, &transports, soon(5000)).await;
            })
        };
        tokio::time::timeout(Duration::from_secs(2), heard)
            .await
            .unwrap()
            .unwrap();
        assert!(
            budget.acquire().is_err(),
            "the waiting attempt holds the place"
        );
        waiting.abort();
        assert!(waiting.await.unwrap_err().is_cancelled());
        assert!(budget.acquire().is_ok(), "the cancel gave the place back");

        let silent = Silent::bind();
        let attempt = over_udp(
            &query_to(silent.address()),
            Gate::Local,
            &transports,
            soon(200),
        )
        .await;
        assert_eq!(attempt.outcome(), &AttemptOutcome::Timeout(Timeout::Silent));
        assert!(budget.acquire().is_ok(), "the timeout gave the place back");

        let closed = closed_port();
        let attempt = over_udp(&query_to(closed), Gate::Local, &transports, soon(2000)).await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Unreachable(_)),
            "{attempt:?}"
        );
        assert!(budget.acquire().is_ok(), "the error gave the place back");
    });
}

/// A port of 127.0.0.1 that a socket held and let go.
pub(crate) fn closed_port() -> SocketAddr {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.local_addr().unwrap()
}

/// A closed port gives `unreachable`, through the ICMP refusal that the connected socket lets in.
#[test]
fn a_closed_port_is_unreachable() {
    watchdog(10, false, || async {
        let attempt = over_udp(
            &query_to(closed_port()),
            Gate::Local,
            &transports(),
            soon(2000),
        )
        .await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Unreachable(ErrorKind::ConnectionRefused)
        );
    });
}

/// A query whose server is not asked over UDP is refused before anything is written or sent.
#[test]
fn a_server_that_is_not_udp_sends_nothing() {
    watchdog(10, false, || async {
        let silent = Silent::bind();
        let target =
            ClientTarget::parse(&silent.address().to_string(), Some(Transport::Tcp)).unwrap();
        let query = ClientQuery {
            server: ClientServer::pinned(&target, silent.address().ip()).unwrap(),
            ..query_to(silent.address())
        };
        let attempt = over_udp(&query, Gate::Local, &transports(), soon(2000)).await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Local(Local::Unsent(Unsent::NotUdp))
        );
        assert_eq!(silent.queued(), 0);
    });
}

/// A reply from another port, with the ID and the question of the query, that waits in the queue
/// from between the bind and the connect, is ignored and not counted. The connect does not take it
/// out of the queue, so the attempt reads the source of each datagram (review DU-001). The real reply
/// after it answers.
#[test]
fn a_reply_queued_before_the_connect_from_another_peer_is_ignored() {
    watchdog(10, false, || async {
        let (server, _) = serve(|query| vec![answer(query, [192, 0, 2, 9])]).await;
        let foreign = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let queue = |local: SocketAddr, sent: &Sent| {
            let to = SocketAddr::new("127.0.0.1".parse().unwrap(), local.port());
            foreign
                .send_to(&answer(sent.octets(), [198, 51, 100, 1]), to)
                .unwrap();
        };
        let attempt = attempt(
            &query_to(server),
            Gate::Local,
            &transports(),
            soon(2000),
            queue,
        )
        .await;
        let AttemptOutcome::Answered(reply) = attempt.outcome() else {
            panic!("{attempt:?}");
        };
        assert_eq!(&reply.octets()[reply.octets().len() - 4..], &[192, 0, 2, 9]);
        assert_eq!(attempt.dropped_datagrams(), 0);
    });
}

/// A server on a std socket that reads one query and gives the test the socket and the address of
/// the attempt, so the test can send from the address that the attempt connected to.
fn std_server() -> (
    SocketAddr,
    oneshot::Receiver<(std::net::UdpSocket, SocketAddr)>,
) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let (heard, query) = oneshot::channel();
    std::thread::spawn(move || {
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut buffer = [0u8; 512];
        if let Ok((_, peer)) = socket.recv_from(&mut buffer) {
            let _ = heard.send((socket, peer));
        }
    });
    (address, query)
}

/// Whether the socket of the attempt at `peer` is closed: a datagram from the server, to which it is
/// connected, gets an ICMP refusal back where nothing is bound there any more, and a socket that is
/// open takes it. The refusal is looked for during 100 ms, so a late ICMP is not missed.
fn closed(server: &std::net::UdpSocket, peer: SocketAddr) -> bool {
    server.connect(peer).unwrap();
    server.set_nonblocking(true).unwrap();
    server.send(b"probe").unwrap();
    let mut buffer = [0u8; 16];
    for _ in 0..50 {
        match server.recv(&mut buffer) {
            Err(error) if error.kind() == ErrorKind::ConnectionRefused => return true,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2));
            }
            other => panic!("{other:?}"),
        }
    }
    false
}

/// The socket of the attempt is closed once the attempt ends, at a cancel and at a timeout. While the
/// attempt waits, the same probe finds it open, the control (review DU-A-005).
#[test]
fn the_socket_closes_when_the_attempt_ends() {
    watchdog(10, false, || async {
        let (server, heard) = std_server();
        let query = query_to(server);
        let transports = transports();
        let waiting = {
            let transports = transports.clone();
            tokio::spawn(async move {
                over_udp(&query, Gate::Local, &transports, soon(5000)).await;
            })
        };
        let (socket, peer) = tokio::time::timeout(Duration::from_secs(2), heard)
            .await
            .unwrap()
            .unwrap();
        assert!(
            !closed(&socket, peer),
            "the waiting attempt holds its socket"
        );
        waiting.abort();
        assert!(waiting.await.unwrap_err().is_cancelled());
        assert!(closed(&socket, peer), "the cancel closed the socket");

        let (server, heard) = std_server();
        let attempt = over_udp(&query_to(server), Gate::Local, &transports, soon(300)).await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Timeout(_)),
            "{attempt:?}"
        );
        let (socket, peer) = tokio::time::timeout(Duration::from_secs(2), heard)
            .await
            .unwrap()
            .unwrap();
        assert!(closed(&socket, peer), "the timeout closed the socket");
    });
}

/// The deadline comes before the gate: a refused target with no time left gives `timeout`, not
/// `refused`. The check of UDP comes first of all: a server over TCP with no time left gives
/// `NotUdp` (review DU-A-006).
#[test]
fn the_order_of_the_first_steps_holds() {
    watchdog(10, false, || async {
        let silent = Silent::bind();
        let none = watch::channel::<Arc<[DnsListener]>>(Arc::from(Vec::new())).1;
        let gate = Gate::Route {
            listeners: &none,
            nat64: &[],
        };
        let past = Instant::now();
        let attempt = over_udp(&query_to(silent.address()), gate, &transports(), past).await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Timeout(Timeout::NoTimeLeft)
        );
        let target =
            ClientTarget::parse(&silent.address().to_string(), Some(Transport::Tcp)).unwrap();
        let tcp = ClientQuery {
            server: ClientServer::pinned(&target, silent.address().ip()).unwrap(),
            ..query_to(silent.address())
        };
        let attempt = over_udp(&tcp, Gate::Local, &transports(), past).await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Local(Local::Unsent(Unsent::NotUdp))
        );
        assert_eq!(silent.queued(), 0);
    });
}

// The outbound rules.

/// The query goes from a port that the excluded ports leave, through `PortSet::pick`.
#[test]
fn the_query_goes_from_a_port_that_the_rules_allow() {
    watchdog(10, false, || async {
        let transports = transports().with_excluded_ports(std::slice::from_ref(&(1024..=59999)));
        let (server, heard) = serve(|query| vec![answer(query, [192, 0, 2, 1])]).await;
        let attempt = over_udp(&query_to(server), Gate::Local, &transports, soon(2000)).await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
            "{attempt:?}"
        );
        let (_, peer) = heard.await.unwrap();
        assert!(peer.port() >= 60000, "{peer}");
    });
}

/// Every port excluded gives `local`, and nothing is sent.
#[test]
fn every_port_excluded_sends_nothing() {
    watchdog(10, false, || async {
        let silent = Silent::bind();
        let transports = transports().with_excluded_ports(std::slice::from_ref(&(0..=65535)));
        let attempt = over_udp(
            &query_to(silent.address()),
            Gate::Local,
            &transports,
            soon(2000),
        )
        .await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Local(Local::Bind(_))),
            "{attempt:?}"
        );
        assert_eq!(silent.queued(), 0);
    });
}

/// The query goes from the source address of its family: 127.0.0.2 where the machine has it, and
/// not the IPv6 source beside it. A source that the machine does not hold falls back to the choice
/// of the kernel, and keeps the excluded ports (review DU-P-006).
#[test]
fn the_query_goes_from_the_source_of_its_family() {
    watchdog(10, false, || async {
        if let Some(second) = second_loopback() {
            let sources = ["::1".parse().unwrap(), second];
            let transports = transports().with_sources(&sources);
            let (server, heard) = serve(|query| vec![answer(query, [192, 0, 2, 1])]).await;
            let attempt = over_udp(&query_to(server), Gate::Local, &transports, soon(2000)).await;
            assert!(
                matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
                "{attempt:?}"
            );
            let (_, peer) = heard.await.unwrap();
            assert_eq!(peer.ip(), second);
        }
        let gone: IpAddr = "192.0.2.1".parse().unwrap();
        let transports = transports()
            .with_sources(&[gone])
            .with_excluded_ports(std::slice::from_ref(&(1024..=59999)));
        let (server, heard) = serve(|query| vec![answer(query, [192, 0, 2, 1])]).await;
        let attempt = over_udp(&query_to(server), Gate::Local, &transports, soon(2000)).await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
            "{attempt:?}"
        );
        let (_, peer) = heard.await.unwrap();
        assert_eq!(peer.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
        assert!(peer.port() >= 60000, "{peer}");
    });
}

// The pure parts.

/// At the connect and the send, the four refusals of the network are `unreachable`, a timeout of the
/// socket is the timeout of the attempt with its drops, and every other kind is a socket of this
/// machine (review DU-P-005). At a read after the send, every kind but a timeout is `unreachable`,
/// because it is an ICMP error that the network sent back (review DU-A-001).
#[test]
fn each_kind_of_socket_error_has_its_outcome() {
    let none = Heard::default();
    let mut some = Heard::default();
    some.record(Broken::NotResponse);
    let after_one = AttemptOutcome::Timeout(Timeout::AfterDropped {
        count: NonZeroU32::new(1).unwrap(),
        last: Broken::NotResponse,
    });
    for kind in [
        ErrorKind::ConnectionRefused,
        ErrorKind::HostUnreachable,
        ErrorKind::NetworkUnreachable,
        ErrorKind::ConnectionReset,
    ] {
        assert_eq!(
            socket_failed(kind, &none),
            AttemptOutcome::Unreachable(kind)
        );
        assert_eq!(
            datagram_read_failed(kind, &none),
            AttemptOutcome::Unreachable(kind)
        );
    }
    for kind in [
        ErrorKind::PermissionDenied,
        ErrorKind::AddrNotAvailable,
        ErrorKind::Other,
    ] {
        assert_eq!(
            socket_failed(kind, &none),
            AttemptOutcome::Local(Local::Socket(kind))
        );
        assert_eq!(
            datagram_read_failed(kind, &none),
            AttemptOutcome::Unreachable(kind)
        );
    }
    assert_eq!(
        socket_failed(ErrorKind::TimedOut, &none),
        AttemptOutcome::Timeout(Timeout::Silent)
    );
    assert_eq!(socket_failed(ErrorKind::TimedOut, &some), after_one);
    assert_eq!(
        datagram_read_failed(ErrorKind::TimedOut, &none),
        AttemptOutcome::Timeout(Timeout::Silent)
    );
    assert_eq!(datagram_read_failed(ErrorKind::TimedOut, &some), after_one);
}

/// A send in time goes on to the read. A send that the deadline cut, or that returned at the
/// deadline or after it, is the timeout of the attempt, with its drops: no time left is only for an
/// attempt that makes no step (reviews DU-A-002 and DT-A-001, decision 515).
#[test]
fn a_send_after_the_deadline_is_the_timeout_of_a_sent_query() {
    let none = Heard::default();
    let mut some = Heard::default();
    some.record(Broken::NotResponse);
    let silent = Some(AttemptOutcome::Timeout(Timeout::Silent));
    assert_eq!(after_send(Within::Done(Ok(30)), &none), None);
    assert_eq!(after_send(Within::Late(Ok(30)), &none), silent);
    assert!(matches!(
        after_send(Within::Late(Ok(30)), &some),
        Some(AttemptOutcome::Timeout(Timeout::AfterDropped { .. }))
    ));
    assert_eq!(after_send::<usize>(Within::Expired, &none), silent);
    let refused = || Err::<usize, _>(std::io::Error::from(ErrorKind::PermissionDenied));
    assert_eq!(after_send(Within::Late(refused()), &none), silent);
    assert_eq!(
        after_send(Within::Done(refused()), &none),
        Some(AttemptOutcome::Local(Local::Socket(
            ErrorKind::PermissionDenied
        )))
    );
}

/// The reader of the queue of the kernel sees a datagram that is there: the positive control of
/// every "nothing is sent" above (review DU-P-003).
#[test]
fn the_queue_reader_sees_a_datagram_that_arrived() {
    let silent = Silent::bind();
    assert_eq!(silent.queued(), 0);
    let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.send_to(b"one", silent.address()).unwrap();
    sender.send_to(b"two", silent.address()).unwrap();
    assert_eq!(silent.queued(), 2);
}

/// The verdict of a datagram counts only where the clock still reads before the deadline after the
/// judge. A late answer is the timeout of the attempt, and a late datagram that breaks a rule is
/// counted and ends it too (review DH10-003). Before the deadline, the answer answers, and a broken
/// datagram is counted while the attempt waits.
#[test]
fn a_verdict_at_the_deadline_does_not_count() {
    let query = query_to("127.0.0.1:53".parse().unwrap());
    let sent = query.first().unwrap();
    let good = answer(sent.octets(), [192, 0, 2, 1]);
    let bad = other_id(&good);
    let deadline = Instant::now() + Duration::from_secs(1);
    let before = || deadline - Duration::from_millis(1);

    let mut heard = Heard::default();
    assert!(matches!(
        on_datagram(&sent, &good, deadline, &mut heard, before),
        Some(AttemptOutcome::Answered(_))
    ));
    assert!(on_datagram(&sent, &bad, deadline, &mut heard, before).is_none());
    assert_eq!(heard.dropped, 1);

    let mut heard = Heard::default();
    assert_eq!(
        on_datagram(&sent, &good, deadline, &mut heard, || deadline),
        Some(AttemptOutcome::Timeout(Timeout::Silent))
    );
    assert!(matches!(
        on_datagram(&sent, &bad, deadline, &mut heard, || deadline),
        Some(AttemptOutcome::Timeout(Timeout::AfterDropped { .. }))
    ));
    assert_eq!(heard.dropped, 1);
}
