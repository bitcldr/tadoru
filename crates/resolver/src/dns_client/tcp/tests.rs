//! The tests of the attempt over TCP, against fake servers on loopback, each under a watchdog, with
//! the helpers of the tests of UDP.

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tadoru_core::destination::{DnsListener, Refusal, Unsendable};
use tadoru_core::{ClientTarget, Transport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

use super::*;
use crate::SocketBudget;
use crate::dns_client::udp::tests::{
    answer, answer_of_length, other_id, query_to, soon, transports, watchdog,
};
use crate::dns_client::{Answer, ClientQuery, ClientServer};

/// What a fake TCP server does after it reads the query.
pub(crate) enum Step {
    /// Write these octets.
    Write(Vec<u8>),
    /// Wait this long, on the clock of the runtime.
    Wait(Duration),
    /// Block the one thread of the runtime until this instant.
    Block(Instant),
    /// Tell the test that the steps before have run.
    Tell(oneshot::Sender<()>),
    /// Wait until the test says to go on.
    Await(oneshot::Receiver<()>),
    /// Close the stream.
    Close,
    /// Reset the stream: a close with no wait, which sends RST.
    Reset,
}

/// `reply` with the length field in front.
pub(crate) fn framed(reply: &[u8]) -> Vec<u8> {
    let mut out = (reply.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(reply);
    out
}

/// A query of `www.Example.com` A IN to a plain server over TCP at `address`.
pub(crate) fn tcp_query_to(address: SocketAddr) -> ClientQuery {
    let target = ClientTarget::parse(&address.to_string(), Some(Transport::Tcp)).unwrap();
    ClientQuery {
        server: ClientServer::pinned(&target, address.ip()).unwrap(),
        ..query_to(address)
    }
}

/// A fake TCP server on `listener`: it takes one connection, reads one framed query, and runs what
/// `script` makes of the query. Unless the script closes the stream, it then reads until the
/// attempt closes or resets its end, and says so on the receiver, so a test sees the close (review DT-P-003).
pub(crate) fn serve_tcp(
    listener: TcpListener,
    script: impl FnOnce(&[u8]) -> Vec<Step> + Send + 'static,
) -> oneshot::Receiver<()> {
    let (closed, seen) = oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut field = [0u8; 2];
        stream.read_exact(&mut field).await.unwrap();
        let mut query = vec![0u8; usize::from(u16::from_be_bytes(field))];
        stream.read_exact(&mut query).await.unwrap();
        for step in script(&query) {
            match step {
                Step::Write(octets) => stream.write_all(&octets).await.unwrap(),
                Step::Wait(time) => tokio::time::sleep(time).await,
                Step::Block(until) => {
                    std::thread::sleep(until.saturating_duration_since(Instant::now()));
                }
                Step::Tell(told) => {
                    let _ = told.send(());
                }
                Step::Await(go) => {
                    let _ = go.await;
                }
                Step::Close => return,
                Step::Reset => {
                    // A linger of zero makes the close a reset, and with no time to wait it does
                    // not block the thread, which is what the deprecation warns of.
                    #[allow(deprecated)]
                    let _ = stream.set_linger(Some(Duration::ZERO));
                    return;
                }
            }
        }
        // The end of the stream, or a reset where the attempt closed with octets unread, is the
        // close of the attempt.
        let mut rest = [0u8; 64];
        loop {
            match stream.read(&mut rest).await {
                Ok(0) | Err(_) => {
                    let _ = closed.send(());
                    break;
                }
                Ok(_) => {}
            }
        }
        std::future::pending::<()>().await;
    });
    seen
}

/// Keep the runtime busy, so a paused clock moves only where the test advances it. Without this, the
/// clock moves on by itself whenever every task waits, even where a datagram or a segment is on its
/// way (reviews DT-P-005 and DT-002).
pub(crate) fn spin() -> tokio::task::JoinHandle<()> {
    tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    })
}

/// Yield a while, and say whether `task` ended in that time. A test reads it after it moved the
/// clock to just before a deadline, where the task must not have ended.
pub(crate) async fn ended<T>(task: &tokio::task::JoinHandle<T>) -> bool {
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
    task.is_finished()
}

/// A listener on 127.0.0.1 and its address.
pub(crate) async fn listen() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

/// A listener that nothing accepts on, which tells how many connections wait for it, nonblocking.
/// It keeps each connection that it takes, so the peer is not closed under a test that counts.
pub(crate) struct Untouched(
    std::net::TcpListener,
    std::sync::Mutex<Vec<std::net::TcpStream>>,
);

impl From<std::net::TcpListener> for Untouched {
    fn from(listener: std::net::TcpListener) -> Self {
        listener.set_nonblocking(true).unwrap();
        Self(listener, std::sync::Mutex::new(Vec::new()))
    }
}

impl Untouched {
    pub(crate) fn bind() -> Self {
        Self::from(std::net::TcpListener::bind("127.0.0.1:0").unwrap())
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.0.local_addr().unwrap()
    }

    /// Take every connection that waits, keep it open, and give their count.
    pub(crate) fn connections(&self) -> usize {
        let mut count = 0;
        loop {
            match self.0.accept() {
                Ok((stream, _)) => {
                    count += 1;
                    if let Ok(mut kept) = self.1.lock() {
                        kept.push(stream);
                    }
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => return count,
                Err(error) => panic!("{error}"),
            }
        }
    }
}

async fn ask(address: SocketAddr, deadline: Instant) -> Attempt {
    let query = tcp_query_to(address);
    over_tcp(query.first(), address, Gate::Local, &transports(), deadline).await
}

/// The four octets of the address of the A record of `answer`, at 45.
fn address_of(reply: &Answer) -> [u8; 4] {
    reply.octets()[45..49].try_into().unwrap()
}

/// Whether the peer saw the attempt close its end within 2 s.
async fn saw_close(seen: oneshot::Receiver<()>) -> bool {
    matches!(
        tokio::time::timeout(Duration::from_secs(2), seen).await,
        Ok(Ok(()))
    )
}

// The answer and the framing.

/// An answer over TCP, with its time, and the stream closed after it.
#[test]
fn an_answer_over_tcp_comes_with_its_time() {
    watchdog(10, false, || async {
        let (listener, address) = listen().await;
        let seen = serve_tcp(listener, |query| {
            vec![Step::Write(framed(&answer(query, [192, 0, 2, 1])))]
        });
        let attempt = ask(address, soon(2000)).await;
        let AttemptOutcome::Answered(reply) = attempt.outcome() else {
            panic!("{attempt:?}");
        };
        assert_eq!(address_of(reply), [192, 0, 2, 1]);
        assert_eq!(attempt.transport(), Transport::Tcp);
        assert!(attempt.elapsed() > Duration::ZERO);
        assert!(saw_close(seen).await, "the stream closed after the answer");
    });
}

/// The length field and the message in pieces, with waits between them, still answer (review
/// DT-P-004).
#[test]
fn a_reply_in_pieces_answers() {
    watchdog(10, false, || async {
        let (listener, address) = listen().await;
        let _seen = serve_tcp(listener, |query| {
            let whole = framed(&answer(query, [192, 0, 2, 2]));
            vec![
                Step::Write(whole[..1].to_vec()),
                Step::Wait(Duration::from_millis(20)),
                Step::Write(whole[1..10].to_vec()),
                Step::Wait(Duration::from_millis(20)),
                Step::Write(whole[10..].to_vec()),
            ]
        });
        let attempt = ask(address, soon(2000)).await;
        let AttemptOutcome::Answered(reply) = attempt.outcome() else {
            panic!("{attempt:?}");
        };
        assert_eq!(address_of(reply), [192, 0, 2, 2]);
    });
}

/// A whole frame and more octets after it, while the server keeps the stream open: the answer comes
/// at once, with no wait for the end of the stream.
#[test]
fn an_answer_comes_without_waiting_for_the_end_of_the_stream() {
    watchdog(10, false, || async {
        let (listener, address) = listen().await;
        let _seen = serve_tcp(listener, |query| {
            let mut whole = framed(&answer(query, [192, 0, 2, 3]));
            whole.extend_from_slice(b"more");
            vec![Step::Write(whole)]
        });
        let started = Instant::now();
        let attempt = ask(address, soon(5000)).await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
            "{attempt:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    });
}

/// A reply of 65535 octets, the bound of the length field, answers.
#[test]
fn a_reply_of_65535_octets_answers() {
    watchdog(10, false, || async {
        let (listener, address) = listen().await;
        let _seen = serve_tcp(listener, |query| {
            vec![Step::Write(framed(&answer_of_length(
                query,
                65535,
                [192, 0, 2, 4],
            )))]
        });
        let attempt = ask(address, soon(5000)).await;
        let AttemptOutcome::Answered(reply) = attempt.outcome() else {
            panic!("{attempt:?}");
        };
        assert_eq!(reply.octets().len(), 65535);
    });
}

/// What a fake server answers to a query, framed.
type Reply = Box<dyn Fn(&[u8]) -> Vec<u8> + Send>;

/// A reply that breaks a rule, a length of 0, a length that cuts a record, and junk inside the
/// frame are each `malformed`, and each closes the stream.
#[test]
fn a_reply_on_the_stream_that_breaks_a_rule_is_malformed() {
    watchdog(20, false, || async {
        let cases: Vec<(Reply, &str)> = vec![
            (
                Box::new(|query: &[u8]| framed(&other_id(&answer(query, [192, 0, 2, 1])))),
                "id",
            ),
            (Box::new(|_: &[u8]| vec![0, 0]), "no-header"),
            (
                Box::new(|query: &[u8]| {
                    let reply = answer(query, [192, 0, 2, 1]);
                    framed(&reply[..reply.len() - 2])
                }),
                "unreadable",
            ),
            (
                Box::new(|query: &[u8]| {
                    let mut reply = answer(query, [192, 0, 2, 1]);
                    reply.extend_from_slice(b"junk");
                    framed(&reply)
                }),
                "unreadable",
            ),
        ];
        for (reply, kind) in cases {
            let (listener, address) = listen().await;
            let seen = serve_tcp(listener, move |query| vec![Step::Write(reply(query))]);
            let attempt = ask(address, soon(2000)).await;
            let found = match attempt.outcome() {
                AttemptOutcome::Malformed(Broken::Id { .. }) => "id",
                AttemptOutcome::Malformed(Broken::NoHeader(_)) => "no-header",
                AttemptOutcome::Malformed(Broken::Unreadable(_)) => "unreadable",
                other => panic!("{other:?}"),
            };
            assert_eq!(found, kind);
            assert!(saw_close(seen).await, "{kind}: the stream closed");
        }
    });
}

/// A stream that ends before a whole reply is `malformed` with the octets that came: before the
/// length field, inside it, before the message, and inside the message (review DT-P-001).
#[test]
fn a_stream_that_ends_early_is_malformed_with_what_came() {
    watchdog(20, false, || async {
        for (cut, got) in [(0usize, 0usize), (1, 1), (2, 2), (20, 20)] {
            let (listener, address) = listen().await;
            let _seen = serve_tcp(listener, move |query| {
                let whole = framed(&answer(query, [192, 0, 2, 1]));
                vec![Step::Write(whole[..cut].to_vec()), Step::Close]
            });
            let attempt = ask(address, soon(2000)).await;
            assert_eq!(
                attempt.outcome(),
                &AttemptOutcome::Malformed(Broken::Closed { got }),
                "{cut}"
            );
        }
    });
}

/// A reset after a part of the reply ends the stream as a close does: `malformed`, with the octets
/// that came (review DT-A-006).
#[test]
fn a_reset_after_a_part_of_the_reply_is_a_close() {
    watchdog(10, false, || async {
        let (listener, address) = listen().await;
        let (sent_part, part_out) = oneshot::channel();
        let (go, gone) = oneshot::channel();
        let _seen = serve_tcp(listener, move |query| {
            let whole = framed(&answer(query, [192, 0, 2, 1]));
            vec![
                Step::Write(whole[..20].to_vec()),
                Step::Tell(sent_part),
                Step::Await(gone),
                Step::Reset,
            ]
        });
        let asking = tokio::spawn(async move { ask(address, soon(3000)).await });
        part_out.await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        go.send(()).unwrap();
        let attempt = asking.await.unwrap();
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Malformed(Broken::Closed { got: 20 })
        );
    });
}

/// A reply over TCP with TC is an answer, shown as the server sent it.
#[test]
fn a_reply_over_tcp_with_tc_is_an_answer() {
    watchdog(10, false, || async {
        let (listener, address) = listen().await;
        let _seen = serve_tcp(listener, |query| {
            let mut reply = answer(query, [192, 0, 2, 1]);
            reply[2] |= 0x02;
            vec![Step::Write(framed(&reply))]
        });
        let attempt = ask(address, soon(2000)).await;
        let AttemptOutcome::Answered(reply) = attempt.outcome() else {
            panic!("{attempt:?}");
        };
        assert!(reply.truncated());
    });
}

// The deadline.

/// A length field and a message that each come late, on a clock that only the test moves: the
/// length field comes at 200 ms of a deadline of 300 ms. At 299 ms the attempt still waits, and at
/// 300 ms it ends, with the 2 octets that came (review DT-002). A fresh time for each read would keep
/// it past 300 ms. The peer sees the close.
#[test]
fn one_deadline_holds_every_read_of_the_stream() {
    watchdog(10, true, || async {
        let _spinner = spin();
        let (listener, address) = listen().await;
        let (has_query, heard) = oneshot::channel();
        let (go, gone) = oneshot::channel();
        let (sent_field, field_out) = oneshot::channel();
        let seen = serve_tcp(listener, move |query| {
            let whole = framed(&answer(query, [192, 0, 2, 1]));
            vec![
                Step::Tell(has_query),
                Step::Await(gone),
                Step::Write(whole[..2].to_vec()),
                Step::Tell(sent_field),
            ]
        });
        let start = Instant::now();
        let asking =
            tokio::spawn(async move { ask(address, start + Duration::from_millis(300)).await });
        heard.await.unwrap();
        tokio::time::advance(Duration::from_millis(200)).await;
        go.send(()).unwrap();
        field_out.await.unwrap();
        tokio::time::advance(Duration::from_millis(99)).await;
        assert!(!ended(&asking).await, "the attempt still waits at 299 ms");
        tokio::time::advance(Duration::from_millis(1)).await;
        let attempt = asking.await.unwrap();
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Timeout(Timeout::Partial { got: 2 })
        );
        assert_eq!(attempt.elapsed(), Duration::from_millis(300));
        assert!(saw_close(seen).await, "the timeout closed the stream");
    });
}

/// A whole reply that is ready only once the deadline has passed is no answer.
#[test]
fn a_reply_ready_at_the_deadline_is_no_answer() {
    watchdog(10, false, || async {
        let (listener, address) = listen().await;
        let deadline = soon(500);
        let _seen = serve_tcp(listener, move |query| {
            vec![
                Step::Write(framed(&answer(query, [192, 0, 2, 1]))),
                Step::Block(deadline + Duration::from_millis(100)),
            ]
        });
        let attempt = ask(address, deadline).await;
        assert_eq!(attempt.outcome(), &AttemptOutcome::Timeout(Timeout::Silent));
    });
}

/// A server that reads the query and sends nothing ends the attempt exactly at its deadline, on a
/// clock that only the test moves: it waits at 299 ms, and times out silent at 300 ms. The peer sees
/// the close (review DT-002).
#[test]
fn a_silent_tcp_server_times_out_at_the_deadline() {
    watchdog(10, true, || async {
        let _spinner = spin();
        let (listener, address) = listen().await;
        let (has_query, heard) = oneshot::channel();
        let seen = serve_tcp(listener, move |_| vec![Step::Tell(has_query)]);
        let deadline = Instant::now() + Duration::from_millis(300);
        let asking = tokio::spawn(async move { ask(address, deadline).await });
        heard.await.unwrap();
        tokio::time::advance(Duration::from_millis(299)).await;
        assert!(!ended(&asking).await, "the attempt still waits at 299 ms");
        tokio::time::advance(Duration::from_millis(1)).await;
        let attempt = asking.await.unwrap();
        assert_eq!(attempt.outcome(), &AttemptOutcome::Timeout(Timeout::Silent));
        assert_eq!(attempt.elapsed(), Duration::from_millis(300));
        assert!(saw_close(seen).await, "the timeout closed the stream");
    });
}

/// A part of a reply and then nothing ends at the deadline as a partial timeout, with the octets that
/// came (review DT-A-009).
#[test]
fn a_part_of_a_reply_and_then_nothing_is_a_partial_timeout() {
    watchdog(10, true, || async {
        let _spinner = spin();
        let (listener, address) = listen().await;
        let (sent_part, part_out) = oneshot::channel();
        let _seen = serve_tcp(listener, move |query| {
            let whole = framed(&answer(query, [192, 0, 2, 1]));
            vec![Step::Write(whole[..20].to_vec()), Step::Tell(sent_part)]
        });
        let deadline = Instant::now() + Duration::from_millis(300);
        let asking = tokio::spawn(async move { ask(address, deadline).await });
        part_out.await.unwrap();
        for _ in 0..200 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_millis(300)).await;
        let attempt = asking.await.unwrap();
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Timeout(Timeout::Partial { got: 20 })
        );
    });
}

/// A connect that the deadline cuts is the timeout of the attempt, not "no time left": the accept
/// queue of the listener is full, so the connect waits (review DT-A-001, decision 515).
#[test]
fn a_connect_that_the_deadline_cuts_is_a_timeout() {
    watchdog(10, false, || async {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = socket.local_addr().unwrap();
        let listener = socket.listen(0).unwrap();
        // Fill the queue, which nothing accepts.
        let mut held = Vec::new();
        for _ in 0..4 {
            if let Ok(Ok(stream)) = tokio::time::timeout(
                Duration::from_millis(100),
                tokio::net::TcpStream::connect(address),
            )
            .await
            {
                held.push(stream);
            }
        }
        let attempt = ask(address, soon(300)).await;
        assert_eq!(attempt.outcome(), &AttemptOutcome::Timeout(Timeout::Silent));
        drop((listener, held));
    });
}

/// No time left opens no connection, and a query that is not for TCP opens nothing either.
#[test]
fn no_time_left_or_a_query_not_for_tcp_opens_nothing() {
    watchdog(10, false, || async {
        let untouched = Untouched::bind();
        let attempt = ask(untouched.address(), Instant::now()).await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Timeout(Timeout::NoTimeLeft)
        );
        let over_udp = query_to(untouched.address()).first();
        let attempt = over_tcp(
            over_udp,
            untouched.address(),
            Gate::Local,
            &transports(),
            soon(2000),
        )
        .await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Local(Local::Unsent(Unsent::NotTcp))
        );
        assert_eq!(untouched.connections(), 0);
    });
}

// The budget, the gate and the socket.

/// A closed port gives `unreachable`.
#[test]
fn a_closed_tcp_port_is_unreachable() {
    watchdog(10, false, || async {
        let (listener, address) = listen().await;
        drop(listener);
        let attempt = ask(address, soon(2000)).await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Unreachable(ErrorKind::ConnectionRefused)
        );
    });
}

/// The gate refuses before the budget and before any connection: a full budget and a refused target
/// give `refused`, and the listener saw no connection. A TCP listener in the watch is the control.
#[test]
fn the_gate_refuses_before_the_budget_and_any_connection() {
    watchdog(10, false, || async {
        let untouched = Untouched::bind();
        let budget = SocketBudget::new(1);
        let transports = Transports::new(budget.clone());
        let held = budget.acquire().unwrap();
        let none = watch::channel::<Arc<[DnsListener]>>(Arc::from(Vec::new())).1;
        let gate = Gate::Route {
            listeners: &none,
            nat64: &[],
        };
        let query = tcp_query_to(untouched.address());
        let attempt = over_tcp(
            query.first(),
            untouched.address(),
            gate,
            &transports,
            soon(2000),
        )
        .await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Refused {
                address: "127.0.0.1".parse().unwrap(),
                refusal: Refusal::Address(Unsendable::Loopback),
            }
        );
        assert_eq!(untouched.connections(), 0);
        drop(held);
        let (listener, address) = listen().await;
        let _seen = serve_tcp(listener, |query| {
            vec![Step::Write(framed(&answer(query, [192, 0, 2, 1])))]
        });
        let bound = watch::channel::<Arc<[DnsListener]>>(Arc::from(vec![DnsListener {
            address,
            transport: Transport::Tcp,
        }]))
        .1;
        let gate = Gate::Route {
            listeners: &bound,
            nat64: &[],
        };
        let query = tcp_query_to(address);
        let attempt = over_tcp(query.first(), address, gate, &transports, soon(2000)).await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
            "{attempt:?}"
        );
    });
}

/// The attempt holds its place while it reads a message that comes in part, and a cancel then
/// closes its stream, which the peer sees, and gives the place back (review DT-P-003).
#[test]
fn a_cancel_inside_the_message_closes_the_stream() {
    watchdog(10, false, || async {
        let budget = SocketBudget::new(1);
        let transports = Transports::new(budget.clone());
        let (listener, address) = listen().await;
        let (told, part_sent) = oneshot::channel();
        let seen = serve_tcp(listener, move |query| {
            let whole = framed(&answer(query, [192, 0, 2, 1]));
            vec![Step::Write(whole[..20].to_vec()), Step::Tell(told)]
        });
        let query = tcp_query_to(address);
        let waiting = {
            let transports = transports.clone();
            tokio::spawn(async move {
                over_tcp(query.first(), address, Gate::Local, &transports, soon(5000)).await;
            })
        };
        tokio::time::timeout(Duration::from_secs(2), part_sent)
            .await
            .unwrap()
            .unwrap();
        assert!(budget.acquire().is_err(), "the attempt holds its place");
        waiting.abort();
        assert!(waiting.await.unwrap_err().is_cancelled());
        assert!(saw_close(seen).await, "the cancel closed the stream");
        assert!(budget.acquire().is_ok(), "the cancel gave the place back");
    });
}

/// A full budget gives `local`, and no connection opens (review DT-A-004).
#[test]
fn a_full_budget_opens_no_tcp_connection() {
    watchdog(10, false, || async {
        let untouched = Untouched::bind();
        let budget = SocketBudget::new(1);
        let transports = Transports::new(budget.clone());
        let _held = budget.acquire().unwrap();
        let query = tcp_query_to(untouched.address());
        let attempt = over_tcp(
            query.first(),
            untouched.address(),
            Gate::Local,
            &transports,
            soon(2000),
        )
        .await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Local(Local::NoSocketsLeft { limit: 1 })
        );
        assert_eq!(untouched.connections(), 0);
    });
}

/// Every port excluded is a failed bind, as over UDP, and no connection opens (review DT-A-007).
#[test]
fn every_port_excluded_opens_no_tcp_connection() {
    watchdog(10, false, || async {
        let untouched = Untouched::bind();
        let transports = transports().with_excluded_ports(std::slice::from_ref(&(0..=65535)));
        let query = tcp_query_to(untouched.address());
        let attempt = over_tcp(
            query.first(),
            untouched.address(),
            Gate::Local,
            &transports,
            soon(2000),
        )
        .await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Local(Local::Bind(_))),
            "{attempt:?}"
        );
        assert_eq!(untouched.connections(), 0);
    });
}

/// The query goes from a port that the excluded ports leave.
#[test]
fn the_tcp_query_goes_from_a_port_that_the_rules_allow() {
    watchdog(10, false, || async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (peer_told, peer) = oneshot::channel();
        tokio::spawn(async move {
            let (mut stream, from) = listener.accept().await.unwrap();
            let _ = peer_told.send(from);
            let mut field = [0u8; 2];
            stream.read_exact(&mut field).await.unwrap();
            let mut query = vec![0u8; usize::from(u16::from_be_bytes(field))];
            stream.read_exact(&mut query).await.unwrap();
            let reply = framed(&answer(&query, [192, 0, 2, 1]));
            stream.write_all(&reply).await.unwrap();
            std::future::pending::<()>().await;
        });
        let transports = transports().with_excluded_ports(std::slice::from_ref(&(1024..=61000)));
        let query = tcp_query_to(address);
        let attempt = over_tcp(query.first(), address, Gate::Local, &transports, soon(2000)).await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
            "{attempt:?}"
        );
        let from = peer.await.unwrap();
        assert!(from.port() >= 61001, "{from}");
    });
}

/// The peer sees a close at a timeout and after a malformed reply too: the positive control of
/// `saw_close` is the open stream of a server whose attempt is still waiting.
#[test]
fn the_close_detector_sees_an_open_stream_as_open() {
    watchdog(10, false, || async {
        let (listener, address) = listen().await;
        let (told, heard) = oneshot::channel();
        let seen = serve_tcp(listener, move |_| vec![Step::Tell(told)]);
        let query = tcp_query_to(address);
        let waiting = tokio::spawn(async move {
            over_tcp(
                query.first(),
                address,
                Gate::Local,
                &transports(),
                soon(5000),
            )
            .await;
        });
        heard.await.unwrap();
        let mut seen = seen;
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut seen)
                .await
                .is_err(),
            "an open stream is not seen closed"
        );
        waiting.abort();
        let _ = waiting.await;
        assert!(saw_close(seen).await);
    });
}

/// The verdict of a whole reply on a stream counts only where the clock still reads before the
/// deadline after the judge: a late one gives the octets that came, for a reply that answers and for
/// one that breaks a rule (review DH10-003).
#[test]
fn a_verdict_at_the_deadline_does_not_count() {
    let heard = Heard::default();
    let query = tcp_query_to("127.0.0.1:53".parse().unwrap());
    let sent = query.first().unwrap();
    let good = answer(sent.octets(), [192, 0, 2, 1]);
    let bad = other_id(&good);
    let deadline = Instant::now() + Duration::from_secs(1);
    let before = || deadline - Duration::from_millis(1);
    assert!(matches!(
        verdict(&sent, &good, good.len() + 2, deadline, &heard, before),
        AttemptOutcome::Answered(_)
    ));
    assert!(matches!(
        verdict(&sent, &bad, bad.len() + 2, deadline, &heard, before),
        AttemptOutcome::Malformed(_)
    ));
    for reply in [&good, &bad] {
        assert_eq!(
            verdict(&sent, reply, reply.len() + 2, deadline, &heard, || deadline),
            AttemptOutcome::Timeout(Timeout::Partial {
                got: reply.len() + 2
            })
        );
    }
}
