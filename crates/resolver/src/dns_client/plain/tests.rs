//! The tests of the query of a plain server: UDP, the retry over TCP after TC, and TCP alone, against
//! fake servers on loopback that answer UDP and TCP on one port, each under a watchdog.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tadoru_core::destination::{DnsListener, Refusal, Unsendable};
use tadoru_core::{AttemptTime, ClientTarget, Transport};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

use super::*;
use crate::SocketBudget;
use crate::dns_client::tcp::tests::{
    Step, Untouched, ended, framed, listen, serve_tcp, spin, tcp_query_to,
};
use crate::dns_client::udp::tests::{Silent, answer, query_to, soon, transports, watchdog};
use crate::dns_client::{AfterTruncation, Answer, ClientServer};

const TC: u8 = 0x02;

/// A UDP socket and a TCP listener on one port of 127.0.0.1.
async fn dual() -> (UdpSocket, TcpListener, SocketAddr) {
    for _ in 0..20 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        if let Ok(socket) = UdpSocket::bind(address).await {
            return (socket, listener, address);
        }
    }
    panic!("no port of 127.0.0.1 was free for both UDP and TCP");
}

/// A UDP server on `socket` that reads one query, runs `before` with it, and answers it with TC set
/// and the address 192.0.2.1.
fn serve_udp_cut(socket: UdpSocket, before: impl FnOnce() + Send + 'static) {
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 512];
        let (length, peer) = socket.recv_from(&mut buffer).await.unwrap();
        before();
        let mut reply = answer(&buffer[..length], [192, 0, 2, 1]);
        reply[2] |= TC;
        socket.send_to(&reply, peer).await.unwrap();
        std::future::pending::<()>().await;
    });
}

/// A TCP server on `listener` that answers with the address 192.0.2.2.
fn serve_tcp_whole(listener: TcpListener) {
    let _seen = serve_tcp(listener, |query| {
        vec![Step::Write(framed(&answer(query, [192, 0, 2, 2])))]
    });
}

fn address_of(reply: &Answer) -> [u8; 4] {
    reply.octets()[45..49].try_into().unwrap()
}

fn transports_of(reply: &ClientReply) -> Vec<Transport> {
    reply.attempts().map(Attempt::transport).collect()
}

fn listeners(address: SocketAddr, transports: &[Transport]) -> watch::Receiver<Arc<[DnsListener]>> {
    let list: Vec<DnsListener> = transports
        .iter()
        .map(|transport| DnsListener {
            address,
            transport: *transport,
        })
        .collect();
    watch::channel(Arc::from(list)).1
}

// The retry.

/// A UDP reply with TC is asked again over TCP: two attempts, the message of the TCP reply, and the
/// outcome `answered`. A budget of one is enough, so the UDP attempt gives its place back before TCP
/// takes one (review DT-P-003).
#[test]
fn a_reply_with_tc_is_asked_again_over_tcp() {
    watchdog(10, false, || async {
        let (socket, listener, address) = dual().await;
        serve_udp_cut(socket, || {});
        serve_tcp_whole(listener);
        let transports = Transports::new(SocketBudget::new(1));
        let reply = ask_plain(&query_to(address), Gate::Local, &transports, soon(3000)).await;
        assert_eq!(transports_of(&reply), [Transport::Udp, Transport::Tcp]);
        assert_eq!(address_of(reply.message().unwrap()), [192, 0, 2, 2]);
        assert!(matches!(reply.outcome(), AttemptOutcome::Answered(_)));
    });
}

/// A UDP reply with no TC is the answer: one attempt, and no connection over TCP.
#[test]
fn a_reply_without_tc_is_not_asked_again() {
    watchdog(10, false, || async {
        let (socket, listener, address) = dual().await;
        let untouched = Untouched::from(listener.into_std().unwrap());
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 512];
            let (length, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let reply = answer(&buffer[..length], [192, 0, 2, 1]);
            socket.send_to(&reply, peer).await.unwrap();
            std::future::pending::<()>().await;
        });
        let reply = ask_plain(&query_to(address), Gate::Local, &transports(), soon(3000)).await;
        assert_eq!(transports_of(&reply), [Transport::Udp]);
        assert!(!reply.message().unwrap().truncated());
        assert_eq!(untouched.connections(), 0);
    });
}

/// A query that keeps a reply with TC asks once, and the message is the reply with TC.
#[test]
fn a_reply_with_tc_is_kept_without_the_retry() {
    watchdog(10, false, || async {
        let (socket, listener, address) = dual().await;
        serve_udp_cut(socket, || {});
        drop(listener);
        let query = ClientQuery {
            after_truncation: AfterTruncation::Keep,
            ..query_to(address)
        };
        let reply = ask_plain(&query, Gate::Local, &transports(), soon(3000)).await;
        assert_eq!(transports_of(&reply), [Transport::Udp]);
        let message = reply.message().unwrap();
        assert!(message.truncated());
        assert_eq!(address_of(message), [192, 0, 2, 1]);
    });
}

/// With `Gate::Route`, a UDP and a TCP listener at the port let both attempts pass.
#[test]
fn the_retry_passes_the_route_gate_with_a_tcp_listener() {
    watchdog(10, false, || async {
        let (socket, listener, address) = dual().await;
        serve_udp_cut(socket, || {});
        serve_tcp_whole(listener);
        let bound = listeners(address, &[Transport::Udp, Transport::Tcp]);
        let gate = Gate::Route {
            listeners: &bound,
            nat64: &[],
        };
        let reply = ask_plain(&query_to(address), gate, &transports(), soon(3000)).await;
        assert_eq!(address_of(reply.message().unwrap()), [192, 0, 2, 2]);
    });
}

/// With a UDP listener alone, the gate refuses the retry. The message is the reply with TC, the
/// outcome is `answered`, and the TCP listener saw no connection.
#[test]
fn the_route_gate_refuses_a_retry_with_no_tcp_listener() {
    watchdog(10, false, || async {
        let (socket, listener, address) = dual().await;
        serve_udp_cut(socket, || {});
        let std_listener = listener.into_std().unwrap();
        let untouched = Untouched::from(std_listener);
        let bound = listeners(address, &[Transport::Udp]);
        let gate = Gate::Route {
            listeners: &bound,
            nat64: &[],
        };
        let reply = ask_plain(&query_to(address), gate, &transports(), soon(3000)).await;
        let retry = reply.attempts().nth(1).unwrap();
        assert_eq!(
            retry.outcome(),
            &AttemptOutcome::Refused {
                address: address.ip(),
                refusal: Refusal::Address(Unsendable::Loopback),
            }
        );
        assert_eq!(address_of(reply.message().unwrap()), [192, 0, 2, 1]);
        assert!(matches!(reply.outcome(), AttemptOutcome::Answered(_)));
        assert_eq!(untouched.connections(), 0);
    });
}

/// The TCP listener leaves the watch between the UDP attempt and the retry: the server takes it out
/// before it sends its reply with TC, so the gate of the retry reads the list without it, and
/// refuses (review DC-C-002).
#[test]
fn a_listener_that_closes_before_the_retry_refuses_it() {
    watchdog(10, false, || async {
        let (socket, listener, address) = dual().await;
        let (publish, bound) = watch::channel::<Arc<[DnsListener]>>(Arc::from(vec![
            DnsListener {
                address,
                transport: Transport::Udp,
            },
            DnsListener {
                address,
                transport: Transport::Tcp,
            },
        ]));
        serve_udp_cut(socket, move || {
            publish.send_replace(Arc::from(vec![DnsListener {
                address,
                transport: Transport::Udp,
            }]));
        });
        serve_tcp_whole(listener);
        let gate = Gate::Route {
            listeners: &bound,
            nat64: &[],
        };
        let reply = ask_plain(&query_to(address), gate, &transports(), soon(3000)).await;
        let retry = reply.attempts().nth(1).unwrap();
        assert!(
            matches!(retry.outcome(), AttemptOutcome::Refused { .. }),
            "{retry:?}"
        );
        assert_eq!(address_of(reply.message().unwrap()), [192, 0, 2, 1]);
    });
}

/// A retry that fails keeps the UDP reply: no TCP at the port, so the retry is `unreachable`, the
/// message is the reply with TC, and the outcome is `answered`.
#[test]
fn a_retry_that_fails_keeps_the_udp_reply() {
    watchdog(10, false, || async {
        // A UDP socket on the port of a TCP socket that refuses (`closed_tcp`), and not a listener
        // dropped: a child of another test can hold a copy of that one, which takes the connect.
        let (socket, _refusing, address) = 'pair: {
            for _ in 0..20 {
                let (refusing, address) = crate::scripted::closed_tcp();
                if let Ok(socket) = UdpSocket::bind(address).await {
                    break 'pair (socket, refusing, address);
                }
            }
            panic!("no port of 127.0.0.1 was free for both UDP and TCP");
        };
        serve_udp_cut(socket, || {});
        let reply = ask_plain(&query_to(address), Gate::Local, &transports(), soon(3000)).await;
        let retry = reply.attempts().nth(1).unwrap();
        assert!(
            matches!(retry.outcome(), AttemptOutcome::Unreachable(_)),
            "{retry:?}"
        );
        assert_eq!(address_of(reply.message().unwrap()), [192, 0, 2, 1]);
        assert!(matches!(reply.outcome(), AttemptOutcome::Answered(_)));
    });
}

/// On a paused clock that moves only where the test moves it: the UDP server tells the test that it
/// has the query, the test moves the clock on, and only then does the server send its reply with TC.
/// With 99 ms left, the retry is a TCP attempt with no time left and no time of its own, and no
/// connection opens. With 100 ms left, the control, the retry reads the query on its connection,
/// still waits 1 ms before its deadline, and ends silent at it (reviews DT-P-005 and DT-001).
#[test]
fn a_retry_with_less_than_100_ms_left_is_not_made() {
    for (left, made) in [(99u64, false), (100, true)] {
        watchdog(10, true, move || async move {
            let _spinner = spin();
            let (socket, listener, address) = dual().await;
            let start = Instant::now();
            let deadline = start + Duration::from_millis(1000);
            let (has_query, heard) = oneshot::channel::<()>();
            let (go, gone) = oneshot::channel::<()>();
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 512];
                let (length, peer) = socket.recv_from(&mut buffer).await.unwrap();
                let _ = has_query.send(());
                let _ = gone.await;
                let mut reply = answer(&buffer[..length], [192, 0, 2, 1]);
                reply[2] |= TC;
                socket.send_to(&reply, peer).await.unwrap();
                std::future::pending::<()>().await;
            });
            let (tcp_query, tcp_heard) = oneshot::channel::<()>();
            let (untouched, seen) = if made {
                (
                    None,
                    Some(serve_tcp(listener, move |_| vec![Step::Tell(tcp_query)])),
                )
            } else {
                (Some(Untouched::from(listener.into_std().unwrap())), None)
            };
            let asking = tokio::spawn(async move {
                ask_plain(&query_to(address), Gate::Local, &transports(), deadline).await
            });
            heard.await.unwrap();
            assert_eq!(Instant::now(), start, "the clock did not move by itself");
            tokio::time::advance(Duration::from_millis(1000 - left)).await;
            go.send(()).unwrap();
            if made {
                tcp_heard.await.unwrap();
                tokio::time::advance(Duration::from_millis(left - 1)).await;
                assert!(
                    !ended(&asking).await,
                    "the retry still waits 1 ms before its deadline"
                );
                tokio::time::advance(Duration::from_millis(1)).await;
            }
            let reply = asking.await.unwrap();
            assert_eq!(transports_of(&reply), [Transport::Udp, Transport::Tcp]);
            let retry = reply.attempts().nth(1).unwrap();
            if made {
                assert_eq!(retry.outcome(), &AttemptOutcome::Timeout(Timeout::Silent));
                assert_eq!(retry.elapsed(), Duration::from_millis(left));
                assert!(seen.unwrap().await.is_ok(), "the server saw the close");
            } else {
                assert_eq!(
                    retry.outcome(),
                    &AttemptOutcome::Timeout(Timeout::NoTimeLeft)
                );
                assert_eq!(retry.elapsed(), Duration::ZERO);
                assert_eq!(untouched.unwrap().connections(), 0);
            }
        });
    }
}

/// A UDP reply with TC after 200 ms of a deadline of 500 ms, then a TCP server that reads the query
/// and says nothing: the 300 ms left in the query end the retry, not a fresh `attempt_time` of 3 s.
/// The retry still waits at 299 ms, and ends silent at 300 ms (reviews DT-P-002 and DT-001).
#[test]
fn the_deadline_of_the_query_ends_the_retry() {
    watchdog(10, true, || async {
        let _spinner = spin();
        let (socket, listener, address) = dual().await;
        let (has_query, heard) = oneshot::channel::<()>();
        let (go, gone) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 512];
            let (length, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let _ = has_query.send(());
            let _ = gone.await;
            let mut reply = answer(&buffer[..length], [192, 0, 2, 1]);
            reply[2] |= TC;
            socket.send_to(&reply, peer).await.unwrap();
            std::future::pending::<()>().await;
        });
        let (tcp_query, tcp_heard) = oneshot::channel::<()>();
        let seen = serve_tcp(listener, move |_| vec![Step::Tell(tcp_query)]);
        let start = Instant::now();
        let deadline = start + Duration::from_millis(500);
        let query = ClientQuery {
            attempt_time: AttemptTime::new(Duration::from_secs(3)).unwrap(),
            ..query_to(address)
        };
        let asking =
            tokio::spawn(
                async move { ask_plain(&query, Gate::Local, &transports(), deadline).await },
            );
        heard.await.unwrap();
        tokio::time::advance(Duration::from_millis(200)).await;
        go.send(()).unwrap();
        tcp_heard.await.unwrap();
        tokio::time::advance(Duration::from_millis(299)).await;
        assert!(!ended(&asking).await, "the retry still waits at 299 ms");
        tokio::time::advance(Duration::from_millis(1)).await;
        let reply = asking.await.unwrap();
        let retry = reply.attempts().nth(1).unwrap();
        assert_eq!(retry.outcome(), &AttemptOutcome::Timeout(Timeout::Silent));
        assert_eq!(retry.elapsed(), Duration::from_millis(300));
        assert!(seen.await.is_ok(), "the server saw the close");
    });
}

/// A server over TCP alone, on a clock that only the test moves: an `attempt_time` of 100 ms ends
/// the attempt at 100 ms where the deadline is 5 s (review DT-A-004).
#[test]
fn a_tcp_server_alone_ends_at_its_attempt_time() {
    watchdog(10, true, || async {
        let _spinner = spin();
        let (listener, address) = listen().await;
        let (has_query, heard) = oneshot::channel::<()>();
        let _seen = serve_tcp(listener, move |_| vec![Step::Tell(has_query)]);
        let query = ClientQuery {
            attempt_time: AttemptTime::new(Duration::from_millis(100)).unwrap(),
            ..tcp_query_to(address)
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        let asking =
            tokio::spawn(
                async move { ask_plain(&query, Gate::Local, &transports(), deadline).await },
            );
        heard.await.unwrap();
        tokio::time::advance(Duration::from_millis(99)).await;
        assert!(!ended(&asking).await, "the attempt still waits at 99 ms");
        tokio::time::advance(Duration::from_millis(1)).await;
        let reply = asking.await.unwrap();
        let only = reply.attempts().next().unwrap();
        assert_eq!(only.outcome(), &AttemptOutcome::Timeout(Timeout::Silent));
        assert_eq!(only.elapsed(), Duration::from_millis(100));
    });
}

// The single attempts.

/// A server over TCP is asked over TCP alone.
#[test]
fn a_tcp_server_is_asked_over_tcp_alone() {
    watchdog(10, false, || async {
        let (listener, address) = crate::dns_client::tcp::tests::listen().await;
        serve_tcp_whole(listener);
        let reply = ask_plain(
            &tcp_query_to(address),
            Gate::Local,
            &transports(),
            soon(3000),
        )
        .await;
        assert_eq!(transports_of(&reply), [Transport::Tcp]);
        assert_eq!(address_of(reply.message().unwrap()), [192, 0, 2, 2]);
    });
}

/// On a paused clock with a silent server: an `attempt_time` of 100 ms ends the attempt at 100 ms
/// where the deadline is 5 s, and a deadline of 200 ms ends it at 200 ms where the `attempt_time` is
/// 5 s.
#[test]
fn each_attempt_ends_at_its_own_time_or_the_deadline() {
    for (attempt_time, deadline, ends) in [(100u64, 5000u64, 100u64), (5000, 200, 200)] {
        watchdog(10, true, move || async move {
            let silent = Silent::bind();
            let query = ClientQuery {
                attempt_time: AttemptTime::new(Duration::from_millis(attempt_time)).unwrap(),
                ..query_to(silent.address())
            };
            let reply = ask_plain(&query, Gate::Local, &transports(), soon(deadline)).await;
            assert_eq!(reply.attempts().count(), 1, "no retry after a timeout");
            let first = reply.attempts().next().unwrap();
            assert_eq!(first.outcome(), &AttemptOutcome::Timeout(Timeout::Silent));
            assert_eq!(first.elapsed(), Duration::from_millis(ends));
        });
    }
}

/// A server over DoT is not asked here: one attempt with `NotPlain`. The target names the port of a
/// UDP socket and of a TCP listener, and neither sees anything (review DT-A-005).
#[test]
fn an_encrypted_server_is_not_asked_here() {
    watchdog(10, false, || async {
        let (socket, listener, address) = dual().await;
        let silent = Silent::from(socket.into_std().unwrap());
        let untouched = Untouched::from(listener.into_std().unwrap());
        let text = format!("tls://dns.example:{} (127.0.0.1)", address.port());
        let target = ClientTarget::parse(&text, None).unwrap();
        let query = ClientQuery {
            server: ClientServer::pinned(&target, "127.0.0.1".parse().unwrap()).unwrap(),
            ..query_to(address)
        };
        assert_eq!(query.server.address(), address);
        let reply = ask_plain(&query, Gate::Local, &transports(), soon(3000)).await;
        assert_eq!(transports_of(&reply), [Transport::Tls]);
        assert_eq!(
            reply.outcome(),
            &AttemptOutcome::Local(Local::Unsent(Unsent::NotPlain))
        );
        assert_eq!(silent.queued(), 0);
        assert_eq!(untouched.connections(), 0);
    });
}

// The pure parts.

/// The floor of the retry: 100 ms left is enough and 99 ms is not, and no time or a past deadline
/// is none. The retry ends at the smaller of its own time and the deadline.
#[test]
fn the_retry_needs_100_ms_left() {
    let now = Instant::now();
    let three = Duration::from_secs(3);
    let ms = Duration::from_millis;
    assert_eq!(retry_deadline(now, now + ms(99), three), None);
    assert_eq!(
        retry_deadline(now, now + ms(100), three),
        Some(now + ms(100))
    );
    assert_eq!(retry_deadline(now, now, three), None);
    assert_eq!(retry_deadline(now + ms(50), now, three), None);
    assert_eq!(
        retry_deadline(now, now + ms(5000), three),
        Some(now + three)
    );
}
