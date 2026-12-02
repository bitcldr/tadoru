#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::testing::zones;
use dns_proto::{Class, Message, Rcode, RecordType};
use tokio::io::DuplexStream;

/// A held address refuses a second bind, which is what a preflight reports
/// instead of publishing a listener that does not exist.
#[test]
fn a_second_bind_of_one_address_fails() {
    let held = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let error = bind(held.address()).expect_err("the address is held");
    assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
}

/// Whether this host lets a backlog of 8 hold the connections of these tests. A cap of
/// `net.core.somaxconn` under 8 cuts it, and the test then says so and skips.
#[cfg(target_os = "linux")]
fn backlog_of_8_fits() -> bool {
    let fits = crate::handle::somaxconn().is_none_or(|cap| cap >= 8);
    if !fits {
        eprintln!("skipped: net.core.somaxconn of this host is under 8");
    }
    fits
}

/// Connect `attempts` clients to `bound` one after another, each with its own socket and at
/// most `wait`, and keep the ones that connected in `held`. Then count what the queue of the
/// server holds: each connection that the accept takes, until none comes for 300 ms, which
/// gives a late handshake its time. A client that timed out is closed before the next one
/// starts, so its handshake cannot reach the queue later.
#[cfg(target_os = "linux")]
fn queued(
    bound: &Bound,
    attempts: usize,
    wait: std::time::Duration,
    held: &mut Vec<std::net::TcpStream>,
) -> usize {
    use std::time::{Duration, Instant};
    for _ in 0..attempts {
        if let Ok(stream) = std::net::TcpStream::connect_timeout(&bound.address(), wait) {
            held.push(stream);
        }
    }
    let (mut count, mut last, began) = (0, Instant::now(), Instant::now());
    while last.elapsed() < Duration::from_millis(300) && began.elapsed() < Duration::from_secs(5) {
        match bound.listener.accept() {
            Ok(_) => {
                count += 1;
                last = Instant::now();
            }
            Err(_) => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    count
}

/// The handle of a bound listener sets the backlog of the socket that listens, with no new
/// socket. No one accepts while the clients connect, so the queue fills. At a backlog of 1,
/// Linux holds two connections and drops the handshakes after them, so one to three of four
/// reach the queue. Raised to 8 through the handle, the same socket queues six of six. The
/// handle says what it asked last.
#[cfg(target_os = "linux")]
#[test]
fn the_handle_sets_the_backlog_of_the_socket_that_listens() {
    use std::time::Duration;
    if !backlog_of_8_fits() {
        return;
    }
    let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    assert_eq!(bound.handle().address().unwrap(), bound.address());
    assert_eq!(bound.handle().backlog(), 128);
    let mut held = Vec::new();
    bound.handle().set_backlog(1).unwrap();
    assert_eq!(bound.handle().backlog(), 1);
    // Below the first retry of a dropped handshake, one second.
    let small = queued(&bound, 4, Duration::from_millis(250), &mut held);
    assert!(
        (1..4).contains(&small),
        "{small} of 4 queued at a backlog of 1"
    );
    bound.handle().set_backlog(8).unwrap();
    assert_eq!(bound.handle().backlog(), 8);
    // Past the first retry, so a slow handshake still arrives. At a backlog of 1 the third
    // would wait out the whole of it.
    let large = queued(&bound, 6, Duration::from_secs(2), &mut held);
    assert_eq!(large, 6, "at a backlog of 8");
}

/// The backlog of a bind is the first `listen` of the socket: at 1, one to three of four
/// connections are queued, and at 8 all four are. The handle says what the bind asked.
#[cfg(target_os = "linux")]
#[test]
fn a_bind_listens_with_the_backlog_asked() {
    use std::time::Duration;
    if !backlog_of_8_fits() {
        return;
    }
    for (backlog, wait, counts) in [
        (1, Duration::from_millis(250), 1..4),
        (8, Duration::from_secs(2), 4..5),
    ] {
        let entry = "127.0.0.1:0".parse::<SocketAddr>().unwrap().into();
        let bound = bind_with(&entry, backlog).unwrap();
        assert_eq!(bound.handle().backlog(), backlog);
        let mut held = Vec::new();
        let count = queued(&bound, 4, wait, &mut held);
        assert!(
            counts.contains(&count),
            "{count} of 4 queued at a backlog of {backlog}"
        );
    }
}

/// A bound listener serves after it is handed to the runtime, so binding
/// early costs nothing.
#[tokio::test]
async fn a_bound_listener_answers_once_it_is_served() {
    let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address();
    let serving = tokio::spawn(serve_bound(
        bound,
        DnsService::new().with_zones(zones()),
        1232,
        crate::testing::live_waits(Waits::DEFAULT),
    ));

    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let query = query_bytes(0x2211, b"\x07example\x04test\x00");
    let mut framed = u16::try_from(query.len()).unwrap().to_be_bytes().to_vec();
    framed.extend_from_slice(&query);
    tokio::io::AsyncWriteExt::write_all(&mut stream, &framed)
        .await
        .unwrap();

    let mut length = [0u8; 2];
    tokio::io::AsyncReadExt::read_exact(&mut stream, &mut length)
        .await
        .unwrap();
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(length))];
    tokio::io::AsyncReadExt::read_exact(&mut stream, &mut answer)
        .await
        .unwrap();

    let response = Message::parse(&answer).unwrap();
    assert_eq!(response.rcode(), Rcode::NOERROR);
    assert_eq!(response.questions.len(), 1);
    serving.abort();
}

/// A retired listener takes its connections with it.
///
/// A reload aborts the listener task for an address the new configuration
/// dropped. Detached connection tasks outlived that and kept their
/// descriptors, so several reloads inside the idle timeout held several times
/// the budget. Review found it.
#[tokio::test]
async fn cancelling_the_listener_closes_its_connections() {
    let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address();
    let serving = tokio::spawn(serve_bound(
        bound,
        DnsService::new().with_zones(zones()),
        1232,
        crate::testing::live_waits(Waits::DEFAULT),
    ));

    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    // One answered query, so the connection is being served rather than only
    // accepted. Otherwise this passes on a listener that never got that far.
    let query = query_bytes(0x3344, b"\x07example\x04test\x00");
    let mut framed = u16::try_from(query.len()).unwrap().to_be_bytes().to_vec();
    framed.extend_from_slice(&query);
    tokio::io::AsyncWriteExt::write_all(&mut stream, &framed)
        .await
        .unwrap();
    let mut length = [0u8; 2];
    tokio::io::AsyncReadExt::read_exact(&mut stream, &mut length)
        .await
        .unwrap();
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(length))];
    tokio::io::AsyncReadExt::read_exact(&mut stream, &mut answer)
        .await
        .unwrap();

    serving.abort();

    // The peer reads end of file, because the server's half went with the
    // listener. Before this the connection stayed open and answered on.
    let mut rest = [0u8; 1];
    let read = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::io::AsyncReadExt::read(&mut stream, &mut rest),
    )
    .await
    .expect("the connection closed inside two seconds");
    assert_eq!(read.unwrap(), 0, "the connection outlived its listener");
}

fn query_bytes(id: u16, name: &[u8]) -> Vec<u8> {
    let mut bytes = id.to_be_bytes().to_vec();
    bytes.extend_from_slice(&[0x01, 0x00]);
    bytes.extend_from_slice(&1u16.to_be_bytes());
    bytes.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    bytes.extend_from_slice(name);
    bytes.extend_from_slice(&RecordType::A.value().to_be_bytes());
    bytes.extend_from_slice(&Class::IN.value().to_be_bytes());
    bytes
}

/// Serve one connection over an in-memory stream, which needs no socket and no port. The same
/// code serves a TLS stream.
fn connected() -> (DuplexStream, tokio::task::JoinHandle<()>) {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let address = crate::testing::peer("192.0.2.1:53535");
    let arrived_on: SocketAddr = "192.0.2.53:53".parse().unwrap();
    let task = tokio::spawn(async move {
        serve_connection(
            server,
            address,
            arrived_on,
            DnsService::new().with_zones(zones()),
            1232,
            plain(Waits::DEFAULT),
            Relayed::default(),
        )
        .await;
    });
    (client, task)
}

/// A revision that names a peer with a plain connection open in `proxy_protocol_from` closes
/// the connection at its next query, with no answer. The transport read no header from the
/// peer, and the running policy now says it must send one.
#[tokio::test]
async fn a_revision_that_lists_the_peer_closes_its_plain_connection() {
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let service = DnsService::new().with_zones(zones());
    let serving = service.clone();
    let task = tokio::spawn(async move {
        serve_connection(
            server,
            crate::testing::peer("192.0.2.1:53535"),
            "192.0.2.53:53".parse().unwrap(),
            serving,
            1232,
            plain(Waits::DEFAULT),
            Relayed::default(),
        )
        .await;
    });

    let query = query_bytes(0x1234, b"\x07example\x04test\x00");
    write_message(&mut client, &query).await.unwrap();
    assert!(
        read_message(&mut client).await.is_ok(),
        "the first query was not answered"
    );

    let running = service.settings();
    service.reload(
        tadoru_core::Revision::new(2),
        pipeline::Settings {
            proxy_protocol_from: vec![dns_proto::IpNet::parse("192.0.2.1").unwrap()],
            ..running
        },
    );
    write_message(&mut client, &query).await.unwrap();
    let mut rest = Vec::new();
    let read = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::io::AsyncReadExt::read_to_end(&mut client, &mut rest),
    )
    .await
    .expect("the server closed the connection");
    assert!(read.is_ok());
    assert!(rest.is_empty(), "the refused query was answered");
    task.await.unwrap();
}

/// Serve one in-memory connection from `192.0.2.1` with `service`.
fn connected_to(service: DnsService) -> (DuplexStream, tokio::task::JoinHandle<()>) {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(async move {
        serve_connection(
            server,
            crate::testing::peer("192.0.2.1:53535"),
            "192.0.2.53:53".parse().unwrap(),
            service,
            1232,
            plain(Waits::DEFAULT),
            Relayed::default(),
        )
        .await;
    });
    (client, task)
}

/// List the peer in `proxy_protocol_from`, and change the rest of the settings as `change`
/// says, as one revision does.
fn list_the_peer(service: &DnsService, change: impl FnOnce(&mut pipeline::Settings)) {
    let mut settings = service.settings();
    settings.proxy_protocol_from = vec![dns_proto::IpNet::parse("192.0.2.1").unwrap()];
    change(&mut settings);
    service.reload(tadoru_core::Revision::new(2), settings);
}

/// Every answer until the server closes the connection, and the ids they carry.
async fn ids_until_closed(client: &mut DuplexStream) -> Vec<u16> {
    let mut ids = Vec::new();
    let ended = tokio::time::timeout(Duration::from_secs(5), async {
        while let Ok(answer) = read_message(client).await {
            ids.push(u16::from_be_bytes([answer[0], answer[1]]));
        }
    })
    .await;
    assert!(ended.is_ok(), "the connection never closed");
    ids
}

/// Two pipelined queries on one connection: A waits on a slow upstream, and B arrives after a
/// revision lists the peer. B gets no answer, A gets its answer, and the connection then
/// closes.
#[tokio::test]
async fn a_close_lets_the_admitted_query_answer() {
    let upstream = crate::testing::slow_upstream(Duration::from_millis(600)).await;
    let service = crate::testing::forwarding(upstream, Duration::from_millis(3000));
    let (mut client, task) = connected_to(service.clone());

    let slow = query_bytes(0xA, b"\x04slow\x07example\x03net\x00");
    write_message(&mut client, &slow).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    list_the_peer(&service, |_| {});
    let plain = query_bytes(0xB, b"\x07example\x04test\x00");
    write_message(&mut client, &plain).await.unwrap();

    assert_eq!(ids_until_closed(&mut client).await, [0xA]);
    task.await.unwrap();
}

/// A revision lands while a TCP message is half read: the length and part of the body
/// arrived, and the rest comes after it. The query gets no answer, and the connection closes.
#[tokio::test]
async fn a_revision_during_the_read_of_a_message_refuses_it() {
    let service = DnsService::new().with_zones(zones());
    let (mut client, task) = connected_to(service.clone());
    let framed = frame(query_bytes(0xA, b"\x07example\x04test\x00")).unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut client, &framed[..6])
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    list_the_peer(&service, |_| {});
    tokio::io::AsyncWriteExt::write_all(&mut client, &framed[6..])
        .await
        .unwrap();
    assert!(ids_until_closed(&mut client).await.is_empty());
    task.await.unwrap();
}

/// A query admitted under a deadline of 3000 milliseconds waits 1500 on its upstream. A
/// revision shortens the deadline to 300 and lists the peer, which closes the connection.
/// The admitted query keeps its own deadline, and its answer is the upstream's.
#[tokio::test]
async fn a_shorter_deadline_spares_the_admitted_query() {
    let upstream = crate::testing::slow_upstream(Duration::from_millis(1500)).await;
    let service = crate::testing::forwarding(upstream, Duration::from_millis(3000));
    let (mut client, task) = connected_to(service.clone());

    let slow = query_bytes(0xA, b"\x04slow\x07example\x03net\x00");
    write_message(&mut client, &slow).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    list_the_peer(&service, |settings| {
        settings.deadline = Duration::from_millis(300)
    });
    let plain = query_bytes(0xB, b"\x07example\x04test\x00");
    write_message(&mut client, &plain).await.unwrap();

    let answer = read_message(&mut client).await.unwrap();
    let parsed = Message::parse(&answer).unwrap();
    assert_eq!(u16::from_be_bytes([answer[0], answer[1]]), 0xA);
    assert_eq!(
        parsed.rcode(),
        Rcode::NOERROR,
        "the admitted query was cut short"
    );
    assert_eq!(parsed.answers.len(), 1);
    assert!(ids_until_closed(&mut client).await.is_empty());
    task.await.unwrap();
}

/// A client over its query limit gets a REFUSED on a stream, and the connection closes
/// after it. Silence there protects nothing.
#[tokio::test]
async fn a_client_past_its_rate_limit_is_refused_and_closed() {
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let service = DnsService::new();
    service.reload(
        tadoru_core::Revision::new(1),
        pipeline::Settings {
            zones: zones(),
            rates: tadoru_core::RateLimits::new(1, Vec::new()),
            recursion: crate::testing::allowing(&["0.0.0.0/0"]),
            ..pipeline::Settings::default()
        },
    );
    let task = tokio::spawn(async move {
        serve_connection(
            server,
            crate::testing::peer("192.0.2.1:53535"),
            "192.0.2.53:53".parse().unwrap(),
            service,
            1232,
            plain(Waits::DEFAULT),
            Relayed::default(),
        )
        .await;
    });

    let query = query_bytes(0x1234, b"\x07example\x04test\x00");
    write_message(&mut client, &query).await.unwrap();
    let answered = Message::parse(&read_message(&mut client).await.unwrap())
        .unwrap()
        .into_owned();
    assert_eq!(answered.rcode(), Rcode::NOERROR);

    write_message(&mut client, &query).await.unwrap();
    let refused = read_message(&mut client).await.unwrap();
    assert_eq!(refused.len(), 12, "a bare header");
    assert_eq!(Message::parse(&refused).unwrap().rcode(), Rcode::REFUSED);

    let mut rest = Vec::new();
    let read = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::io::AsyncReadExt::read_to_end(&mut client, &mut rest),
    )
    .await
    .expect("the server closed the connection");
    assert!(read.is_ok());
    assert!(rest.is_empty());
    task.await.unwrap();
}

/// A client at its cap on open connections has the next one closed before it is read, and
/// a connection it closes gives its place back.
#[tokio::test]
async fn a_client_past_its_connection_cap_is_closed() {
    let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address();
    let service = DnsService::new();
    service.reload(
        tadoru_core::Revision::new(1),
        pipeline::Settings {
            zones: zones(),
            rates: tadoru_core::RateLimits::off().with_connections(1),
            ..pipeline::Settings::default()
        },
    );
    let serving = tokio::spawn(serve_bound(
        bound,
        service,
        1232,
        crate::testing::live_waits(Waits::DEFAULT),
    ));

    let query = query_bytes(0x2211, b"\x07example\x04test\x00");
    let mut held = tokio::net::TcpStream::connect(address).await.unwrap();
    write_message(&mut held, &query).await.unwrap();
    read_message(&mut held)
        .await
        .expect("the first connection is served");

    let mut refused = tokio::net::TcpStream::connect(address).await.unwrap();
    let mut rest = Vec::new();
    let read = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::io::AsyncReadExt::read_to_end(&mut refused, &mut rest),
    )
    .await
    .expect("the second connection was closed");
    assert!(read.is_err() || rest.is_empty(), "nothing was sent on it");

    drop(held);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut again = tokio::net::TcpStream::connect(address).await.unwrap();
    write_message(&mut again, &query).await.unwrap();
    read_message(&mut again)
        .await
        .expect("the closed connection gave its place back");
    serving.abort();
}

#[tokio::test]
async fn answers_a_framed_query() {
    let (mut client, _task) = connected();
    write_message(
        &mut client,
        &query_bytes(0x1234, b"\x07example\x04test\x00"),
    )
    .await
    .unwrap();

    let answer = tokio::time::timeout(Duration::from_secs(2), read_message(&mut client))
        .await
        .expect("answered in time")
        .unwrap();

    let message = Message::parse(&answer).unwrap();
    assert_eq!(message.id, 0x1234);
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 1);
}

/// One connection carries many queries (RFC 7766 section 6.2.1). The
/// connection stays open between them.
#[tokio::test]
async fn serves_several_queries_on_one_connection() {
    let (mut client, _task) = connected();

    for id in 1..=5u16 {
        write_message(&mut client, &query_bytes(id, b"\x07example\x04test\x00"))
            .await
            .unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(2), read_message(&mut client))
            .await
            .expect("answered in time")
            .unwrap();
        assert_eq!(Message::parse(&answer).unwrap().id, id);
    }
}

/// Every identifier comes back exactly once, which is what a client uses to
/// match an answer to its question.
///
/// This does not prove answers can arrive out of order. Sorting the
/// identifiers hides the order, and every query here takes the same time, so
/// no answer has the chance to overtake another.
/// `a_fast_answer_overtakes_a_slow_one_on_the_same_connection` proves that.
#[tokio::test]
async fn every_pipelined_query_is_answered_once() {
    let (mut client, _task) = connected();
    let count = 20u16;

    for id in 1..=count {
        write_message(&mut client, &query_bytes(id, b"\x07example\x04test\x00"))
            .await
            .unwrap();
    }

    let mut seen = Vec::new();
    for _ in 1..=count {
        let answer = tokio::time::timeout(Duration::from_secs(2), read_message(&mut client))
            .await
            .expect("answered in time")
            .unwrap();
        seen.push(Message::parse(&answer).unwrap().id);
    }

    seen.sort_unstable();
    assert_eq!(seen, (1..=count).collect::<Vec<_>>());
}

/// An answer does not wait for the slower query sent before it (RFC 7766 section 7). The
/// first query goes to an upstream that takes 600 milliseconds. The other two are answered
/// from the local zone, and their answers must arrive first. A connection that read, answered
/// and wrote one query at a time would return the slow one first.
///
/// The ids are compared in the order they arrive. `every_pipelined_query_is_answered_once`
/// sorts them, which hides the order.
#[tokio::test]
async fn a_fast_answer_overtakes_a_slow_one_on_the_same_connection() {
    let upstream = crate::testing::slow_upstream(Duration::from_millis(600)).await;
    let service = crate::testing::forwarding(upstream, Duration::from_millis(3000));
    let (mut client, task) = connected_to(service);

    write_message(
        &mut client,
        &query_bytes(1, b"\x04slow\x07example\x03net\x00"),
    )
    .await
    .unwrap();
    for id in [2, 3] {
        write_message(&mut client, &query_bytes(id, b"\x07example\x04test\x00"))
            .await
            .unwrap();
    }

    let mut arrived = Vec::new();
    for _ in 0..3 {
        let answer = tokio::time::timeout(Duration::from_secs(5), read_message(&mut client))
            .await
            .expect("answered in time")
            .unwrap();
        let message = Message::parse(&answer).unwrap();
        assert_eq!(message.rcode(), Rcode::NOERROR, "query {}", message.id);
        arrived.push(message.id);
    }

    // The two local answers leave in either order, and the slow one comes last.
    assert_eq!(arrived[2], 1, "the slow answer came in order {arrived:?}");
    arrived.sort_unstable();
    assert_eq!(arrived, [1, 2, 3], "an identifier came back twice or never");
    drop(client);
    task.await.unwrap();
}

/// A query we cannot read gets no answer, and the connection carries on.
#[tokio::test]
async fn a_bad_query_gets_silence_without_closing_the_connection() {
    let (mut client, _task) = connected();
    write_message(&mut client, b"not a dns message")
        .await
        .unwrap();
    write_message(&mut client, &query_bytes(7, b"\x07example\x04test\x00"))
        .await
        .unwrap();

    let answer = tokio::time::timeout(Duration::from_secs(2), read_message(&mut client))
        .await
        .expect("the good query still answers")
        .unwrap();
    assert_eq!(
        Message::parse(&answer).unwrap().id,
        7,
        "the only answer belongs to the readable query"
    );
}

/// A length prefix that promises more than the peer sends must not hold the
/// connection open forever.
/// A length prefix that promises more than the peer sends must end the
/// connection. The earlier version of this test asserted nothing, so it
/// passed even when the server waited for ever.
#[tokio::test]
async fn a_truncated_message_ends_the_connection() {
    let (mut client, task) = connected();
    client.write_all(&100u16.to_be_bytes()).await.unwrap();
    client.write_all(b"only a few bytes").await.unwrap();
    drop(client);

    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("the connection task ended")
        .expect("and did not panic");
}

/// A peer that stops reading must not hold the connection open. Without a
/// write timeout the writer waits for ever, the channel fills, the reader
/// stops, and the connection keeps its permit until the process ends.
#[tokio::test(start_paused = true)]
async fn a_peer_that_stops_reading_is_disconnected() {
    // A small pipe fills quickly, which is what a peer that never reads
    // looks like from this side.
    let (mut client, server) = tokio::io::duplex(64);
    let address = crate::testing::peer("192.0.2.1:53535");
    let arrived_on: SocketAddr = "192.0.2.53:53".parse().unwrap();
    let task = tokio::spawn(async move {
        serve_connection(
            server,
            address,
            arrived_on,
            DnsService::new().with_zones(zones()),
            1232,
            plain(Waits::DEFAULT),
            Relayed::default(),
        )
        .await;
    });

    for id in 1..=MAX_IN_FLIGHT as u16 + 10 {
        if write_message(&mut client, &query_bytes(id, b"\x07example\x04test\x00"))
            .await
            .is_err()
        {
            break;
        }
    }

    // The client never reads. Time moves on, the write timeout fires, and
    // the connection ends instead of waiting for ever.
    tokio::time::timeout(Duration::from_secs(120), task)
        .await
        .expect("the connection task ended")
        .expect("and did not panic");
}

/// Run `test` on a runtime whose clock is paused, under a recorder of its metrics. The clock
/// moves to the next timer whenever nothing else can run, so a test of a 10 second timeout
/// takes no time.
fn timed(test: impl Future<Output = ()>) -> crate::testing::Tally {
    let tally = crate::testing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    metrics::with_local_recorder(&tally, || runtime.block_on(test));
    tally
}

/// Serve one connection of `transport` over an in-memory stream, with a 10 second idle
/// timeout. The server half is served in a task, and the client half is returned.
fn served_as(
    transport: Transport,
    service: DnsService,
    capacity: usize,
) -> (DuplexStream, tokio::task::JoinHandle<()>) {
    served_with_idle(transport, service, capacity, Waits::DEFAULT.idle)
}

/// The same, with the idle timeout the caller names.
fn served_with_idle(
    transport: Transport,
    service: DnsService,
    capacity: usize,
    idle_timeout: Duration,
) -> (DuplexStream, tokio::task::JoinHandle<()>) {
    let (client, server) = tokio::io::duplex(capacity);
    let profile = Profile {
        transport,
        waits: Waits {
            idle: idle_timeout,
            ..Waits::DEFAULT
        },
        close: |stream: DuplexStream| async move { drop(stream) },
        transfers: Transfers::Streamed,
    };
    let task = tokio::spawn(serve_connection(
        server,
        crate::testing::peer("192.0.2.1:53535"),
        "192.0.2.53:53".parse().unwrap(),
        service,
        1232,
        profile,
        Relayed::default(),
    ));
    (client, task)
}

/// A connection that sends no query is closed at the idle timeout and counted as `idle`, and
/// as nothing else. One client sent nothing at all, and one sent a query and then went quiet.
#[test]
fn a_connection_that_goes_quiet_is_counted_as_idle() {
    let tally = timed(async {
        for ask_first in [false, true] {
            let (mut client, task) = served_as(
                Transport::Tcp,
                DnsService::new().with_zones(zones()),
                64 * 1024,
            );
            if ask_first {
                write_message(&mut client, &query_bytes(1, b"\x07example\x04test\x00"))
                    .await
                    .unwrap();
                read_message(&mut client).await.unwrap();
            }
            let start = tokio::time::Instant::now();
            task.await.unwrap();
            assert_eq!(start.elapsed(), Waits::DEFAULT.idle);
            drop(client);
        }
    });
    assert_eq!(tally.of(telemetry::TCP_TIMEOUTS, "kind", "idle"), 2);
    assert_eq!(tally.of(telemetry::TCP_TIMEOUTS, "transport", "tcp"), 2);
    assert_eq!(tally.total(telemetry::TCP_TIMEOUTS), 2, "another kind");
}

/// DNS over TLS runs the same loop and counts under its own transport.
#[test]
fn a_quiet_tls_connection_is_counted_under_tls() {
    let tally = timed(async {
        let (client, task) = served_as(
            Transport::Tls,
            DnsService::new().with_zones(zones()),
            64 * 1024,
        );
        task.await.unwrap();
        drop(client);
    });
    assert_eq!(tally.of(telemetry::TCP_TIMEOUTS, "transport", "tls"), 1);
    assert_eq!(tally.total(telemetry::TCP_TIMEOUTS), 1);
}

/// A message whose length arrived and whose body did not is closed at the read timeout and
/// counted as `read`. The idle timeout does not apply once the length is in.
#[test]
fn a_message_that_stops_short_is_counted_as_read() {
    let tally = timed(async {
        let (mut client, task) = served_as(
            Transport::Tcp,
            DnsService::new().with_zones(zones()),
            64 * 1024,
        );
        client.write_all(&100u16.to_be_bytes()).await.unwrap();
        client.write_all(b"only a few bytes").await.unwrap();
        let start = tokio::time::Instant::now();
        task.await.unwrap();
        assert_eq!(start.elapsed(), Waits::DEFAULT.read);
        drop(client);
    });
    assert_eq!(tally.of(telemetry::TCP_TIMEOUTS, "kind", "read"), 1);
    assert_eq!(tally.total(telemetry::TCP_TIMEOUTS), 1, "another kind");
}

/// A peer that sends queries and does not read the answers is closed at the write timeout and
/// counted as `write`. The small stream fills after a few answers.
#[test]
fn a_peer_that_stops_reading_is_counted_as_write() {
    let tally = timed(async {
        let (mut client, task) =
            served_as(Transport::Tcp, DnsService::new().with_zones(zones()), 64);
        for id in 1..=MAX_IN_FLIGHT as u16 + 10 {
            if write_message(&mut client, &query_bytes(id, b"\x07example\x04test\x00"))
                .await
                .is_err()
            {
                break;
            }
        }
        task.await.unwrap();
    });
    assert_eq!(tally.of(telemetry::TCP_TIMEOUTS, "kind", "write"), 1);
    assert_eq!(tally.total(telemetry::TCP_TIMEOUTS), 1, "another kind");
}

/// Send three queries and read nothing. The stream holds 64 bytes, and an answer takes 48 with
/// its length, so the writer is stuck in the second answer while the reader waits for a fourth
/// query that never comes. The caller keeps the client, so the end is the clock's.
async fn asked_three_and_went_silent(
    idle: Duration,
) -> (DuplexStream, tokio::task::JoinHandle<()>) {
    let (mut client, task) = served_with_idle(
        Transport::Tcp,
        DnsService::new().with_zones(zones()),
        64,
        idle,
    );
    for id in 1..=3 {
        write_message(&mut client, &query_bytes(id, b"\x07example\x04test\x00"))
            .await
            .unwrap();
    }
    (client, task)
}

/// The writer and the reader both run out of time in the same turn: the writer's write
/// timeout and the reader's idle timeout are both 10 seconds from the same moment. One
/// connection counts one timeout.
#[test]
fn a_connection_whose_two_halves_time_out_together_counts_one() {
    let tally = timed(async {
        let (_client, task) = asked_three_and_went_silent(Waits::DEFAULT.idle).await;
        task.await.unwrap();
    });
    assert_eq!(tally.total(telemetry::TCP_TIMEOUTS), 1);
}

/// The first timeout of a connection counts, in either order, and the second counts nothing.
/// The test above cannot hold this alone: when the wake of the writer and the idle timeout
/// are both ready, the reader can take the wake and never reach its own count. This one calls
/// the rule directly, with each timeout first.
#[test]
fn the_first_timeout_of_a_connection_counts_in_either_order() {
    for (first, second) in [
        (Timeout::Idle, Timeout::Write),
        (Timeout::Write, Timeout::Idle),
        (Timeout::Read, Timeout::Write),
        (Timeout::Write, Timeout::Read),
    ] {
        let tally = crate::testing::Tally::default();
        metrics::with_local_recorder(&tally, || {
            let counted = AtomicBool::new(false);
            first.count_first(Transport::Tcp, &counted);
            second.count_first(Transport::Tcp, &counted);
        });
        let kind = |timeout: Timeout| match timeout {
            Timeout::Idle => "idle",
            Timeout::Read => "read",
            Timeout::Write => "write",
        };
        assert_eq!(
            tally.total(telemetry::TCP_TIMEOUTS),
            1,
            "{first:?} {second:?}"
        );
        assert_eq!(
            tally.of(telemetry::TCP_TIMEOUTS, "kind", kind(first)),
            1,
            "{first:?} then {second:?} counted the wrong one"
        );
    }
}

/// The write timeout ends the connection when it fires, even when the idle timeout is longer.
/// The idle timeout here is 30 seconds, as DNS over TLS has it. The reader waits in that
/// read, and the writer's timeout must wake it: the connection ends at 10 seconds, counted
/// once as `write`.
#[test]
fn the_write_timeout_ends_the_connection_before_a_longer_idle_timeout() {
    let tally = timed(async {
        let (_client, task) = asked_three_and_went_silent(Duration::from_secs(30)).await;
        let start = tokio::time::Instant::now();
        task.await.unwrap();
        assert_eq!(start.elapsed(), Waits::DEFAULT.write);
    });
    assert_eq!(tally.of(telemetry::TCP_TIMEOUTS, "kind", "write"), 1);
    assert_eq!(tally.total(telemetry::TCP_TIMEOUTS), 1);
}

/// A peer that closes its side is no timeout, whenever it does so. The control of the three
/// tests above: the same connections, ended by the peer instead of the clock.
#[test]
fn a_peer_that_closes_is_no_timeout() {
    let tally = timed(async {
        // It sends nothing and closes.
        let (client, task) = served_as(
            Transport::Tcp,
            DnsService::new().with_zones(zones()),
            64 * 1024,
        );
        drop(client);
        task.await.unwrap();

        // It closes in the middle of a message.
        let (mut client, task) = served_as(
            Transport::Tcp,
            DnsService::new().with_zones(zones()),
            64 * 1024,
        );
        client.write_all(&100u16.to_be_bytes()).await.unwrap();
        client.write_all(b"only a few bytes").await.unwrap();
        drop(client);
        task.await.unwrap();

        // It asks, reads the answer, and closes.
        let (mut client, task) = served_as(
            Transport::Tcp,
            DnsService::new().with_zones(zones()),
            64 * 1024,
        );
        write_message(&mut client, &query_bytes(1, b"\x07example\x04test\x00"))
            .await
            .unwrap();
        read_message(&mut client).await.unwrap();
        drop(client);
        task.await.unwrap();
    });
    assert_eq!(tally.total(telemetry::TCP_TIMEOUTS), 0);
}

/// A pair of connected sockets on loopback, as the accept loop sees them: the server half and
/// the client half.
async fn socket_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    (server, client)
}

/// A source outside `proxy_protocol_from` that sends nothing for the idle timeout, or one octet
/// that could start a PROXY header and then nothing, is closed before the connection loop
/// reads it. The loop would have counted it as idle, so the check does. A source that sends a
/// length field, and one that closes, is no timeout.
#[test]
fn a_source_that_stays_silent_before_the_loop_is_counted_as_idle() {
    let tally = timed(async {
        let client = crate::testing::peer("127.0.0.1:40000");
        // Nothing at all, which ends in the wait of the peek.
        let (server, _silent) = socket_pair().await;
        assert!(!starts_as_dns(&server, client, Waits::DEFAULT.idle).await);
        // One octet that might begin a header, which ends at the clock check.
        let (server, mut client_half) = socket_pair().await;
        client_half.write_all(b"P").await.unwrap();
        assert!(!starts_as_dns(&server, client, Waits::DEFAULT.idle).await);
    });
    assert_eq!(tally.of(telemetry::TCP_TIMEOUTS, "kind", "idle"), 2);
    assert_eq!(tally.total(telemetry::TCP_TIMEOUTS), 2, "another kind");

    let tally = timed(async {
        let client = crate::testing::peer("127.0.0.1:40000");
        let (server, mut client_half) = socket_pair().await;
        client_half.write_all(&[0x00, 0x1d]).await.unwrap();
        assert!(
            starts_as_dns(&server, client, Waits::DEFAULT.idle).await,
            "a length field"
        );
        let (server, client_half) = socket_pair().await;
        drop(client_half);
        assert!(
            !starts_as_dns(&server, client, Waits::DEFAULT.idle).await,
            "a closed peer"
        );
    });
    assert_eq!(tally.total(telemetry::TCP_TIMEOUTS), 0);
}

/// A stream that records every write that its inner stream accepted, one entry per call.
struct Recording {
    inner: DuplexStream,
    writes: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
}

impl AsyncRead for Recording {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(context, buf)
    }
}

impl AsyncWrite for Recording {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let written = std::pin::Pin::new(&mut self.inner).poll_write(context, buf);
        if let std::task::Poll::Ready(Ok(count)) = &written {
            self.writes.lock().unwrap().push(buf[..*count].to_vec());
        }
        written
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

/// The length field and the whole message reach the stream in one write (RFC 7858 section
/// 3.3, RFC 7766 section 8). Over TLS, a write of the length field alone can become a TLS
/// record of its own. The test holds the writer rather than the wire, because TCP keeps no
/// write boundaries. The stream here takes every buffer whole, so one buffer is one call.
#[tokio::test]
async fn an_answer_and_its_length_go_out_in_one_write() {
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let recording = Recording {
        inner: server,
        writes: Arc::clone(&writes),
    };
    let task = tokio::spawn(serve_connection(
        recording,
        crate::testing::peer("192.0.2.1:53535"),
        "192.0.2.53:53".parse().unwrap(),
        DnsService::new().with_zones(zones()),
        1232,
        plain(Waits::DEFAULT),
        Relayed::default(),
    ));

    write_message(
        &mut client,
        &query_bytes(0x5566, b"\x07example\x04test\x00"),
    )
    .await
    .unwrap();
    let answer = tokio::time::timeout(Duration::from_secs(2), read_message(&mut client))
        .await
        .expect("answered in time")
        .unwrap();
    drop(client);
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("the connection ended")
        .unwrap();

    let writes = writes.lock().unwrap();
    let mut framed = u16::try_from(answer.len()).unwrap().to_be_bytes().to_vec();
    framed.extend_from_slice(&answer);
    assert_eq!(writes.first(), Some(&framed), "one write held both");
    assert_eq!(writes.len(), 1, "nothing else was written");
}

/// A message of `len` octets, each one a function of its place, so a moved or lost octet shows.
fn patterned(len: usize) -> Vec<u8> {
    (0..len).map(|at| (at % 251) as u8).collect()
}

/// The prefix of a frame is the length in two octets, big endian, at the literal edges of the
/// field. A message of 65,536 octets is refused and nothing is built.
#[test]
fn a_frame_carries_its_literal_length_and_refuses_one_past_the_field() {
    assert_eq!(frame(Vec::new()), Some(vec![0, 0]));
    assert_eq!(frame(vec![9, 8, 7]), Some(vec![0, 3, 9, 8, 7]));
    for (len, prefix) in [
        (255, [0x00, 0xFF]),
        (256, [0x01, 0x00]),
        (65_535, [0xFF, 0xFF]),
    ] {
        let message = patterned(len);
        let framed = frame(message.clone()).expect("fits the field");
        assert_eq!(framed[..2], prefix, "length {len}");
        assert_eq!(framed[2..], message[..], "length {len}");
    }
    assert_eq!(frame(patterned(65_536)), None);
    assert_eq!(frame(vec![0; 70_000]), None);
}

/// Every length from 0 to 1,300 and a spread of larger ones: the prefix read on its own says
/// the length, and the octets behind it are the message, with spare capacity or none.
#[test]
fn a_frame_keeps_every_octet_of_a_message_whatever_its_capacity() {
    let lengths = (0..=1300).chain([4096, 16_000, 32_767, 32_768, 65_534, 65_535]);
    for len in lengths {
        for spare in [0, 2, 512] {
            let message = patterned(len);
            let mut buffer = Vec::with_capacity(len + spare);
            buffer.extend_from_slice(&message);
            let framed = frame(buffer).expect("fits the field");
            let said = usize::from(framed[0]) * 256 + usize::from(framed[1]);
            assert_eq!(said, len);
            assert_eq!(framed.len(), 2 + len);
            assert_eq!(framed[2..], message[..], "length {len}, spare {spare}");
        }
    }
}

/// A stream that takes `step` octets a call, and fails or stalls as `ending` says once it
/// holds `after` octets.
struct Trickle {
    got: Arc<std::sync::Mutex<Vec<u8>>>,
    step: usize,
    after: usize,
    ending: Ending,
}

#[derive(Clone, Copy)]
enum Ending {
    /// Takes everything, a few octets a call.
    Never,
    /// Takes no octet once `after` are in: a write of zero.
    Zero,
    /// Fails once `after` are in.
    Error,
}

impl AsyncRead for Trickle {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Pending
    }
}

impl AsyncWrite for Trickle {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let mut got = self.got.lock().unwrap();
        let room = self.after.saturating_sub(got.len());
        let take = match self.ending {
            Ending::Never => buf.len().min(self.step),
            Ending::Zero | Ending::Error if room == 0 => {
                return std::task::Poll::Ready(match self.ending {
                    Ending::Zero => Ok(0),
                    _ => Err(io::Error::other("reset")),
                });
            }
            _ => buf.len().min(self.step).min(room),
        };
        got.extend_from_slice(&buf[..take]);
        std::task::Poll::Ready(Ok(take))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// Run the writer over a `Trickle` with `messages`, and say what the stream got and whether the
/// writer gave its half back.
async fn written_through(
    messages: Vec<Vec<u8>>,
    step: usize,
    after: usize,
    ending: Ending,
) -> (Vec<u8>, bool, bool) {
    let got = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (sender, pending) = mpsc::channel::<Outgoing>(messages.len().max(1));
    let count = messages.len();
    for (at, message) in messages.into_iter().enumerate() {
        sender
            .send(Outgoing::answer(message, at + 1 == count))
            .await
            .ok()
            .unwrap();
    }
    let gate = Arc::new(pipeline::ConnectionGate::default());
    let closing = Arc::new(tokio::sync::Notify::new());
    let streams = Arc::new(transfer::Streams::new(
        gate,
        Arc::clone(&closing),
        Waits::DEFAULT.write,
    ));
    let writer = write_answers(
        pending,
        Trickle {
            got: Arc::clone(&got),
            step,
            after,
            ending,
        },
        (
            crate::testing::peer("192.0.2.1:53535"),
            Transport::Tcp,
            Waits::DEFAULT.write,
        ),
        streams,
        Arc::new(AtomicBool::new(false)),
    );
    let ended = tokio::time::timeout(Duration::from_secs(5), writer)
        .await
        .expect("the writer ended");
    let got = got.lock().unwrap().clone();
    // The reader waits on this signal: a writer that ends must have given it.
    let woken = tokio::time::timeout(Duration::ZERO, closing.notified())
        .await
        .is_ok();
    (got, ended.is_some(), woken)
}

/// A stream that takes one octet, or three, a call still gets each frame whole and in order.
#[tokio::test]
async fn short_writes_still_put_every_frame_on_the_wire_whole() {
    let first = patterned(300);
    let second = patterned(5);
    let mut literal = vec![0x01, 0x2C];
    literal.extend_from_slice(&first);
    literal.extend_from_slice(&[0, 5]);
    literal.extend_from_slice(&second);
    for step in [1, 3, 1000] {
        let (got, kept, _) =
            written_through(vec![first.clone(), second.clone()], step, 0, Ending::Never).await;
        assert_eq!(got, literal, "step {step}");
        assert!(kept, "the writer ended in order");
    }
}

/// A write of zero octets, and an error after the length field went out alone, both end the
/// writer with no half returned. What the stream got is a prefix of the frame, never other
/// octets.
#[tokio::test]
async fn a_stalled_or_failed_write_ends_the_writer_and_sends_no_other_octet() {
    let message = patterned(40);
    let mut literal = vec![0, 40];
    literal.extend_from_slice(&message);
    for ending in [Ending::Zero, Ending::Error] {
        for after in [0, 1, 2, 3, 41] {
            let (got, kept, _) = written_through(vec![message.clone()], 2, after, ending).await;
            assert!(!kept, "the writer ended with an error");
            assert_eq!(got, literal[..after], "after {after}");
        }
    }
}

/// An answer of 65,535 octets goes out with `FF FF` in front. One of 65,536 writes no octet
/// and ends the writer, which closes the connection.
#[tokio::test]
async fn the_writer_sends_the_largest_answer_and_closes_on_one_past_it() {
    let largest = patterned(65_535);
    let (got, kept, _) = written_through(vec![largest.clone()], 4096, 0, Ending::Never).await;
    assert!(kept);
    assert_eq!(got[..2], [0xFF, 0xFF]);
    assert_eq!(got[2..], largest[..]);

    let (got, kept, woken) = written_through(vec![patterned(65_536)], 4096, 0, Ending::Never).await;
    assert!(!kept, "the connection closes");
    assert!(got.is_empty(), "no length field that means something else");
    assert!(
        woken,
        "the reader is told, so it does not wait out its idle time"
    );
}

/// A connection that holds its admission already is not admitted a second time, and it
/// holds one slot of the listener until it ends.
///
/// A transport with a handshake takes both before the handshake. With a cap of one connection
/// for the client, a second admission refuses the connection it is serving.
#[tokio::test]
async fn an_admitted_connection_holds_one_permit_and_one_slot() {
    let service = DnsService::new();
    service.reload(
        tadoru_core::Revision::new(1),
        pipeline::Settings {
            zones: zones(),
            rates: tadoru_core::RateLimits::off().with_connections(1),
            ..pipeline::Settings::default()
        },
    );
    let client_address = crate::testing::peer("192.0.2.1:53535");
    let slots = Arc::new(Semaphore::new(2));
    let admission = Admission::new(
        service.admit_connection(client_address.ip()).unwrap(),
        Arc::clone(&slots).try_acquire_owned().unwrap(),
        "tcp",
    );

    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(serve_admitted(
        server,
        admission,
        (client_address, "192.0.2.53:853".parse().unwrap()),
        service.clone(),
        1232,
        plain(Waits::DEFAULT),
        Relayed::default(),
    ));

    write_message(
        &mut client,
        &query_bytes(0x7788, b"\x07example\x04test\x00"),
    )
    .await
    .unwrap();
    let answer = tokio::time::timeout(Duration::from_secs(2), read_message(&mut client))
        .await
        .expect("the admitted connection was served")
        .unwrap();
    assert_eq!(Message::parse(&answer).unwrap().id, 0x7788);
    assert_eq!(slots.available_permits(), 1, "one slot is held");
    assert!(
        service.admit_connection(client_address.ip()).is_none(),
        "the client's one place is held"
    );

    drop(client);
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("the connection ended")
        .unwrap();
    assert_eq!(slots.available_permits(), 2, "the slot came back");
    assert!(
        service.admit_connection(client_address.ip()).is_some(),
        "the client's place came back"
    );
}

/// The close of the profile receives the stream, and the connection holds its slot until the
/// close is over. A TLS close waits up to a second for the client, and the slot is what
/// bounds the connections that wait.
#[tokio::test]
async fn the_slot_is_held_until_the_close_ends() {
    let service = DnsService::new().with_zones(zones());
    let client_address = crate::testing::peer("192.0.2.1:53535");
    let slots = Arc::new(Semaphore::new(1));
    let admission = Admission::new(
        service.admit_connection(client_address.ip()).unwrap(),
        Arc::clone(&slots).try_acquire_owned().unwrap(),
        "tcp",
    );
    let (closing, closed) = tokio::sync::oneshot::channel::<()>();
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let profile = Profile {
        transport: Transport::Tls,
        waits: Waits::DEFAULT,
        close: move |stream: DuplexStream| async move {
            let _ = closing.send(());
            let _ = released.await;
            drop(stream);
        },
        transfers: Transfers::Streamed,
    };

    let (client, server) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(serve_admitted(
        server,
        admission,
        (client_address, "192.0.2.53:853".parse().unwrap()),
        service,
        1232,
        profile,
        Relayed::default(),
    ));
    drop(client);

    tokio::time::timeout(Duration::from_secs(2), closed)
        .await
        .expect("the close ran")
        .unwrap();
    assert_eq!(
        slots.available_permits(),
        0,
        "the slot is held while it closes"
    );
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("the connection ended")
        .unwrap();
    assert_eq!(
        slots.available_permits(),
        1,
        "the slot came back after the close"
    );
}

/// A writer that failed skips the close, because a peer that stopped reading does not read a
/// close either. The connection is dropped instead.
#[tokio::test(start_paused = true)]
async fn a_writer_that_failed_skips_the_close() {
    let (mut client, server) = tokio::io::duplex(64);
    let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ran = Arc::clone(&closed);
    let profile = Profile {
        transport: Transport::Tcp,
        waits: Waits::DEFAULT,
        close: move |_stream: DuplexStream| async move {
            ran.store(true, std::sync::atomic::Ordering::SeqCst);
        },
        transfers: Transfers::Streamed,
    };
    let task = tokio::spawn(serve_connection(
        server,
        crate::testing::peer("192.0.2.1:53535"),
        "192.0.2.53:53".parse().unwrap(),
        DnsService::new().with_zones(zones()),
        1232,
        profile,
        Relayed::default(),
    ));

    for id in 1..=MAX_IN_FLIGHT as u16 + 10 {
        if write_message(&mut client, &query_bytes(id, b"\x07example\x04test\x00"))
            .await
            .is_err()
        {
            break;
        }
    }
    tokio::time::timeout(Duration::from_secs(120), task)
        .await
        .expect("the connection task ended")
        .unwrap();
    assert!(
        !closed.load(std::sync::atomic::Ordering::SeqCst),
        "a connection whose writer timed out was closed in order"
    );
}
/// The zone `example.test` with `big`, whose TXT set of `count` records of 243 octets
/// makes an answer of about `count` quarters of a kilobyte.
fn big_zone(count: usize) -> Arc<zone::Zones> {
    let mut text = String::from(
        "$TTL 300\n@ IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
             @ IN NS ns.example.test.\nns IN A 127.0.0.1\n",
    );
    let value = "x".repeat(240);
    for n in 0..count {
        text.push_str(&format!("big IN TXT \"{n:03}{value}\"\n"));
    }
    let read = zone::Zone::read(
        zone::ZoneId::new("example-test").unwrap(),
        dns_proto::Name::from_text("example.test.").unwrap(),
        &text,
    )
    .unwrap()
    .with_overrides(crate::testing::every_address());
    Arc::new(zone::Zones::new(vec![read], zone::Served::Upstream).unwrap())
}

/// The query of `big.example.test`, type TXT.
fn big_query(id: u16) -> Vec<u8> {
    let mut query = query_bytes(id, b"\x03big\x07example\x04test\x00");
    let at = query.len() - 4;
    query[at..at + 2].copy_from_slice(&RecordType::TXT.value().to_be_bytes());
    query
}

/// A client that queued twenty answers of about 4 KB, stopped its next message part way and
/// reads 1 KB each half second is closed one write wait after its read timeout, and its slot
/// comes back. Each answer leaves within the write wait, so a close that waited one write wait
/// for each answer would take 40 seconds here.
#[tokio::test(start_paused = true)]
async fn a_read_timeout_ends_the_connection_within_one_write_wait() {
    let service = DnsService::new().with_zones(big_zone(16));
    let client_address = crate::testing::peer("192.0.2.1:53535");
    let slots = Arc::new(Semaphore::new(1));
    let admission = Admission::new(
        service.admit_connection(client_address.ip()).unwrap(),
        Arc::clone(&slots).try_acquire_owned().unwrap(),
        "tcp",
    );
    let waits = Waits {
        idle: Duration::from_secs(30),
        read: Duration::from_secs(1),
        write: Duration::from_secs(3),
    };
    let profile = Profile {
        transport: Transport::Tcp,
        waits,
        close: ShutDown,
        transfers: Transfers::Streamed,
    };
    let (client, server) = tokio::io::duplex(1024);
    let task = tokio::spawn(serve_admitted(
        server,
        admission,
        (client_address, "192.0.2.53:53".parse().unwrap()),
        service,
        1232,
        profile,
        Relayed::default(),
    ));
    let (mut reading, mut writing) = tokio::io::split(client);
    let reader = tokio::spawn(async move {
        let mut chunk = [0u8; 1024];
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            match tokio::io::AsyncReadExt::read(&mut reading, &mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    });
    for id in 1..=20 {
        write_message(&mut writing, &big_query(id)).await.unwrap();
    }
    writing.write_all(&100u16.to_be_bytes()).await.unwrap();
    writing.write_all(b"part of a message").await.unwrap();
    let start = tokio::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(60), task)
        .await
        .expect("the connection ended")
        .unwrap();
    let ended = start.elapsed();
    assert!(
        ended <= waits.read + waits.write + Duration::from_millis(100),
        "{ended:?}"
    );
    assert_eq!(slots.available_permits(), 1, "the slot came back");
    reader.abort();
}

/// The waits of `tcp_idle_timeout_seconds`, `tcp_read_timeout_seconds` and
/// `tcp_write_timeout_seconds`, read at each accept from the live value of the listener.
/// Real time and real sockets, with waits of
/// a fraction of a second, so the accept, the check before the first query and the kernel
/// buffers are the ones of the server.
mod waits {
    use super::*;

    /// Waits with the idle and the read wait that the test names, and a write wait of
    /// `write`.
    fn of(idle: u64, read: u64, write: u64) -> Waits {
        Waits {
            idle: Duration::from_millis(idle),
            read: Duration::from_millis(read),
            write: Duration::from_millis(write),
        }
    }

    /// A listener on a port the operating system chose, serving `service` with `waits`.
    fn listening(service: DnsService, waits: LiveWaits) -> SocketAddr {
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address();
        tokio::spawn(serve_bound(bound, service, 1232, waits));
        address
    }

    /// How long `stream` stays open from `start`, until the server closes it. A test reads
    /// nothing it did not ask for, so any octet is a failure.
    async fn open_for(stream: &mut tokio::net::TcpStream, start: tokio::time::Instant) -> Duration {
        let mut rest = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(10),
            tokio::io::AsyncReadExt::read_to_end(stream, &mut rest),
        )
        .await
        .expect("the server closed the connection")
        .ok();
        assert!(
            rest.is_empty(),
            "the server sent {} octets unasked",
            rest.len()
        );
        start.elapsed()
    }

    /// Whether `waited` is the wait of about `wait`: not shorter than seven tenths of it, and
    /// not much longer. Each test starts its clock before the server's.
    fn about(waited: Duration, wait: Duration) -> bool {
        waited >= wait.mul_f32(0.7) && waited < wait + Duration::from_millis(1_500)
    }

    /// Ask `example.test` on `stream` and read the answer. A connection that answered was
    /// accepted, and its waits read.
    async fn answered(stream: &mut tokio::net::TcpStream, id: u16) {
        write_message(stream, &query_bytes(id, b"\x07example\x04test\x00"))
            .await
            .unwrap();
        let answer = read_message(stream).await.unwrap();
        assert_eq!(&answer[..2], &id.to_be_bytes());
    }

    /// A client that sends nothing closes at the idle wait, also before its first query, where
    /// the check of a PROXY header waits for it. One that asked and went quiet closes at the
    /// same wait after its answer.
    #[tokio::test]
    async fn a_silent_client_closes_at_the_idle_wait_before_and_after_its_first_query() {
        let idle = Duration::from_millis(1_000);
        let address = listening(
            DnsService::new().with_zones(zones()),
            crate::testing::live_waits(of(1_000, 5_000, 5_000)),
        );
        // The server's clock starts at its accept, after the connect starts.
        let start = tokio::time::Instant::now();
        let mut silent = tokio::net::TcpStream::connect(address).await.unwrap();
        let waited = open_for(&mut silent, start).await;
        assert!(about(waited, idle), "before its first query: {waited:?}");

        let mut asked = tokio::net::TcpStream::connect(address).await.unwrap();
        // The server's clock starts after it read the query, so after this one.
        let asking = tokio::time::Instant::now();
        answered(&mut asked, 1).await;
        let waited = open_for(&mut asked, asking).await;
        assert!(about(waited, idle), "after its answer: {waited:?}");
    }

    /// A message whose length arrived and whose rest does not come closes at the read wait,
    /// with an idle wait far longer.
    #[tokio::test]
    async fn a_message_whose_rest_does_not_come_closes_at_the_read_wait() {
        let address = listening(
            DnsService::new().with_zones(zones()),
            crate::testing::live_waits(of(5_000, 1_000, 5_000)),
        );
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        // The read wait starts once the length is in, after this write.
        let start = tokio::time::Instant::now();
        stream.write_all(&100u16.to_be_bytes()).await.unwrap();
        stream.write_all(b"only a few bytes").await.unwrap();
        let waited = open_for(&mut stream, start).await;
        assert!(about(waited, Duration::from_millis(1_000)), "{waited:?}");
    }

    /// A client with a small receive window that asks for answers larger than the buffers of
    /// the kernel and stops reading closes at the write wait, counted as `write`, with an idle
    /// wait far longer. The tally reads the counter of this thread.
    #[test]
    fn a_client_that_stops_reading_closes_at_the_write_wait() {
        let tally = crate::testing::Tally::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let waited = metrics::with_local_recorder(&tally, || {
            runtime.block_on(async {
                let address = listening(
                    DnsService::new().with_zones(big_zone(200)),
                    crate::testing::live_waits(of(30_000, 5_000, 1_000)),
                );
                let socket =
                    socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
                        .unwrap();
                socket.set_recv_buffer_size(4096).unwrap();
                socket.set_nonblocking(true).unwrap();
                let _ = socket.connect(&address.into());
                let stream = std::net::TcpStream::from(socket);
                let mut stream = tokio::net::TcpStream::from_std(stream).unwrap();
                stream.writable().await.unwrap();
                // The writer blocks after the first answers, so its wait starts after this.
                let asked = tokio::time::Instant::now();
                // A hundred answers of 50 KB each, far more than both buffers hold.
                for id in 1..=100 {
                    let sent = tokio::time::timeout(
                        Duration::from_secs(1),
                        write_message(&mut stream, &big_query(id)),
                    )
                    .await;
                    if sent.is_err() {
                        break;
                    }
                }
                while tally.of(telemetry::TCP_TIMEOUTS, "kind", "write") == 0 {
                    assert!(
                        asked.elapsed() < Duration::from_secs(10),
                        "no write timeout"
                    );
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                asked.elapsed()
            })
        });
        assert!(
            waited >= Duration::from_millis(700) && waited < Duration::from_secs(5),
            "{waited:?}"
        );
        assert_eq!(tally.of(telemetry::TCP_TIMEOUTS, "kind", "idle"), 0);
    }

    /// A revision of the waits reaches the next connection, not the one that runs: a
    /// connection accepted under an idle wait of 1 second, which an answered query proves,
    /// keeps it after the listener is given one of 3 seconds, and the next connection takes
    /// the new one.
    #[tokio::test]
    async fn a_revision_changes_the_next_connection_not_the_one_that_runs() {
        let live = crate::testing::live_waits(of(1_000, 5_000, 5_000));
        let address = listening(DnsService::new().with_zones(zones()), Arc::clone(&live));
        let mut running = tokio::net::TcpStream::connect(address).await.unwrap();
        // Each clock starts before its query, so before the server's, which starts after it
        // read the query.
        let running_since = tokio::time::Instant::now();
        answered(&mut running, 1).await;
        live.store(Arc::new(of(3_000, 5_000, 5_000)));
        let mut next = tokio::net::TcpStream::connect(address).await.unwrap();
        let next_since = tokio::time::Instant::now();
        answered(&mut next, 2).await;
        let (running, next) = tokio::join!(
            open_for(&mut running, running_since),
            open_for(&mut next, next_since)
        );
        assert!(
            about(running, Duration::from_millis(1_000)),
            "the running one: {running:?}"
        );
        assert!(
            about(next, Duration::from_millis(3_000)),
            "the next one: {next:?}"
        );
    }
}

/// A load balancer on loopback in front of the TCP listener, which names the client of each
/// connection in a PROXY header.
mod behind_a_load_balancer {
    use super::*;
    use crate::proxy::{Carrier, Header};
    use crate::testing::{proxy_v1, proxy_v2};

    /// `service` with `127.0.0.1` in `proxy_protocol_from`.
    fn listed(service: DnsService) -> DnsService {
        let running = service.settings();
        service.reload(
            tadoru_core::Revision::new(1),
            pipeline::Settings {
                proxy_protocol_from: vec![dns_proto::IpNet::parse("127.0.0.1").unwrap()],
                ..running
            },
        );
        service
    }

    /// A listener on a port the operating system chose, serving `service`.
    fn listening(service: DnsService) -> SocketAddr {
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address();
        tokio::spawn(serve_bound(
            bound,
            service,
            1232,
            crate::testing::live_waits(Waits::DEFAULT),
        ));
        address
    }

    /// A header that names `client`, in version 2.
    fn naming(client: &str) -> Vec<u8> {
        proxy_v2(
            Header::Proxied {
                source: SocketAddr::new(client.parse().unwrap(), 40000),
                destination: "203.0.113.1:53".parse().unwrap(),
            },
            Carrier::Stream,
            b"",
        )
    }

    /// Connect, send `header` and then `query`, and read the answer. `None` where the
    /// server closed instead.
    async fn ask(address: SocketAddr, header: &[u8], query: &[u8]) -> Option<Vec<u8>> {
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream.write_all(header).await.unwrap();
        write_message(&mut stream, query).await.ok()?;
        tokio::time::timeout(Duration::from_secs(5), read_message(&mut stream))
            .await
            .expect("the server neither answered nor closed")
            .ok()
    }

    /// The PROXY header keeps its own wait, `PROXY_HEADER_TIMEOUT`: under an idle wait of
    /// 300 ms, a listed source that sends its header after 800 ms is still read, and its query
    /// answered.
    #[tokio::test]
    async fn the_proxy_header_keeps_its_wait_under_a_short_idle_wait() {
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address();
        let short = Waits {
            idle: Duration::from_millis(300),
            ..Waits::DEFAULT
        };
        tokio::spawn(serve_bound(
            bound,
            listed(DnsService::new().with_zones(zones())),
            1232,
            crate::testing::live_waits(short),
        ));
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        tokio::time::sleep(Duration::from_millis(800)).await;
        stream.write_all(&naming("198.51.100.7")).await.unwrap();
        write_message(&mut stream, &query_bytes(7, b"\x07example\x04test\x00"))
            .await
            .unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(5), read_message(&mut stream))
            .await
            .expect("the server neither answered nor closed")
            .expect("the header read was cut by the idle wait");
        assert_eq!(&answer[..2], &7u16.to_be_bytes());
    }

    /// The query of `example.test` with an EDNS Client Subnet option for `203.0.113.0/24`.
    fn with_subnet() -> Vec<u8> {
        let mut query = query_bytes(0x5151, b"\x07example\x04test\x00");
        query[11] = 1;
        query.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 11]);
        query.extend_from_slice(&[0, 8, 0, 7, 0, 1, 24, 0, 203, 0, 113]);
        query
    }

    /// The rows the query log holds once `want` arrived.
    fn rows(store: &query_log::TelemetryStore, want: usize) -> Vec<query_log::StoredRow> {
        for _ in 0..40 {
            let rows = store
                .reader()
                .unwrap()
                .between(0, i64::MAX, None, 100)
                .unwrap()
                .rows;
            if rows.len() >= want {
                return rows;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the query log never held {want} rows");
    }

    /// A listed source with a valid header gets its answer, and the query log names the client
    /// the header named. One IPv4 client named as `198.51.100.7` and as `::ffff:198.51.100.7`
    /// is one client. With a subnet claim from it, which `ecs_trust` trusts, the subnet picks
    /// the client in both forms.
    #[tokio::test]
    async fn a_header_names_the_client_of_each_query() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry =
            query_log::TelemetryStore::open(dir.path(), query_log::Retention::default()).unwrap();
        telemetry.store.reload(
            query_log::Retention::default(),
            query_log::Privacy::STORE_ALL,
        );
        let mut clients = tadoru_core::Clients::default();
        let laptop = clients
            .add(
                tadoru_core::ClientName::new("laptop").unwrap(),
                tadoru_core::GroupId::DEFAULT,
            )
            .unwrap();
        clients
            .claim_address("198.51.100.7".parse().unwrap(), laptop)
            .unwrap();
        let branch = clients
            .add(
                tadoru_core::ClientName::new("branch").unwrap(),
                tadoru_core::GroupId::DEFAULT,
            )
            .unwrap();
        clients
            .claim_subnet(dns_proto::IpNet::parse("203.0.113.0/24").unwrap(), branch)
            .unwrap();
        let service = DnsService::new()
            .with_zones(zones())
            .with_query_log(telemetry.log.clone());
        let running = service.settings();
        service.reload(
            tadoru_core::Revision::new(1),
            pipeline::Settings {
                clients: Arc::new(clients),
                subnets: tadoru_core::SubnetPolicy::new(
                    None,
                    true,
                    vec![dns_proto::IpNet::parse("198.51.100.7").unwrap()],
                ),
                ..running
            },
        );
        let address = listening(listed(service));
        let plain = query_bytes(0x1234, b"\x07example\x04test\x00");
        let mapped = proxy_v1(Header::Proxied {
            source: "[::ffff:198.51.100.7]:40000".parse().unwrap(),
            destination: "[2001:db8::1]:53".parse().unwrap(),
        });
        for (header, query) in [
            (naming("198.51.100.7"), &plain),
            (mapped.clone(), &plain),
            (naming("198.51.100.7"), &with_subnet()),
            (mapped, &with_subnet()),
        ] {
            assert!(ask(address, &header, query).await.is_some(), "no answer");
        }
        let rows = rows(&telemetry.store, 4);
        assert!(
            rows.iter()
                .all(|row| row.client == Some("198.51.100.7".parse().unwrap())),
            "a row named another client: {rows:?}"
        );
        let named = |name: &str| {
            rows.iter()
                .filter(|row| row.client_name.as_deref() == Some(name))
                .count()
        };
        assert_eq!(named("laptop"), 2, "{rows:?}");
        assert_eq!(named("branch"), 2, "{rows:?}");
    }

    /// A listed source that sends plain DNS, with no header, is closed with no answer, and
    /// counted under `missing`.
    #[test]
    fn a_listed_source_with_no_header_is_closed() {
        let tally = crate::testing::Tally::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(&tally, || {
            runtime.block_on(async {
                let address = listening(listed(DnsService::new().with_zones(zones())));
                let plain = query_bytes(0x1234, b"\x07example\x04test\x00");
                assert!(ask(address, b"", &plain).await.is_none(), "it was answered");
            });
        });
        assert_eq!(
            tally.of(telemetry::PROXY_HEADER_FAILURES, "reason", "missing"),
            1
        );
    }

    /// Each label of the two metrics, read once: the three versions of a header that was read,
    /// and the six reasons of one that was refused. Each input gives its own label and no
    /// other, so the totals match the counts of the cases.
    #[test]
    fn each_label_of_the_two_metrics_is_counted_once() {
        let tally = crate::testing::Tally::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let signature = &proxy_v2(Header::Local, Carrier::Stream, b"")[..12];
        let mut unsupported = signature.to_vec();
        unsupported.extend([0x31, 0x11, 0x00, 0x00]);
        let mut too_long = signature.to_vec();
        too_long.extend([0x21, 0x11]);
        too_long.extend(497u16.to_be_bytes());
        let read = [
            proxy_v1(Header::Proxied {
                source: "198.51.100.7:40000".parse().unwrap(),
                destination: "203.0.113.1:53".parse().unwrap(),
            }),
            naming("198.51.100.7"),
            proxy_v2(Header::Local, Carrier::Stream, b""),
        ];
        let refused = [
            // The peer closed before the first octet.
            Vec::new(),
            // The peer closed in the middle of a header.
            b"PROXY TCP4 198.51".to_vec(),
            unsupported,
            too_long,
        ];
        metrics::with_local_recorder(&tally, || {
            runtime.block_on(async {
                let client = crate::testing::peer("203.0.113.1:40000");
                let deadline = || tokio::time::Instant::now() + Duration::from_secs(5);
                for input in &read {
                    let mut stream = input.as_slice();
                    let header = read_proxy_header(&mut stream, deadline(), client).await;
                    assert!(header.is_some(), "{input:?}");
                }
                for input in &refused {
                    let mut stream = input.as_slice();
                    let header = read_proxy_header(&mut stream, deadline(), client).await;
                    assert!(header.is_none(), "{input:?}");
                }
                // A peer that keeps the connection open and sends nothing.
                let (_open, mut silent) = tokio::io::duplex(64);
                let soon = tokio::time::Instant::now() + Duration::from_millis(50);
                assert!(read_proxy_header(&mut silent, soon, client).await.is_none());
                // A header from a source outside the list.
                let address = listening(DnsService::new().with_zones(zones()));
                let plain = query_bytes(0x1234, b"\x07example\x04test\x00");
                let unlisted = ask(address, &naming("198.51.100.7"), &plain).await;
                assert!(unlisted.is_none(), "an unlisted header was answered");
            });
        });
        for version in ["1", "2", "local"] {
            assert_eq!(
                tally.of(telemetry::PROXY_HEADERS, "version", version),
                1,
                "{version}"
            );
        }
        assert_eq!(tally.total(telemetry::PROXY_HEADERS), 3);
        for reason in [
            "missing",
            "malformed",
            "unsupported",
            "too_long",
            "timeout",
            "untrusted",
        ] {
            assert_eq!(
                tally.of(telemetry::PROXY_HEADER_FAILURES, "reason", reason),
                1,
                "{reason}"
            );
        }
        assert_eq!(tally.total(telemetry::PROXY_HEADER_FAILURES), 6);
    }

    /// A connection from a source outside the list that starts with a header is closed with no
    /// answer, and counted under `untrusted`. A plain query from that source is answered.
    #[test]
    fn a_header_from_an_unlisted_source_is_closed() {
        let tally = crate::testing::Tally::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(&tally, || {
            runtime.block_on(async {
                let address = listening(DnsService::new().with_zones(zones()));
                let plain = query_bytes(0x1234, b"\x07example\x04test\x00");
                assert!(
                    ask(address, &naming("198.51.100.7"), &plain)
                        .await
                        .is_none()
                );
                assert!(ask(address, b"", &plain).await.is_some(), "plain DNS");
            });
        });
        assert_eq!(
            tally.of(telemetry::PROXY_HEADER_FAILURES, "reason", "untrusted"),
            1
        );
    }

    /// A source outside the list that sends one octet and stops is closed at the idle timeout,
    /// whether the octet could start a header or not. The peek is bounded by the clock, and
    /// the connection loop adds no second wait.
    #[tokio::test]
    async fn one_octet_and_silence_is_closed_at_the_idle_timeout() {
        let address = listening(DnsService::new().with_zones(zones()));
        let waited = |first: &'static [u8]| async move {
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            let start = tokio::time::Instant::now();
            stream.write_all(first).await.unwrap();
            let mut rest = Vec::new();
            let _ = tokio::time::timeout(
                Waits::DEFAULT.idle * 3,
                tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut rest),
            )
            .await
            .expect("the connection was held past three idle timeouts");
            start.elapsed()
        };
        let (zero, p) = tokio::join!(waited(b"\x00"), waited(b"P"));
        for (first, waited) in [("0x00", zero), ("P", p)] {
            assert!(
                waited >= Waits::DEFAULT.idle
                    && waited < Waits::DEFAULT.idle + Duration::from_secs(1),
                "{first} closed after {waited:?}"
            );
        }
    }

    /// A load balancer that sends nothing is closed at 10 seconds, and counted under `timeout`.
    #[test]
    fn a_listed_source_that_sends_nothing_is_closed_at_ten_seconds() {
        let tally = crate::testing::Tally::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        metrics::with_local_recorder(&tally, || {
            runtime.block_on(async {
                let (mut client, mut server) = tokio::io::duplex(1024);
                let start = tokio::time::Instant::now();
                let read = read_proxy_header(
                    &mut server,
                    start + PROXY_HEADER_TIMEOUT,
                    crate::testing::peer("127.0.0.1:40000"),
                )
                .await;
                assert_eq!(read, None);
                assert_eq!(start.elapsed(), Duration::from_secs(10));
                drop(client.write_all(b"").await);
            });
        });
        assert_eq!(
            tally.of(telemetry::PROXY_HEADER_FAILURES, "reason", "timeout"),
            1
        );
    }

    /// The per-client cap counts the client each header names and never the load balancer: 20
    /// clients behind it, each in a prefix of its own, hold 20 connections under a cap of 1
    /// each, and a second connection for one of them is refused.
    #[tokio::test]
    async fn the_client_cap_counts_the_named_client() {
        let service = DnsService::new().with_zones(zones());
        let running = service.settings();
        service.reload(
            tadoru_core::Revision::new(1),
            pipeline::Settings {
                rates: tadoru_core::RateLimits::off().with_connections(1),
                ..running
            },
        );
        let address = listening(listed(service));
        let plain = query_bytes(0x1234, b"\x07example\x04test\x00");
        let mut held = Vec::new();
        for client in 1..=20 {
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            stream
                .write_all(&naming(&format!("198.51.{client}.7")))
                .await
                .unwrap();
            write_message(&mut stream, &plain).await.unwrap();
            assert!(
                read_message(&mut stream).await.is_ok(),
                "client {client} was refused"
            );
            held.push(stream);
        }
    }

    /// The client the header names is charged: under a cap of 1, a second connection that names
    /// the same client is closed while the first one is open, and another client still gets in.
    #[tokio::test]
    async fn a_second_connection_of_one_named_client_is_refused() {
        let service = DnsService::new().with_zones(zones());
        let running = service.settings();
        service.reload(
            tadoru_core::Revision::new(1),
            pipeline::Settings {
                rates: tadoru_core::RateLimits::off().with_connections(1),
                ..running
            },
        );
        let address = listening(listed(service));
        let plain = query_bytes(0x1234, b"\x07example\x04test\x00");
        let mut first = tokio::net::TcpStream::connect(address).await.unwrap();
        first.write_all(&naming("198.51.100.7")).await.unwrap();
        write_message(&mut first, &plain).await.unwrap();
        assert!(read_message(&mut first).await.is_ok());
        assert!(
            ask(address, &naming("198.51.100.7"), &plain)
                .await
                .is_none(),
            "a second connection of one client passed its cap"
        );
        assert!(
            ask(address, &naming("203.0.113.9"), &plain).await.is_some(),
            "another client was refused"
        );
    }

    /// A stream that counts the octets it hands to its reader, so a test knows how far a read got.
    struct Counting<R> {
        inner: R,
        read: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl<R: AsyncRead + Unpin> AsyncRead for Counting<R> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
            buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            let before = buffer.filled().len();
            let polled = std::pin::Pin::new(&mut self.inner).poll_read(context, buffer);
            let taken = buffer.filled().len() - before;
            self.read
                .fetch_add(taken, std::sync::atomic::Ordering::SeqCst);
            polled
        }
    }

    /// A revision removes the load balancer while its header is read. The connection task
    /// waits in the middle of the header when the revision lands, and the header then charges
    /// nobody and admits nothing, so the connection closes before the first query. An
    /// in-memory stream that counts what it hands over shows that the task took the first 8
    /// octets before the revision, with no timing to rely on.
    #[tokio::test(flavor = "current_thread")]
    async fn a_revision_during_the_header_read_closes_the_connection() {
        let service = DnsService::new().with_zones(zones());
        let running = service.settings();
        service.reload(
            tadoru_core::Revision::new(1),
            pipeline::Settings {
                rates: tadoru_core::RateLimits::off().with_connections(1),
                ..running
            },
        );
        let service = listed(service);
        let (mut client, server) = tokio::io::duplex(1024);
        let read = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut server = Counting {
            inner: server,
            read: Arc::clone(&read),
        };
        let slots = Arc::new(Semaphore::new(1));
        let mut admission = Admission::new(
            pipeline::rate::Permit::uncounted_connection(),
            Arc::clone(&slots).try_acquire_owned().unwrap(),
            "tcp",
        );
        let reading = service.clone();
        let task = tokio::spawn(async move {
            relay(
                &mut server,
                &mut admission,
                &reading,
                crate::testing::peer("127.0.0.1:40000"),
                tokio::time::Instant::now() + PROXY_HEADER_TIMEOUT,
            )
            .await
        });
        let header = naming("198.51.100.7");
        client.write_all(&header[..8]).await.unwrap();
        // The task takes the 8 octets and waits in the read for the rest of the fixed part.
        tokio::time::timeout(Duration::from_secs(5), async {
            while read.load(std::sync::atomic::Ordering::SeqCst) < 8 {
                assert!(!task.is_finished(), "the relay ended before the header");
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the relay never took the first 8 octets");
        assert!(!task.is_finished(), "the read did not wait for the header");
        let running = service.settings();
        service.reload(
            tadoru_core::Revision::new(2),
            pipeline::Settings {
                proxy_protocol_from: Vec::new(),
                ..running
            },
        );
        client.write_all(&header[8..]).await.unwrap();
        assert_eq!(task.await.unwrap(), None, "the relay was admitted");
        assert!(
            service.admits_connection("198.51.100.7".parse().unwrap()),
            "the revoked relay spent the named client's budget"
        );
    }
}

/// Send one query on `stream` and read the answer, or `None` where the connection closed.
async fn exchange(stream: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
    let query = query_bytes(0x5566, b"\x07example\x04test\x00");
    let mut framed = u16::try_from(query.len()).unwrap().to_be_bytes().to_vec();
    framed.extend_from_slice(&query);
    stream.write_all(&framed).await.ok()?;
    let mut length = [0u8; 2];
    stream.read_exact(&mut length).await.ok()?;
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut answer).await.ok()?;
    Some(answer)
}

/// A connection whose peer is in the mapped form is closed at the accept and counted, and a
/// stream handed to `serve_stream` from such a peer the same, before the connection cap. The
/// listener is a test socket of both families, so a connection from 127.0.0.1 arrives as
/// `::ffff:127.0.0.1`. A connection from `::1` to it is the control. The cap of one connection
/// is full for both mapped addresses first, so a drop after the cap would count nothing.
#[test]
fn a_peer_in_the_mapped_form_is_closed_and_counted() {
    if !crate::testing::ipv6_loopback() {
        return;
    }
    let tally = crate::testing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let listener =
                std::net::TcpListener::from(crate::testing::dual_stack(socket2::Type::STREAM));
            listener.set_nonblocking(true).unwrap();
            socket2::SockRef::from(&listener).listen(8).unwrap();
            let address = listener.local_addr().unwrap();
            let handle = crate::handle::Tcp::of(&socket2::SockRef::from(&listener), 8).unwrap();
            let bound = Bound {
                address,
                listener,
                handle,
            };
            let service = DnsService::new();
            service.reload(
                tadoru_core::Revision::new(1),
                pipeline::Settings {
                    zones: zones(),
                    rates: tadoru_core::RateLimits::off().with_connections(1),
                    ..pipeline::Settings::default()
                },
            );
            let full = |text: &str| service.admit_connection(text.parse().unwrap()).unwrap();
            let _held = [full("::ffff:127.0.0.1"), full("::ffff:192.0.2.1")];
            let _serving = tokio::spawn(serve_bound(
                bound,
                service.clone(),
                1232,
                crate::testing::live_waits(Waits::DEFAULT),
            ));

            let mut native = tokio::net::TcpStream::connect(("::1", address.port()))
                .await
                .unwrap();
            assert!(
                exchange(&mut native).await.is_some(),
                "the control got no answer"
            );
            let mut mapped = tokio::net::TcpStream::connect(("127.0.0.1", address.port()))
                .await
                .unwrap();
            assert_eq!(
                exchange(&mut mapped).await,
                None,
                "the mapped peer was answered"
            );
            assert_eq!(tally.of(telemetry::FORGED_PEERS, "transport", "tcp"), 1);

            let (_client, server) = tokio::io::duplex(1024);
            let forged = "[::ffff:192.0.2.1]:53535".parse().unwrap();
            let arrived_on = "192.0.2.53:53".parse().unwrap();
            serve_stream(server, forged, arrived_on, service, 1232)
                .await
                .unwrap();
            assert_eq!(tally.of(telemetry::FORGED_PEERS, "transport", "tcp"), 2);
        });
    });
}

mod reserve;
