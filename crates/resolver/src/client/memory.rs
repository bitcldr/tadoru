//! The memory of a server that lost a large datagram, across the questions of one client
//! ([`PayloadMarks`], task 9f of `11-console-parity/06-transport-settings.md`, decision 433). The
//! fake servers sit behind a path that drops each datagram larger than it carries
//! ([`crate::lossy`]).

use std::sync::Arc;
use std::time::Duration;

use dns_proto::{Class, Message, Name, Question, RecordType};
use tokio::net::UdpSocket;

use super::*;
use crate::lossy::{Lossy, Over, many};
use crate::telemetry::{PAYLOAD_FALLBACKS, PAYLOAD_MARKS};

/// How long one exchange of these tests waits.
const WAIT: Duration = Duration::from_millis(300);

fn question() -> Question<'static> {
    Question {
        name: Name::parse(b"\x07example\x03com\x00", 0)
            .unwrap()
            .0
            .into_owned(),
        qtype: RecordType::A,
        qclass: Class::IN,
    }
}

/// A client that offers `size` and keeps a table of marks, and the table.
fn marking(size: u16) -> (UpstreamClient, Arc<PayloadMarks>) {
    let marks = Arc::new(PayloadMarks::default());
    let client = UpstreamClient::new()
        .with_payload_size(size)
        .with_timeout(WAIT)
        .with_payload_marks(Arc::clone(&marks));
    (client, marks)
}

/// One exchange of the question whose datagrams `offer` sizes, under a deadline of a whole
/// timeout that `uncut` says nobody cut.
async fn ask(client: &UpstreamClient, upstream: &Upstream, offer: &Offer, uncut: bool) -> Exchange {
    let sends = Sends::default().offering(offer).uncut(uncut);
    client
        .resolve_within(
            &Request::new(question()),
            upstream,
            Instant::now() + client.timeout(),
            &sends,
        )
        .await
}

/// What `run` came back with, and how many fallbacks and marks it counted. The recorder is the one
/// of this thread, so the test runs on a runtime of several threads.
fn counting<T>(run: impl std::future::Future<Output = T>) -> (T, [u64; 2]) {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let out = metrics::with_local_recorder(&recorder, || {
        tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(run))
    });
    let rendered = handle.render();
    let count = |name: &str| {
        rendered
            .lines()
            .find_map(|line| line.strip_prefix(name)?.trim().parse().ok())
            .unwrap_or(0)
    };
    (out, [count(PAYLOAD_FALLBACKS), count(PAYLOAD_MARKS)])
}

/// A UDP port with a socket that reads and never answers.
async fn silent() -> (UdpSocket, Upstream) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream = Upstream::udp([socket.local_addr().unwrap()]);
    (socket, upstream)
}

/// A server that answers each question with `records` A records whole over UDP, whatever the
/// query offered, with an OPT record that offers 1232. Answers its address.
async fn oversize(records: usize) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut bytes = Vec::new();
            many(&query, records).write(&mut bytes).unwrap();
            let _ = socket.send_to(&bytes, from).await;
        }
    });
    (address, task)
}

/// The first question loses its datagram at 4096, and the server is marked once. The second
/// question, with an offer of its own that never fell back, offers 1232 to that server at once,
/// gets TC, and reads the answer over TCP in one exchange: no timeout. Another server in a third
/// question is offered 4096. The control, a client with no table, offers 4096 to the second
/// question again and loses it. Break: skip the read of the table in `attempt`, and the second
/// question offers 4096 and times out.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_lost_a_large_datagram_is_asked_at_1232_by_the_next_question() {
    let lossy = Lossy::answering(1232, 120).await;
    let upstream = Upstream::udp([lossy.address]);
    let (client, marks) = marking(4096);
    let (first, counted) = counting(ask(&client, &upstream, &Offer::default(), true));
    assert!(matches!(first.reply, Err(UpstreamError::TimedOut { .. })));
    assert_eq!(counted, [1, 1]);
    let offer = Offer::default();
    let (second, counted) = counting(ask(&client, &upstream, &offer, true));
    assert_eq!(second.reply.unwrap().answers.len(), 120);
    assert_eq!(counted, [0, 0]);
    assert!(
        !offer.smaller(),
        "a mark lowers its server, not the question"
    );
    assert_eq!(lossy.offers(Over::Udp), [Some(4096), Some(1232)]);
    assert_eq!(lossy.offers(Over::Tcp), [Some(4096)]);

    let other = Lossy::answering(4096, 120).await;
    let third = ask(&client, &Upstream::udp([other.address]), &offer, true).await;
    assert_eq!(third.reply.unwrap().answers.len(), 120);
    assert_eq!(other.offers(Over::Udp), [Some(4096)]);
    assert!(marks.smaller(lossy.address, std::time::Instant::now()));
    assert!(!marks.smaller(other.address, std::time::Instant::now()));

    let forgetful = Lossy::answering(1232, 120).await;
    let plain = UpstreamClient::new()
        .with_payload_size(4096)
        .with_timeout(WAIT);
    let upstream = Upstream::udp([forgetful.address]);
    for _ in 0..2 {
        let lost = ask(&plain, &upstream, &Offer::default(), true).await;
        assert!(matches!(lost.reply, Err(UpstreamError::TimedOut { .. })));
    }
    assert_eq!(forgetful.offers(Over::Udp), [Some(4096), Some(4096)]);
}

/// A wait that the caller's deadline cut short says nothing about the path: it turns the offer of
/// its question, as before, and marks no server, though it waited the whole 300 ms here. The next
/// question offers 4096 again. Break: mark on every loss, whatever `uncut` says, and the server is
/// marked.
#[tokio::test(flavor = "multi_thread")]
async fn a_wait_that_the_deadline_cut_marks_no_server() {
    let (_quiet, upstream) = silent().await;
    let (client, marks) = marking(4096);
    let offer = Offer::default();
    let (lost, counted) = counting(ask(&client, &upstream, &offer, false));
    assert!(matches!(lost.reply, Err(UpstreamError::TimedOut { .. })));
    assert_eq!(counted, [1, 0]);
    assert!(offer.smaller());
    let address = upstream.addresses()[0].socket();
    assert!(!marks.smaller(address, std::time::Instant::now()));
}

/// Two exchanges of one question lose their datagrams to two servers at the same moment. The
/// question falls back once, and both servers are marked, each once. Break: mark only where the
/// loss started the fallback of the question, and one server stays unmarked.
#[tokio::test(flavor = "multi_thread")]
async fn two_servers_that_lose_at_once_are_both_marked() {
    let ((_one, first), (_two, second)) = (silent().await, silent().await);
    let (client, marks) = marking(4096);
    let offer = Offer::default();
    let (both, counted) = counting(async {
        tokio::join!(
            ask(&client, &first, &offer, true),
            ask(&client, &second, &offer, true)
        )
    });
    assert!(both.0.reply.is_err() && both.1.reply.is_err());
    assert_eq!(counted, [1, 2]);
    let now = std::time::Instant::now();
    for upstream in [first, second] {
        assert!(marks.smaller(upstream.addresses()[0].socket(), now));
    }
}

/// A mark lowers the datagram of plain DNS alone. A TCP upstream on the marked address and port
/// offers 4096, and so does the stream after a datagram at 1232 came back cut. A client of 1000
/// keeps 1000. Breaks: lower the stream too, and the TCP query offers 1232; take 1232 in place of
/// the smaller of the two, and the client of 1000 offers 1232.
#[tokio::test(flavor = "multi_thread")]
async fn a_mark_lowers_only_a_datagram_and_never_raises_a_setting() {
    let lossy = Lossy::answering(4096, 120).await;
    let (client, marks) = marking(4096);
    marks.mark(lossy.address, std::time::Instant::now(), 4096);
    let offer = Offer::default();
    let streamed = ask(
        &client,
        &Upstream::tcp_per_query([lossy.address]),
        &offer,
        true,
    )
    .await;
    assert_eq!(streamed.reply.unwrap().answers.len(), 120);
    let datagram = ask(&client, &Upstream::udp([lossy.address]), &offer, true).await;
    assert_eq!(datagram.reply.unwrap().answers.len(), 120);
    let small = UpstreamClient::new()
        .with_payload_size(1000)
        .with_timeout(WAIT)
        .with_payload_marks(Arc::clone(&marks));
    let _ = ask(&small, &Upstream::udp([lossy.address]), &offer, true).await;
    assert_eq!(lossy.offers(Over::Udp), [Some(1232), Some(1000)]);
    assert_eq!(
        lossy.offers(Over::Tcp),
        [Some(4096), Some(4096), Some(1000)]
    );
}

/// A reply of about 2000 bytes on the wire is more than one packet of 1500 bytes carries, so it
/// proves that the path carries fragments, and the server loses its mark, though its OPT record
/// offers 1232 and the query offered 1232. A reply of about 1300 bytes fits one packet, and one of
/// about 200 bytes proves nothing either: both marks stay (decision 436). Breaks: judge by the size
/// the OPT record of the reply offers, and the large reply forgets nothing; compare the length
/// with 1232, and the reply of 1300 bytes forgets its mark.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_reply_in_fragments_forgets_the_mark_of_its_server() {
    let (client, marks) = marking(4096);
    let (large, _large) = oversize(120).await;
    let (middle, _middle) = oversize(79).await;
    let (small, _small) = oversize(10).await;
    let now = std::time::Instant::now();
    for server in [large, middle, small] {
        marks.mark(server, now, 4096);
    }
    let offer = Offer::default();
    for (server, records) in [(large, 120), (middle, 79), (small, 10)] {
        let reply = ask(&client, &Upstream::udp([server]), &offer, true).await;
        assert_eq!(reply.reply.unwrap().answers.len(), records);
    }
    let now = std::time::Instant::now();
    assert!(!marks.smaller(large, now));
    assert!(marks.smaller(middle, now));
    assert!(marks.smaller(small, now));
}
