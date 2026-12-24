//! The members of the first exchange with a zone, as one engine runs them: the hedge and the race
//! of two families. The rules of the engine itself are tested in `iterate/group.rs`, with futures
//! that the tests end. These tests run it against servers on loopback whose replies wait for gates
//! that the test opens, and that say when a query came and when a reply left. So the order of the
//! replies is the order of the gates, and no test reads how long a reply took.

use super::*;
use crate::budget::SocketBudget;
use crate::client::{Refusals, StreamGate};
use std::net::Ipv6Addr;
use tokio::sync::Semaphore;

/// One permit for each event: a query that came, a reply that left, or a stream that opened.
/// It waits 10 s at most, and panics past that, so a test whose event never comes fails rather
/// than hangs.
async fn one(events: &Semaphore) {
    tokio::time::timeout(Duration::from_secs(10), events.acquire())
        .await
        .expect("an event that must come within 10 s")
        .unwrap()
        .forget();
}

/// `future`, which must end within 30 s: a walk, or a walk joined with the test that drives its
/// servers. Past that the test fails, rather than hangs.
async fn within<F: std::future::Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(30), future)
        .await
        .expect("the walk ends within 30 s")
}

/// A name server on loopback that answers from a table, over UDP and over TCP on the same port.
/// Each reply over UDP waits for one permit of `gate` where the server is gated. It counts the
/// queries over UDP, and where each came from. A reply that reaches its port, sent late to a client
/// port of another test that the system then gave to this server, is no query: it is neither
/// counted nor answered.
struct Gated {
    socket: SocketAddr,
    udp: Arc<AtomicUsize>,
    /// The address of each query that `udp` counts, in order.
    senders: Arc<std::sync::Mutex<Vec<SocketAddr>>>,
    streams: Arc<AtomicUsize>,
    got: Arc<Semaphore>,
    sent: Arc<Semaphore>,
    gate: Arc<Semaphore>,
    tasks: [tokio::task::JoinHandle<()>; 2],
}

impl Gated {
    async fn serve(table: Box<Table>, gated: bool) -> Self {
        Self::serve_with(table, gated, true).await
    }

    /// The same, with no TCP listener where `streams` is false, so a stream to it is refused.
    async fn serve_with(table: Box<Table>, gated: bool, streams: bool) -> Self {
        let table: Arc<Table> = Arc::from(table);
        let (socket, listener) = crate::scripted::one_port().await;
        let listener = streams.then_some(listener);
        let address = socket.local_addr().unwrap();
        let socket = Arc::new(socket);
        let (udp, streams) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let senders: Arc<std::sync::Mutex<Vec<SocketAddr>>> = Arc::default();
        let noted = Arc::clone(&senders);
        let (got, sent) = (Arc::new(Semaphore::new(0)), Arc::new(Semaphore::new(0)));
        let gate = Arc::new(Semaphore::new(match gated {
            true => 0,
            false => Semaphore::MAX_PERMITS,
        }));
        let (counted, came, left, held, datagrams) = (
            Arc::clone(&udp),
            Arc::clone(&got),
            Arc::clone(&sent),
            Arc::clone(&gate),
            Arc::clone(&table),
        );
        let datagram = tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let Ok(query) = Message::parse(&buffer[..len]) else {
                    continue;
                };
                if query.flags.kind() == dns_proto::MessageKind::Response {
                    continue;
                }
                noted.lock().unwrap().push(from);
                counted.fetch_add(1, Ordering::SeqCst);
                came.add_permits(1);
                let Some(reply) = datagrams(&query) else {
                    continue;
                };
                let (socket, left, held) =
                    (Arc::clone(&socket), Arc::clone(&left), Arc::clone(&held));
                tokio::spawn(async move {
                    // A gate kept shut on purpose holds its reply for good, so no deadline here.
                    if let Ok(permit) = held.acquire().await {
                        permit.forget();
                    }
                    let mut wire = Vec::new();
                    reply.write(&mut wire).unwrap();
                    let _ = socket.send_to(&wire, from).await;
                    left.add_permits(1);
                });
            }
        });
        let opened = Arc::clone(&streams);
        let stream = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let Some(listener) = listener else {
                return;
            };
            while let Ok((mut stream, _)) = listener.accept().await {
                opened.fetch_add(1, Ordering::SeqCst);
                let mut prefix = [0u8; 2];
                if stream.read_exact(&mut prefix).await.is_err() {
                    continue;
                }
                let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                if stream.read_exact(&mut body).await.is_err() {
                    continue;
                }
                let Ok(query) = Message::parse(&body) else {
                    continue;
                };
                let Some(mut reply) = table(&query) else {
                    continue;
                };
                reply.flags = reply.flags.with_truncated(false);
                let mut wire = Vec::new();
                reply.write(&mut wire).unwrap();
                let mut framed = u16::try_from(wire.len()).unwrap().to_be_bytes().to_vec();
                framed.extend_from_slice(&wire);
                let _ = stream.write_all(&framed).await;
            }
        });
        Self {
            socket: address,
            udp,
            senders,
            streams,
            got,
            sent,
            gate,
            tasks: [datagram, stream],
        }
    }

    fn open(&self) {
        self.gate.add_permits(1);
    }

    fn udp(&self) -> usize {
        self.udp.load(Ordering::SeqCst)
    }

    /// Where each query over UDP came from.
    fn senders(&self) -> Vec<SocketAddr> {
        self.senders.lock().unwrap().clone()
    }

    fn streams(&self) -> usize {
        self.streams.load(Ordering::SeqCst)
    }
}

impl Drop for Gated {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// A reply that reaches the port of a server, as a stray reply to a client port that the system
/// gave to the server later does, is no query: the server neither counts it nor answers it, and
/// the query after it is counted and answered once (landing b37). Break: count each datagram that
/// parses, and the server answers the stray reply first and counts two.
#[tokio::test]
async fn a_stray_reply_is_no_query() {
    let server = Gated::serve(answering(6), false).await;
    let write = |message: &Message<'_>| {
        let mut bytes = Vec::new();
        message.write(&mut bytes).unwrap();
        bytes
    };
    let query = Message::query(7, Opcode::QUERY, question().question);
    let stray = answer(
        &Message::query(8, Opcode::QUERY, question().question),
        vec![a("www.example.com", record_of(3))],
    );
    let client = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    client.send_to(&write(&stray), server.socket).await.unwrap();
    client.send_to(&write(&query), server.socket).await.unwrap();
    // Both datagrams came from one socket in this order, so the server read the stray reply
    // before the query that this answers. A stray reply that it answered comes first, as id 8.
    let mut buffer = vec![0u8; 512];
    let (len, _) = within(client.recv_from(&mut buffer)).await.unwrap();
    let answered = Message::parse(&buffer[..len]).unwrap();
    assert_eq!(answered.id, 7);
    assert_eq!(address_in(&answered), Some(record_of(6)));
    assert_eq!(server.udp(), 1);
    assert_eq!(server.senders(), [client.local_addr().unwrap()]);
    one(&server.sent).await;
    assert!(server.sent.try_acquire().is_err(), "a second reply left");
}

const ANSWER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
const V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x66);

fn answered(query: &Message<'_>) -> Option<Message<'static>> {
    Some(answer(query, vec![a("www.example.com", ANSWER)]))
}

fn servfail(query: &Message<'_>) -> Option<Message<'static>> {
    let mut failed = reply(query, false);
    failed.set_rcode(Rcode::SERVFAIL);
    Some(failed)
}

/// No AA bit, no referral and no denial: lame.
fn lame(query: &Message<'_>) -> Option<Message<'static>> {
    Some(reply(query, false))
}

fn truncated(query: &Message<'_>) -> Option<Message<'static>> {
    let mut cut = reply(query, true);
    cut.flags = cut.flags.with_truncated(true);
    Some(cut)
}

/// FORMERR with no OPT record, which asks for the question again without one.
fn formerr(query: &Message<'_>) -> Option<Message<'static>> {
    let mut refused = reply(query, false);
    refused.set_rcode(Rcode::FORMERR);
    refused.edns = None;
    Some(refused)
}

/// A root that refers `example.com` to `ns1` at test address 6, `ns2` at 3 and `ns3` at 7.
async fn root() -> FakeServer {
    FakeServer::serve(Box::new(|query| {
        Some(referral(
            query,
            "example.com",
            &[
                ("ns1.example.com", Some(ip(6))),
                ("ns2.example.com", Some(ip(3))),
                ("ns3.example.com", Some(ip(7))),
            ],
        ))
    }))
    .await
}

/// A walk from `root` to the servers at test addresses 6, 3 and 7, measured at 10, 20 and 30 ms,
/// so `ns1` leads and the hedge sends to `ns2` after 30 ms.
fn namespace(root: &FakeServer, servers: [&Gated; 3], limits: Limits) -> Namespace {
    let mut namespace = Namespace::new(&[(ip(1), root)], limits);
    let now = std::time::Instant::now();
    for ((last, server), sample) in [6, 3, 7].into_iter().zip(servers).zip([10, 20, 30]) {
        namespace
            .iteration
            .routes
            .push((IpAddr::V4(ip(last)), server.socket));
        namespace
            .iteration
            .health
            .record(IpAddr::V4(ip(last)), Duration::from_millis(sample), now);
    }
    namespace
}

fn question() -> Request<'static> {
    Request::new(Question {
        name: name("www.example.com"),
        qtype: RecordType::A,
        qclass: Class::IN,
    })
}

fn address_in(reply: &Message<'_>) -> Option<Ipv4Addr> {
    reply.answers.iter().find_map(|record| match record.rdata {
        RData::A(address) => Some(address),
        _ => None,
    })
}

/// Both members of a hedge answer SERVFAIL, and the lead is read. With a bound of three refused
/// replies, the walk asks the third server too, and ends at its SERVFAIL, the third. The member
/// that lost is booked when the hedge settles, and the read once, by its own path. Break: book the
/// read when the hedge settles as well (the third server is never asked).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_that_both_members_fail_is_refused_once() {
    let top = root().await;
    let first = Gated::serve(Box::new(servfail), true).await;
    let second = Gated::serve(Box::new(servfail), false).await;
    let third = Gated::serve(Box::new(servfail), false).await;
    let limits = Limits {
        refused: 3,
        ..Limits::default()
    };
    let namespace = Arc::new(namespace(&top, [&first, &second, &third], limits));
    let walking = Arc::clone(&namespace);
    let walk = tokio::spawn(async move { walking.resolve("www.example.com", RecordType::A).await });
    one(&second.sent).await;
    first.open();
    let error = within(walk).await.unwrap().unwrap_err();
    assert!(
        matches!(error, IterationError::Spent(Bound::Refused)),
        "{error:?}"
    );
    assert_eq!((first.udp(), second.udp(), third.udp()), (1, 1, 1));
}

/// The lead of a hedge replies lame, and then the second answers. The second is read, and the lame
/// reply counts against the bound of refused replies, though the walk never meets the lead's
/// address again. With a bound of one, the walk ends there. With two, it answers. Break: book a
/// member that lost only where the loop meets its address (the bound of one answers).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rejected_reply_before_the_read_is_refused() {
    for (bound, refused) in [(1, true), (2, false)] {
        let top = root().await;
        let first = Gated::serve(Box::new(lame), true).await;
        let second = Gated::serve(Box::new(answered), true).await;
        let third = Gated::serve(Box::new(answered), false).await;
        let limits = Limits {
            refused: bound,
            ..Limits::default()
        };
        let mut namespace = namespace(&top, [&first, &second, &third], limits);
        let ends = watch_ends(&mut namespace);
        let namespace = Arc::new(namespace);
        let walking = Arc::clone(&namespace);
        let walk =
            tokio::spawn(async move { walking.resolve("www.example.com", RecordType::A).await });
        one(&second.got).await;
        first.open();
        // The walk saw the exchange of the lead end before the second may reply.
        one(&ends).await;
        second.open();
        let walked = within(walk).await.unwrap();
        match refused {
            true => assert!(
                matches!(walked, Err(IterationError::Spent(Bound::Refused))),
                "{walked:?}"
            ),
            false => assert_eq!(address_in(&walked.unwrap()), Some(ANSWER)),
        }
        assert_eq!(third.udp(), 0, "bound {bound}");
    }
}

/// One permit for each member of a hedge whose exchange ended, as the walk saw it.
fn watch_ends(namespace: &mut Namespace) -> Arc<Semaphore> {
    let ends = Arc::new(Semaphore::new(0));
    namespace.iteration.member_ends = Some(Arc::clone(&ends));
    ends
}

/// A gate in place of the deadline of the grace of each group: one permit ends one grace, so a test
/// ends a grace when it says, and not at a moment of the clock.
fn gate_grace(namespace: &mut Namespace) -> Arc<Semaphore> {
    let gate = Arc::new(Semaphore::new(0));
    namespace.iteration.grace_gate = Some(Arc::clone(&gate));
    gate
}

/// The walk itself, so a test reads what it holds after.
async fn walked(namespace: &Namespace, walk: &mut Walk) -> Result<Resolved, IterationError> {
    let request = question();
    namespace
        .iteration
        .walk(
            walk,
            &request,
            Instant::now() + Duration::from_secs(3),
            None,
        )
        .await
}

/// The second of a hedge finds no socket and sends nothing, and the lead answers. The second is not
/// held as asked, and the lead is. Control: with a socket for both, the second is asked. Break:
/// hold each member that lost as asked, whatever it sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_sent_nothing_is_not_asked() {
    for (sockets, asked) in [(1, false), (2, true)] {
        let top = root().await;
        let first = Gated::serve(Box::new(answered), true).await;
        let second = Gated::serve(Box::new(answered), true).await;
        let third = Gated::serve(Box::new(answered), false).await;
        let mut namespace = namespace(&top, [&first, &second, &third], Limits::default());
        namespace.iteration.client = namespace
            .iteration
            .client
            .clone()
            .with_budget(SocketBudget::new(sockets));
        let ends = watch_ends(&mut namespace);
        let namespace = Arc::new(namespace);
        let walking = Arc::clone(&namespace);
        let walk = tokio::spawn(async move {
            let mut walk = Walk::new(Limits::default());
            let resolved = walked(&walking, &mut walk).await;
            (resolved.is_ok(), walk)
        });
        // The lead waits for its gate. With one socket, the second ends at once with no socket, and
        // the walk sees it end. With two, it sends its query.
        match asked {
            false => one(&ends).await,
            true => one(&second.got).await,
        }
        first.open();
        let (resolved, walk) = within(walk).await.unwrap();
        assert!(resolved, "sockets {sockets}");
        let question = question().question;
        assert!(walk.asked(first.socket, &question));
        assert_eq!(
            walk.asked(second.socket, &question),
            asked,
            "sockets {sockets}"
        );
        assert_eq!(second.udp(), usize::from(asked));
    }
}

/// The sockets of a member that dropped go back before the next exchange of the walk. A budget of
/// two sockets: the lead of `example.com` stays silent and drops when the second answers with a
/// referral. The hedge of `sub.example.com` then holds two sockets at once, and both of its servers
/// hear a query. Break: keep the dropped lead alive to the end of the walk (the second of
/// `sub.example.com` finds no socket).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sockets_of_a_dropped_member_go_back_before_the_next_exchange() {
    let top = root().await;
    let silent = Gated::serve(Box::new(answered), true).await;
    let refers = Gated::serve(
        Box::new(|query| {
            Some(referral(
                query,
                "sub.example.com",
                &[
                    ("ns1.sub.example.com", Some(ip(8))),
                    ("ns2.sub.example.com", Some(ip(9))),
                ],
            ))
        }),
        false,
    )
    .await;
    let unused = Gated::serve(Box::new(answered), false).await;
    let slow = Gated::serve(Box::new(answered), true).await;
    let quick = Gated::serve(
        Box::new(|query| Some(answer(query, vec![a("www.sub.example.com", ANSWER)]))),
        false,
    )
    .await;
    let mut namespace = namespace(&top, [&silent, &refers, &unused], Limits::default());
    let now = std::time::Instant::now();
    for (last, server, sample) in [(8, &slow, 10), (9, &quick, 20)] {
        namespace
            .iteration
            .routes
            .push((IpAddr::V4(ip(last)), server.socket));
        namespace
            .iteration
            .health
            .record(IpAddr::V4(ip(last)), Duration::from_millis(sample), now);
    }
    namespace.iteration.client = namespace
        .iteration
        .client
        .clone()
        .with_budget(SocketBudget::new(2));
    let reply = namespace
        .resolve("www.sub.example.com", RecordType::A)
        .await
        .unwrap();
    assert_eq!(address_in(&reply), Some(ANSWER));
    assert_eq!((slow.udp(), quick.udp()), (1, 1));
    // Both silent servers still hold their replies, and the walk is over.
    drop((silent, slow));
}

/// Wait up to 2 s for `holds`, checking every 10 ms. A control waits so for a query that must
/// come, and its test then waits the same span for one that must not.
async fn eventually(holds: impl Fn() -> bool) -> bool {
    for _ in 0..200 {
        if holds() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    holds()
}

/// The walk drops once both members of a hedge sent their query. Then the second's server replies
/// with FORMERR with no OPT record, and the lead's with TC. No datagram leaves again and no stream
/// opens, because the members went with the walk. Control: where the walk runs on, the same replies
/// send the datagram again and open the stream, so the replies of the test do ask for more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drop_of_the_walk_stops_every_member() {
    for dropped in [true, false] {
        let top = root().await;
        let first = Gated::serve(Box::new(truncated), true).await;
        let second = Gated::serve(Box::new(formerr), true).await;
        let third = Gated::serve(Box::new(servfail), false).await;
        let mut namespace = namespace(&top, [&first, &second, &third], Limits::default());
        // A timeout of 5 s, so the datagram of the lead, held at its gate while the test waits
        // up to 2 s for the second, does not time out and ask the lead again at 1232.
        namespace.iteration.client = namespace
            .iteration
            .client
            .clone()
            .with_timeout(Duration::from_secs(5));
        let namespace = Arc::new(namespace);
        let walking = Arc::clone(&namespace);
        let walk =
            tokio::spawn(async move { walking.resolve("www.example.com", RecordType::A).await });
        one(&first.got).await;
        one(&second.got).await;
        if dropped {
            walk.abort();
            let _ = walk.await;
        }
        // The datagram again of the second, and its reply, each need a permit.
        second.open();
        second.open();
        assert_eq!(
            eventually(|| second.udp() == 2).await,
            !dropped,
            "dropped {dropped}"
        );
        first.open();
        assert_eq!(
            eventually(|| first.streams() == 1).await,
            !dropped,
            "dropped {dropped}"
        );
        assert_eq!(first.udp(), 1);
    }
}

/// The lead of a hedge replies with TC, and its stream holds its permit and its socket at the gate
/// of the client, before it connects. The walk drops there. The budget of the walk gives back the
/// query of the stream, and every place of the socket budget is free at once. Break: count the
/// query of a stream as sent before its connect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drop_with_a_stream_not_sent_gives_it_back() {
    let top = root().await;
    let first = Gated::serve(Box::new(truncated), false).await;
    let second = Gated::serve(Box::new(answered), true).await;
    let third = Gated::serve(Box::new(answered), false).await;
    let mut namespace = namespace(&top, [&first, &second, &third], Limits::default());
    // The lead is measured at a second, so the hedge would send to the second after three, past the
    // deadline of the walk: the second never starts.
    let now = std::time::Instant::now();
    for _ in 0..50 {
        for (last, seconds) in [(6, 1), (3, 2), (7, 3)] {
            namespace.iteration.health.record(
                IpAddr::V4(ip(last)),
                Duration::from_secs(seconds),
                now,
            );
        }
    }
    let gate = Arc::new(StreamGate::shut());
    let sockets = SocketBudget::new(2);
    namespace.iteration.client = namespace
        .iteration
        .client
        .clone()
        .with_budget(sockets.clone())
        .with_stream_gate(Arc::clone(&gate));
    let request = question();
    let mut walk = Walk::new(Limits::default());
    {
        let walking = namespace.iteration.walk(
            &mut walk,
            &request,
            Instant::now() + Duration::from_secs(3),
            None,
        );
        tokio::select! {
            _ = walking => panic!("the stream waits at the gate"),
            permit = gate.reached.acquire() => permit.unwrap().forget(),
        }
    }
    // The budget holds the queries that left and no more: the root and the datagram of the lead.
    // The stream never left.
    assert_eq!(walk.budget().left(), 62);
    assert_eq!((first.udp(), first.streams(), second.udp()), (1, 0, 0));
    let held: Vec<_> = (0..2).map(|_| sockets.acquire().unwrap()).collect();
    assert_eq!(held.len(), 2);
}

/// A root that refers `example.com` to one server at test address 6 and at [`V6`], with glue for
/// both and no sample for either, so the walk races the two families.
async fn dual_root() -> FakeServer {
    FakeServer::serve(Box::new(|query| {
        let mut referred = referral(query, "example.com", &[("ns1.example.com", Some(ip(6)))]);
        referred.additionals.push(Record::new(
            name("ns1.example.com"),
            Class::IN,
            ttl(300),
            RData::Aaaa(V6),
        ));
        Some(referred)
    }))
    .await
}

fn dual(root: &FakeServer, four: &Gated, six: &Gated) -> Namespace {
    let mut namespace = Namespace::new(&[(ip(1), root)], Limits::default());
    namespace.iteration.routes.extend([
        (IpAddr::V4(ip(6)), four.socket),
        (IpAddr::V6(V6), six.socket),
    ]);
    namespace
}

/// The race of two families: the IPv4 address answers after 100 ms, and the IPv6 address replies
/// with TC in its grace of 300 ms. It still opens its stream, because a member of the grace is
/// polled through it. Break: drop the members of the grace at the read (no stream).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_of_the_grace_still_opens_its_stream() {
    let top = dual_root().await;
    let four = Gated::serve(Box::new(answered), true).await;
    let six = Gated::serve(Box::new(truncated), true).await;
    let namespace = Arc::new(dual(&top, &four, &six));
    let walking = Arc::clone(&namespace);
    let walk = tokio::spawn(async move { walking.resolve("www.example.com", RecordType::A).await });
    one(&four.got).await;
    one(&six.got).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    four.open();
    one(&four.sent).await;
    six.open();
    let reply = within(walk).await.unwrap().unwrap();
    assert_eq!(address_in(&reply), Some(ANSWER));
    assert_eq!(six.streams(), 1);
}

/// The race of two families: the IPv4 address answers after 100 ms, and the IPv6 address stays
/// silent through its grace of at least 300 ms. The answer arrived when its exchange ended, before
/// the grace, so the walk ends at least 250 ms after its arrival. Break: read the clock for the
/// arrival after the grace.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_arrival_of_a_reply_is_the_end_of_its_exchange() {
    let top = dual_root().await;
    let four = Gated::serve(Box::new(answered), true).await;
    let six = Gated::serve(Box::new(answered), true).await;
    let mut namespace = dual(&top, &four, &six);
    // A timeout longer than the grace, so the grace ends the wait of the silent member.
    namespace.iteration.client = namespace
        .iteration
        .client
        .clone()
        .with_timeout(Duration::from_secs(2));
    let namespace = Arc::new(namespace);
    let walking = Arc::clone(&namespace);
    let walk = tokio::spawn(async move {
        let walked = walking
            .iteration
            .resolve(&question(), Instant::now() + Duration::from_secs(3))
            .await;
        (walked, std::time::Instant::now())
    });
    one(&four.got).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    four.open();
    let (walked, ended) = within(walk).await.unwrap();
    let arrived = walked.unwrap().arrived.expect("the answer arrived");
    assert!(
        ended.duration_since(arrived) >= Duration::from_millis(250),
        "{:?}",
        ended.duration_since(arrived)
    );
    drop(six);
}

/// The lead replies with TC, and its stream is refused, because its server takes no TCP. With one
/// refused reply left in the bound, that is no refused reply, whether the lead is the member that
/// lost or the reply the walk reads: the second answers in both. Where it lost, the hedge started
/// the second, and the second answers after the walk saw the lead end. Where it is read, the hedge
/// is off, and the loop asks the second after it. Break: count every member that lost and replied
/// as refused (the run where it lost ends with the bound spent).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_that_failed_after_tc_is_no_refused_reply() {
    for hedged in [true, false] {
        let top = root().await;
        let first = Gated::serve_with(Box::new(truncated), hedged, false).await;
        let second = Gated::serve(Box::new(answered), hedged).await;
        let third = Gated::serve(Box::new(answered), false).await;
        let limits = Limits {
            refused: 1,
            ..Limits::default()
        };
        let mut namespace = namespace(&top, [&first, &second, &third], limits);
        namespace.iteration = namespace.iteration.clone().with_hedge(hedged);
        let ends = watch_ends(&mut namespace);
        let namespace = Arc::new(namespace);
        let walking = Arc::clone(&namespace);
        let walk =
            tokio::spawn(async move { walking.resolve("www.example.com", RecordType::A).await });
        if hedged {
            one(&second.got).await;
            first.open();
            one(&ends).await;
            second.open();
        }
        let walked = within(walk).await.unwrap();
        assert_eq!(
            walked.as_ref().ok().and_then(address_in),
            Some(ANSWER),
            "hedged {hedged}: {walked:?}"
        );
        assert_eq!((first.udp(), first.streams()), (1, 0), "hedged {hedged}");
    }
}

/// The race of two families: the IPv4 address refers the walk to `sub.example.com` after 100 ms,
/// and the IPv6 address stays silent through its grace of at least 300 ms. The walk reads the
/// referral with the end of its exchange, so the zone cut it stores ends 3600 s, the lifetime of
/// the NS set, after that end, and not after the grace. Break: `judge` reads the clock in place of
/// the time it is given.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn judge_reads_the_end_of_the_exchange() {
    let top = dual_root().await;
    let four = Gated::serve(
        Box::new(|query| {
            Some(referral(
                query,
                "sub.example.com",
                &[("ns1.sub.example.com", Some(ip(8)))],
            ))
        }),
        true,
    )
    .await;
    let six = Gated::serve(Box::new(answered), true).await;
    let below = Gated::serve(
        Box::new(|query| Some(answer(query, vec![a("www.sub.example.com", ANSWER)]))),
        false,
    )
    .await;
    let mut namespace = dual(&top, &four, &six);
    namespace
        .iteration
        .routes
        .push((IpAddr::V4(ip(8)), below.socket));
    namespace.iteration.client = namespace
        .iteration
        .client
        .clone()
        .with_timeout(Duration::from_secs(2));
    let namespace = Arc::new(namespace);
    let walking = Arc::clone(&namespace);
    let walk = tokio::spawn(async move {
        let walked = walking.resolve("www.sub.example.com", RecordType::A).await;
        (walked, std::time::Instant::now())
    });
    one(&four.got).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    four.open();
    let (walked, ended) = within(walk).await.unwrap();
    assert_eq!(address_in(&walked.unwrap()), Some(ANSWER));
    let cut = namespace
        .iteration
        .delegations
        .closest(&name("www.sub.example.com"), RecordType::A, ended)
        .expect("the cut of sub.example.com");
    assert_eq!(cut.apex(), &name("sub.example.com"));
    let read = cut.servers().expires_at() - Duration::from_secs(3600);
    assert!(
        ended.duration_since(read) >= Duration::from_millis(250),
        "{:?}",
        ended.duration_since(read)
    );
    drop(six);
}

/// What `lose` books of a member that lost, for each row of its table: whether the address is
/// asked, what it may still receive, its step, and whether it replied and whether the rules refused
/// that reply. The budget is not here: it counts each query as it leaves, at `Sends::take`. Breaks:
/// hold an address as asked whatever it sent (the rows with nothing sent fail). Tell a member that
/// sent nothing by its error (the row of TC and then no socket fails). Book a datagram with TC and
/// then no socket as refused.
#[test]
fn what_lose_books_of_each_kind_of_member() {
    let namespace = Namespace::new(&[], Limits::default());
    let request = question();
    let zone = name("example.com");
    let sent = Outgoing {
        asking: &request,
        asked: Asked {
            name: &request.question.name,
            qtype: RecordType::A,
            zone: &zone,
            query: Query::Whole,
        },
        query: Query::Whole,
        on_mismatch: OnMismatch::MoveOn,
        deadline: Instant::now() + Duration::from_secs(1),
    };
    let socket = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
    let target = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 53));
    // What an exchange sent: `udp` datagrams and `tcp` streams that left.
    let used = |udp: u8, tcp: u8| {
        let sends = Sends::within(Allowance::FULL);
        for (protocol, count) in [(UpstreamProtocol::Udp, udp), (UpstreamProtocol::Tcp, tcp)] {
            for _ in 0..count {
                let mut permit = sends.take(protocol, BoundStep::Initial).unwrap();
                permit.mark_sent();
                permit.done();
            }
        }
        sends.used()
    };
    let query = Message::query(1, dns_proto::Opcode::QUERY, request.question.clone());
    let good = answer(&query, vec![a("www.example.com", ANSWER)]);
    let mut failed = reply(&query, false);
    failed.set_rcode(Rcode::SERVFAIL);
    let ended = |queries: u32, used, reply, replied: bool| Exchange {
        queries,
        used,
        reply,
        replied,
        lost_large: false,
    };
    struct Row {
        what: &'static str,
        done: Option<Exchange>,
        asked: bool,
        left: (u8, u8),
        step: Option<(UpstreamProtocol, u32, Outcome)>,
        heard: bool,
        rejected: bool,
    }
    let rows = [
        Row {
            what: "sent, ended with an answer",
            done: Some(ended(1, used(1, 0), Ok(good.clone()), true)),
            asked: true,
            left: (1, 0),
            step: Some((UpstreamProtocol::Udp, 1, Outcome::Lost)),
            heard: true,
            rejected: false,
        },
        Row {
            what: "sent, ended with SERVFAIL",
            done: Some(ended(1, used(1, 0), Ok(failed.clone()), true)),
            asked: true,
            left: (1, 0),
            step: Some((UpstreamProtocol::Udp, 1, Outcome::Lost)),
            heard: true,
            rejected: true,
        },
        Row {
            what: "sent, timed out",
            done: Some(ended(
                1,
                used(1, 0),
                Err(UpstreamError::TimedOut {
                    address: tadoru_core::Destination::Address(target),
                }),
                false,
            )),
            asked: true,
            left: (1, 0),
            step: Some((UpstreamProtocol::Udp, 1, Outcome::Timeout)),
            heard: false,
            rejected: false,
        },
        Row {
            what: "TC, then no socket for the stream",
            done: Some(ended(
                2,
                used(1, 0),
                Err(UpstreamError::NoSocketsLeft { limit: 1 }),
                true,
            )),
            asked: true,
            left: (1, 0),
            step: Some((UpstreamProtocol::Udp, 2, Outcome::Failed)),
            heard: true,
            rejected: false,
        },
        Row {
            what: "TC, then the stream timed out",
            done: Some(ended(
                2,
                used(1, 1),
                Err(UpstreamError::TimedOut {
                    address: tadoru_core::Destination::Address(target),
                }),
                true,
            )),
            asked: true,
            left: (1, 1),
            step: Some((UpstreamProtocol::Tcp, 2, Outcome::Timeout)),
            heard: true,
            rejected: false,
        },
        Row {
            what: "TC, then the stream refused",
            done: Some(ended(
                2,
                used(1, 0),
                Err(UpstreamError::Socket {
                    address: tadoru_core::Destination::Address(target),
                    source: std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
                }),
                true,
            )),
            asked: true,
            left: (1, 0),
            step: Some((UpstreamProtocol::Udp, 2, Outcome::Failed)),
            heard: true,
            rejected: false,
        },
        Row {
            what: "a reply in another case",
            done: Some(ended(
                1,
                used(1, 0),
                Err(UpstreamError::CaseMismatch {
                    address: tadoru_core::Destination::Address(target),
                    stream: false,
                }),
                true,
            )),
            asked: true,
            left: (1, 0),
            step: Some((UpstreamProtocol::Udp, 1, Outcome::Unusable)),
            heard: true,
            rejected: true,
        },
        Row {
            what: "no socket, nothing sent",
            done: Some(ended(
                1,
                used(0, 0),
                Err(UpstreamError::NoSocketsLeft { limit: 1 }),
                false,
            )),
            asked: false,
            left: (0, 0),
            step: None,
            heard: false,
            rejected: false,
        },
        Row {
            what: "dropped with nothing sent",
            done: None,
            asked: false,
            left: (0, 0),
            step: None,
            heard: false,
            rejected: false,
        },
        Row {
            what: "TC, then the stream answered",
            done: Some(ended(2, used(1, 1), Ok(good.clone()), true)),
            asked: true,
            left: (1, 1),
            step: Some((UpstreamProtocol::Tcp, 2, Outcome::Lost)),
            heard: true,
            rejected: false,
        },
        Row {
            what: "FORMERR, then the question without OPT answered",
            done: Some(ended(2, used(2, 0), Ok(good.clone()), true)),
            asked: true,
            left: (2, 0),
            step: Some((UpstreamProtocol::Udp, 2, Outcome::Lost)),
            heard: true,
            rejected: false,
        },
    ];
    for row in rows {
        let mut walk = Walk::new(Limits::default()).tracing(Path::new());
        let sends = Sends::within(Allowance::FULL);
        let loser = Loser {
            address: IpAddr::V4(ip(3)),
            socket,
            sends: &sends,
            elapsed: Duration::from_millis(5),
            cut: false,
        };
        let done = row
            .done
            .map(|exchange| (exchange, Duration::from_millis(5)));
        let lost = namespace
            .iteration
            .lose(&mut walk, &sent, loser, done, None);
        let what = row.what;
        assert_eq!(walk.asked(socket, &request.question), row.asked, "{what}");
        let left = walk.allowance(socket, &request.question);
        assert_eq!(
            (
                Allowance::FULL.left(UpstreamProtocol::Udp) - left.left(UpstreamProtocol::Udp),
                Allowance::FULL.left(UpstreamProtocol::Tcp) - left.left(UpstreamProtocol::Tcp),
            ),
            row.left,
            "{what}"
        );
        assert_eq!(
            lost.step
                .map(|(step, outcome)| (step.protocol, step.queries, outcome)),
            row.step,
            "{what}"
        );
        assert_eq!(
            (lost.heard, lost.rejected),
            (row.heard, row.rejected),
            "{what}"
        );
    }
}

/// What `lose` books of a member that lost after a timeout, three times in a row, where the wait
/// was cut by the deadline of the walk and where it was whole. A whole wait is a silence, and the
/// third rests the address. A cut one says nothing, and leaves the address as it was. A member that
/// replied with TC and then timed out on its stream replied, so it is no silence either way: a
/// whole wait is its sample at the timeout, and a cut one nothing. Breaks: read every timeout as a
/// whole wait, as before (the cut rows rest). Read a timeout after a reply as a silence (the row of
/// TC rests).
#[test]
fn a_timeout_that_the_deadline_cut_is_no_silence() {
    let request = question();
    let zone = name("example.com");
    let sent = Outgoing {
        asking: &request,
        asked: Asked {
            name: &request.question.name,
            qtype: RecordType::A,
            zone: &zone,
            query: Query::Whole,
        },
        query: Query::Whole,
        on_mismatch: OnMismatch::MoveOn,
        deadline: Instant::now() + Duration::from_secs(1),
    };
    let address = IpAddr::V4(ip(3));
    let socket = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
    let target = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 53));
    // `streams` is 1 where a datagram with TC came first.
    let timed_out = |streams: u8| {
        let sends = Sends::within(Allowance::FULL);
        let protocols = [(UpstreamProtocol::Udp, 1), (UpstreamProtocol::Tcp, streams)];
        for (protocol, count) in protocols {
            for _ in 0..count {
                let mut permit = sends.take(protocol, BoundStep::Initial).unwrap();
                permit.mark_sent();
                permit.done();
            }
        }
        Exchange {
            queries: 1 + u32::from(streams),
            used: sends.used(),
            reply: Err(UpstreamError::TimedOut {
                address: tadoru_core::Destination::Address(target),
            }),
            replied: streams > 0,
            lost_large: false,
        }
    };
    // The timeout of the client of `Namespace`.
    let timeout = Some(Duration::from_millis(300));
    for (streams, cut, rests, latency) in [
        (0, false, true, timeout),
        (0, true, false, None),
        (1, false, false, timeout),
        (1, true, false, None),
    ] {
        let namespace = Namespace::new(&[], Limits::default());
        for _ in 0..3 {
            let mut walk = Walk::new(Limits::default());
            let sends = Sends::within(Allowance::FULL);
            let loser = Loser {
                address,
                socket,
                sends: &sends,
                elapsed: Duration::from_millis(5),
                cut,
            };
            let done = Some((timed_out(streams), Duration::from_millis(300)));
            let _ = namespace
                .iteration
                .lose(&mut walk, &sent, loser, done, None);
        }
        let health = &namespace.iteration.health;
        let what = format!("streams {streams}, cut {cut}");
        assert_eq!(
            health.resting(address, std::time::Instant::now()),
            rests,
            "{what}"
        );
        assert_eq!(health.latency(address), latency, "{what}");
    }
}

/// What `lose` books of a member that lost after a reply: a useful one at the time it took, and one
/// that the walk cannot use at the timeout. Each ends the silence count. Breaks: record a useless
/// reply at the time it took; record it as a failure of the socket (the next silence rests it);
/// record a useful one at the timeout.
#[test]
fn a_member_that_lost_after_a_useless_reply_is_worth_the_timeout() {
    let request = question();
    let zone = name("example.com");
    let sent = Outgoing {
        asking: &request,
        asked: Asked {
            name: &request.question.name,
            qtype: RecordType::A,
            zone: &zone,
            query: Query::Whole,
        },
        query: Query::Whole,
        on_mismatch: OnMismatch::MoveOn,
        deadline: Instant::now() + Duration::from_secs(1),
    };
    let address = IpAddr::V4(ip(3));
    let socket = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
    let query = Message::query(1, dns_proto::Opcode::QUERY, request.question.clone());
    let mismatch = UpstreamError::CaseMismatch {
        address: tadoru_core::Destination::Address(socket),
        stream: false,
    };
    // The timeout of the client of `Namespace`.
    let timeout = Duration::from_millis(300);
    for (what, reply, latency) in [
        // A fifth of the way from 300 ms to 5 ms.
        (
            "useful",
            Ok(answered(&query).unwrap()),
            Duration::from_millis(241),
        ),
        ("SERVFAIL", Ok(servfail(&query).unwrap()), timeout),
        ("another case", Err(mismatch), timeout),
    ] {
        let namespace = Namespace::new(&[], Limits::default());
        let health = &namespace.iteration.health;
        let silent = || health.record_silence(address, timeout, std::time::Instant::now());
        assert_eq!([silent(), silent()], [false, false], "{what}");
        let mut walk = Walk::new(Limits::default());
        let sends = Sends::within(Allowance::FULL);
        let mut permit = sends
            .take(UpstreamProtocol::Udp, BoundStep::Initial)
            .unwrap();
        permit.mark_sent();
        permit.done();
        let exchange = Exchange {
            queries: 1,
            used: sends.used(),
            reply,
            replied: true,
            lost_large: false,
        };
        let loser = Loser {
            address,
            socket,
            sends: &sends,
            elapsed: Duration::from_millis(5),
            cut: false,
        };
        let done = Some((exchange, Duration::from_millis(5)));
        let _ = namespace
            .iteration
            .lose(&mut walk, &sent, loser, done, None);
        assert_eq!(health.latency(address), Some(latency), "{what}");
        assert_eq!(
            [silent(), silent(), silent()],
            [false, false, true],
            "{what}"
        );
    }
}

/// A hedge whose two members stay silent. Where the deadline of the walk cuts both waits, the
/// second ends in a timeout that says nothing, and its sample stays as it was. Where the walk has
/// time, the second waits its whole timeout, and that silence moves its sample. Break: read the
/// timeout of a member that lost as a whole wait (the cut run moves it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hedge_that_the_deadline_cut_marks_no_silence() {
    for cut in [true, false] {
        let top = root().await;
        let first = Gated::serve(Box::new(answered), true).await;
        let second = Gated::serve(Box::new(answered), true).await;
        let third = Gated::serve(Box::new(answered), false).await;
        let namespace = namespace(&top, [&first, &second, &third], Limits::default());
        let health = &namespace.iteration.health;
        let before = health.latency(IpAddr::V4(ip(3))).unwrap();
        let within = match cut {
            true => Duration::from_millis(200),
            false => Duration::from_secs(3),
        };
        let walked = namespace
            .resolve_within("www.example.com", RecordType::A, within)
            .await;
        assert_eq!(second.udp(), 1, "cut {cut}");
        let after = health.latency(IpAddr::V4(ip(3))).unwrap();
        match cut {
            true => {
                assert!(
                    matches!(walked, Err(IterationError::DeadlineSpent)),
                    "{walked:?}"
                );
                assert_eq!(after, before);
            }
            false => {
                assert_eq!(address_in(&walked.unwrap()), Some(ANSWER));
                assert!(after > before, "{after:?} after {before:?}");
            }
        }
    }
}

// The group of the walk: `recursion_parallel` with no setting yet, through
// `Iteration::with_parallel`.

/// The A record each test server answers with, by its test address, so a test sees whose answer
/// the walk read.
fn record_of(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(203, 0, 113, last)
}

fn answering(last: u8) -> Box<Table> {
    Box::new(move |query| Some(answer(query, vec![a("www.example.com", record_of(last))])))
}

/// A referral to `apex`, with the glue of each name server: its name and its addresses.
fn referred(query: &Message<'_>, apex: &str, servers: &[(&str, &[Ipv4Addr])]) -> Message<'static> {
    let mut message = reply(query, false);
    for (server, glue) in servers {
        message.authorities.push(ns(apex, server));
        for address in *glue {
            message.additionals.push(a(server, *address));
        }
    }
    message
}

/// A root that refers `example.com` to `servers`.
async fn root_of(servers: &'static [(&'static str, &'static [Ipv4Addr])]) -> FakeServer {
    FakeServer::serve(Box::new(move |query| {
        Some(referred(query, "example.com", servers))
    }))
    .await
}

/// A walk from `root` with `parallel`, each test address behind its server, and no samples.
fn grouped(
    root: &FakeServer,
    routes: &[(u8, &Gated)],
    parallel: Parallel,
    limits: Limits,
) -> Namespace {
    let mut namespace = Namespace::new(&[(ip(1), root)], limits);
    namespace.iteration = namespace.iteration.clone().with_parallel(parallel);
    for (last, server) in routes {
        namespace
            .iteration
            .routes
            .push((IpAddr::V4(ip(*last)), server.socket));
    }
    namespace
}

const THREE: &[(&str, &[Ipv4Addr])] = &[
    ("ns1.example.com", &[Ipv4Addr::new(192, 0, 2, 6)]),
    ("ns2.example.com", &[Ipv4Addr::new(192, 0, 2, 3)]),
    ("ns3.example.com", &[Ipv4Addr::new(192, 0, 2, 7)]),
];

/// Three servers of a zone, with no samples: with `Three`, each hears one query at once, and the
/// walk reads the first useful reply, that of `ns2`, while the other two wait at their gates.
/// Control: with `One`, the lead alone is asked. Breaks: read member 0 always (the answer is that of
/// `ns1`). A group of one (the others hear nothing).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_members_read_the_first_useful_reply() {
    assert_eq!(ip(6), Ipv4Addr::new(192, 0, 2, 6), "the addresses of THREE");
    for parallel in [Parallel::Three, Parallel::One] {
        let top = root_of(THREE).await;
        let first = Gated::serve(answering(6), parallel == Parallel::Three).await;
        let second = Gated::serve(answering(3), true).await;
        let third = Gated::serve(answering(7), true).await;
        let namespace = Arc::new(grouped(
            &top,
            &[(6, &first), (3, &second), (7, &third)],
            parallel,
            Limits::default(),
        ));
        let walking = Arc::clone(&namespace);
        let walk =
            tokio::spawn(async move { walking.resolve("www.example.com", RecordType::A).await });
        let expected = match parallel {
            Parallel::Three => {
                for server in [&first, &second, &third] {
                    one(&server.got).await;
                }
                second.open();
                record_of(3)
            }
            _ => record_of(6),
        };
        let reply = within(walk).await.unwrap().unwrap();
        assert_eq!(address_in(&reply), Some(expected), "{parallel:?}");
        let heard = (first.udp(), second.udp(), third.udp());
        match parallel {
            Parallel::Three => assert_eq!(heard, (1, 1, 1)),
            _ => assert_eq!(heard, (1, 0, 0)),
        }
    }
}

/// A lame first reply and a useful second: the second is read, and the lame reply counts as one
/// refused reply, so a bound of one ends the walk and a bound of two answers. Break: read the first
/// reply that ended (the lame one, so the walk asks on).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lame_first_reply_and_a_useful_second_read_the_second() {
    for (bound, answers) in [(2, true), (1, false)] {
        let top = root_of(THREE).await;
        let first = Gated::serve(Box::new(lame), true).await;
        let second = Gated::serve(answering(3), true).await;
        let third = Gated::serve(answering(7), true).await;
        let limits = Limits {
            refused: bound,
            ..Limits::default()
        };
        let mut namespace = grouped(
            &top,
            &[(6, &first), (3, &second), (7, &third)],
            Parallel::Three,
            limits,
        );
        let ends = watch_ends(&mut namespace);
        let namespace = Arc::new(namespace);
        let walking = Arc::clone(&namespace);
        let walk =
            tokio::spawn(async move { walking.resolve("www.example.com", RecordType::A).await });
        one(&third.got).await;
        first.open();
        one(&ends).await;
        second.open();
        let walked = within(walk).await.unwrap();
        match answers {
            true => assert_eq!(address_in(&walked.unwrap()), Some(record_of(3))),
            false => assert!(
                matches!(walked, Err(IterationError::Spent(Bound::Refused))),
                "{walked:?}"
            ),
        }
    }
}

/// With room for two queries at the zone, the group has two members: two servers hear one query,
/// and the third is neither asked nor held as asked, and no first query of a member was withheld.
/// Control: with room for three, all three hear one. Break: start the members without the
/// reservation (the third starts and is withheld at once, so it is a step of the path).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_walk_with_room_for_two_sends_a_group_of_two() {
    for (queries, members) in [(3, 2), (4, 3)] {
        let top = root_of(THREE).await;
        let first = Gated::serve(answering(6), true).await;
        let second = Gated::serve(answering(3), true).await;
        let third = Gated::serve(answering(7), true).await;
        let limits = Limits {
            queries,
            ..Limits::default()
        };
        let namespace = grouped(
            &top,
            &[(6, &first), (3, &second), (7, &third)],
            Parallel::Three,
            limits,
        );
        let request = question();
        let mut walk = Walk::new(limits).tracing(Path::new());
        let walking = namespace.iteration.walk(
            &mut walk,
            &request,
            Instant::now() + Duration::from_secs(3),
            None,
        );
        // The lead answers once every member sent its query, so each member left before the read.
        let opening = async {
            one(&first.got).await;
            one(&second.got).await;
            if members == 3 {
                one(&third.got).await;
            }
            first.open();
        };
        let (resolved, ()) = within(async { tokio::join!(walking, opening) }).await;
        assert!(resolved.is_ok(), "queries {queries}");
        // The third, where it was no member, hears nothing.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let heard = first.udp() + second.udp() + third.udp();
        assert_eq!(heard, members, "queries {queries}");
        assert_eq!(
            walk.asked(third.socket, &request.question),
            members == 3,
            "queries {queries}"
        );
        let steps = walk
            .take_path()
            .steps()
            .iter()
            .filter(|step| {
                step.zone
                    .as_ref()
                    .is_some_and(|zone| *zone == name("example.com"))
            })
            .count();
        assert_eq!(steps, members, "queries {queries}");
    }
}

/// With room for two queries at the zone and three servers, the third is no member. The two
/// members answer SERVFAIL, and the walk then asks the third alone, which the bound refuses: the
/// walk ends with its bound spent, and the third hears nothing. Break: start every candidate, cut
/// or not by the reservation (the third starts with no query of its own, is refused at once, and
/// the walk passes it as asked).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_candidate_past_the_reservation_is_no_member() {
    let top = root_of(THREE).await;
    let first = Gated::serve(Box::new(servfail), true).await;
    let second = Gated::serve(Box::new(servfail), true).await;
    let third = Gated::serve(answering(7), false).await;
    let limits = Limits {
        queries: 3,
        ..Limits::default()
    };
    let namespace = grouped(
        &top,
        &[(6, &first), (3, &second), (7, &third)],
        Parallel::Three,
        limits,
    );
    let walking = namespace.resolve("www.example.com", RecordType::A);
    let opening = async {
        one(&first.got).await;
        one(&second.got).await;
        first.open();
        second.open();
    };
    let (walked, ()) = within(async { tokio::join!(walking, opening) }).await;
    assert!(
        matches!(walked, Err(IterationError::Spent(Bound::Queries))),
        "{walked:?}"
    );
    assert_eq!(third.udp(), 0);
}

/// Two names on one address are one member: with `Three`, the shared address hears one query and
/// the third name's address one. Break: drop the rule of each address once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_names_on_one_address_are_one_member() {
    const SHARED: &[(&str, &[Ipv4Addr])] = &[
        ("ns1.example.com", &[Ipv4Addr::new(192, 0, 2, 6)]),
        ("ns2.example.com", &[Ipv4Addr::new(192, 0, 2, 6)]),
        ("ns3.example.com", &[Ipv4Addr::new(192, 0, 2, 3)]),
    ];
    let top = root_of(SHARED).await;
    let shared = Gated::serve(answering(6), true).await;
    let other = Gated::serve(answering(3), true).await;
    let namespace = grouped(
        &top,
        &[(6, &shared), (3, &other)],
        Parallel::Three,
        Limits::default(),
    );
    let walking = namespace.resolve("www.example.com", RecordType::A);
    let opening = async {
        one(&shared.got).await;
        one(&other.got).await;
        other.open();
    };
    let (reply, ()) = within(async { tokio::join!(walking, opening) }).await;
    assert_eq!(address_in(&reply.unwrap()), Some(record_of(3)));
    // No second query to the shared address.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!((shared.udp(), other.udp()), (1, 1));
}

/// Three addresses of one name server can be the three members, and no second server is asked.
/// Break: one member for each name server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_addresses_of_one_name_server_are_a_group() {
    const ONE: &[(&str, &[Ipv4Addr])] = &[
        (
            "ns1.example.com",
            &[
                Ipv4Addr::new(192, 0, 2, 6),
                Ipv4Addr::new(192, 0, 2, 3),
                Ipv4Addr::new(192, 0, 2, 7),
            ],
        ),
        ("ns2.example.com", &[Ipv4Addr::new(192, 0, 2, 8)]),
    ];
    let top = root_of(ONE).await;
    let servers = [
        Gated::serve(answering(6), true).await,
        Gated::serve(answering(3), true).await,
        Gated::serve(answering(7), true).await,
    ];
    let elsewhere = Gated::serve(answering(8), false).await;
    let namespace = Arc::new(grouped(
        &top,
        &[
            (6, &servers[0]),
            (3, &servers[1]),
            (7, &servers[2]),
            (8, &elsewhere),
        ],
        Parallel::Three,
        Limits::default(),
    ));
    let walking = Arc::clone(&namespace);
    let walk = tokio::spawn(async move { walking.resolve("www.example.com", RecordType::A).await });
    for server in &servers {
        one(&server.got).await;
    }
    servers[2].open();
    let reply = within(walk).await.unwrap().unwrap();
    assert_eq!(address_in(&reply), Some(record_of(7)));
    assert_eq!(elsewhere.udp(), 0);
}

/// Every member silent: the zone is silent, so it is failing, and the error is one of the
/// network. Control of the refusal below.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_member_silent_fails_the_zone() {
    let top = root_of(THREE).await;
    let servers = [
        Gated::serve(answering(6), true).await,
        Gated::serve(answering(3), true).await,
        Gated::serve(answering(7), true).await,
    ];
    let namespace = grouped(
        &top,
        &[(6, &servers[0]), (3, &servers[1]), (7, &servers[2])],
        Parallel::Three,
        Limits::default(),
    );
    let error = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap_err();
    assert!(error.is_network(), "{error:?}");
    assert_eq!(
        servers.iter().map(Gated::udp).collect::<Vec<_>>(),
        vec![1, 1, 1]
    );
    assert!(
        namespace
            .iteration
            .delegations
            .failing(&name("example.com"), std::time::Instant::now())
    );
}

/// A walk from `root` with `Three`, and a client that refuses the sockets that `refusals` names.
fn refusing(root: &FakeServer, routes: &[(u8, &Gated)], refusals: &Arc<Refusals>) -> Namespace {
    let mut namespace = grouped(root, routes, Parallel::Three, Limits::default());
    namespace.iteration.client = namespace
        .iteration
        .client
        .clone()
        .with_refusals(Arc::clone(refusals));
    namespace
}

const FOUR: &[(&str, &[Ipv4Addr])] = &[
    ("ns1.example.com", &[Ipv4Addr::new(192, 0, 2, 6)]),
    ("ns2.example.com", &[Ipv4Addr::new(192, 0, 2, 3)]),
    ("ns3.example.com", &[Ipv4Addr::new(192, 0, 2, 7)]),
    ("ns4.example.com", &[Ipv4Addr::new(192, 0, 2, 8)]),
];

/// Two members answer SERVFAIL, and the third is refused its socket before it sends anything. The
/// replies of the two wait until the refusal was made. The walk asks the third again alone, and its
/// answer is read: with three servers, and with three addresses of one server, where the read of
/// the lead leaves that server. Where it stays silent on its retry, a fourth server answers. The
/// refusal was made, and the retry sent its query. Breaks: end the walk at the refusal. Hold the
/// refused member as lost (the loop passes it). Drop the queue (the address of one server is never
/// asked again).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_refused_its_socket_is_asked_again_alone() {
    const ONE: &[(&str, &[Ipv4Addr])] = &[
        (
            "ns1.example.com",
            &[
                Ipv4Addr::new(192, 0, 2, 6),
                Ipv4Addr::new(192, 0, 2, 3),
                Ipv4Addr::new(192, 0, 2, 7),
            ],
        ),
        ("ns2.example.com", &[Ipv4Addr::new(192, 0, 2, 8)]),
    ];
    for (servers_of, third_answers, expected) in [
        (THREE, true, record_of(7)),
        (ONE, true, record_of(7)),
        (FOUR, false, record_of(8)),
    ] {
        let top = root_of(servers_of).await;
        let first = Gated::serve(Box::new(servfail), true).await;
        let second = Gated::serve(Box::new(servfail), true).await;
        let third = Gated::serve(answering(7), !third_answers).await;
        let fourth = Gated::serve(answering(8), false).await;
        let refusals = Arc::new(Refusals::new().datagrams(third.socket, 1));
        let namespace = refusing(
            &top,
            &[(6, &first), (3, &second), (7, &third), (8, &fourth)],
            &refusals,
        );
        let walking = namespace.resolve("www.example.com", RecordType::A);
        let opening = async {
            one(&refusals.made).await;
            one(&first.got).await;
            one(&second.got).await;
            first.open();
            second.open();
        };
        let (reply, ()) = within(async { tokio::join!(walking, opening) }).await;
        assert_eq!(
            address_in(&reply.unwrap()),
            Some(expected),
            "{servers_of:?}"
        );
        assert_eq!(
            (first.udp(), second.udp(), third.udp()),
            (1, 1, 1),
            "{servers_of:?}"
        );
    }
}

/// The lead of a group is refused its socket, and the others answer SERVFAIL, so no member is
/// useful and the walk reads the lead. It sent nothing, so the walk asks it again alone, and its
/// answer is read. Break: leave a read that sent nothing out of the queue (the walk ends with no
/// socket).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_lead_is_asked_again_alone() {
    let top = root_of(THREE).await;
    let first = Gated::serve(answering(6), false).await;
    let second = Gated::serve(Box::new(servfail), false).await;
    let third = Gated::serve(Box::new(servfail), false).await;
    let refusals = Arc::new(Refusals::new().datagrams(first.socket, 1));
    let namespace = refusing(&top, &[(6, &first), (3, &second), (7, &third)], &refusals);
    let reply = within(namespace.resolve("www.example.com", RecordType::A))
        .await
        .unwrap();
    assert_eq!(address_in(&reply), Some(record_of(6)));
    one(&refusals.made).await;
    assert_eq!((first.udp(), second.udp(), third.udp()), (1, 1, 1));
}

/// A member refused its socket in the group and again on its retry stays marked, and the walk goes
/// on: a fourth server answers. Where nothing answers, the mark ends the walk with no socket, which
/// is no failure of the network, and the zone is not marked failing. Breaks: end the walk at the
/// refusal of a retry (no answer from the fourth). End the zone as unresolvable whatever the marks
/// (a failure of the network).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_refused_again_is_marked_and_the_walk_goes_on() {
    for (servers_of, answers) in [(FOUR, true), (THREE, false)] {
        let top = root_of(servers_of).await;
        let first = Gated::serve(Box::new(servfail), false).await;
        let second = Gated::serve(Box::new(servfail), false).await;
        let third = Gated::serve(answering(7), false).await;
        let fourth = Gated::serve(answering(8), false).await;
        let refusals = Arc::new(Refusals::new().datagrams(third.socket, 2));
        let namespace = refusing(
            &top,
            &[(6, &first), (3, &second), (7, &third), (8, &fourth)],
            &refusals,
        );
        let walked = within(namespace.resolve("www.example.com", RecordType::A)).await;
        match answers {
            true => assert_eq!(address_in(&walked.unwrap()), Some(record_of(8))),
            false => {
                let error = walked.unwrap_err();
                assert!(
                    matches!(error, IterationError::NoSocketsLeft { .. }),
                    "{error:?}"
                );
                assert!(!error.is_network());
                assert!(
                    !namespace
                        .iteration
                        .delegations
                        .failing(&name("example.com"), std::time::Instant::now())
                );
            }
        }
        one(&refusals.made).await;
        one(&refusals.made).await;
        assert_eq!(third.udp(), 0, "answers {answers}");
    }
}

/// A member that sent its datagram, got TC, and was refused the socket of its stream was asked,
/// and is marked. With every other member at SERVFAIL, the walk ends with no socket, which is no
/// failure of the network, and the zone is not marked failing. Break: book such
/// a member as a heard loser with no mark (the zone ends as the network's failure).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_refused_after_tc_ends_the_zone_with_no_socket() {
    let top = root_of(THREE).await;
    let first = Gated::serve(Box::new(servfail), false).await;
    let second = Gated::serve(Box::new(truncated), false).await;
    let third = Gated::serve(Box::new(servfail), false).await;
    let refusals = Arc::new(Refusals::new().streams());
    let namespace = refusing(&top, &[(6, &first), (3, &second), (7, &third)], &refusals);
    let error = within(namespace.resolve("www.example.com", RecordType::A))
        .await
        .unwrap_err();
    assert!(
        matches!(error, IterationError::NoSocketsLeft { .. }),
        "{error:?}"
    );
    assert!(!error.is_network());
    assert!(
        !namespace
            .iteration
            .delegations
            .failing(&name("example.com"), std::time::Instant::now())
    );
    one(&refusals.made).await;
    assert_eq!(
        (first.udp(), second.udp(), third.udp(), second.streams()),
        (1, 1, 1, 0)
    );
}

/// The third member is refused its socket, asked again alone over UDP, and replies in another case,
/// so the walk escalates to it over TCP at the end of the zone. Where the socket of that stream is
/// refused too, the address stays marked: the walk ends with no socket, which is no failure of the
/// network. Control: where the stream gets its socket and its reply is SERVFAIL, the zone ends as
/// the network's failure. Break: let the escalation leave its refusal unmarked (the zone ends as
/// the network's failure).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_escalation_refused_its_socket_ends_the_zone_with_no_socket() {
    use crate::scripted::{Act, Over, Scripted};
    for refused in [true, false] {
        let top = root_of(THREE).await;
        let first = Gated::serve(Box::new(servfail), false).await;
        let second = Gated::serve(Box::new(servfail), false).await;
        let third = Scripted::serve(Box::new(|over, _, _| match over {
            Over::Udp => Act::Flipped([203, 0, 113, 7]),
            Over::Tcp => Act::Code(Rcode::SERVFAIL),
        }))
        .await;
        let refusals = Refusals::new().datagrams(third.address, 1);
        let refusals = Arc::new(match refused {
            true => refusals.streams(),
            false => refusals,
        });
        let mut namespace = refusing(&top, &[(6, &first), (3, &second)], &refusals);
        namespace
            .iteration
            .routes
            .push((IpAddr::V4(ip(7)), third.address));
        namespace.iteration.client = namespace
            .iteration
            .client
            .clone()
            .with_case_randomisation(true);
        let error = within(namespace.resolve("www.example.com", RecordType::A))
            .await
            .unwrap_err();
        match refused {
            true => {
                assert!(
                    matches!(error, IterationError::NoSocketsLeft { .. }),
                    "{error:?}"
                );
                assert!(!error.is_network());
                assert_eq!(third.counts(), (1, 0));
            }
            false => {
                assert!(error.is_network(), "{error:?}");
                assert_eq!(third.counts(), (1, 1));
            }
        }
    }
}

/// The third member, the first address of `ns3`, is refused its socket and asked again alone,
/// and answers SERVFAIL. Its server replied, so where the loop meets `ns3` later, it goes on to the
/// next server and does not ask the second address of `ns3`. Break: always go
/// on to the next address after a member asked again alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_asked_again_that_replied_ends_its_server() {
    const SPLIT: &[(&str, &[Ipv4Addr])] = &[
        ("ns1.example.com", &[Ipv4Addr::new(192, 0, 2, 6)]),
        ("ns2.example.com", &[Ipv4Addr::new(192, 0, 2, 3)]),
        (
            "ns3.example.com",
            &[Ipv4Addr::new(192, 0, 2, 7), Ipv4Addr::new(192, 0, 2, 8)],
        ),
    ];
    let top = root_of(SPLIT).await;
    let first = Gated::serve(Box::new(servfail), false).await;
    let second = Gated::serve(Box::new(servfail), false).await;
    let third = Gated::serve(Box::new(servfail), false).await;
    let fourth = Gated::serve(answering(8), false).await;
    let refusals = Arc::new(Refusals::new().datagrams(third.socket, 1));
    let namespace = refusing(
        &top,
        &[(6, &first), (3, &second), (7, &third), (8, &fourth)],
        &refusals,
    );
    let walked = within(namespace.resolve("www.example.com", RecordType::A)).await;
    assert!(walked.is_err(), "{walked:?}");
    one(&refusals.made).await;
    assert_eq!(
        (first.udp(), second.udp(), third.udp(), fourth.udp()),
        (1, 1, 1, 0)
    );
}

/// One name server with a silent IPv6 address with no sample, and an IPv4 address that answers.
/// The mode `preferred` puts the IPv6 address first. With `Two`, the IPv4 answer is read, and the
/// IPv6 address waits out its grace and takes it as a failure: it has a sample above the IPv4 one,
/// and the next question asks the IPv4 address first. Break: drop a member with no sample at the
/// read with no grace (it has no sample, and leads again).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_member_with_no_sample_is_measured_and_does_not_lead_again() {
    let top = dual_root().await;
    let four = Gated::serve(Box::new(answered), false).await;
    let six = Gated::serve(Box::new(answered), true).await;
    let mut namespace = dual(&top, &four, &six);
    namespace.iteration = namespace
        .iteration
        .clone()
        .with_parallel(Parallel::Two)
        .with_family(Family::Preferred);
    let health = Arc::clone(&namespace.iteration.health);
    let reply = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap();
    assert_eq!(address_in(&reply), Some(ANSWER));
    let v4 = health
        .latency(IpAddr::V4(ip(6)))
        .expect("the IPv4 answer is measured");
    let v6 = health
        .latency(IpAddr::V6(V6))
        .expect("the grace measured the silent one");
    assert!(v6 > v4, "{v6:?} against {v4:?}");
    let (_, path) = traced(&namespace, "www.example.com").await;
    let lead = path
        .steps()
        .iter()
        .find(|step| {
            step.zone
                .as_ref()
                .is_some_and(|zone| *zone == name("example.com"))
        })
        .map(|step| step.socket());
    assert_eq!(lead, Some(four.socket));
}

/// A walk with 60 queries spent and the default bound of 64: the root takes one, and a group of
/// three at `example.com` takes the last three. Its referral to `sub.example.com` is then refused
/// past the bound. Each member that lost is held as asked and charged one datagram, once, and the
/// budget is spent to the last query and no further. Control: with 59 spent, the walk reaches
/// `sub.example.com`. Break: charge a member that lost twice (its allowance is two datagrams
/// down).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_near_the_bound_is_refused_past_it_and_charges_each_loser_once() {
    for (spent, reaches) in [(60, false), (59, true)] {
        let top = root_of(THREE).await;
        let refer = |query: &Message<'_>| {
            Some(referred(
                query,
                "sub.example.com",
                &[("ns1.sub.example.com", &[Ipv4Addr::new(192, 0, 2, 8)])],
            ))
        };
        let servers = [
            Gated::serve(Box::new(refer), true).await,
            Gated::serve(Box::new(refer), true).await,
            Gated::serve(Box::new(refer), true).await,
        ];
        let below = Gated::serve(
            Box::new(|query| Some(answer(query, vec![a("www.sub.example.com", ANSWER)]))),
            false,
        )
        .await;
        let namespace = grouped(
            &top,
            &[
                (6, &servers[0]),
                (3, &servers[1]),
                (7, &servers[2]),
                (8, &below),
            ],
            Parallel::Three,
            Limits::default(),
        );
        let request = Request::new(Question {
            name: name("www.sub.example.com"),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        let mut walk = Walk::new(Limits::default());
        walk.spend(spent);
        let walking = namespace.iteration.walk(
            &mut walk,
            &request,
            Instant::now() + Duration::from_secs(3),
            None,
        );
        // The servers reply once each member sent its query.
        let opening = async {
            for server in &servers {
                one(&server.got).await;
            }
            for server in &servers {
                server.open();
            }
        };
        let (resolved, ()) = within(async { tokio::join!(walking, opening) }).await;
        assert_eq!(resolved.is_ok(), reaches, "spent {spent}");
        if !reaches {
            assert!(
                matches!(resolved, Err(IterationError::Spent(Bound::Queries))),
                "{:?}",
                resolved.err()
            );
        }
        assert_eq!(walk.budget().left(), 0, "spent {spent}");
        for server in &servers {
            assert_eq!(server.udp(), 1, "spent {spent}");
            assert!(walk.asked(server.socket, &request.question));
            let left = walk.allowance(server.socket, &request.question);
            assert_eq!(
                Allowance::FULL.left(UpstreamProtocol::Udp) - left.left(UpstreamProtocol::Udp),
                1,
                "spent {spent}"
            );
        }
        assert_eq!(below.udp(), usize::from(reaches));
    }
}

/// A query with a client subnet toward a zone that never hears a subnet, a top-level domain, goes
/// to a group of three that ask at once, and no member sends the option. Breaks: refuse a group for
/// any query with a subnet (the members go one at a time). Send the request with its option (the
/// servers see one).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_toward_a_top_level_domain_sends_no_option() {
    use dns_proto::{ClientSubnet, Edns};
    let carried = Arc::new(AtomicUsize::new(0));
    let tld = |carried: &Arc<AtomicUsize>| -> Box<Table> {
        let carried = Arc::clone(carried);
        Box::new(move |query| {
            if query.edns.as_ref().and_then(Edns::client_subnet).is_some() {
                carried.fetch_add(1, Ordering::SeqCst);
            }
            Some(referred(
                query,
                "example.com",
                &[("ns1.example.com", &[Ipv4Addr::new(192, 0, 2, 8)])],
            ))
        })
    };
    // The root refers `com` to three servers, and each refers `example.com` to two.
    let top = FakeServer::serve(Box::new(|query| {
        Some(referred(
            query,
            "com",
            &[
                ("a.gtld.test", &[Ipv4Addr::new(192, 0, 2, 6)]),
                ("b.gtld.test", &[Ipv4Addr::new(192, 0, 2, 3)]),
                ("c.gtld.test", &[Ipv4Addr::new(192, 0, 2, 7)]),
            ],
        ))
    }))
    .await;
    let servers = [
        Gated::serve(tld(&carried), true).await,
        Gated::serve(tld(&carried), true).await,
        Gated::serve(tld(&carried), true).await,
    ];
    let zone = Gated::serve(answering(8), false).await;
    let mut namespace = grouped(
        &top,
        &[
            (6, &servers[0]),
            (3, &servers[1]),
            (7, &servers[2]),
            (8, &zone),
        ],
        Parallel::Three,
        Limits::default(),
    );
    // A timeout of 5 s: one at a time, the second server would hear its query only after the
    // first waited that long.
    namespace.iteration.client = namespace
        .iteration
        .client
        .clone()
        .with_timeout(Duration::from_secs(5));
    let request = Request {
        client_subnet: Some(ClientSubnet::new("93.184.216.34".parse().unwrap(), 24)),
        ..question()
    };
    let walking = namespace
        .iteration
        .resolve(&request, Instant::now() + Duration::from_secs(10));
    // The servers of the top-level domain hear their queries at once, as a group, and reply
    // once each member sent its query.
    let opening = async {
        one(&servers[0].got).await;
        for server in &servers[1..] {
            let together = tokio::time::timeout(Duration::from_secs(2), one(&server.got)).await;
            assert!(together.is_ok(), "the members go at once");
        }
        for server in &servers {
            server.open();
        }
    };
    let (walked, ()) = within(async { tokio::join!(walking, opening) }).await;
    assert_eq!(address_in(&walked.unwrap().reply), Some(record_of(8)));
    assert_eq!(
        servers.iter().map(Gated::udp).collect::<Vec<_>>(),
        vec![1, 1, 1]
    );
    assert_eq!(carried.load(Ordering::SeqCst), 0);
    assert_eq!(zone.udp(), 1);
}

/// A query with a client subnet toward a zone that can hear it, `example.com` with three servers,
/// goes to the lead alone with `Three`, and carries the option. With no subnet, the same walk sends
/// three at once. Break: plan a group whatever the zone (three servers hear the query with a
/// subnet).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_query_with_a_client_subnet_goes_alone_where_its_zone_can_hear_it() {
    use dns_proto::{ClientSubnet, Edns};
    for subnet in [true, false] {
        let top = root_of(THREE).await;
        let carried = Arc::new(AtomicUsize::new(0));
        let server = |last: u8| -> Box<Table> {
            let carried = Arc::clone(&carried);
            Box::new(move |query| {
                if query.edns.as_ref().and_then(Edns::client_subnet).is_some() {
                    carried.fetch_add(1, Ordering::SeqCst);
                }
                Some(answer(query, vec![a("www.example.com", record_of(last))]))
            })
        };
        let servers = [
            Gated::serve(server(6), true).await,
            Gated::serve(server(3), true).await,
            Gated::serve(server(7), true).await,
        ];
        let mut namespace = grouped(
            &top,
            &[(6, &servers[0]), (3, &servers[1]), (7, &servers[2])],
            Parallel::Three,
            Limits::default(),
        );
        // A timeout of 2 s, past the wait of 200 ms before the lead answers.
        namespace.iteration.client = namespace
            .iteration
            .client
            .clone()
            .with_timeout(Duration::from_secs(2));
        let request = Request {
            client_subnet: subnet.then(|| ClientSubnet::new("93.184.216.34".parse().unwrap(), 24)),
            ..question()
        };
        let walking = namespace
            .iteration
            .resolve(&request, Instant::now() + Duration::from_secs(3));
        let opening = async {
            match subnet {
                true => {
                    one(&servers[0].got).await;
                    // The others would hear their queries at once in a group.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                false => {
                    for server in &servers {
                        one(&server.got).await;
                    }
                }
            }
            servers[0].open();
        };
        let (walked, ()) = within(async { tokio::join!(walking, opening) }).await;
        assert_eq!(address_in(&walked.unwrap().reply), Some(record_of(6)));
        let heard: Vec<usize> = servers.iter().map(Gated::udp).collect();
        match subnet {
            true => {
                assert_eq!(heard, vec![1, 0, 0]);
                assert_eq!(carried.load(Ordering::SeqCst), 1);
            }
            false => {
                assert_eq!(heard, vec![1, 1, 1]);
                assert_eq!(carried.load(Ordering::SeqCst), 0);
            }
        }
    }
}

/// With `One`, the hedge keeps its rule of today for a query with a client subnet: a slow lead with
/// a sample gets no hedge, toward a top-level domain and toward a zone of `ecs_exclude`, two zones
/// that never hear the subnet. With no subnet, the same lead earns one. The root has one server in
/// these walks, so it holds no hedge either way. Break: give the hedge the rule of the zone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hedge_keeps_its_rule_for_a_client_subnet() {
    use dns_proto::ClientSubnet;
    for excluded in [false, true] {
        for subnet in [true, false] {
            // The zone of the hedge: `com`, which refers on to `example.com`, or `example.com`
            // itself, in `ecs_exclude`, which answers.
            let apex = match excluded {
                false => "com",
                true => "example.com",
            };
            let top = FakeServer::serve(Box::new(move |query| {
                Some(referred(
                    query,
                    apex,
                    &[
                        ("a.servers.test", &[Ipv4Addr::new(192, 0, 2, 6)]),
                        ("b.servers.test", &[Ipv4Addr::new(192, 0, 2, 3)]),
                    ],
                ))
            }))
            .await;
            let table = move || -> Box<Table> {
                match excluded {
                    false => Box::new(|query| {
                        Some(referred(
                            query,
                            "example.com",
                            &[("ns1.example.com", &[Ipv4Addr::new(192, 0, 2, 8)])],
                        ))
                    }),
                    true => answering(8),
                }
            };
            let lead = Gated::serve(table(), true).await;
            let second = Gated::serve(table(), true).await;
            let zone = Gated::serve(answering(8), false).await;
            let mut namespace = grouped(
                &top,
                &[(6, &lead), (3, &second), (8, &zone)],
                Parallel::One,
                Limits::default(),
            );
            namespace.iteration = namespace
                .iteration
                .clone()
                .with_subnet_exclusions(vec![name("example.com")]);
            namespace.iteration.client = namespace
                .iteration
                .client
                .clone()
                .with_timeout(Duration::from_secs(2));
            let now = std::time::Instant::now();
            let health = &namespace.iteration.health;
            health.record(IpAddr::V4(ip(6)), Duration::from_millis(10), now);
            health.record(IpAddr::V4(ip(3)), Duration::from_millis(20), now);
            let request = Request {
                client_subnet: subnet
                    .then(|| ClientSubnet::new("93.184.216.34".parse().unwrap(), 24)),
                ..question()
            };
            let walking = namespace
                .iteration
                .resolve(&request, Instant::now() + Duration::from_secs(5));
            let opening = async {
                one(&lead.got).await;
                match subnet {
                    // Long past the 30 ms after which the hedge would send to the second.
                    true => tokio::time::sleep(Duration::from_millis(200)).await,
                    false => one(&second.got).await,
                }
                lead.open();
            };
            let (walked, ()) = within(async { tokio::join!(walking, opening) }).await;
            let what = format!("excluded {excluded}, subnet {subnet}");
            assert_eq!(
                address_in(&walked.unwrap().reply),
                Some(record_of(8)),
                "{what}"
            );
            assert_eq!(second.udp(), usize::from(!subnet), "{what}");
        }
    }
}

/// Two members with samples, and the first answers: the other drops with no sample, so its average
/// stands. Break: give it the wait as a failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_with_a_sample_that_drops_records_nothing() {
    let top = root().await;
    let first = Gated::serve(answering(6), true).await;
    let second = Gated::serve(answering(3), true).await;
    let third = Gated::serve(answering(7), true).await;
    let mut namespace = namespace(&top, [&first, &second, &third], Limits::default());
    namespace.iteration = namespace.iteration.clone().with_parallel(Parallel::Two);
    let before = namespace.iteration.health.latency(IpAddr::V4(ip(3)));
    let walking = namespace.resolve("www.example.com", RecordType::A);
    // The lead answers once the second sent its query, so the second drops while it waits.
    let opening = async {
        one(&first.got).await;
        one(&second.got).await;
        first.open();
    };
    let (reply, ()) = within(async { tokio::join!(walking, opening) }).await;
    assert_eq!(address_in(&reply.unwrap()), Some(record_of(6)));
    assert_eq!(
        namespace.iteration.health.latency(IpAddr::V4(ip(3))),
        before
    );
}

/// A turn of exploration goes alone. `ns2` is measured at a second and now answers in 200 ms, and
/// `ns1` is fast. A turn of the fastest asks both with `Two`. A turn of exploration, the 90th of a
/// hundred, asks `ns2` alone, which gets its sample, so its average falls. Breaks: let a turn of
/// exploration form a group (`ns1` answers first, `ns2` drops with no sample).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_turn_of_exploration_goes_alone() {
    let top = root().await;
    let fast = Gated::serve(answering(6), true).await;
    let explored = Gated::serve(answering(3), true).await;
    let third = Gated::serve(answering(7), true).await;
    let mut namespace = namespace(&top, [&fast, &explored, &third], Limits::default());
    namespace.iteration = namespace.iteration.clone().with_parallel(Parallel::Two);
    // A timeout of 2 s, longer than the wait of 200 ms on the turn of exploration.
    namespace.iteration.client = namespace
        .iteration
        .client
        .clone()
        .with_timeout(Duration::from_secs(2));
    let health = Arc::clone(&namespace.iteration.health);
    let now = std::time::Instant::now();
    for _ in 0..20 {
        health.record(IpAddr::V4(ip(3)), Duration::from_secs(1), now);
        health.record(IpAddr::V4(ip(7)), Duration::from_secs(2), now);
    }
    let slow = health.latency(IpAddr::V4(ip(3))).unwrap();
    // Turn 0, of the fastest: both. The fast one answers once both sent their query.
    let walking = namespace.resolve("www.example.com", RecordType::A);
    let opening = async {
        one(&fast.got).await;
        one(&explored.got).await;
        fast.open();
    };
    let (reply, ()) = within(async { tokio::join!(walking, opening) }).await;
    assert_eq!(address_in(&reply.unwrap()), Some(record_of(6)));
    assert_eq!((fast.udp(), explored.udp()), (1, 1));
    // Turns 1 to 89 pass, so the next is turn 90, which explores.
    for _ in 1..90 {
        let _ = namespace.iteration.delegations.turn(&name("example.com"));
    }
    let walking = namespace.resolve("www.example.com", RecordType::A);
    // The explored server hears its query, and the fast one hears none beside it, before the
    // explored one answers.
    let opening = async {
        one(&explored.got).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(fast.udp(), 1, "a turn of exploration goes alone");
        // One permit for the reply of the first walk, which still waits at the gate, and one for
        // this one.
        explored.open();
        explored.open();
    };
    let (reply, ()) = within(async { tokio::join!(walking, opening) }).await;
    assert_eq!(address_in(&reply.unwrap()), Some(record_of(3)));
    assert_eq!((fast.udp(), explored.udp()), (1, 2));
    assert!(health.latency(IpAddr::V4(ip(3))).unwrap() < slow);
}

/// An address whose rest ended is the probe, and leads a group beside a live address that answers.
/// The probe gets the grace: where it answers inside it, it is measured and up again. Where it
/// stays silent, it stays down. The test ends the grace itself, through the gate of the grace, once
/// the probe answered or at once, so no moment of the clock decides. Break: treat the probe as a
/// member with a sample (it drops at the read and stays down).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_probe_of_a_group_gets_the_grace() {
    for answers in [true, false] {
        let top = root().await;
        let live = Gated::serve(answering(6), true).await;
        let probe = Gated::serve(answering(3), true).await;
        let third = Gated::serve(answering(7), true).await;
        let mut namespace = namespace(&top, [&live, &probe, &third], Limits::default());
        // A timeout of 5 s, so the probe's own wait outlasts the test.
        namespace.iteration.client = namespace
            .iteration
            .client
            .clone()
            .with_timeout(Duration::from_secs(5));
        namespace.iteration = namespace.iteration.clone().with_parallel(Parallel::Two);
        let ends = watch_ends(&mut namespace);
        let grace = gate_grace(&mut namespace);
        let health = Arc::clone(&namespace.iteration.health);
        // Three silences a minute and more ago: the rest ended, so the address is due its probe.
        let long_ago = std::time::Instant::now() - Duration::from_secs(70);
        for _ in 0..3 {
            let _ = health.record_silence(IpAddr::V4(ip(3)), Duration::from_millis(300), long_ago);
        }
        assert!(health.down(IpAddr::V4(ip(3))));
        let namespace = Arc::new(namespace);
        let walking = Arc::clone(&namespace);
        let walk = tokio::spawn(async move {
            walking
                .resolve_within("www.example.com", RecordType::A, Duration::from_secs(10))
                .await
        });
        one(&probe.got).await;
        one(&live.got).await;
        live.open();
        // The walk saw the exchange of the live address end, so it read that reply, before the
        // probe may reply. Before, the test waited only for the server to send it, and a probe
        // that replied in the same poll was read first, as the lead.
        one(&ends).await;
        if answers {
            probe.open();
            // The probe ended inside its grace.
            one(&ends).await;
        }
        grace.add_permits(1);
        let reply = within(walk).await.unwrap().unwrap();
        assert_eq!(address_in(&reply), Some(record_of(6)), "answers {answers}");
        assert_eq!(
            health.down(IpAddr::V4(ip(3))),
            !answers,
            "answers {answers}"
        );
    }
}

/// A probe that waits in its grace when the walk drops keeps its claim, as in the single path: a
/// new walk in the same minute does not ask the address again. Break: make no claim of a probe (the
/// second walk probes it again).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_claim_of_a_probe_outlives_a_drop() {
    let top = root().await;
    let live = Gated::serve(answering(6), true).await;
    let probe = Gated::serve(answering(3), true).await;
    let third = Gated::serve(answering(7), true).await;
    let mut namespace = namespace(&top, [&live, &probe, &third], Limits::default());
    namespace.iteration.client = namespace
        .iteration
        .client
        .clone()
        .with_timeout(Duration::from_secs(5));
    namespace.iteration = namespace.iteration.clone().with_parallel(Parallel::Two);
    let ends = watch_ends(&mut namespace);
    // A grace that only the test ends, and it never does: the probe waits in it at the drop.
    let _grace = gate_grace(&mut namespace);
    let health = Arc::clone(&namespace.iteration.health);
    let long_ago = std::time::Instant::now() - Duration::from_secs(70);
    for _ in 0..3 {
        let _ = health.record_silence(IpAddr::V4(ip(3)), Duration::from_millis(300), long_ago);
    }
    let namespace = Arc::new(namespace);
    let walking = Arc::clone(&namespace);
    let walk = tokio::spawn(async move {
        walking
            .resolve_within("www.example.com", RecordType::A, Duration::from_secs(10))
            .await
    });
    one(&probe.got).await;
    one(&live.got).await;
    live.open();
    one(&ends).await;
    walk.abort();
    assert!(within(walk).await.unwrap_err().is_cancelled());
    // The second walk: the live address answers, and the probe is not asked.
    live.open();
    live.open();
    let reply =
        within(namespace.resolve_within("www.example.com", RecordType::A, Duration::from_secs(10)))
            .await
            .unwrap();
    assert_eq!(address_in(&reply), Some(record_of(6)));
    assert_eq!(probe.udp(), 1);
}

/// A walk with room for exactly the first queries of three members. The first replies with TC, and
/// its stream would need a fourth query of the zone: the bound withholds it, and each member still
/// sent its first query, which the reservation held for it. Break: start the members with no
/// reservation (the members are refused their first queries).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_reservation_holds_each_first_query_beside_a_stream() {
    let top = root_of(THREE).await;
    let first = Gated::serve(Box::new(truncated), true).await;
    let second = Gated::serve(answering(3), true).await;
    let third = Gated::serve(answering(7), true).await;
    // The root takes one query, and the group three.
    let limits = Limits {
        queries: 4,
        ..Limits::default()
    };
    let namespace = grouped(
        &top,
        &[(6, &first), (3, &second), (7, &third)],
        Parallel::Three,
        limits,
    );
    let walking = namespace.resolve("www.example.com", RecordType::A);
    let opening = async {
        for server in [&first, &second, &third] {
            one(&server.got).await;
        }
        first.open();
        one(&first.sent).await;
        second.open();
    };
    let (reply, ()) = within(async { tokio::join!(walking, opening) }).await;
    assert_eq!(address_in(&reply.unwrap()), Some(record_of(3)));
    assert_eq!(
        (first.udp(), second.udp(), third.udp(), first.streams()),
        (1, 1, 1, 0)
    );
}

/// A drop of the walk while two members of a group wait in their grace gives back each socket at
/// once, and no server hears more. The grace ends only through its gate, which the test keeps shut,
/// so the two members are still out: the walk does not end by itself after the read, and the drop
/// cancels it. Breaks: drop the members of the grace at the read (the walk ends by itself). Keep a
/// member of the grace alive past the walk (its socket stays taken).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drop_during_the_grace_ends_a_group() {
    let top = root_of(THREE).await;
    let servers = [
        Gated::serve(answering(6), true).await,
        Gated::serve(Box::new(formerr), true).await,
        Gated::serve(Box::new(truncated), true).await,
    ];
    let mut namespace = grouped(
        &top,
        &[(6, &servers[0]), (3, &servers[1]), (7, &servers[2])],
        Parallel::Three,
        Limits::default(),
    );
    let sockets = SocketBudget::new(3);
    namespace.iteration.client = namespace
        .iteration
        .client
        .clone()
        .with_budget(sockets.clone())
        .with_timeout(Duration::from_secs(5));
    let ends = watch_ends(&mut namespace);
    let _grace = gate_grace(&mut namespace);
    let namespace = Arc::new(namespace);
    let walking = Arc::clone(&namespace);
    let walk = tokio::spawn(async move {
        walking
            .resolve_within("www.example.com", RecordType::A, Duration::from_secs(10))
            .await
    });
    for server in &servers {
        one(&server.got).await;
    }
    servers[0].open();
    one(&ends).await;
    // The two others are still out in their grace, so the walk does not end.
    let ended = eventually(|| walk.is_finished()).await;
    assert!(!ended, "the walk waits for its grace");
    walk.abort();
    assert!(within(walk).await.unwrap_err().is_cancelled());
    let held: Vec<_> = (0..3).map(|_| sockets.acquire().unwrap()).collect();
    assert_eq!(held.len(), 3);
    drop(held);
    for server in &servers[1..] {
        server.open();
        server.open();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        servers.iter().map(Gated::udp).collect::<Vec<_>>(),
        vec![1, 1, 1]
    );
    assert_eq!(servers[2].streams(), 0);
}

/// A member dropped at the read with nothing sent, of `Grace` or `Waited`, asked nothing, so no
/// sample moves, and an address that is down stays down. Break: record the
/// wait of such a member as a failure (its latency moves).
#[test]
fn a_member_dropped_with_nothing_sent_records_no_sample() {
    let namespace = Namespace::new(&[], Limits::default());
    let request = question();
    let zone = name("example.com");
    let sent = Outgoing {
        asking: &request,
        asked: Asked {
            name: &request.question.name,
            qtype: RecordType::A,
            zone: &zone,
            query: Query::Whole,
        },
        query: Query::Whole,
        on_mismatch: OnMismatch::MoveOn,
        deadline: Instant::now() + Duration::from_secs(1),
    };
    let health = &namespace.iteration.health;
    let address = IpAddr::V4(ip(3));
    let long_ago = std::time::Instant::now() - Duration::from_secs(70);
    for _ in 0..3 {
        let _ = health.record_silence(address, Duration::from_millis(300), long_ago);
    }
    let before = health.latency(address);
    let mut walk = Walk::new(Limits::default());
    let sends = Sends::within(Allowance::FULL);
    let loser = Loser {
        address,
        socket: SocketAddr::from((Ipv4Addr::LOCALHOST, 53)),
        sends: &sends,
        elapsed: Duration::from_millis(5),
        cut: false,
    };
    let _ = namespace.iteration.lose(
        &mut walk,
        &sent,
        loser,
        None,
        Some(Duration::from_millis(5)),
    );
    assert_eq!(health.latency(address), before);
    assert!(health.down(address));
}

/// The steps of a group of three, `ns2` read: three steps of `example.com` in member order, the
/// two others `lost` or their error, and `Path::answered` names `ns2`. Break: record the read
/// first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_steps_of_a_group_go_in_member_order() {
    let top = root_of(THREE).await;
    let first = Gated::serve(answering(6), true).await;
    let second = Gated::serve(answering(3), true).await;
    let third = Gated::serve(answering(7), true).await;
    let namespace = Arc::new(grouped(
        &top,
        &[(6, &first), (3, &second), (7, &third)],
        Parallel::Three,
        Limits::default(),
    ));
    let walking = Arc::clone(&namespace);
    let walk = tokio::spawn(async move { traced(&walking, "www.example.com").await });
    for server in [&first, &second, &third] {
        one(&server.got).await;
    }
    second.open();
    let (walked, path) = within(walk).await.unwrap();
    assert_eq!(address_in(&walked.unwrap().reply), Some(record_of(3)));
    let zone: Vec<(SocketAddr, Outcome)> = path
        .steps()
        .iter()
        .filter(|step| {
            step.zone
                .as_ref()
                .is_some_and(|zone| *zone == name("example.com"))
        })
        .map(|step| (step.socket(), step.outcome))
        .collect();
    assert_eq!(
        zone,
        vec![
            (first.socket, Outcome::Lost),
            (second.socket, Outcome::Answer),
            (third.socket, Outcome::Lost),
        ]
    );
    assert_eq!(
        path.answered().map(|step| step.socket()),
        Some(second.socket)
    );
}

/// A drop of the walk while a group of three waits gives back each socket at once, and no server
/// hears more. Break: keep a member alive past the walk.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drop_of_the_walk_ends_a_group() {
    let top = root_of(THREE).await;
    let servers = [
        Gated::serve(Box::new(formerr), true).await,
        Gated::serve(Box::new(truncated), true).await,
        Gated::serve(answering(7), true).await,
    ];
    let mut namespace = grouped(
        &top,
        &[(6, &servers[0]), (3, &servers[1]), (7, &servers[2])],
        Parallel::Three,
        Limits::default(),
    );
    let sockets = SocketBudget::new(3);
    namespace.iteration.client = namespace
        .iteration
        .client
        .clone()
        .with_budget(sockets.clone());
    let namespace = Arc::new(namespace);
    let walking = Arc::clone(&namespace);
    let walk = tokio::spawn(async move { walking.resolve("www.example.com", RecordType::A).await });
    for server in &servers {
        one(&server.got).await;
    }
    walk.abort();
    let _ = walk.await;
    let held: Vec<_> = (0..3).map(|_| sockets.acquire().unwrap()).collect();
    assert_eq!(held.len(), 3);
    drop(held);
    for server in &servers {
        server.open();
        server.open();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        servers.iter().map(Gated::udp).collect::<Vec<_>>(),
        vec![1, 1, 1]
    );
    assert_eq!(servers[1].streams(), 0);
}

/// With `Two` and a slow lead with a sample, two queries go out at once, and no hedge is counted.
/// With `One`, the same walk hedges and counts one. Break: run the hedge with `Two`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_counts_no_hedge() {
    for parallel in [Parallel::Two, Parallel::One] {
        let top = root().await;
        let first = Gated::serve(answering(6), true).await;
        let second = Gated::serve(answering(3), false).await;
        let third = Gated::serve(answering(7), false).await;
        let mut namespace = namespace(&top, [&first, &second, &third], Limits::default());
        namespace.iteration = namespace.iteration.clone().with_parallel(parallel);
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let reply = metrics::with_local_recorder(&recorder, || {
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current()
                    .block_on(namespace.resolve("www.example.com", RecordType::A))
            })
        })
        .unwrap();
        assert_eq!(address_in(&reply), Some(record_of(3)), "{parallel:?}");
        let hedged = handle
            .render()
            .lines()
            .any(|line| line.starts_with("dns_hedged_queries_total 1"));
        assert_eq!(hedged, parallel == Parallel::One, "{parallel:?}");
        assert_eq!(second.udp(), 1, "{parallel:?}");
        drop(first);
    }
}

/// Property: three servers of four kinds each, a useful answer, SERVFAIL, lame or silent, with
/// `Two` and `Three`, and the replies let go in two orders, the first server first or the last
/// first: 256 cases in all. In each, every member hears one query and no server two, the budget
/// counts the root and each query heard and no more, and the answer is that of the first useful
/// member in the order of the replies, or else of a useful server after the group, or else the
/// error. No server hears a query after the walk ends.
///
/// Each server counts queries alone, so a stray reply that reaches its port counts nothing
/// (landing b37: heard [1, 1, 1] at the end of the walk, [1, 2, 1] 50 ms later). The property
/// holds for replies that come within the timeout of the client, 300 ms. A loaded machine can let
/// one come later, and its timeout then changes the answer and what the walk asks next. The client
/// offers 1232 bytes, so no lost large datagram is asked again. A run whose first
/// exchange with a server that is not silent took the whole timeout and ended in it is not judged.
/// Each case is run at most three times in all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn property_each_member_asks_once_and_the_budget_holds() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Kind {
        Useful,
        Failure,
        Lame,
        Silent,
    }

    /// One run of a case. It answers the steps of the run where the first exchange with a server
    /// that is not silent ended in the whole timeout, and asserts the property where none did.
    async fn run(parallel: Parallel, reversed: bool, case: [Kind; 3]) -> Option<String> {
        let lasts = [6u8, 3, 7];
        let what = format!("{parallel:?}, reversed {reversed}, {case:?}");
        let top = root_of(THREE).await;
        let mut servers = Vec::new();
        for (kind, last) in case.iter().zip(lasts) {
            let table: Box<Table> = match kind {
                Kind::Useful | Kind::Silent => answering(last),
                Kind::Failure => Box::new(servfail),
                Kind::Lame => Box::new(lame),
            };
            servers.push(Gated::serve(table, true).await);
        }
        let mut namespace = grouped(
            &top,
            &[(6, &servers[0]), (3, &servers[1]), (7, &servers[2])],
            parallel,
            Limits::default(),
        );
        let ends = watch_ends(&mut namespace);
        let timeout = namespace.iteration.client.timeout();
        let members = parallel.count();
        let order: Vec<usize> = match reversed {
            false => vec![0, 1, 2],
            true => vec![2, 1, 0],
        };
        let request = question();
        let mut walk = Walk::new(Limits::default()).tracing(Path::new());
        let walking = namespace.iteration.walk(
            &mut walk,
            &request,
            Instant::now() + Duration::from_secs(5),
            None,
        );
        // Every member gets its query. Then the replies go in the order, each member's after the
        // walk saw the one before it end, until a useful one ended.
        let opening = async {
            for server in &servers[..members] {
                one(&server.got).await;
            }
            let mut read = false;
            for at in &order {
                if case[*at] == Kind::Silent {
                    continue;
                }
                servers[*at].open();
                if *at < members && !read {
                    one(&ends).await;
                    read = case[*at] == Kind::Useful;
                }
            }
        };
        let (resolved, ()) = within(async { tokio::join!(walking, opening) }).await;
        let heard: Vec<usize> = servers.iter().map(Gated::udp).collect();
        // The steps of the walk with each server: its place, its outcome and how long it took.
        let path = walk.take_path();
        let steps: Vec<(usize, Outcome, Duration)> = path
            .steps()
            .iter()
            .filter_map(|step| {
                let at = servers
                    .iter()
                    .position(|server| server.socket == step.socket())?;
                Some((at, step.outcome, step.elapsed))
            })
            .collect();
        // A reply that came late makes the first exchange with its server wait the whole timeout.
        // A second exchange can time out for a reason of the code, such as a server asked twice,
        // whose gate holds the second reply, and a timeout that came early is no late reply, so
        // those runs are judged. The 10 ms allow for a lead whose deadline its caller set just
        // before it started.
        let whole = timeout.saturating_sub(Duration::from_millis(10));
        let late = (0..3).any(|at| {
            case[at] != Kind::Silent
                && steps.iter().find(|(asked, ..)| *asked == at).is_some_and(
                    |(_, outcome, elapsed)| *outcome == Outcome::Timeout && *elapsed >= whole,
                )
        });
        if late {
            return Some(format!("{what}: {steps:?}"));
        }
        let senders: Vec<Vec<SocketAddr>> = servers.iter().map(Gated::senders).collect();
        let what = format!("{what}, steps {steps:?}, queries from {senders:?}");
        assert!(
            heard[..members].iter().all(|heard| *heard == 1),
            "{what}: {heard:?}"
        );
        assert!(heard.iter().all(|heard| *heard <= 1), "{what}: {heard:?}");
        let total = u32::try_from(1 + heard.iter().sum::<usize>()).unwrap();
        assert_eq!(walk.budget().spent(), total, "{what}");
        let expected = order
            .iter()
            .copied()
            .find(|at| *at < members && case[*at] == Kind::Useful)
            .or_else(|| (members..3).find(|at| case[*at] == Kind::Useful))
            .map(|at| record_of(lasts[at]));
        match (resolved, expected) {
            (Ok(Resolved::Answer { records, .. }), Some(expected)) => {
                let got = records.iter().find_map(|record| match record.rdata {
                    RData::A(address) => Some(address),
                    _ => None,
                });
                assert_eq!(got, Some(expected), "{what}");
            }
            (Err(_), None) => {}
            (other, _) => panic!("{what}: {:?}", other.err()),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let after: Vec<usize> = servers.iter().map(Gated::udp).collect();
        let senders: Vec<Vec<SocketAddr>> = servers.iter().map(Gated::senders).collect();
        assert_eq!(after, heard, "{what}, then queries from {senders:?}");
        None
    }

    let kinds = [Kind::Useful, Kind::Failure, Kind::Lame, Kind::Silent];
    let mut cases = Vec::new();
    for parallel in [Parallel::Two, Parallel::Three] {
        for reversed in [false, true] {
            for a in kinds {
                for b in kinds {
                    for c in kinds {
                        cases.push((parallel, reversed, [a, b, c]));
                    }
                }
            }
        }
    }
    assert_eq!(cases.len(), 256);
    let mut runs = tokio::task::JoinSet::new();
    for (parallel, reversed, case) in cases {
        // Eight at once, so a loaded machine does not turn a reply into a timeout.
        if runs.len() >= 8 {
            within(runs.join_next()).await.unwrap().unwrap();
        }
        runs.spawn(async move {
            let mut late = Vec::new();
            while late.len() < 3 {
                match run(parallel, reversed, case).await {
                    None => return,
                    Some(steps) => late.push(steps),
                }
            }
            panic!(
                "a server that is not silent timed out at first in each of three runs: {late:#?}"
            );
        });
    }
    while let Some(run) = within(runs.join_next()).await {
        run.unwrap();
    }
}

// A question that no client waits on: the walk sends no group, whatever `recursion_parallel` says.
// The offer of the question says so, and every walk of the question
// reads it.

/// A server that answers each A question with `address` for the name asked, so it serves the
/// address of a name server as well as an answer.
fn any_name(address: Ipv4Addr) -> Box<Table> {
    Box::new(move |query| {
        let qname = query.questions[0].name.to_string();
        Some(answer(query, vec![a(&qname, address)]))
    })
}

/// The offer of a question that a client waits on, or of one that nobody waits on.
fn offer_of(waited: bool) -> Offer {
    match waited {
        true => Offer::default(),
        false => Offer::default().unwaited(),
    }
}

/// Wait until each of `servers` heard its query of a group, then open the first: the group sent
/// its members at once, before any reply.
async fn all_heard_then_open_first(servers: [&Gated; 3]) {
    for server in servers {
        one(&server.got).await;
    }
    servers[0].open();
}

/// With `Three`, a question that nobody waits on asks the lead alone at the first exchange, and
/// reads its reply. Control: a question that a client waits on sends a group of three, which each
/// server hears before any reply leaves. Break: read the setting and not the offer in `plan_for`
/// (the unwaited walk sends three).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_question_nobody_waits_on_sends_no_group() {
    for waited in [false, true] {
        let top = root_of(THREE).await;
        let first = Gated::serve(answering(6), waited).await;
        let second = Gated::serve(answering(3), true).await;
        let third = Gated::serve(answering(7), true).await;
        let namespace = grouped(
            &top,
            &[(6, &first), (3, &second), (7, &third)],
            Parallel::Three,
            Limits::default(),
        );
        let request = question();
        let mut walk = Walk::new(Limits::default()).offering(&offer_of(waited));
        let walking = namespace.iteration.walk(
            &mut walk,
            &request,
            Instant::now() + Duration::from_secs(3),
            None,
        );
        let opening = async {
            if waited {
                all_heard_then_open_first([&first, &second, &third]).await;
            }
        };
        let (resolved, ()) = within(async { tokio::join!(walking, opening) }).await;
        let Ok(Resolved::Answer { records, .. }) = resolved else {
            panic!("waited {waited}: {:?}", resolved.err());
        };
        assert!(
            records
                .iter()
                .any(|record| record.rdata == RData::A(record_of(6))),
            "waited {waited}"
        );
        let heard = (first.udp(), second.udp(), third.udp());
        match waited {
            true => assert_eq!(heard, (1, 1, 1)),
            false => assert_eq!(heard, (1, 0, 0)),
        }
    }
}

/// The walk of a stub whose server is named outside it finds the address of that server through the
/// public walk, with the walk state of the question. With `Three` on the public walk, a question
/// that nobody waits on sends no group in that lookup either. Control: a question that a client
/// waits on sends the lookup to the three servers of `example.com` at once. Break: an offer of the
/// default in the lookup (the unwaited lookup sends three).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_address_lookup_of_a_stub_server_follows_its_question() {
    for waited in [false, true] {
        let top = root_of(THREE).await;
        let first = Gated::serve(any_name(ip(55)), waited).await;
        let second = Gated::serve(any_name(ip(55)), true).await;
        let third = Gated::serve(any_name(ip(55)), true).await;
        let stub = FakeServer::serve(any_name(record_of(80))).await;
        let mut public = grouped(
            &top,
            &[(6, &first), (3, &second), (7, &third)],
            Parallel::Three,
            Limits::default(),
        );
        public
            .iteration
            .routes
            .push((IpAddr::V4(ip(55)), stub.socket));
        let start = crate::stub::StubStart::new(
            name("corp.example"),
            vec![(name("ns.example.com"), Vec::new())],
        )
        .unwrap();
        let outside = crate::stub::Outside::new(
            crate::stub::Ordinary::Walk(public.iteration.clone()),
            vec![],
        );
        let walk = crate::stub::StubWalk::new(&public.iteration, start, Some(outside)).unwrap();
        let request = Request::new(Question {
            name: name("www.corp.example"),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        let offer = offer_of(waited);
        let mut path = Path::off();
        let walking = walk.resolve_offering(
            &request,
            Instant::now() + Duration::from_secs(3),
            &offer,
            &mut path,
        );
        let opening = async {
            if waited {
                all_heard_then_open_first([&first, &second, &third]).await;
            }
        };
        let (walked, ()) = within(async { tokio::join!(walking, opening) }).await;
        let reply = walked.unwrap().reply;
        assert_eq!(address_in(&reply), Some(record_of(80)), "waited {waited}");
        let heard = (first.udp(), second.udp(), third.udp());
        match waited {
            true => assert_eq!(heard, (1, 1, 1)),
            false => assert_eq!(heard, (1, 0, 0)),
        }
    }
}

/// A server of a stub named under another stub gets its address from the walk of that stub, with
/// the walk state of the question. With `Three`, a question that nobody waits on asks one server of
/// the other stub. Control: one that a client waits on asks its three at once. Break: an offer of
/// the default in `look_up_for` (the unwaited lookup sends three).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_address_lookup_through_another_stub_follows_its_question() {
    for waited in [false, true] {
        let top = root_of(THREE).await;
        let first = Gated::serve(any_name(ip(55)), waited).await;
        let second = Gated::serve(any_name(ip(55)), true).await;
        let third = Gated::serve(any_name(ip(55)), true).await;
        let stub = FakeServer::serve(any_name(record_of(80))).await;
        let mut base = grouped(
            &top,
            &[(6, &first), (3, &second), (7, &third)],
            Parallel::Three,
            Limits::default(),
        );
        base.iteration
            .routes
            .push((IpAddr::V4(ip(55)), stub.socket));
        let lab = crate::stub::StubStart::new(
            name("lab.example"),
            [
                ("ns1.lab.example", 6),
                ("ns2.lab.example", 3),
                ("ns3.lab.example", 7),
            ]
            .into_iter()
            .map(|(server, last)| (name(server), vec![IpAddr::V4(ip(last))]))
            .collect(),
        )
        .unwrap();
        let other = crate::stub::StubWalk::new(&base.iteration, lab, None).unwrap();
        let start = crate::stub::StubStart::new(
            name("corp.example"),
            vec![(name("ns.lab.example"), Vec::new())],
        )
        .unwrap();
        let outside = crate::stub::Outside::new(
            crate::stub::Ordinary::Walk(base.iteration.clone()),
            vec![name("lab.example")],
        )
        .with_routes(vec![(
            name("ns.lab.example"),
            crate::stub::PrivateRoute::Stub(Box::new(other)),
        )]);
        let walk = crate::stub::StubWalk::new(&base.iteration, start, Some(outside)).unwrap();
        let request = Request::new(Question {
            name: name("www.corp.example"),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        let offer = offer_of(waited);
        let mut path = Path::off();
        let walking = walk.resolve_offering(
            &request,
            Instant::now() + Duration::from_secs(3),
            &offer,
            &mut path,
        );
        let opening = async {
            if waited {
                all_heard_then_open_first([&first, &second, &third]).await;
            }
        };
        let (walked, ()) = within(async { tokio::join!(walking, opening) }).await;
        let reply = walked.unwrap().reply;
        assert_eq!(address_in(&reply), Some(record_of(80)), "waited {waited}");
        let heard = (first.udp(), second.udp(), third.udp());
        match waited {
            true => assert_eq!(heard, (1, 1, 1)),
            false => assert_eq!(heard, (1, 0, 0)),
        }
    }
}

/// The probe of a negative trust anchor is work of the server. With `Three`, its walk to the name
/// asks one server of the zone, and the probe still asks each server of the zone after it. So the
/// lead hears two queries and each other server one. Break: probe with an offer of the default (the
/// walk sends a group, and each server hears two).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_probe_walks_alone_and_still_asks_each_server() {
    let soa_of =
        || -> Box<Table> { Box::new(|query| Some(answer(query, vec![soa("example.com")]))) };
    let top = root_of(THREE).await;
    let first = Gated::serve(soa_of(), false).await;
    let second = Gated::serve(soa_of(), true).await;
    let third = Gated::serve(soa_of(), true).await;
    let namespace = grouped(
        &top,
        &[(6, &first), (3, &second), (7, &third)],
        Parallel::Three,
        Limits::default(),
    );
    let replies = within(namespace.iteration.probe_replies(
        &name("example.com"),
        Instant::now() + Duration::from_secs(3),
    ))
    .await;
    assert_eq!(replies.len(), 4, "the walk and each of the three servers");
    assert_eq!((first.udp(), second.udp(), third.udp()), (2, 1, 1));
    let counted = super::last_hour::counted(&namespace.iteration);
    assert_eq!(counted, (0, 0, 0), "a probe is no work of a client");
}
