//! The members of the first exchange with a zone, as one engine runs them (task 9b of
//! `11-console-parity/05-resolver-and-forwarders.md`): the hedge and the race of two families.
//! The rules of the engine itself are tested in `iterate/group.rs`, with futures that the tests
//! end. These tests run it against servers on loopback whose replies wait for gates that the test
//! opens, and that say when a query came and when a reply left. So the order of the replies is the
//! order of the gates, and no test reads how long a reply took.

use super::*;
use crate::budget::SocketBudget;
use crate::client::StreamGate;
use std::net::Ipv6Addr;
use tokio::sync::Semaphore;

/// One permit for each event: a query that came, a reply that left, or a stream that opened.
async fn one(events: &Semaphore) {
    events.acquire().await.unwrap().forget();
}

/// A name server on loopback that answers from a table, over UDP and over TCP on the same port.
/// Each reply over UDP waits for one permit of `gate` where the server is gated.
struct Gated {
    socket: SocketAddr,
    udp: Arc<AtomicUsize>,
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
                counted.fetch_add(1, Ordering::SeqCst);
                came.add_permits(1);
                let Some(reply) = datagrams(&query) else {
                    continue;
                };
                let (socket, left, held) =
                    (Arc::clone(&socket), Arc::clone(&left), Arc::clone(&held));
                tokio::spawn(async move {
                    one(&held).await;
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
/// that lost is booked when the hedge settles, and the read once, by its own path (review WG2-01).
/// Break: book the read when the hedge settles as well (the third server is never asked).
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
    let error = walk.await.unwrap().unwrap_err();
    assert!(
        matches!(error, IterationError::Spent(Bound::Refused)),
        "{error:?}"
    );
    assert_eq!((first.udp(), second.udp(), third.udp()), (1, 1, 1));
}

/// The lead of a hedge replies lame, and then the second answers. The second is read, and the lame
/// reply counts against the bound of refused replies, though the walk never meets the lead's
/// address again (C3, review WG-01). With a bound of one, the walk ends there. With two, it answers.
/// Break: book a member that lost only where the loop meets its address (the bound of one answers).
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
        // The walk saw the exchange of the lead end before the second may reply (review 9B-02).
        one(&ends).await;
        second.open();
        let walked = walk.await.unwrap();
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

/// The second of a hedge finds no socket and sends nothing, and the lead answers. The second is
/// not held as asked, and the lead is (C4, review WG2-05). Control: with a socket for both, the
/// second is asked. Break: hold each member that lost as asked, whatever it sent.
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
        // The lead waits for its gate. With one socket, the second ends at once with no socket,
        // and the walk sees it end. With two, it sends its query (review 9B-03).
        match asked {
            false => one(&ends).await,
            true => one(&second.got).await,
        }
        first.open();
        let (resolved, walk) = walk.await.unwrap();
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

/// The sockets of a member that dropped go back before the next exchange of the walk. A budget
/// of two sockets: the lead of `example.com` stays silent and drops when the second answers with
/// a referral. The hedge of `sub.example.com` then holds two sockets at once, and both of its
/// servers hear a query (review WG-09). Break: keep the dropped lead alive to the end of the walk
/// (the second of `sub.example.com` finds no socket).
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

/// The walk drops once both members of a hedge sent their query. Then the second's server
/// replies with FORMERR with no OPT record, and the lead's with TC. No datagram leaves again and no
/// stream opens, because the members went with the walk (review WG-10). Control: where the walk
/// runs on, the same replies send the datagram again and open the stream, so the replies of the
/// test do ask for more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drop_of_the_walk_stops_every_member() {
    for dropped in [true, false] {
        let top = root().await;
        let first = Gated::serve(Box::new(truncated), true).await;
        let second = Gated::serve(Box::new(formerr), true).await;
        let third = Gated::serve(Box::new(servfail), false).await;
        let namespace = Arc::new(namespace(
            &top,
            [&first, &second, &third],
            Limits::default(),
        ));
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

/// The lead of a hedge replies with TC, and its stream holds its permit and its socket at the
/// gate of the client, before it connects. The walk drops there. The budget of the walk gives
/// back the query of the stream, and every place of the socket budget is free at once (reviews
/// WG-10, WG2-07). Break: count the query of a stream as sent before its connect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drop_with_a_stream_not_sent_gives_it_back() {
    let top = root().await;
    let first = Gated::serve(Box::new(truncated), false).await;
    let second = Gated::serve(Box::new(answered), true).await;
    let third = Gated::serve(Box::new(answered), false).await;
    let mut namespace = namespace(&top, [&first, &second, &third], Limits::default());
    // The lead is measured at a second, so the hedge would send to the second after three, past
    // the deadline of the walk: the second never starts (review 9B-04).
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
/// polled through it (review WG2-04). Break: drop the members of the grace at the read (no
/// stream).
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
    let reply = walk.await.unwrap().unwrap();
    assert_eq!(address_in(&reply), Some(ANSWER));
    assert_eq!(six.streams(), 1);
}

/// The race of two families: the IPv4 address answers after 100 ms, and the IPv6 address stays
/// silent through its grace of at least 300 ms. The answer arrived when its exchange ended, before
/// the grace, so the walk ends at least 250 ms after its arrival (C2, review WG-04). Break: read
/// the clock for the arrival after the grace.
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
    let (walked, ended) = walk.await.unwrap();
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
/// lost or the reply the walk reads: the second answers in both (review 9B-01). Where it lost, the
/// hedge started the second, and the second answers after the walk saw the lead end. Where it is
/// read, the hedge is off, and the loop asks the second after it. Break: count every member that
/// lost and replied as refused (the run where it lost ends with the bound spent).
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
        let walked = walk.await.unwrap();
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
/// the NS set, after that end, and not after the grace (review 9B-04). Break: `judge` reads the
/// clock in place of the time it is given.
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
    let (walked, ended) = walk.await.unwrap();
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

/// What `lose` books of a member that lost, for each row of the table of section 1.6 of the plan
/// (reviews WG-12, WG2-02): whether the address is asked, what it may still receive, its step, and
/// whether it replied and whether the rules refused that reply. The budget is not here: it counts
/// each query as it leaves, at `Sends::take`. Breaks: hold an address as asked whatever it sent
/// (the rows with nothing sent fail). Tell a member that sent nothing by its error (the row of TC
/// and then no socket fails). Book a datagram with TC and then no socket as refused.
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
                Err(UpstreamError::TimedOut { address: target }),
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
                Err(UpstreamError::TimedOut { address: target }),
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
                    address: target,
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
                    address: target,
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
/// third rests the address. A cut one says nothing, and leaves the address as it was (task 9c,
/// review WG-13). A member that replied with TC and then timed out on its stream replied, so it
/// is no silence either way: a whole wait is its sample at the timeout, and a cut one nothing.
/// Breaks: read every timeout as a whole wait, as before (the cut rows rest). Read a timeout
/// after a reply as a silence (the row of TC rests).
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
            reply: Err(UpstreamError::TimedOut { address: target }),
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

/// A hedge whose two members stay silent. Where the deadline of the walk cuts both waits, the
/// second ends in a timeout that says nothing, and its sample stays as it was. Where the walk has
/// time, the second waits its whole timeout, and that silence moves its sample (task 9c, review
/// WG-13). Break: read the timeout of a member that lost as a whole wait (the cut run moves it).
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
