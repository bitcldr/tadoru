//! The walk after a lost datagram of more than 1232 bytes: each later datagram of the question
//! offers 1232, and where the zone has no address left to reach that way, the address that lost
//! it is asked once more (`11-console-parity/06-transport-settings.md`, tasks 9b and 9c). The
//! servers of `example.com` sit behind a path that drops each datagram larger than 1232
//! ([`crate::lossy`]), and the answer of 120 records is about 2000 bytes.

use super::*;
use crate::lossy::{Lossy, Over, many};

/// A root that refers `example.com` to the servers `named`, with glue.
async fn root_of(named: &'static [(&'static str, u8)]) -> FakeServer {
    FakeServer::serve(Box::new(move |query| {
        let servers: Vec<_> = named
            .iter()
            .map(|(name, last)| (*name, Some(ip(*last))))
            .collect();
        Some(referral(query, "example.com", &servers))
    }))
    .await
}

/// A server of `example.com` behind the lossy path, answering 120 records with AA set.
async fn lossy() -> Lossy {
    Lossy::serve(
        1232,
        0,
        Box::new(|query| {
            let mut reply = many(query, 120);
            reply.flags = reply.flags.with_authoritative(true);
            reply
        }),
    )
    .await
}

/// A walk from the root, whose client offers `size`, with `servers` behind the test addresses.
fn namespace(root: &FakeServer, servers: &[(u8, SocketAddr)], size: u16) -> Namespace {
    let mut namespace = Namespace::new(&[(ip(1), root)], Limits::default());
    namespace.iteration.client = namespace.iteration.client.clone().with_payload_size(size);
    namespace.iteration.routes.extend(
        servers
            .iter()
            .map(|(last, socket)| (IpAddr::V4(ip(*last)), *socket)),
    );
    namespace
}

/// A zone of one address whose datagram at 4096 is lost has no other address for the datagram at
/// 1232, so the walk asks that address once more, at 1232, and reads the answer over TCP. The root
/// answered at 4096, so nothing fell back before the zone. Break: drop the retry, and the zone
/// fails after one datagram.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_zone_of_one_address_is_asked_again_at_1232() {
    let root = root_of(&[("ns1.example.com", 6)]).await;
    let server = lossy().await;
    let namespace = namespace(&root, &[(6, server.address)], 4096);
    let reply = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .expect("the retry at 1232 answers over TCP");
    assert_eq!(reply.answers.len(), 120);
    assert_eq!(server.offers(Over::Udp), [Some(4096), Some(1232)]);
    assert_eq!(server.offers(Over::Tcp), [Some(4096)]);
}

/// A silent server of a zone of one address is asked twice where its datagram offered 4096, and
/// once where it offered 1232, which cannot fall back. The zone fails both ways. Break: retry
/// after every timeout, and the server at 1232 is asked twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_server_is_asked_again_only_after_a_large_datagram() {
    for (size, asked) in [(4096, 2), (1232, 1)] {
        let root = root_of(&[("ns1.example.com", 6)]).await;
        let silent = FakeServer::serve(Box::new(|_| None)).await;
        let namespace = namespace(&root, &[(6, silent.socket)], size);
        let failed = namespace.resolve("www.example.com", RecordType::A).await;
        assert!(failed.is_err(), "{size}: {failed:?}");
        assert_eq!(silent.queries(), asked, "{size}");
    }
}

/// Two addresses asked in turn: the first loses its datagram at 4096, and the second, asked at
/// 1232 because the question fell back, answers. No address is asked twice. Break: give each
/// exchange of the walk an offer of its own, and the second datagram offers 4096 and is lost too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_next_address_of_the_zone_is_asked_at_1232() {
    let root = root_of(&[("ns1.example.com", 6), ("ns2.example.com", 3)]).await;
    let (one, two) = (lossy().await, lossy().await);
    let mut namespace = namespace(&root, &[(6, one.address), (3, two.address)], 4096);
    namespace.iteration = namespace.iteration.clone().with_hedge(false);
    let reply = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .expect("the second address answers at 1232");
    assert_eq!(reply.answers.len(), 120);
    let mut offers = [one.offers(Over::Udp), two.offers(Over::Udp)];
    offers.sort();
    assert_eq!(offers, [vec![Some(1232)], vec![Some(4096)]]);
}

/// A hedge that sent to both addresses at 4096 before either timed out leaves no address
/// unasked. The walk asks the address whose reply it read once more, at 1232, and answers. The
/// other address is asked once. Break: hold the retry to an address no half of the hedge asked,
/// and the zone fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hedge_that_sent_to_both_addresses_asks_one_again_at_1232() {
    let root = root_of(&[("ns1.example.com", 6), ("ns2.example.com", 3)]).await;
    let (one, two) = (lossy().await, lossy().await);
    let namespace = namespace(&root, &[(6, one.address), (3, two.address)], 4096);
    let now = std::time::Instant::now();
    namespace
        .iteration
        .health
        .record(IpAddr::V4(ip(6)), Duration::from_millis(2), now);
    namespace
        .iteration
        .health
        .record(IpAddr::V4(ip(3)), Duration::from_millis(4), now);
    let reply = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .expect("the retry at 1232 answers");
    assert_eq!(reply.answers.len(), 120);
    let mut offers = [one.offers(Over::Udp), two.offers(Over::Udp)];
    offers.sort();
    assert_eq!(offers, [vec![Some(4096)], vec![Some(4096), Some(1232)]]);
}

/// A server asked after the question fell back offered 1232 already, so its silence is no loss
/// of a large datagram, and it is asked once. The referral to `sub.example.com` carries 100
/// records of glue for other names, so it passes 1232 and its datagram at 4096 is lost. Its retry
/// at 1232 reads it over TCP, and the server of `sub.example.com`, which says nothing, is asked
/// once. Break: let any timeout of the zone earn the retry once the question fell back, and the
/// server of `sub.example.com` is asked twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_asked_after_the_fallback_is_asked_once() {
    let root = root_of(&[("ns1.example.com", 6)]).await;
    let parent = Lossy::serve(
        1232,
        0,
        Box::new(|query| {
            let mut reply = referral(
                query,
                "sub.example.com",
                &[("ns1.sub.example.com", Some(ip(7)))],
            );
            for at in 0..100u8 {
                reply.additionals.push(a(
                    &format!("x{at}.example.com"),
                    Ipv4Addr::new(198, 51, 100, at),
                ));
            }
            reply
        }),
    )
    .await;
    let silent = FakeServer::serve(Box::new(|_| None)).await;
    let namespace = namespace(&root, &[(6, parent.address), (7, silent.socket)], 4096);
    let failed = namespace
        .resolve("www.sub.example.com", RecordType::A)
        .await;
    assert!(failed.is_err(), "{failed:?}");
    assert_eq!(parent.offers(Over::Udp), [Some(4096), Some(1232)]);
    assert_eq!(parent.offers(Over::Tcp), [Some(4096)]);
    assert_eq!(silent.queries(), 1);
}

/// What the TCP port of a [`truncating`] server does.
#[derive(Clone, Copy)]
enum Stream {
    /// Nobody listens, so a connection is refused.
    Refused,
    /// A connection is accepted and gets nothing.
    Held,
}

/// A server of `example.com` that answers each datagram with TC after 50 milliseconds, so a hedge
/// has started its second half by then, and whose TCP port does what `stream` says. Answers its
/// address and the offer of each datagram.
async fn truncating(stream: Stream) -> (SocketAddr, Arc<std::sync::Mutex<Vec<Option<u16>>>>) {
    let (socket, listener) = 'pair: {
        for _ in 0..20 {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let port = socket.local_addr().unwrap().port();
            match stream {
                Stream::Refused => break 'pair (socket, None),
                Stream::Held => {
                    if let Ok(listener) =
                        tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await
                    {
                        break 'pair (socket, Some(listener));
                    }
                }
            }
        }
        panic!("no port was free for both UDP and TCP");
    };
    let address = socket.local_addr().unwrap();
    let offers: Arc<std::sync::Mutex<Vec<Option<u16>>>> = Arc::default();
    let noting = Arc::clone(&offers);
    let socket = Arc::new(socket);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            noting
                .lock()
                .unwrap()
                .push(query.edns.as_ref().map(|edns| edns.payload_size));
            let mut cut = Message::response_to(&query, 1232).into_owned();
            cut.flags = cut.flags.with_truncated(true);
            let mut wire = Vec::new();
            cut.write(&mut wire).unwrap();
            let socket = Arc::clone(&socket);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let _ = socket.send_to(&wire, from).await;
            });
        }
    });
    if let Some(listener) = listener {
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
    }
    (address, offers)
}

/// A hedge whose one half got TC and then lost its stream, refused or silent, while the other half
/// lost its datagram at 4096. The half whose datagram was lost is the one asked again at 1232, and
/// the walk answers. The half that got TC is never asked at 1232. Break: take the address to ask
/// again from the half that the walk reads, and the walk asks the half that got TC, or nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hedge_asks_again_the_half_that_lost_its_datagram() {
    for stream in [Stream::Refused, Stream::Held] {
        let root = root_of(&[("ns1.example.com", 6), ("ns2.example.com", 3)]).await;
        let (cutting, cut_offers) = truncating(stream).await;
        let server = lossy().await;
        let namespace = namespace(&root, &[(6, cutting), (3, server.address)], 4096);
        let now = std::time::Instant::now();
        namespace
            .iteration
            .health
            .record(IpAddr::V4(ip(6)), Duration::from_millis(2), now);
        namespace
            .iteration
            .health
            .record(IpAddr::V4(ip(3)), Duration::from_millis(4), now);
        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .expect("the half that lost its datagram answers at 1232");
        assert_eq!(reply.answers.len(), 120);
        assert_eq!(server.offers(Over::Udp), [Some(4096), Some(1232)]);
        assert_eq!(*cut_offers.lock().unwrap(), [Some(4096)]);
    }
}

/// A zone of one silent address whose retry at 1232 waits its whole time, under a deadline of
/// 900 ms: the first wait of 300 ms and the retry are both silence, so the zone is remembered as
/// failing and the walk answers Unresolvable, with two queries. At 1232 the address is asked once,
/// and the zone fails the same way (decision 421). Break: count the whole silent wait of the
/// retry as a reply, and the zone is not marked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_zone_whose_retry_waits_its_whole_time_is_marked_failing() {
    for (size, asked) in [(4096, 2), (1232, 1)] {
        let root = root_of(&[("ns1.example.com", 6)]).await;
        let silent = FakeServer::serve(Box::new(|_| None)).await;
        let namespace = namespace(&root, &[(6, silent.socket)], size);
        let failed = namespace
            .resolve_within("www.example.com", RecordType::A, Duration::from_millis(900))
            .await;
        assert!(
            matches!(&failed, Err(IterationError::Unresolvable { zone }) if *zone == name("example.com")),
            "{size}: {failed:?}"
        );
        assert_eq!(silent.queries(), asked, "{size}");
        let failing = namespace.iteration.delegations.failing_zone(
            &name("www.example.com"),
            &name("example.com"),
            std::time::Instant::now(),
        );
        assert_eq!(failing, Some(name("example.com")), "{size}");
    }
}

/// A server that drops each reply to a datagram that offered more than 1232, and answers one that
/// offered 1232 or less after `delay`. Answers its address and the count of datagrams.
async fn late(delay: Duration) -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    let address = socket.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let counting = Arc::clone(&count);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            counting.fetch_add(1, Ordering::SeqCst);
            let offer = query.edns.as_ref().map_or(512, |edns| edns.payload_size);
            if offer > 1232 {
                continue;
            }
            let (qname, _) = asked(&query);
            let reply = answer(&query, vec![a(&qname, Ipv4Addr::new(198, 51, 100, 7))]);
            let mut wire = Vec::new();
            reply.write(&mut wire).unwrap();
            let socket = Arc::clone(&socket);
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = socket.send_to(&wire, from).await;
            });
        }
    });
    (address, count)
}

/// A live server whose answer to the retry at 1232 comes 200 ms late, past a deadline of 450 ms
/// that cuts the retry to about 150 ms. The cut wait says nothing, so the walk answers
/// DeadlineSpent and the zone is not marked failing (decision 421, review EF-C2-001). A question
/// after it, with time for the whole retry, is answered. Break: the rule of the first fix, which
/// counted the cut retry as silence and let a silent zone pass the spent deadline, marks the zone
/// failing, and the next question fails without a query.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retry_that_the_deadline_cuts_leaves_a_live_zone_unmarked() {
    let root = root_of(&[("ns1.example.com", 6)]).await;
    let (server, asked) = late(Duration::from_millis(200)).await;
    let namespace = namespace(&root, &[(6, server)], 4096);
    let cut = namespace
        .resolve_within("www.example.com", RecordType::A, Duration::from_millis(450))
        .await;
    assert!(matches!(cut, Err(IterationError::DeadlineSpent)), "{cut:?}");
    assert_eq!(asked.load(Ordering::SeqCst), 2);
    let failing = namespace.iteration.delegations.failing_zone(
        &name("www.example.com"),
        &name("example.com"),
        std::time::Instant::now(),
    );
    assert_eq!(failing, None);
    let reply = namespace
        .resolve_within("ftp.example.com", RecordType::A, Duration::from_secs(2))
        .await
        .expect("the next question has the time for the retry");
    assert_eq!(reply.answers.len(), 1);
    assert_eq!(asked.load(Ordering::SeqCst), 4);
}

/// An address whose datagrams for the question were spent before the exchange that lost its
/// datagram at 4096: the third datagram is the last of its allowance (RFC 9520 section 3.1), so
/// no fourth leaves for the retry at 1232, and the zone fails. The control, a fresh allowance,
/// sends the retry. Break: give the retry an allowance of its own, and a fourth datagram leaves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retry_needs_a_datagram_left_in_the_allowance() {
    let silent = FakeServer::serve(Box::new(|_| None)).await;
    let root = root_of(&[]).await;
    let namespace = namespace(&root, &[(6, silent.socket)], 4096);
    let zone = Delegation::new(
        name("example.com"),
        Known::new(
            RecordSet::new(vec![ns("example.com", "ns1.example.com")]).unwrap(),
            std::time::Instant::now() + Duration::from_secs(3600),
            Source::Answer,
        ),
        vec![Known::new(
            RecordSet::new(vec![a("ns1.example.com", ip(6))]).unwrap(),
            std::time::Instant::now() + Duration::from_secs(3600),
            Source::Additional,
        )],
    )
    .unwrap();
    let request = Request::new(Question {
        name: name("www.example.com"),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let socket = namespace.iteration.socket(IpAddr::V4(ip(6)));
    let udp = crate::UpstreamProtocol::Udp;
    for (spent, sent) in [(true, 1), (false, 2)] {
        let before = silent.queries();
        let mut walk = Walk::new(Limits::default());
        if spent {
            walk.spend_on(
                socket,
                &request.question,
                crate::Used::one(udp).and(crate::Used::one(udp)),
            );
        }
        let asked = namespace
            .iteration
            .ask(
                &mut walk,
                &zone,
                &request,
                Query::Whole,
                None,
                Instant::now() + Duration::from_secs(2),
            )
            .await;
        assert!(asked.is_err(), "{spent}");
        assert_eq!(silent.queries() - before, sent, "{spent}");
        assert_eq!(
            walk.allowance(socket, &request.question).left(udp),
            match spent {
                true => 0,
                false => 1,
            },
            "{spent}"
        );
    }
}

/// The retry spends from the bounds of the walk like any exchange. With a walk of two queries,
/// the root and the first datagram spend them, and the retry is refused by the bound. With a
/// deadline shorter than one wait, the first datagram is cut, and no time is left for a retry.
/// Neither sends a second query, and neither marks the zone. Breaks: give the retry its own
/// permit, or skip the check of the deadline for it, and a second query leaves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retry_needs_a_query_and_time_left() {
    let root = root_of(&[("ns1.example.com", 6)]).await;
    let silent = FakeServer::serve(Box::new(|_| None)).await;
    let mut bounded = namespace(&root, &[(6, silent.socket)], 4096);
    bounded.iteration.limits = Limits {
        queries: 2,
        ..Limits::default()
    };
    let spent = bounded.resolve("www.example.com", RecordType::A).await;
    assert!(
        matches!(spent, Err(IterationError::Spent(Bound::Queries))),
        "{spent:?}"
    );
    assert_eq!(silent.queries(), 1);

    let root = root_of(&[("ns1.example.com", 6)]).await;
    let silent = FakeServer::serve(Box::new(|_| None)).await;
    let short = namespace(&root, &[(6, silent.socket)], 4096);
    let cut = short
        .resolve_within("www.example.com", RecordType::A, Duration::from_millis(200))
        .await;
    assert!(matches!(cut, Err(IterationError::DeadlineSpent)), "{cut:?}");
    assert_eq!(silent.queries(), 1);
    let failing = short.iteration.delegations.failing_zone(
        &name("www.example.com"),
        &name("example.com"),
        std::time::Instant::now(),
    );
    assert_eq!(failing, None);
}

/// A walk handed the offer of a question that fell back offers 1232 from its first datagram: the
/// walk of a chain question (`Iteration::resolve_unjudged`) and the walk of a stub
/// (`StubWalk::resolve_offering`), which the chase of a forwarded answer asks. The server carries
/// 4096, so each asks at 1232, gets TC and reads 120 records over TCP. The control, a new offer,
/// asks at 4096 and reads them from the datagram. Breaks: build the walk without
/// `Walk::offering`, in either entry, and its datagram offers 4096.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_walk_given_an_offer_that_fell_back_asks_at_1232() {
    use crate::stub::{StubStart, StubWalk};

    let request = Request::new(Question {
        name: name("www.example.com"),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    for fell_back in [true, false] {
        let offer = Offer::default();
        if fell_back {
            assert!(offer.lost(4096));
        }
        let (udp, tcp) = match fell_back {
            true => (vec![Some(1232)], vec![Some(4096)]),
            false => (vec![Some(4096)], vec![]),
        };

        let root = root_of(&[("ns1.example.com", 6)]).await;
        let server = Lossy::serve(
            4096,
            0,
            Box::new(|query| {
                let mut reply = many(query, 120);
                reply.flags = reply.flags.with_authoritative(true);
                reply
            }),
        )
        .await;
        let walking = namespace(&root, &[(6, server.address)], 4096);
        let deadline = Instant::now() + Duration::from_secs(2);
        let reply = walking
            .iteration
            .resolve_unjudged(&request, deadline, &offer, &mut Path::off())
            .await
            .expect("the walk answers");
        assert_eq!(reply.answers.len(), 120, "unjudged {fell_back}");
        assert_eq!(server.offers(Over::Udp), udp, "unjudged {fell_back}");
        assert_eq!(server.offers(Over::Tcp), tcp, "unjudged {fell_back}");

        let stub_server = Lossy::serve(
            4096,
            0,
            Box::new(|query| {
                let mut reply = many(query, 120);
                reply.flags = reply.flags.with_authoritative(true);
                reply
            }),
        )
        .await;
        let base = namespace(&root, &[(53, stub_server.address)], 4096);
        let start = StubStart::new(
            name("example.com"),
            vec![(name("ns1.example.com"), vec![IpAddr::V4(ip(53))])],
        )
        .expect("a start");
        let stub = StubWalk::new(&base.iteration, start, None).expect("a walk");
        let walked = stub
            .resolve_offering(&request, deadline, &offer, &mut Path::off())
            .await
            .expect("the stub answers");
        assert_eq!(walked.reply.answers.len(), 120, "stub {fell_back}");
        assert_eq!(stub_server.offers(Over::Udp), udp, "stub {fell_back}");
        assert_eq!(stub_server.offers(Over::Tcp), tcp, "stub {fell_back}");
    }
}
