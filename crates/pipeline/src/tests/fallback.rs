//! The chase of a forwarded answer offers what the question offers: 1232 once a datagram of the
//! question that offered more was lost (task 9d of `11-console-parity/06-transport-settings.md`).
//! The upstream sits behind a path that drops each datagram larger than 1232 bytes where the
//! offer let it go whole, cuts a reply larger than the offer with TC, and answers whole over TCP.

use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The sets that a test server answers, by the name and the type asked.
type Table = std::collections::HashMap<(String, RecordType), Vec<Record<'static>>>;

/// The table of `signed_forwarding` for the signed `root` and `example`, behind the lossy path.
/// Each reply carries 100 unsigned records for other names in its additional section, so every
/// reply passes 1232. Answers the address, and the offer of each datagram in order.
pub(super) async fn lossy_signed(
    root: &resolver::testing::Signed,
    example: &resolver::testing::Signed,
    path: usize,
) -> (std::net::SocketAddr, Arc<Mutex<Vec<u16>>>) {
    let mut table = Table::new();
    table.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
    table.insert(
        ("example.".to_string(), RecordType::DS),
        root.sign(vec![example.ds()]),
    );
    table.insert(
        ("example.".to_string(), RecordType::DNSKEY),
        example.key_set(),
    );
    table.insert(
        ("www.example.".to_string(), RecordType::A),
        example.sign(vec![a_record("www.example")]),
    );
    lossy_serving(table, path).await
}

/// A server of `table` behind a path that carries datagrams of `path` bytes at most, as in
/// [`lossy_signed`].
async fn lossy_serving(table: Table, path: usize) -> (std::net::SocketAddr, Arc<Mutex<Vec<u16>>>) {
    let table = Arc::new(table);
    let reply = move |query: &[u8]| -> Vec<u8> {
        let bytes =
            scripted_reply(&table, &[], &Mutex::default(), query).expect("a query this test wrote");
        let mut message = Message::parse(&bytes).unwrap().into_owned();
        for at in 0..100u8 {
            message.additionals.push(Record {
                name: Name::from_text(&format!("x{at}.other")).unwrap(),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::A([198, 51, 100, at].into()),
            });
        }
        let mut out = Vec::new();
        message.write(&mut out).unwrap();
        out
    };
    let reply = Arc::new(reply);
    let (socket, listener) = 'pair: {
        for _ in 0..20 {
            let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
            let port = socket.local_addr().unwrap().port();
            if let Ok(listener) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
                break 'pair (socket, listener);
            }
        }
        panic!("no port was free for both UDP and TCP");
    };
    let local = socket.local_addr().unwrap();
    let offers: Arc<Mutex<Vec<u16>>> = Arc::default();
    let (noting, datagrams) = (Arc::clone(&offers), Arc::clone(&reply));
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]).map(Message::into_owned) else {
                continue;
            };
            let offer = query.edns.as_ref().map_or(512, |edns| edns.payload_size);
            noting.lock().unwrap().push(offer);
            let whole = datagrams(&buffer[..len]);
            let out = match whole.len() {
                len if len > usize::from(offer) => {
                    let mut cut = Message::response_to(&query, 1232).into_owned();
                    cut.flags = cut.flags.with_truncated(true);
                    let mut out = Vec::new();
                    cut.write(&mut out).unwrap();
                    out
                }
                // The fragments of the reply are lost on the way.
                len if len > path => continue,
                _ => whole,
            };
            let _ = socket.send_to(&out, from).await;
        }
    });
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let reply = Arc::clone(&reply);
            tokio::spawn(async move {
                loop {
                    let mut prefix = [0u8; 2];
                    if stream.read_exact(&mut prefix).await.is_err() {
                        return;
                    }
                    let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                    if stream.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let out = reply(&body);
                    let length = u16::try_from(out.len()).unwrap();
                    let _ = stream.write_all(&length.to_be_bytes()).await;
                    let _ = stream.write_all(&out).await;
                }
            });
        }
    });
    (local, offers)
}

/// A cold validated question under the policy of the server: two seconds for an attempt, three
/// for the question. Its first datagram at 4096 is lost, and the second, at 1232, comes back cut
/// and is read over TCP. Each of the three chain questions of the chase then offers 1232 too,
/// so each is read over TCP at once, and the answer is Secure inside the three seconds. The
/// control, a path that carries 4096, offers 4096 throughout and needs no fallback. Break: give
/// the chase an offer of its own, and the first chain question at 4096 is lost, its two seconds
/// pass the deadline, and the answer is not Secure.
#[tokio::test]
async fn the_chase_of_a_forwarded_answer_offers_what_its_question_offers() {
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    for (path, offered) in [
        (1232, vec![4096, 1232, 1232, 1232, 1232]),
        (4096, vec![4096, 4096, 4096, 4096]),
    ] {
        let root = resolver::testing::Signed::around_now(".");
        let example = resolver::testing::Signed::around_now("example");
        let (upstream, offers) = lossy_signed(&root, &example, path).await;
        let mut forwarding = Forwarding::to(vec![Upstream::udp([upstream])]);
        forwarding.resolution = Resolution::new(
            resolver::UpstreamClient::new().with_payload_size(4096),
            resolver::RetryPolicy::default(),
        );
        let settings = Settings {
            forwarding,
            dnssec: Some(validating(root.anchor())),
            ..settings()
        };
        let service = DnsService::new().built_with(settings);
        let policy = service.policy.load_full();
        let forwarder = policy.forwarder.clone().unwrap();
        let started = Instant::now();
        let answer = forwarder.forward(&request, &policy, None, None, true).await;
        assert_eq!(
            answer.validation(),
            tadoru_core::Validation::Secure,
            "{path}: {:?}",
            offers.lock().unwrap()
        );
        assert!(started.elapsed() < Duration::from_secs(3), "{path}");
        assert_eq!(*offers.lock().unwrap(), offered, "{path}");
    }
}

/// A root on loopback for the walk from the root: it primes with one server at `192.0.2.1`, and
/// answers the keys of `root` and the DS of `example`, signed, with AA set. Anything else is
/// NXDOMAIN. Answers the address, and the offer of each datagram in order.
#[cfg(debug_assertions)]
pub(super) async fn signed_root(
    root: &resolver::testing::Signed,
    example: &resolver::testing::Signed,
) -> (std::net::SocketAddr, Arc<Mutex<Vec<u16>>>) {
    let mut table = Table::new();
    table.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
    table.insert(
        ("example.".to_string(), RecordType::DS),
        root.sign(vec![example.ds()]),
    );
    root_serving(table).await
}

/// A root on loopback that primes with one server at `192.0.2.1` and answers the sets of `table`
/// with AA set, and NXDOMAIN for anything else, as in [`signed_root`].
#[cfg(debug_assertions)]
async fn root_serving(table: Table) -> (std::net::SocketAddr, Arc<Mutex<Vec<u16>>>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let offers: Arc<Mutex<Vec<u16>>> = Arc::default();
    let noting = Arc::clone(&offers);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]).map(Message::into_owned) else {
                continue;
            };
            noting
                .lock()
                .unwrap()
                .push(query.edns.as_ref().map_or(512, |edns| edns.payload_size));
            let question = query.questions[0].clone();
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.flags = reply.flags.with_authoritative(true);
            let key = (question.name.to_string().to_lowercase(), question.qtype);
            if question.name.is_root() && question.qtype == RecordType::NS {
                let ttl = Ttl::new(300).unwrap();
                // The NS set of the table where it holds one, signed, and the bare set otherwise.
                reply.answers = table.get(&key).cloned().unwrap_or_else(|| {
                    vec![Record::new(
                        Name::root(),
                        Class::IN,
                        ttl,
                        RData::Ns(Name::from_text("a.root-servers.net").unwrap()),
                    )]
                });
                reply.additionals.push(Record::new(
                    Name::from_text("a.root-servers.net").unwrap(),
                    Class::IN,
                    ttl,
                    RData::A([192, 0, 2, 1].into()),
                ));
            } else if let Some(records) = table.get(&key) {
                reply.answers = records.clone();
            } else {
                reply.set_rcode(Rcode::NXDOMAIN);
            }
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (local, offers)
}

/// The walk from the root as the route of a chain question: the ordinary route of a server that
/// recurses, asked the DS of `example` through `Forwarder::ask_unjudged` as a chase asks it. Handed the offer of a
/// question that fell back, the walk asks the root at 1232, priming included; handed a new offer,
/// at 4096. Break: give the walk of a chain question a new offer in `ask_unjudged`, and the root
/// hears 4096 for the question that fell back.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_walk_from_the_root_asks_a_chain_question_at_the_offer_of_the_question() {
    for (fell_back, at_root) in [(true, 1232), (false, 4096)] {
        let root = resolver::testing::Signed::around_now(".");
        let example = resolver::testing::Signed::around_now("example");
        let (root_server, heard) = signed_root(&root, &example).await;
        let walk = resolver::Iteration::new(
            resolver::UpstreamClient::new()
                .with_payload_size(4096)
                .with_timeout(Duration::from_millis(300)),
            Arc::new(resolver::Delegations::default()),
            resolver::Limits::default(),
        )
        .with_minimiser(resolver::Minimiser::new(resolver::Mode::Off))
        .with_hints(vec![std::net::IpAddr::V4([192, 0, 2, 1].into())])
        .with_route(std::net::IpAddr::V4([192, 0, 2, 1].into()), root_server);
        let service = DnsService::new().built_with(Settings {
            walk: Some(WalkBase::Root(walk)),
            ..settings()
        });
        let policy = service.policy.load_full();
        let forwarder = policy.forwarder.clone().expect("the route of the walk");
        let offer = resolver::Offer::default();
        if fell_back {
            assert!(offer.lost(4096));
        }
        let question = Question {
            name: Name::from_text("example").unwrap(),
            qtype: RecordType::DS,
            qclass: Class::IN,
        };
        let until = tokio::time::Instant::now() + Duration::from_secs(2);
        let reply = forwarder
            .ask_unjudged(&question, until, &offer, &mut resolver::Path::off())
            .await
            .expect("the root answers the DS of example");
        assert!(!reply.answers.is_empty(), "{fell_back}");
        let heard = heard.lock().unwrap().clone();
        assert!(!heard.is_empty(), "{fell_back}");
        assert!(
            heard.iter().all(|offer| *offer == at_root),
            "{fell_back}: {heard:?}"
        );
    }
}

/// An alias out of a validating `[[forward]]` into a name of the ordinary route, where the ordinary
/// route is the walk from the root (task 9g, review EM-A-004). The first datagram to the forward,
/// at 4096, is lost, and the second, at 1232, comes back cut and is read over TCP. The alias leaves
/// for `www.target`, which the walk from the root asks as a later half of the question, through
/// `Iteration::resolve_sharing`. Every datagram that the root hears offers 1232: priming, its keys,
/// the DS of `corp.test` that the chase of the first half asks, and the target. The control, a
/// path that carries 4096, offers 4096 throughout. Break: hand the walk from the root a new offer
/// in `Forwarder::recurse`, and the root hears the target at 4096.
#[cfg(debug_assertions)]
#[tokio::test]
async fn an_alias_out_of_a_forward_asks_the_walk_from_the_root_at_the_offer_of_its_question() {
    for (path, at_root) in [(1232, 1232), (4096, 4096)] {
        let root = resolver::testing::Signed::around_now(".");
        let corp = resolver::testing::Signed::around_now("corp.test");
        let mut table = std::collections::HashMap::new();
        table.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
        table.insert(
            (".".to_string(), RecordType::NS),
            root.sign(vec![Record {
                name: Name::root(),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::Ns(Name::from_text("a.root-servers.net").unwrap()),
            }]),
        );
        table.insert(
            ("corp.test.".to_string(), RecordType::DS),
            root.sign(vec![corp.ds()]),
        );
        table.insert(
            ("www.target.".to_string(), RecordType::A),
            root.sign(vec![a_record("www.target")]),
        );
        let (root_server, heard) = root_serving(table).await;
        let mut forwarded = std::collections::HashMap::new();
        forwarded.insert(
            ("corp.test.".to_string(), RecordType::DNSKEY),
            corp.key_set(),
        );
        forwarded.insert(
            ("alias.corp.test.".to_string(), RecordType::A),
            corp.sign(vec![Record {
                name: Name::from_text("alias.corp.test").unwrap(),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::Cname(Name::from_text("www.target").unwrap()),
            }]),
        );
        let (dc, at_forward) = lossy_serving(forwarded, path).await;
        let client = || {
            resolver::UpstreamClient::new()
                .with_payload_size(4096)
                .with_timeout(Duration::from_millis(300))
        };
        let walk = resolver::Iteration::new(
            client(),
            Arc::new(resolver::Delegations::default()),
            resolver::Limits::default(),
        )
        .with_minimiser(resolver::Minimiser::new(resolver::Mode::Off))
        .with_hints(vec![std::net::IpAddr::V4([192, 0, 2, 1].into())])
        .with_route(std::net::IpAddr::V4([192, 0, 2, 1].into()), root_server);
        let mut settings = Settings {
            walk: Some(WalkBase::Root(walk)),
            dnssec: Some(validating(root.anchor())),
            forwards: tadoru_core::Forwards::of(vec![tadoru_core::Forward::new(
                Name::from_text("corp.test").unwrap(),
                tadoru_core::Forwarder::Plain(dc),
                Vec::new(),
                tadoru_core::Dnssec::Validate,
                true,
            )]),
            ..settings()
        };
        settings.forwarding.resolution =
            Resolution::new(client(), resolver::RetryPolicy::default());
        let service = DnsService::new().built_with(settings);
        let answer = answer_from(
            &service,
            &query_with_dnssec_ok(b"\x05alias\x04corp\x04test\x00", RecordType::A),
        )
        .await;
        assert_eq!(answer.rcode(), Rcode::NOERROR, "{path}");
        let types: Vec<RecordType> = answer
            .answers
            .iter()
            .map(Record::record_type)
            .filter(|rtype| *rtype != RecordType::RRSIG)
            .collect();
        assert_eq!(types, [RecordType::CNAME, RecordType::A], "{path}");
        let forwarded = at_forward.lock().unwrap().clone();
        assert_eq!(
            forwarded[..2],
            [4096, at_root],
            "{path}: the loss on the forward"
        );
        let heard = heard.lock().unwrap().clone();
        assert!(!heard.is_empty(), "{path}");
        assert!(
            heard.iter().all(|offer| *offer == at_root),
            "{path}: {heard:?}"
        );
    }
}
