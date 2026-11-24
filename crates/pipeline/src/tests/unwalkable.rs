use super::*;

/// The code and the text of each Extended DNS Error of `message`.
fn codes(message: &Message<'_>) -> Vec<(u16, String)> {
    message.edns.as_ref().map_or_else(Vec::new, |edns| {
        edns.extended_errors()
            .map(|error| {
                let error = error.expect("an option this server wrote");
                (error.code().value(), error.text().to_owned())
            })
            .collect()
    })
}

/// What a client with an OPT record reads where every server's answer was broken.
fn refused() -> (Rcode, Vec<(u16, String)>) {
    (Rcode::SERVFAIL, vec![(0, UNWALKABLE_TEXT.to_owned())])
}

/// `owner`, an alias of `t.test` that owns an address too, and the address of `t.test`.
fn crowded(owner: &str) -> Vec<Record<'static>> {
    vec![
        alias(owner, "t.test"),
        address_of(owner, [198, 51, 100, 1]),
        address_of("t.test", [198, 51, 100, 2]),
    ]
}

/// The readable twin: the alias and the address of its target.
fn readable(owner: &str) -> Vec<Record<'static>> {
    vec![
        alias(owner, "t.test"),
        address_of("t.test", [198, 51, 100, 2]),
    ]
}

/// The services of the three routes that forward, each over `upstream`: the ordinary list,
/// a `[[forward]]` for `example.com`, and the chase out of a local zone, whose alias
/// `away.example.test` leads to `outside.example.com`. With the name each one is asked.
fn routes(upstream: &Upstream) -> Vec<(&'static str, DnsService, &'static str)> {
    let socket = socket_at(&upstream.addresses()[0]);
    vec![
        (
            "the ordinary list",
            serving(zoned(), vec![upstream.clone()]),
            "www.example.com",
        ),
        (
            "a forward",
            forwarding_suffixes(
                zoned(),
                vec![forward_to("example.com", socket)],
                vec![nobody()],
            ),
            "www.example.com",
        ),
        (
            "the chase out of a zone",
            serving(zoned(), vec![upstream.clone()]),
            "away.example.test",
        ),
    ]
}

/// An upstream on a port nobody answers, for a route the query must not take.
fn nobody() -> Upstream {
    Upstream::udp([std::net::SocketAddr::from(([127, 0, 0, 1], 9))])
}

/// Each forwarding route answers SERVFAIL with code 0 and its fixed text where the only
/// upstream's answer is an alias that owns an address. The upstream is asked once: the
/// resolution asks no address twice for such an answer, and the failure cache answers the
/// next query, with no code, as a cached failure does. A query with no OPT record gets no
/// code at all. The chase keeps the alias of the zone in front of the SERVFAIL, which is the
/// zone's own data. The readable twin answers on every route. Found by review.
#[tokio::test]
async fn every_route_that_forwards_refuses_an_answer_it_cannot_walk() {
    for (owner, zone_alias) in [("www.example.com", 0), ("outside.example.com", 1)] {
        let (upstream, asked) = answering_upstream(crowded(owner)).await;
        for (route, service, name) in routes(&upstream) {
            if (name == "away.example.test") != (zone_alias == 1) {
                continue;
            }
            let before = asked.load(Ordering::Relaxed);
            let query = query_with_edns(&wire_of(name), RecordType::A, 1232);
            let message = answer_from(&service, &query).await;
            assert_eq!((message.rcode(), codes(&message)), refused(), "{route}");
            assert_eq!(message.answers.len(), zone_alias, "{route}");
            assert!(!message.flags.authentic_data(), "{route}");
            assert_eq!(asked.load(Ordering::Relaxed), before + 1, "{route}");
            let cached = answer_from(&service, &query).await;
            assert_eq!(
                (cached.rcode(), codes(&cached)),
                (Rcode::SERVFAIL, Vec::new()),
                "{route}: the failure cache"
            );
            assert_eq!(asked.load(Ordering::Relaxed), before + 1, "{route}");
        }
        let (upstream, _) = answering_upstream(crowded(owner)).await;
        for (route, service, name) in routes(&upstream) {
            if (name == "away.example.test") != (zone_alias == 1) {
                continue;
            }
            let message = answer_from(&service, &query_for(&wire_of(name), RecordType::A)).await;
            assert_eq!(message.rcode(), Rcode::SERVFAIL, "{route}");
            assert!(message.edns.is_none(), "{route}: a code with no OPT record");
        }
        let (upstream, _) = answering_upstream(readable(owner)).await;
        for (route, service, name) in routes(&upstream) {
            if (name == "away.example.test") != (zone_alias == 1) {
                continue;
            }
            let query = query_with_edns(&wire_of(name), RecordType::A, 1232);
            let message = answer_from(&service, &query).await;
            assert_eq!(
                (message.rcode(), message.answers.len()),
                (Rcode::NOERROR, 2 + zone_alias),
                "{route}: the readable twin"
            );
            assert!(codes(&message).is_empty(), "{route}");
        }
    }
}

/// A DNAME at `example` whose rewrite of `www.example` passes 255 octets: a target of 252
/// octets on the wire, and `www` in front of it.
fn overflowing_dname() -> Record<'static> {
    let label = |length: usize| "a".repeat(length);
    let target = format!("{}.{}.{}.{}", label(63), label(63), label(63), label(58));
    dname_record("example", &target)
}

/// An alias that owns an address too, each set signed.
fn signed_crowded(example: &resolver::testing::Signed) -> Vec<Record<'static>> {
    let mut records = example.sign(vec![alias("www.example", "t.example")]);
    records.extend(example.sign(vec![address_of("www.example", [198, 51, 100, 1])]));
    records
}

/// An address below a DNAME whose rewrite of the name is too long, each set signed.
fn signed_overflow(example: &resolver::testing::Signed) -> Vec<Record<'static>> {
    let mut records = example.sign(vec![overflowing_dname()]);
    records.extend(example.sign(vec![address_of("www.example", [198, 51, 100, 1])]));
    records
}

/// A validating route reads the shape before it validates. Each set of the answer is signed
/// by a key of a secure zone, so validation would call it Secure, and the answer still
/// says two things about one name: an alias that owns an address, or an address below a
/// DNAME whose rewrite is too long. A client with DO and one with CD as well get SERVFAIL
/// with code 0 alone: no validation code, no AD, and no held data for CD. Found by review.
#[tokio::test]
async fn a_validating_route_refuses_a_signed_answer_it_cannot_walk() {
    let plain = query_with_dnssec_ok(&wire_of("www.example"), RecordType::A);
    let mut checking_disabled = plain.clone();
    checking_disabled[3] |= 0x10;
    let shapes: [fn(&resolver::testing::Signed) -> Vec<Record<'static>>; 2] =
        [signed_crowded, signed_overflow];
    // A service of its own for each query, so the second reads no cached failure.
    for (shape, records) in shapes.into_iter().enumerate() {
        for query in [plain.clone(), checking_disabled.clone()] {
            let (service, _) = signed_forwarding(records).await;
            let message = answer_from(&service, &query).await;
            assert_eq!(
                (message.rcode(), codes(&message)),
                refused(),
                "shape {shape}"
            );
            assert!(message.answers.is_empty(), "shape {shape}");
            assert!(!message.flags.authentic_data(), "shape {shape}");
        }
    }
}

/// An upstream that answers each question of `table` with its records in the answer
/// section, an NSEC among them, and NXDOMAIN any other question.
async fn answering_table(
    table: std::collections::HashMap<(String, RecordType), Vec<Record<'static>>>,
) -> Upstream {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let question = &query.questions[0];
            let key = (question.name.to_string().to_lowercase(), question.qtype);
            let mut reply = Message::response_to(&query, 1232).into_owned();
            match table.get(&key) {
                Some(records) => reply.answers = records.clone(),
                None => reply.set_rcode(Rcode::NXDOMAIN),
            }
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    Upstream::udp([local])
}

/// A signed NSEC at a name below a DNAME is an answer no zone gives, because the name is in
/// no zone: below a DNAME whose rewrite is too long, and below one that rewrites the name,
/// with the CNAME it implies. A question for the NSEC type and one for every type, with DO
/// and with CD as well, get SERVFAIL with code 0 alone, no AD and no records. The first
/// version allowed the NSEC there as it is allowed beside an ordinary CNAME, so each set
/// validated, and the answer was served with AD. Found by review.
#[tokio::test]
async fn a_signed_nsec_below_a_dname_is_refused() {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let nsec = Record {
        name: name_of("www.example"),
        class: Class::IN,
        ttl: Ttl::new(300).expect("a lifetime this test wrote"),
        rdata: RData::Nsec(dns_proto::Nsec {
            next_domain_name: name_of("z.example"),
            type_bit_maps: dns_proto::TypeBitmap::from_types(&[
                RecordType::NSEC,
                RecordType::RRSIG,
            ]),
        }),
    };
    let mut overflowing = example.sign(vec![overflowing_dname()]);
    overflowing.extend(example.sign(vec![nsec.clone()]));
    let mut rewriting = example.sign(vec![dname_record("example", "other.test")]);
    rewriting.extend(example.sign(vec![alias("www.example", "www.other.test")]));
    rewriting.extend(example.sign(vec![nsec]));
    for answer in [overflowing, rewriting] {
        let mut table = std::collections::HashMap::new();
        table.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
        table.insert(
            ("example.".to_string(), RecordType::DS),
            root.sign(vec![example.ds()]),
        );
        table.insert(
            ("example.".to_string(), RecordType::DNSKEY),
            example.key_set(),
        );
        for qtype in [RecordType::NSEC, RecordType::ANY] {
            table.insert(("www.example.".to_string(), qtype), answer.clone());
        }
        for qtype in [RecordType::NSEC, RecordType::ANY] {
            let plain = query_with_dnssec_ok(&wire_of("www.example"), qtype);
            let mut checking_disabled = plain.clone();
            checking_disabled[3] |= 0x10;
            for query in [plain, checking_disabled] {
                // A service of its own for each query, so none reads a cached failure.
                let service = DnsService::new().built_with(Settings {
                    forwarding: Forwarding::to(vec![answering_table(table.clone()).await]),
                    dnssec: Some(validating(root.anchor())),
                    ..settings()
                });
                let message = answer_from(&service, &query).await;
                assert_eq!((message.rcode(), codes(&message)), refused(), "{qtype}");
                assert!(message.answers.is_empty(), "{qtype}");
                assert!(!message.flags.authentic_data(), "{qtype}");
            }
        }
    }
}

/// An address below a DNAME whose rewrite of the name passes 255 octets is an answer that
/// says two things, and no upstream gives it: SERVFAIL with code 0, and the next query
/// reads the failure cache, so the address is never stored as the answer. The DNAME alone,
/// under YXDOMAIN as a server sends it (RFC 6672 section 2.2), is an answer and reaches the
/// client. The first version read the name as one with no alias, and served and stored the
/// address. Found by review.
#[tokio::test]
async fn an_address_below_a_dname_that_overflows_is_refused() {
    let label = |length: usize| "a".repeat(length);
    let target = format!("{}.{}.{}.{}", label(63), label(63), label(63), label(58));
    let dname = dname_record("example.com", &target);
    let query = query_with_edns(&wire_of("www.example.com"), RecordType::A, 1232);
    let (upstream, asked) = answering_upstream(vec![
        dname.clone(),
        address_of("www.example.com", [198, 51, 100, 1]),
    ])
    .await;
    let service = serving(zoned(), vec![upstream]);
    let message = answer_from(&service, &query).await;
    assert_eq!((message.rcode(), codes(&message)), refused());
    assert!(message.answers.is_empty());
    let cached = answer_from(&service, &query).await;
    assert_eq!((cached.rcode(), cached.answers.len()), (Rcode::SERVFAIL, 0));
    assert_eq!(asked.load(Ordering::Relaxed), 1);

    let (upstream, _) = failing_upstream(Rcode::YXDOMAIN, vec![dname]).await;
    let service = serving(zoned(), vec![upstream]);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::YXDOMAIN);
}

/// An answer under YXDOMAIN is read as one under NOERROR is, because its records are
/// validated and served. A crowded one from the first upstream asks the second, whose clean
/// answer is the client's, and one from the only upstream answers SERVFAIL with code 0. The
/// first version read NOERROR and NXDOMAIN alone, and served the crowded YXDOMAIN. Found by
/// review.
#[tokio::test]
async fn an_answer_under_yxdomain_is_walked_too() {
    let query = query_with_edns(&wire_of("www.example.com"), RecordType::A, 1232);
    let (first, broken) = failing_upstream(Rcode::YXDOMAIN, crowded("www.example.com")).await;
    let (second, clean) = answering_upstream(readable("www.example.com")).await;
    let service = serving(zoned(), vec![first, second]);
    let message = answer_from(&service, &query).await;
    assert_eq!(
        (message.rcode(), message.answers.len()),
        (Rcode::NOERROR, 2)
    );
    assert_eq!(
        (
            broken.load(Ordering::Relaxed),
            clean.load(Ordering::Relaxed)
        ),
        (1, 1)
    );

    let (only, _) = failing_upstream(Rcode::YXDOMAIN, crowded("www.example.com")).await;
    let service = serving(zoned(), vec![only]);
    let message = answer_from(&service, &query).await;
    assert_eq!((message.rcode(), codes(&message)), refused());
    assert!(message.answers.is_empty());
}

/// A root that primes with one server, answers an alias that owns an address for a name
/// under `crowded.test`, and the readable twin for any other name.
async fn root() -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let question = query.questions[0].clone().into_owned();
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.flags = reply.flags.with_authoritative(true);
            let owner = question.name.to_string();
            if question.name.is_root() && question.qtype == RecordType::NS {
                let ttl = Ttl::new(300).unwrap();
                reply.answers.push(Record::new(
                    Name::root(),
                    Class::IN,
                    ttl,
                    RData::Ns(name_of("a.root-servers.net")),
                ));
                reply.additionals.push(Record::new(
                    name_of("a.root-servers.net"),
                    Class::IN,
                    ttl,
                    RData::A(ROOT),
                ));
            } else if question.name.is_subdomain_of(&name_of("crowded.test")) {
                reply.answers = crowded(&owner);
            } else {
                reply.answers = readable(&owner);
            }
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    local
}

/// The documentation address the root of [`root`] is named by.
const ROOT: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 0, 2, 1);

/// The walk asks the one server of the root, whose answer is broken, and answers SERVFAIL
/// with code 0. The readable twin answers.
#[tokio::test]
async fn the_walk_refuses_an_answer_it_cannot_walk() {
    let walk = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(vec![std::net::IpAddr::V4(ROOT)])
    .with_route(std::net::IpAddr::V4(ROOT), root().await);
    let service = DnsService::new().built_with(Settings {
        walk: Some(WalkBase::Root(walk)),
        ..settings()
    });
    let broken = query_with_edns(&wire_of("www.crowded.test"), RecordType::A, 1232);
    let message = answer_from(&service, &broken).await;
    assert_eq!((message.rcode(), codes(&message)), refused());
    assert!(message.answers.is_empty());
    let clean = query_with_edns(&wire_of("www.clean.test"), RecordType::A, 1232);
    let message = answer_from(&service, &clean).await;
    assert_eq!(
        (message.rcode(), message.answers.len()),
        (Rcode::NOERROR, 2)
    );
}
