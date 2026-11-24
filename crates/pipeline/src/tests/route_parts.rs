use super::*;

/// The address a router behind `home.lan` gives `www.example`, which the signed public
/// zone does not.
const FORGED: [u8; 4] = [192, 0, 2, 66];
/// The address of `www.example` in the signed public zone.
const REAL: [u8; 4] = [192, 0, 2, 7];

/// The address in the first address record of `message`.
fn address_in(message: &Message<'_>) -> Option<[u8; 4]> {
    message
        .answers
        .iter()
        .find_map(|record| match &record.rdata {
            RData::A(address) => Some(address.octets()),
            _ => None,
        })
}

/// How often `log` heard a question for `name` of `qtype`.
fn heard_in(log: &Mutex<Vec<(String, RecordType)>>, name: &str, qtype: RecordType) -> usize {
    log.lock()
        .unwrap()
        .iter()
        .filter(|(asked, rtype)| asked == name && *rtype == qtype)
        .count()
}

/// A server that validates, whose ordinary upstream serves the signed public zone
/// `example`, and a `[[forward]]` for `home.lan` with `dnssec = "insecure"` to a router.
/// The router answers `x.home.lan` with an alias to `www.example` and a forged address
/// there, unsigned. With the logs of the upstream and the router.
#[allow(clippy::type_complexity)]
async fn behind_a_router() -> (
    Settings,
    Arc<Mutex<Vec<(String, RecordType)>>>,
    Arc<Mutex<Vec<(String, RecordType)>>>,
) {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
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
    table.insert(
        ("www.example.".to_string(), RecordType::A),
        example.sign(vec![address_of("www.example", REAL)]),
    );
    let (public, public_log) = scripted_upstream(table).await;
    let mut routed = std::collections::HashMap::new();
    routed.insert(
        ("x.home.lan.".to_string(), RecordType::A),
        vec![
            alias("x.home.lan", "www.example"),
            address_of("www.example", FORGED),
        ],
    );
    let (router, router_log) = scripted_upstream(routed).await;
    let settings = Settings {
        forwarding: Forwarding::to(vec![public]),
        forwards: tadoru_core::Forwards::of(vec![tadoru_core::Forward::new(
            name_of("home.lan"),
            tadoru_core::Forwarder::Plain(socket_at(&router.addresses()[0])),
            Vec::new(),
            tadoru_core::Dnssec::Insecure { note: None },
            false,
        )]),
        recursion: everybody(),
        dnssec: Some(validating(root.anchor())),
        ..settings()
    };
    (settings, public_log, router_log)
}

/// `bytes`, a snapshot of version 5, as the build before wrote it: version 4, with the
/// names of each forward in the shared part, which is where a forward that did not validate
/// kept them, and sealed again.
fn as_version_4(bytes: &[u8]) -> Vec<u8> {
    let mut read = cache::snapshot::decode(bytes).expect("a snapshot");
    for block in &mut read.blocks {
        block.forward = None;
    }
    let mut body = cache::snapshot::encode(&read);
    body.truncate(body.len() - 32);
    body[4..6].copy_from_slice(&4u16.to_le_bytes());
    let checksum = blake3::hash(&body);
    body.extend_from_slice(checksum.as_bytes());
    body
}

/// A router behind a forward that does not validate answers a name of its suffix with an
/// alias to a name of a signed public zone and a forged address there. That answer stays in
/// the part of the forward. A client of the ordinary route that asks for the public name
/// gets the validated address with AD, from the upstream, and not the router's address,
/// unchecked, from the cache. The same holds after a restart that loads the snapshot, in
/// which the names of the forward sit in its part, and the router's own name answers from
/// it. A file of version 4, which kept those names in the shared part, is refused, and the
/// public name is validated again. The first version gave the forward the shared part, so
/// the router's address answered every client, a validating server served it unchecked, and
/// a snapshot kept it across a restart. Found by review.
#[tokio::test]
async fn a_routers_answer_never_answers_the_ordinary_route() {
    let (settings, public_log, router_log) = behind_a_router().await;
    let service = DnsService::new().built_with(settings);
    // Without DO: a route that does not validate stores nothing for a query with DO or CD.
    let inside = query_for(&wire_of("x.home.lan"), RecordType::A);
    let public = query_with_dnssec_ok(&wire_of("www.example"), RecordType::A);
    let routed = answer_from(&service, &inside).await;
    assert_eq!(address_in(&routed), Some(FORGED), "the router's own answer");
    let bytes = service.cache_snapshot().expect("store_names is on");
    let read = cache::snapshot::decode(&bytes).expect("a snapshot");
    let forwards: Vec<_> = read
        .blocks
        .iter()
        .filter(|block| block.name == name_of("www.example"))
        .map(|block| block.forward.clone())
        .collect();
    assert_eq!(
        forwards,
        [Some(name_of("home.lan"))],
        "the part of the router's answer"
    );

    let checked = |message: &Message<'_>, at: &str| {
        assert_eq!(address_in(message), Some(REAL), "{at}");
        assert!(message.flags.authentic_data(), "{at}: no AD");
    };
    checked(&answer_from(&service, &public).await, "live");
    assert_eq!(heard_in(&public_log, "www.example.", RecordType::A), 1);

    let loaded = DnsService::new().built_with(service.settings());
    loaded
        .restore_cache(bytes.clone(), || true)
        .expect("a load");
    assert_eq!(
        address_in(&answer_from(&loaded, &inside).await),
        Some(FORGED)
    );
    assert_eq!(
        heard_in(&router_log, "x.home.lan.", RecordType::A),
        1,
        "the router's name from the snapshot"
    );
    checked(&answer_from(&loaded, &public).await, "after a load");

    let old = DnsService::new().built_with(service.settings());
    assert!(matches!(
        old.restore_cache(as_version_4(&bytes), || true),
        Err(RestoreProblem::Unreadable(
            cache::snapshot::SnapshotProblem::Version { found: 4 }
        ))
    ));
    checked(
        &answer_from(&old, &public).await,
        "after a file of version 4",
    );
}

/// What one question of [`routed`] gets: the response code, the answer section and the
/// authority section.
type Said = (Rcode, Vec<Record<'static>>, Vec<Record<'static>>);

/// An upstream that answers each question of `table` as it says, and SERVFAIL any other,
/// with the log of what it was asked.
async fn routed(
    table: Vec<((&str, RecordType), Said)>,
) -> (Upstream, Arc<Mutex<Vec<(String, RecordType)>>>) {
    routed_until(table, Arc::default()).await
}

/// The same, which says nothing at all once `quiet` is set.
async fn routed_until(
    table: Vec<((&str, RecordType), Said)>,
    quiet: Arc<std::sync::atomic::AtomicBool>,
) -> (Upstream, Arc<Mutex<Vec<(String, RecordType)>>>) {
    let table: std::collections::HashMap<(String, RecordType), Said> = table
        .into_iter()
        .map(|((name, qtype), said)| ((format!("{name}."), qtype), said))
        .collect();
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let asked: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
    let log = Arc::clone(&asked);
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
            log.lock().unwrap().push(key.clone());
            if quiet.load(Ordering::SeqCst) {
                continue;
            }
            let mut reply = Message::response_to(&query, 1232).into_owned();
            match table.get(&key) {
                Some((rcode, answers, authorities)) => {
                    reply.set_rcode(*rcode);
                    reply.answers = answers.clone();
                    reply.authorities = authorities.clone();
                }
                None => reply.set_rcode(Rcode::SERVFAIL),
            }
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (Upstream::udp([local]), asked)
}

/// The SOA of the zone at `apex`.
fn soa_at(apex: &str) -> Record<'static> {
    Record::new(
        name_of(apex),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Soa(dns_proto::Soa {
            mname: name_of(&format!("ns.{apex}")),
            rname: name_of(&format!("admin.{apex}")),
            serial: dns_proto::Serial::new(1),
            refresh: 1,
            retry: 1,
            expire: 1,
            minimum: 300,
        }),
    )
}

/// An upstream on a port nobody answers, for a route the questions must not take.
fn nowhere() -> Upstream {
    Upstream::udp([std::net::SocketAddr::from(([127, 0, 0, 1], 9))])
}

/// A TXT record of one string.
fn text_at(owner: &str, text: &str) -> Record<'static> {
    let mut bytes = vec![u8::try_from(text.len()).unwrap()];
    bytes.extend_from_slice(text.as_bytes());
    Record::new(
        name_of(owner),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Txt(dns_proto::TxtData::new(&bytes).unwrap().into_owned()),
    )
}

/// The service of an ordinary upstream and a router behind `[[forward]] home.lan`, which
/// does not validate, as no route of a server without validation does.
fn split(ordinary: Upstream, router: &Upstream) -> DnsService {
    forwarding_suffixes(
        zoned(),
        vec![forward_to_router(
            "home.lan",
            socket_at(&router.addresses()[0]),
        )],
        vec![ordinary],
    )
}

/// A router's answer for a name of its suffix, with an alias to a public name and an
/// address there, an NXDOMAIN there or a NODATA there, answers that name for nobody but the
/// forward. A client of the ordinary route that asks for the public name gets the answer of
/// the ordinary upstream. The router's own name answers from its part of the cache, so the
/// router is asked once. The first version kept the router's sets and denials in the shared
/// part. Found by review.
#[tokio::test]
async fn a_routers_alias_answers_the_public_name_for_nobody() {
    let alias_to = |target: &str| alias("x.home.lan", target);
    let soa = vec![soa_at("example.com")];
    let cases: [(&str, Said); 3] = [
        (
            "www.example.com",
            (
                Rcode::NOERROR,
                vec![
                    alias_to("www.example.com"),
                    address_of("www.example.com", [192, 0, 2, 66]),
                ],
                Vec::new(),
            ),
        ),
        (
            "gone.example.com",
            (
                Rcode::NXDOMAIN,
                vec![alias_to("gone.example.com")],
                soa.clone(),
            ),
        ),
        (
            "empty.example.com",
            (Rcode::NOERROR, vec![alias_to("empty.example.com")], soa),
        ),
    ];
    for (public, said) in cases {
        let (router, router_log) = routed(vec![(("x.home.lan", RecordType::A), said)]).await;
        let (ordinary, ordinary_log) = routed(vec![(
            (public, RecordType::A),
            (
                Rcode::NOERROR,
                vec![address_of(public, [203, 0, 113, 1])],
                Vec::new(),
            ),
        )])
        .await;
        let service = split(ordinary, &router);
        let inside = query_for(&wire_of("x.home.lan"), RecordType::A);
        answer_from(&service, &inside).await;
        let message = answer_from(&service, &query_for(&wire_of(public), RecordType::A)).await;
        assert_eq!(
            (message.rcode(), address_in(&message)),
            (Rcode::NOERROR, Some([203, 0, 113, 1])),
            "{public}"
        );
        assert_eq!(
            heard_in(&ordinary_log, &format!("{public}."), RecordType::A),
            1,
            "{public}"
        );
        answer_from(&service, &inside).await;
        assert_eq!(
            heard_in(&router_log, "x.home.lan.", RecordType::A),
            1,
            "{public}: the router's own name from its part"
        );
    }
}

/// The ordinary upstream's chain into the suffix of a forward, with a record there, an
/// NXDOMAIN there or a NODATA there, answers no question of the forward. A question for
/// that name goes to the router, which answers it. TXT, because the check of rebinding
/// refuses such an alias for a question that carries an address. The ordinary route's own
/// name answers from its part of the cache. The first version answered the forward from the
/// shared part, and the router was never asked. Found by review.
#[tokio::test]
async fn the_ordinary_routes_alias_answers_no_question_of_a_forward() {
    let alias_in = alias("www.evil.example.net", "printer.home.lan");
    let soa = vec![soa_at("home.lan")];
    let cases: [Said; 3] = [
        (
            Rcode::NOERROR,
            vec![alias_in.clone(), text_at("printer.home.lan", "public")],
            Vec::new(),
        ),
        (Rcode::NXDOMAIN, vec![alias_in.clone()], soa.clone()),
        (Rcode::NOERROR, vec![alias_in], soa),
    ];
    for said in cases {
        let label = format!("{} {}", said.0, said.1.len());
        let (ordinary, ordinary_log) =
            routed(vec![(("www.evil.example.net", RecordType::TXT), said)]).await;
        let (router, router_log) = routed(vec![(
            ("printer.home.lan", RecordType::TXT),
            (
                Rcode::NOERROR,
                vec![text_at("printer.home.lan", "router")],
                Vec::new(),
            ),
        )])
        .await;
        let service = split(ordinary, &router);
        let outside = query_for(&wire_of("www.evil.example.net"), RecordType::TXT);
        answer_from(&service, &outside).await;
        let message = answer_from(
            &service,
            &query_for(&wire_of("printer.home.lan"), RecordType::TXT),
        )
        .await;
        assert_eq!(
            (message.rcode(), message.answers.clone()),
            (Rcode::NOERROR, vec![text_at("printer.home.lan", "router")]),
            "{label}"
        );
        assert_eq!(
            heard_in(&router_log, "printer.home.lan.", RecordType::TXT),
            1,
            "{label}"
        );
        answer_from(&service, &outside).await;
        assert_eq!(
            heard_in(&ordinary_log, "www.evil.example.net.", RecordType::TXT),
            1,
            "{label}: the ordinary route's own name from its part"
        );
    }
}

/// A forward and a forward below it are two parts, both at epoch 0. The parent's chain into
/// the child's suffix stays in the parent's part, and a question for the child's name goes
/// to the child, the longest suffix, which answers it, once. The parent still answers the
/// rest of its suffix. Public addresses, because the check of rebinding refuses a private
/// one that the parent gives for a name of the child. Found by review.
#[tokio::test]
async fn a_forward_inside_a_forward_keeps_its_own_part() {
    let (parent, parent_log) = routed(vec![
        (
            ("x.home.lan", RecordType::A),
            (
                Rcode::NOERROR,
                vec![
                    alias("x.home.lan", "box.lab.home.lan"),
                    address_of("box.lab.home.lan", [198, 51, 100, 66]),
                ],
                Vec::new(),
            ),
        ),
        (
            ("other.home.lan", RecordType::A),
            (
                Rcode::NOERROR,
                vec![address_of("other.home.lan", [198, 51, 100, 9])],
                Vec::new(),
            ),
        ),
    ])
    .await;
    let (child, child_log) = routed(vec![(
        ("box.lab.home.lan", RecordType::A),
        (
            Rcode::NOERROR,
            vec![address_of("box.lab.home.lan", [198, 51, 100, 7])],
            Vec::new(),
        ),
    )])
    .await;
    let service = forwarding_suffixes(
        zoned(),
        vec![
            forward_to_router("home.lan", socket_at(&parent.addresses()[0])),
            forward_to_router("lab.home.lan", socket_at(&child.addresses()[0])),
        ],
        vec![nowhere()],
    );
    let x = query_for(&wire_of("x.home.lan"), RecordType::A);
    let boxed = query_for(&wire_of("box.lab.home.lan"), RecordType::A);
    assert_eq!(
        address_in(&answer_from(&service, &x).await),
        Some([198, 51, 100, 66])
    );
    for _ in 0..2 {
        assert_eq!(
            address_in(&answer_from(&service, &boxed).await),
            Some([198, 51, 100, 7])
        );
    }
    assert_eq!(heard_in(&child_log, "box.lab.home.lan.", RecordType::A), 1);
    let other = query_for(&wire_of("other.home.lan"), RecordType::A);
    assert_eq!(
        address_in(&answer_from(&service, &other).await),
        Some([198, 51, 100, 9])
    );
    answer_from(&service, &x).await;
    assert_eq!(heard_in(&parent_log, "x.home.lan.", RecordType::A), 1);
}

/// A stale answer of a router serves the forward alone. With serve-stale on and both
/// upstreams silent, the router's own name gets its stale answer from the part of the
/// forward, and the public name its alias led to gets SERVFAIL on the ordinary route, which
/// holds nothing for it. The first version served the router's stale address for the public
/// name to every client. Found by review.
#[tokio::test]
async fn a_stale_answer_of_a_router_serves_the_forward_alone() {
    let short = |record: Record<'static>| Record {
        ttl: Ttl::new(1).unwrap(),
        ..record
    };
    let quiet = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (router, _) = routed_until(
        vec![(
            ("x.home.lan", RecordType::A),
            (
                Rcode::NOERROR,
                vec![
                    short(alias("x.home.lan", "www.example.com")),
                    short(address_of("www.example.com", [192, 0, 2, 66])),
                ],
                Vec::new(),
            ),
        )],
        Arc::clone(&quiet),
    )
    .await;
    let (ordinary, _) = routed_until(Vec::new(), Arc::clone(&quiet)).await;
    let service = split(ordinary, &router);
    let mut settings = service.settings();
    settings.forwarding.resolution = Resolution::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(200)),
        resolver::RetryPolicy {
            deadline: Duration::from_millis(300),
            max_retries: 0,
            ..resolver::RetryPolicy::default()
        },
    );
    settings.stale_wait = Duration::from_millis(100);
    let service = service.built_with(settings);
    let stale =
        cache::StaleLimits::new(Ttl::new(60).unwrap(), Ttl::new(30).unwrap()).expect("limits");
    service
        .inner
        .cache
        .reload(TtlLimits::default(), stale, Cache::DEFAULT_BYTES);
    let inside = query_for(&wire_of("x.home.lan"), RecordType::A);
    assert_eq!(
        address_in(&answer_from(&service, &inside).await),
        Some([192, 0, 2, 66])
    );
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    quiet.store(true, Ordering::SeqCst);
    let served = answer_from(&service, &inside).await;
    assert_eq!(
        (served.rcode(), address_in(&served)),
        (Rcode::NOERROR, Some([192, 0, 2, 66])),
        "the stale answer of the forward"
    );
    let public = answer_from(
        &service,
        &query_for(&wire_of("www.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(
        (public.rcode(), address_in(&public)),
        (Rcode::SERVFAIL, None),
        "the router's stale address answered the ordinary route"
    );
}

/// The browse reads a name of a forward that does not validate in the part of the forward,
/// and names the forward. A flush of the name reaches that part, so the router is asked
/// again.
#[tokio::test]
async fn a_browse_and_a_flush_reach_the_part_of_every_forward() {
    let (router, router_log) = routed(vec![(
        ("x.home.lan", RecordType::A),
        (
            Rcode::NOERROR,
            vec![address_of("x.home.lan", [10, 0, 0, 5])],
            Vec::new(),
        ),
    )])
    .await;
    let service = split(nowhere(), &router);
    let x = query_for(&wire_of("x.home.lan"), RecordType::A);
    answer_from(&service, &x).await;
    let page = cached::Page::new(100, None).unwrap();
    let survey = service.survey(&name_of("x.home.lan"), &page, Instant::now());
    assert_eq!(survey.forward, Some(name_of("home.lan")));
    let a = survey
        .entries
        .iter()
        .find(|entry| entry.rtype == RecordType::A)
        .expect("the answer of the router");
    assert_eq!(a.forward, Some(name_of("home.lan")));
    service.flush(&cached::Flush::Name(name_of("x.home.lan")));
    answer_from(&service, &x).await;
    assert_eq!(heard_in(&router_log, "x.home.lan.", RecordType::A), 2);
}
