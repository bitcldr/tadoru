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
/// NXDOMAIN there or a NODATA there, answers no question of the forward, with validation off.
/// The server keeps the alias alone and asks the router, so the client of the outside name gets
/// the router's TXT, and a question for that name goes to the router's part, which the chase
/// filled: the router hears one question. TXT, because the check of rebinding refuses such an
/// alias for a question that carries an address. Nothing of the half of the ordinary route is
/// cached, so the second question of the outside name asks the upstream again. The first version
/// answered the forward from the shared part, and the router was never asked. Found by review.
/// Break: keep the filter of the validator in `Forwarder::judge`, and the outside client gets
/// the upstream's TXT, or its denial.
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
        let chased = answer_from(&service, &outside).await;
        assert_eq!(chased.rcode(), Rcode::NOERROR, "{label}");
        assert_eq!(
            chased
                .answers
                .iter()
                .map(|record| record.rdata.clone())
                .collect::<Vec<_>>(),
            [
                RData::Cname(name_of("printer.home.lan")),
                text_at("printer.home.lan", "router").rdata
            ],
            "{label}"
        );
        let message = answer_from(
            &service,
            &query_for(&wire_of("printer.home.lan"), RecordType::TXT),
        )
        .await;
        assert_eq!(message.rcode(), Rcode::NOERROR, "{label}");
        assert_eq!(
            data_in(&message),
            [text_at("printer.home.lan", "router").rdata],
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
            2,
            "{label}: the half of the ordinary route is not cached"
        );
    }
}

/// A forward and a forward below it are two parts, both at epoch 0. The parent's chain into
/// the child's suffix is cut there, and the child answers the name: the operator sent that
/// suffix to the child, so the parent's word about it is not used. So the client of the parent's
/// name gets the child's address, not the parent's, and the child hears one question, which then
/// answers its own name from its part. The parent's half is not cached, so its name asks it again.
/// A denial of the parent through the same alias goes to the child as well. The parent still
/// answers the rest of its suffix. Public addresses, because the check of rebinding refuses a
/// private one that the parent gives for a name of the child. Found by review. Break: read only
/// the ordinary route as the first route of the rule of a forward, and the client gets the
/// parent's address, and the parent's denial.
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
            ("gone.home.lan", RecordType::A),
            (
                Rcode::NXDOMAIN,
                vec![alias("gone.home.lan", "box.lab.home.lan")],
                vec![soa_at("home.lan")],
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
    let gone = query_for(&wire_of("gone.home.lan"), RecordType::A);
    assert_eq!(
        address_in(&answer_from(&service, &x).await),
        Some([198, 51, 100, 7])
    );
    for _ in 0..2 {
        assert_eq!(
            address_in(&answer_from(&service, &boxed).await),
            Some([198, 51, 100, 7])
        );
    }
    let denied = answer_from(&service, &gone).await;
    assert_eq!(
        (denied.rcode(), address_in(&denied)),
        (Rcode::NOERROR, Some([198, 51, 100, 7])),
        "the parent's denial at the child's name"
    );
    assert_eq!(heard_in(&child_log, "box.lab.home.lan.", RecordType::A), 1);
    let other = query_for(&wire_of("other.home.lan"), RecordType::A);
    assert_eq!(
        address_in(&answer_from(&service, &other).await),
        Some([198, 51, 100, 9])
    );
    answer_from(&service, &x).await;
    assert_eq!(
        heard_in(&parent_log, "x.home.lan.", RecordType::A),
        2,
        "the parent's half is not cached"
    );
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

/// The address the ordinary upstream gives a name of a forward, which is not its to give.
const OUTSIDE: [u8; 4] = [198, 51, 100, 1];
/// The address the forward gives its own name.
const INSIDE: [u8; 4] = [198, 51, 100, 2];

/// A service without validation, whose ordinary upstream answers `table`, with a
/// `[[forward]]` for `home.lan` that keeps the check of rebinding, to a router that answers
/// `printer.home.lan` and `f.home.lan` with [`INSIDE`]. With the logs of the upstream and the
/// router.
#[allow(clippy::type_complexity)]
async fn forged_by(
    table: Vec<((&str, RecordType), Said)>,
) -> (
    DnsService,
    Arc<Mutex<Vec<(String, RecordType)>>>,
    Arc<Mutex<Vec<(String, RecordType)>>>,
) {
    let (ordinary, ordinary_log) = routed(table).await;
    let inside = |owner: &str| (Rcode::NOERROR, vec![address_of(owner, INSIDE)], Vec::new());
    let (router, router_log) = routed(vec![
        (
            ("printer.home.lan", RecordType::A),
            inside("printer.home.lan"),
        ),
        (("f.home.lan", RecordType::A), inside("f.home.lan")),
    ])
    .await;
    let service = forwarding_suffixes(
        zoned(),
        vec![forward_to("home.lan", socket_at(&router.addresses()[0]))],
        vec![ordinary],
    );
    (service, ordinary_log, router_log)
}

/// The data of the answer section of `message`.
fn data_in(message: &Message<'_>) -> Vec<RData<'static>> {
    message
        .answers
        .iter()
        .map(|record| record.rdata.clone().into_owned())
        .collect()
}

/// The test of the line without validation. The ordinary upstream answers its alias into
/// `home.lan` with an address there. That address is not its to give: the client gets the
/// alias and the forward's address, with no AD. The alias question is not cached, so a second
/// one asks the upstream again, and the target comes from the forward's part. A client with RD
/// clear finds no cached answer for the alias and gets REFUSED with code 20. A name that no
/// forward owns keeps the upstream's target, on the same service, and is cached. Breaks: keep
/// the filter of the validator in `Forwarder::judge`, and the client gets the upstream's
/// address. Fire the rule on every crossing, or on every chain of a server with a forward, and
/// the public name asks the upstream again, or fails.
#[tokio::test]
async fn without_validation_an_answered_alias_into_a_forward_takes_its_target() {
    let (service, ordinary_log, router_log) = forged_by(vec![
        (
            ("alias.example", RecordType::A),
            (
                Rcode::NOERROR,
                vec![
                    alias("alias.example", "printer.home.lan"),
                    address_of("printer.home.lan", OUTSIDE),
                ],
                Vec::new(),
            ),
        ),
        (
            ("public.example", RecordType::A),
            (
                Rcode::NOERROR,
                vec![
                    alias("public.example", "www.example.com"),
                    address_of("www.example.com", OUTSIDE),
                ],
                Vec::new(),
            ),
        ),
    ])
    .await;
    let asked = query_for(&wire_of("alias.example"), RecordType::A);
    for _ in 0..2 {
        let answer = answer_from(&service, &asked).await;
        assert_eq!(answer.rcode(), Rcode::NOERROR);
        assert!(!answer.flags.authentic_data());
        assert_eq!(
            data_in(&answer),
            [
                RData::Cname(name_of("printer.home.lan")),
                RData::A(INSIDE.into())
            ]
        );
    }
    assert_eq!(heard_in(&router_log, "printer.home.lan.", RecordType::A), 1);
    assert_eq!(heard_in(&ordinary_log, "alias.example.", RecordType::A), 2);
    let mut cached_only = query_with_edns(&wire_of("alias.example"), RecordType::A, 1232);
    cached_only[2] = 0x00;
    let refused = answer_from(&service, &cached_only).await;
    assert_eq!(refused.rcode(), Rcode::REFUSED);
    assert_eq!(super::extended_errors::codes(&refused), [20]);
    let public = query_for(&wire_of("public.example"), RecordType::A);
    for _ in 0..2 {
        assert_eq!(
            data_in(&answer_from(&service, &public).await),
            [
                RData::Cname(name_of("www.example.com")),
                RData::A(OUTSIDE.into())
            ]
        );
    }
    assert_eq!(
        heard_in(&ordinary_log, "public.example.", RecordType::A),
        1,
        "cached"
    );
}

/// A DNAME of the ordinary upstream that makes several steps of one record, then an alias into
/// `home.lan`: the exit is read along the steps, not along the records, so the forward answers.
/// Break: bound the scan by the count of records, and the client gets the upstream's address.
#[tokio::test]
async fn without_validation_a_dname_of_several_steps_leads_into_the_forward() {
    let dname = Record {
        name: name_of("a.example"),
        class: Class::IN,
        ttl: Ttl::new(300).unwrap(),
        rdata: RData::Dname(name_of("example")),
    };
    let (service, _, router_log) = forged_by(vec![(
        ("www.a.a.a.example", RecordType::A),
        (
            Rcode::NOERROR,
            vec![
                dname,
                alias("www.example", "printer.home.lan"),
                address_of("printer.home.lan", OUTSIDE),
            ],
            Vec::new(),
        ),
    )])
    .await;
    let answer = answer_from(
        &service,
        &query_for(&wire_of("www.a.a.a.example"), RecordType::A),
    )
    .await;
    assert_eq!(answer.rcode(), Rcode::NOERROR, "{answer:?}");
    assert_eq!(address_in(&answer), Some(INSIDE), "{answer:?}");
    assert_eq!(heard_in(&router_log, "printer.home.lan.", RecordType::A), 1);
}

/// A loop of the ordinary upstream through a name of the forward, without validation:
/// `q.example -> f.home.lan -> t.example -> f.home.lan`. The exit is read before the end of
/// the chain, so the loop is cut at the forward's name, and nothing of it is cached. A later
/// answer of `t.example` into the shared part leads no second question of `q.example` there.
/// Break: read the end of the chain before the exit, and the loop's links go into the cache, so
/// the second question leads through `t.example` to its address.
#[tokio::test]
async fn without_validation_a_loop_through_a_forward_is_cut_there() {
    let (service, ordinary_log, router_log) = forged_by(vec![
        (
            ("q.example", RecordType::A),
            (
                Rcode::NOERROR,
                vec![
                    alias("q.example", "f.home.lan"),
                    alias("f.home.lan", "t.example"),
                    alias("t.example", "f.home.lan"),
                ],
                Vec::new(),
            ),
        ),
        (
            ("t.example", RecordType::A),
            (
                Rcode::NOERROR,
                vec![address_of("t.example", OUTSIDE)],
                Vec::new(),
            ),
        ),
    ])
    .await;
    let q = query_for(&wire_of("q.example"), RecordType::A);
    let want = [RData::Cname(name_of("f.home.lan")), RData::A(INSIDE.into())];
    assert_eq!(data_in(&answer_from(&service, &q).await), want);
    let t = query_for(&wire_of("t.example"), RecordType::A);
    assert_eq!(address_in(&answer_from(&service, &t).await), Some(OUTSIDE));
    assert_eq!(data_in(&answer_from(&service, &q).await), want);
    assert_eq!(heard_in(&ordinary_log, "q.example.", RecordType::A), 2);
    assert_eq!(heard_in(&router_log, "f.home.lan.", RecordType::A), 1);
    let at =
        tadoru_core::CacheKey::new(name_of("f.home.lan"), Class::IN, service.cache_generation());
    assert!(
        service
            .cache()
            .get(&at, RecordType::CNAME, std::time::Instant::now())
            .is_none(),
        "a link of the loop at the forward's name is in the shared part"
    );
}

/// Questions of ANY, RRSIG and CNAME over TCP, without validation, where the scrub keeps every
/// record of the names that the chain reads. The client gets the alias alone, and the forward
/// is not asked. Break: no cut for ANY and RRSIG, and the client gets the upstream's address at
/// the forward's name over TCP.
#[tokio::test]
async fn without_validation_any_over_tcp_keeps_the_alias_alone() {
    let said = || {
        (
            Rcode::NOERROR,
            vec![
                alias("q.example", "printer.home.lan"),
                address_of("printer.home.lan", OUTSIDE),
            ],
            Vec::new(),
        )
    };
    let qtypes = [RecordType::ANY, RecordType::RRSIG, RecordType::CNAME];
    let (service, _, router_log) =
        forged_by(qtypes.map(|qtype| (("q.example", qtype), said())).to_vec()).await;
    for qtype in qtypes {
        let mut out = Vec::new();
        service
            .handle(
                &query_for(&wire_of("q.example"), qtype),
                context(Transport::Tcp),
                &mut out,
            )
            .await;
        let answer = Message::parse(&out).expect("a response");
        assert_eq!(answer.rcode(), Rcode::NOERROR, "{qtype}");
        assert_eq!(
            data_in(&answer),
            [RData::Cname(name_of("printer.home.lan"))],
            "{qtype}"
        );
    }
    assert!(
        router_log.lock().unwrap().is_empty(),
        "the forward was asked"
    );
}

/// A DNAME of the ordinary upstream that leads into the name of a forward and still rewrites that
/// name, without validation: `a.example DNAME example`, asked for `www.a.a.example`, steps to
/// `www.a.example`, which the forward owns, and the same DNAME rewrites it again. The answer fails
/// closed with SERVFAIL, the router is not asked, and a second question gets the same SERVFAIL.
/// Break: drop the test of
/// `AliasExit::rewritten_in` in `Forwarder::judge`, and the router's address goes out behind the
/// DNAME that contradicts it.
#[tokio::test]
async fn without_validation_a_dname_that_still_rewrites_a_forward_fails_closed() {
    let dname = Record {
        name: name_of("a.example"),
        class: Class::IN,
        ttl: Ttl::new(300).unwrap(),
        rdata: RData::Dname(name_of("example")),
    };
    let (ordinary, ordinary_log) = routed(vec![(
        ("www.a.a.example", RecordType::A),
        (
            Rcode::NOERROR,
            vec![dname, address_of("www.example", OUTSIDE)],
            Vec::new(),
        ),
    )])
    .await;
    let (router, router_log) = routed(vec![(
        ("www.a.example", RecordType::A),
        (
            Rcode::NOERROR,
            vec![address_of("www.a.example", INSIDE)],
            Vec::new(),
        ),
    )])
    .await;
    let service = forwarding_suffixes(
        zoned(),
        vec![forward_to(
            "www.a.example",
            socket_at(&router.addresses()[0]),
        )],
        vec![ordinary],
    );
    let asked = query_for(&wire_of("www.a.a.example"), RecordType::A);
    for _ in 0..2 {
        let answer = answer_from(&service, &asked).await;
        assert_eq!(answer.rcode(), Rcode::SERVFAIL, "{answer:?}");
        assert!(answer.answers.is_empty(), "{answer:?}");
    }
    assert_eq!(
        heard_in(&ordinary_log, "www.a.a.example.", RecordType::A),
        1,
        "the second question gets the failure the first one left"
    );
    assert!(
        router_log.lock().unwrap().is_empty(),
        "the forward was asked"
    );
}
