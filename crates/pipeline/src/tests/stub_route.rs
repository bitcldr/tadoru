use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap_or_else(|| panic!("{text} is a name"))
}

/// The one server of the stubs here.
const DC1: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 0, 2, 53);

/// A server on loopback that answers every A question with `203.0.113.80`, and counts the
/// questions.
async fn dc1() -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counted.fetch_add(1, Ordering::SeqCst);
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let question = query.questions[0].clone().into_owned();
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.flags = reply.flags.with_authoritative(true);
            reply.answers.push(Record::new(
                question.name.clone(),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::A(std::net::Ipv4Addr::new(203, 0, 113, 80)),
            ));
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (local, asked)
}

/// A server on loopback that answers each A question with the address `at`.
async fn answering_with(at: std::net::Ipv4Addr) -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counted.fetch_add(1, Ordering::SeqCst);
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let question = query.questions[0].clone().into_owned();
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.flags = reply.flags.with_authoritative(true);
            reply.answers.push(Record::new(
                question.name.clone(),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::A(at),
            ));
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (local, asked)
}

/// A static stub at `apex`, on where `enabled`, whose one server is `server`, with no
/// address where it is outside the stub.
fn stub_served_by(apex: &str, server: &str, enabled: bool) -> zone::StubZone {
    let text = match server.ends_with(apex) {
        true => format!("{apex}. 300 IN NS {server}.\n{server}. 300 IN A {DC1}\n"),
        false => format!("{apex}. 300 IN NS {server}.\n"),
    };
    let servers = zone::StubServers::read(&name(apex), &text).expect("a stub this test wrote");
    zone::StubZone::new(
        zone::ZoneId::new(&apex.replace('.', "-")).expect("an id"),
        name(apex),
        enabled,
        zone::StubSource::Static(servers),
    )
    .expect("a stub zone")
}

/// A server on loopback that answers each query by `answer`, with AA set, and counts the
/// queries.
pub(super) async fn answering(
    answer: impl Fn(&Message<'_>, &mut Message<'static>) + Send + Sync + 'static,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counted.fetch_add(1, Ordering::SeqCst);
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.flags = reply.flags.with_authoritative(true);
            answer(&query, &mut reply);
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (local, asked)
}

fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
    Record::new(name(owner), Class::IN, Ttl::new(300).unwrap(), rdata)
}

/// A static stub at `apex` whose one server `dc1.<apex>` is at [`DC1`].
pub(super) fn stub(apex: &str) -> zone::StubZone {
    let text = format!("{apex}. 300 IN NS dc1.{apex}.\ndc1.{apex}. 300 IN A {DC1}\n");
    let servers = zone::StubServers::read(&name(apex), &text).expect("a stub this test wrote");
    zone::StubZone::new(
        zone::ZoneId::new(&apex.replace('.', "-")).expect("an id"),
        name(apex),
        true,
        zone::StubSource::Static(servers),
    )
    .expect("a stub zone")
}

/// The settings of a server in forward mode with no forwarder, whose stub walk sends the
/// questions for [`DC1`] to `server`, with `stubs` beside `zones`.
pub(super) fn with_stubs(
    server: SocketAddr,
    stubs: Vec<zone::StubZone>,
    zones: Arc<zone::Zones>,
) -> Settings {
    let base = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(Vec::new())
    .with_route(std::net::IpAddr::V4(DC1), server);
    let stubs = zone::Stubs::new(stubs, &zones).expect("a set of stubs");
    Settings {
        walk: Some(WalkBase::Stubs(base)),
        stubs: Arc::new(stubs),
        zones,
        ..settings()
    }
}

fn rd_clear(mut query: Vec<u8>) -> Vec<u8> {
    query[2] &= !0x01;
    query
}

/// The part of the cache and the route of the spans that a route names for one query borrow
/// the name of the route, and they are the parts that the cache keeps under owned keys: the
/// apex of the walk of a stub, the suffix of a forward at its trust epoch, and the shared part
/// of the ordinary route.
#[test]
fn the_part_and_the_route_of_a_forwarder_borrow_its_name() {
    let generation = Generation::new(7);
    let service = DnsService::new().built_with(with_stubs(
        SocketAddr::from(([127, 0, 0, 1], 9)),
        vec![stub("corp.example")],
        Arc::default(),
    ));
    let policy = service.inner.policy.load_full();
    let walk = policy.stubs[0]
        .forwarder
        .clone()
        .expect("the walk of the stub");
    let Some(RouteWalk::Stub(stub_walk)) = walk.walk.as_ref() else {
        panic!("the route of a stub walks");
    };
    let part = walk.partition(generation);
    assert_eq!(
        part.clone().into_owned(),
        tadoru_core::Partition::in_stub(generation, name("corp.example")).at_epoch(walk.epoch)
    );
    assert_eq!(policy.stubs[0].partition(generation), part);
    let apex = stub_walk.start().apex();
    assert!(std::ptr::eq(
        part.route.stub().expect("a stub").wire(),
        apex.wire()
    ));
    assert_eq!(
        walk.via().into_owned(),
        Via::Stub(name("corp.example"), walk.epoch)
    );

    let upstream = || {
        Forwarding::to(vec![Upstream::udp([SocketAddr::from((
            [192, 0, 2, 1],
            53,
        ))])])
    };
    let forward = Forwarder {
        suffix: Some(name("home.lan")),
        epoch: 3,
        ..forwarder_of(&upstream(), crate::forward::Running::default())
    };
    let suffix = forward.suffix.as_ref().expect("a suffix");
    let part = forward.partition(generation);
    assert_eq!(
        part.clone().into_owned(),
        tadoru_core::Partition::in_forward(generation, name("home.lan")).at_epoch(3)
    );
    assert!(std::ptr::eq(
        part.route.forward().expect("a forward").wire(),
        suffix.wire()
    ));
    let via = forward.via();
    let Via::Forward(borrowed, 3) = &via else {
        panic!("the route of the forward at its epoch: {via:?}");
    };
    assert!(std::ptr::eq(borrowed.wire(), suffix.wire()));

    let ordinary = forwarder_of(&upstream(), crate::forward::Running::default());
    assert_eq!(
        ordinary.partition(generation),
        tadoru_core::Partition::from(generation)
    );
    assert_eq!(ordinary.via(), Via::Upstream);
}

fn codes(message: &Message<'_>) -> Vec<u16> {
    message.edns.as_ref().map_or_else(Vec::new, |edns| {
        edns.extended_errors()
            .map(|error| error.expect("an option this server wrote").code().value())
            .collect()
    })
}

/// A chain question that the walk of a stub asks for a chase, whose one server stays silent
/// past `until`, is no reply because nothing answered in time, `Unjudged::Late`. Break:
/// read the end of a stub walk at its deadline as `Unjudged::Unknown` in `ask_unjudged`.
#[tokio::test]
async fn a_stub_walk_that_runs_out_of_time_says_so() {
    let silent = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let service = DnsService::new().built_with(with_stubs(
        silent.local_addr().unwrap(),
        vec![stub("corp.example")],
        Arc::default(),
    ));
    let policy = service.inner.policy.load_full();
    let forwarder = policy.stubs[0]
        .forwarder
        .clone()
        .expect("the walk of the stub");
    let question = Question {
        name: name("corp.example"),
        qtype: RecordType::DNSKEY,
        qclass: Class::IN,
    };
    let started = tokio::time::Instant::now();
    let asked = forwarder
        .ask_unjudged(
            &question,
            started + Duration::from_millis(150),
            &resolver::Offer::default(),
            &mut resolver::Path::new(),
        )
        .await;
    assert!(matches!(asked, Err(Unjudged::Late)), "{asked:?}");
    assert!(started.elapsed() < Duration::from_secs(2));
    drop(silent);
}

/// A recursive client gets the answer of the walk from the servers of the stub, without the
/// AA bit. A server whose only route is a stub offers recursion, so the RA bit is set.
#[tokio::test]
async fn a_recursive_client_gets_the_walk_of_a_stub() {
    let (server, asked) = dc1().await;
    let service = DnsService::new().built_with(with_stubs(
        server,
        vec![stub("corp.example")],
        Arc::default(),
    ));
    let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 1);
    assert!(!message.flags.authoritative());
    assert!(message.flags.recursion_available());
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

/// The lookup for an ANAME whose target goes to a stub zone passes only where the
/// `query_from` of the owner's zone lies inside `allow_recursion`, as behind a
/// `[[forward]]`.
#[tokio::test]
async fn a_lookup_behind_a_stub_needs_the_owner_inside_recursion() {
    let (server, _) = dc1().await;
    let text = "$TTL 300\n@ IN SOA ns.open.test. admin.open.test. ( 1 3600 600 604800 300 )\n\
                @ IN NS ns.open.test.\nns IN A 192.0.2.1\n";
    let target = name("www.corp.example");
    let open = zone::ZoneId::new("open-test").expect("an id");
    for (list, rcode) in [
        (&["0.0.0.0/0", "::/0"][..], Rcode::SERVFAIL),
        (&["192.168.1.0/24"][..], Rcode::NOERROR),
    ] {
        let ranges = list
            .iter()
            .map(|text| dns_proto::IpNet::parse(text).expect("a range"))
            .collect();
        let zone = zone::Zone::read(open.clone(), name("open.test"), text)
            .expect("a zone this test wrote")
            .with_overrides(zone::Overrides::new(None, None, Some(ranges)));
        let zones = zone::Zones::new(vec![zone], zone::Served::Upstream)
            .expect("the zones this test wrote");
        let service = DnsService::new().built_with(Settings {
            recursion: tadoru_core::Recursion::default(),
            ..with_stubs(server, vec![stub("corp.example")], Arc::new(zones))
        });
        let got = match service
            .flatten_lookup_of(&open, &target, RecordType::A)
            .await
        {
            Ok(Lookup::Answered { rcode, .. }) => rcode,
            Ok(Lookup::Skipped) => panic!("the lookup found no place"),
            Err(Forbidden::Private { .. }) => Rcode::SERVFAIL,
            Err(other) => panic!("{other}"),
        };
        assert_eq!(got, rcode, "{list:?}");
    }
}

/// A target below a cut of a zone of this server that a stub covers takes the route of the
/// stub, as the query path answers it, so the rule of the stub holds there: an open owner
/// zone is refused, and one inside `allow_recursion` passes. Review found the cut read as
/// the zone alone.
#[tokio::test]
async fn a_target_below_a_cut_is_held_to_the_rule_of_its_stub() {
    let (server, _) = dc1().await;
    let owner = zone::ZoneId::new("example-test").expect("an id");
    let target = name("www.x.lab.example.test");
    for (list, refused) in [
        (&["0.0.0.0/0", "::/0"][..], true),
        (&["192.168.1.0/24"][..], false),
    ] {
        let service = DnsService::new().built_with(Settings {
            recursion: tadoru_core::Recursion::default(),
            zone_query_from: list
                .iter()
                .map(|text| dns_proto::IpNet::parse(text).expect("a range"))
                .collect(),
            ..with_stubs(server, vec![stub("x.lab.example.test")], cut_zone(""))
        });
        let looked = service
            .flatten_lookup_of(&owner, &target, RecordType::A)
            .await;
        match refused {
            true => assert!(
                matches!(
                    looked,
                    Err(Forbidden::Private {
                        list: RecursionList::Plain,
                        ..
                    })
                ),
                "{looked:?}"
            ),
            false => assert!(
                matches!(
                    looked,
                    Ok(Lookup::Answered {
                        rcode: Rcode::NOERROR,
                        ..
                    })
                ),
                "{looked:?}"
            ),
        }
    }
}

/// A client that asks for no recursion gets REFUSED with code 20 under a stub that no zone
/// holds, and the servers of the stub hear nothing. So does a client outside the list.
#[tokio::test]
async fn a_client_without_recursion_is_refused_under_a_stub() {
    let (server, asked) = dc1().await;
    let service = DnsService::new().built_with(with_stubs(
        server,
        vec![stub("corp.example")],
        Arc::default(),
    ));
    let name = b"\x03www\x04corp\x07example\x00";
    let message = answer_from(
        &service,
        &rd_clear(query_with_edns(name, RecordType::A, 1232)),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::REFUSED);
    assert_eq!(codes(&message), [20]);
    let outside = DnsService::new().built_with(Settings {
        recursion: allowing(Vec::new()),
        ..with_stubs(server, vec![stub("corp.example")], Arc::default())
    });
    let message = answer_from(&outside, &query_for(name, RecordType::A)).await;
    assert_eq!(message.rcode(), Rcode::REFUSED);
    assert_eq!(asked.load(Ordering::SeqCst), 0);
}

/// A client that asks for no recursion gets REFUSED with code 20 under a stub even where the
/// cache holds the answer of its walk. This server holds no data of the zone, so the cache
/// is not read for it, as it is for a name of the ordinary route.
#[tokio::test]
async fn a_cached_answer_of_a_stub_is_not_given_without_recursion() {
    let (server, asked) = dc1().await;
    let service = DnsService::new().built_with(with_stubs(
        server,
        vec![stub("corp.example")],
        Arc::default(),
    ));
    let name = b"\x03www\x04corp\x07example\x00";
    let walked = answer_from(&service, &query_for(name, RecordType::A)).await;
    assert_eq!(walked.answers.len(), 1, "the walk answered");
    // The cache holds it: a second recursive client is answered without the walk. Review
    // found the test passing with no cache at all.
    let cached = answer_from(&service, &query_for(name, RecordType::A)).await;
    assert_eq!(cached.answers.len(), 1);
    assert_eq!(asked.load(Ordering::SeqCst), 1, "the cache did not answer");
    let message = answer_from(
        &service,
        &rd_clear(query_with_edns(name, RecordType::A, 1232)),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::REFUSED);
    assert!(message.answers.is_empty());
    assert_eq!(codes(&message), [20]);
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

/// A stub at a cut of a zone of the operator keeps the referral of the cut for a client
/// with RD clear, and a recursive client gets the walk of the stub.
#[tokio::test]
async fn a_stub_at_a_cut_keeps_the_referral() {
    let (server, asked) = dc1().await;
    let settings = with_stubs(server, vec![stub("lab.example.test")], cut_zone(""));
    let service = DnsService::new().built_with(settings);
    let name = b"\x03www\x03lab\x07example\x04test\x00";
    let referred = answer_from(&service, &rd_clear(query_for(name, RecordType::A))).await;
    assert_eq!(referred.rcode(), Rcode::NOERROR);
    assert!(referred.answers.is_empty());
    assert!(!referred.authorities.is_empty(), "the referral");
    assert_eq!(asked.load(Ordering::SeqCst), 0);
    let walked = answer_from(&service, &query_for(name, RecordType::A)).await;
    assert_eq!(walked.rcode(), Rcode::NOERROR);
    assert_eq!(walked.answers.len(), 1);
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    // The browse routes the name past the cut as the query does, so it reads the part of
    // the stub. Review found it reading the shared part, as for the zone of the cut.
    let page = cached::Page::new(100, None).unwrap();
    let browsed = service.survey(&self::name("www.lab.example.test"), &page, Instant::now());
    assert_eq!(browsed.stub, Some(self::name("lab.example.test")));
    assert_eq!(browsed.entries.len(), 1, "{:?}", browsed.entries);
}

/// The longest apex wins between a stub and a forward: a forward inside a stub takes its
/// names, and the rest of the stub goes to the walk of the stub.
#[tokio::test]
async fn the_longest_apex_wins_between_a_stub_and_a_forward() {
    let (server, asked) = dc1().await;
    let (forwarded, upstream_asked) = dc1().await;
    let forward = tadoru_core::Forward::new(
        name("lab.corp.example"),
        tadoru_core::Forwarder::Plain(forwarded),
        Vec::new(),
        tadoru_core::Dnssec::Insecure { note: None },
        true,
    );
    let settings = Settings {
        forwards: tadoru_core::Forwards::of(vec![forward]),
        ..with_stubs(server, vec![stub("corp.example")], Arc::default())
    };
    let service = DnsService::new().built_with(settings);
    let lab = query_for(b"\x01x\x03lab\x04corp\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&service, &lab).await.rcode(), Rcode::NOERROR);
    assert_eq!(upstream_asked.load(Ordering::SeqCst), 1);
    assert_eq!(asked.load(Ordering::SeqCst), 0);
    let www = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::NOERROR);
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(upstream_asked.load(Ordering::SeqCst), 1);
}

/// A reload whose stub keeps its servers keeps the store of its walk, and one that moves
/// them gets a new store.
#[tokio::test]
async fn a_reload_keeps_the_store_of_a_stub_with_the_same_servers() {
    let (server, _) = dc1().await;
    let settings = with_stubs(server, vec![stub("corp.example")], Arc::default());
    let service = DnsService::new().built_with(settings.clone());
    let store = |service: &DnsService| {
        let policy = service.inner.policy.load();
        let forwarder = policy.stubs[0].forwarder.clone().expect("a walk");
        match &forwarder.walk {
            Some(RouteWalk::Stub(walk)) => Arc::clone(walk.delegations()),
            other => panic!("{other:?}"),
        }
    };
    let before = store(&service);
    service.reload(Revision::new(2), settings);
    assert!(Arc::ptr_eq(&before, &store(&service)), "the store went");
    let text = "corp.example. 300 IN NS dc2.corp.example.\ndc2.corp.example. 300 IN A 192.0.2.54\n";
    let moved = zone::StubZone::new(
        zone::ZoneId::new("corp-example").expect("an id"),
        name("corp.example"),
        true,
        zone::StubSource::Static(
            zone::StubServers::read(&name("corp.example"), text).expect("a stub"),
        ),
    )
    .expect("a stub zone");
    service.reload(
        Revision::new(3),
        with_stubs(server, vec![moved], Arc::default()),
    );
    assert!(!Arc::ptr_eq(&before, &store(&service)), "the store stayed");
}

/// A zone or a stub that is off hides no name, so a server of a stub named under one gets
/// its address from the forwarders. Review found both read as private names.
#[tokio::test]
async fn a_zone_or_a_stub_that_is_off_hides_no_server() {
    for off_zone in [true, false] {
        let (server, asked) = dc1().await;
        let (forwarder, forwarded) = answering_with(DC1).await;
        let mut stubs = vec![stub_served_by("corp.example", "ns.lab.example.net", true)];
        let zones = match off_zone {
            true => {
                let text = "$TTL 300\n\
                            @ IN SOA ns.lab.example.net. admin.lab.example.net. ( 1 3600 600 604800 300 )\n\
                            @ IN NS  ns.lab.example.net.\n\
                            ns IN A  192.0.2.9\n";
                let lab = zone::Zone::read(
                    zone::ZoneId::new("lab-example-net").expect("an id"),
                    name("lab.example.net"),
                    text,
                )
                .expect("a zone")
                .with_enabled(false);
                Arc::new(zone::Zones::new(vec![lab], zone::Served::Upstream).expect("a set"))
            }
            false => {
                stubs.push(stub_served_by(
                    "lab.example.net",
                    "dc1.lab.example.net",
                    false,
                ));
                Arc::default()
            }
        };
        let service = DnsService::new().built_with(Settings {
            forwarding: Forwarding::to(vec![Upstream::udp([forwarder])]),
            ..with_stubs(server, stubs, zones)
        });
        let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
        let message = answer_from(&service, &query).await;
        assert_eq!(message.rcode(), Rcode::NOERROR, "{off_zone}");
        assert_eq!(message.answers.len(), 1, "{off_zone}");
        assert_eq!(forwarded.load(Ordering::SeqCst), 1, "{off_zone}");
        assert_eq!(asked.load(Ordering::SeqCst), 1, "{off_zone}");
    }
}

/// A zone that this build serves is a private name as well: a server of a stub named under
/// `test.` takes the route of that zone, which holds no address for it, so the server is
/// passed over, and the forwarders never hear it. A name that the set withholds is private in the
/// same way. Break: the list of private names reads the zones of the set alone.
#[tokio::test]
async fn a_server_under_a_zone_of_this_build_is_passed_over() {
    for named in ["ns.lab.test", "ns.held.example.net"] {
        let (server, asked) = dc1().await;
        let (forwarder, forwarded) = answering_with(DC1).await;
        let zones = zone::Zones::new(Vec::new(), zone::Served::Upstream).expect("a set");
        let held = (name("held.example.net"), Arc::from("signed-before: a test"));
        let service = DnsService::new().built_with(Settings {
            forwarding: Forwarding::to(vec![Upstream::udp([forwarder])]),
            ..with_stubs(
                server,
                vec![stub_served_by("corp.example", named, true)],
                Arc::new(zones.with_withheld(&[held])),
            )
        });
        let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
        let message = answer_from(&service, &query).await;
        assert_eq!(message.rcode(), Rcode::SERVFAIL, "{named}");
        assert_eq!(forwarded.load(Ordering::SeqCst), 0, "{named}");
        assert_eq!(asked.load(Ordering::SeqCst), 0, "{named}");
    }
}

/// A server of a stub named under a private name of this server takes the route of that
/// name: the address that a zone of the operator holds, the forwarders of a `[[forward]]`,
/// or the walk of another stub. The ordinary forwarders hear nothing of it. Review found
/// such a server passed over.
#[tokio::test]
async fn a_server_of_a_stub_under_a_private_name_takes_its_route() {
    let two = std::net::Ipv4Addr::new(192, 0, 2, 54);
    for under in ["zone", "forward", "stub"] {
        let (server, asked) = dc1().await;
        let (ordinary, forwarded) = answering_with(two).await;
        // A server of the private route, which knows where the server of the stub is.
        let (private, heard) = answering_with(DC1).await;
        let base = resolver::Iteration::new(
            resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
            Arc::new(resolver::Delegations::default()),
            resolver::Limits::default(),
        )
        .with_hints(Vec::new())
        .with_route(std::net::IpAddr::V4(DC1), server)
        .with_route(std::net::IpAddr::V4(two), private);
        let (named, zones, forwards, mut stubs) = match under {
            "zone" => {
                let text = format!(
                    "$TTL 300\n\
                     @  IN SOA ns.lab.test. admin.lab.test. ( 1 3600 600 604800 300 )\n\
                     @  IN NS  ns.lab.test.\n\
                     ns IN A   {DC1}\n"
                );
                let lab = zone::Zone::read(
                    zone::ZoneId::new("lab-test").expect("an id"),
                    name("lab.test"),
                    &text,
                )
                .expect("a zone");
                let zones = zone::Zones::new(vec![lab], zone::Served::Upstream).expect("zones");
                ("ns.lab.test", Arc::new(zones), Vec::new(), Vec::new())
            }
            "forward" => (
                "ns.fwd.test",
                Arc::default(),
                vec![forward_to("fwd.test", private)],
                Vec::new(),
            ),
            _ => {
                let text = format!(
                    "two.example. 300 IN NS dc2.two.example.\n\
                     dc2.two.example. 300 IN A {two}\n"
                );
                let other = zone::StubZone::new(
                    zone::ZoneId::new("two-example").expect("an id"),
                    name("two.example"),
                    true,
                    zone::StubSource::Static(
                        zone::StubServers::read(&name("two.example"), &text).expect("a stub"),
                    ),
                )
                .expect("a stub zone");
                ("ns.two.example", Arc::default(), Vec::new(), vec![other])
            }
        };
        stubs.push(stub_served_by("corp.example", named, true));
        let stubs = zone::Stubs::new(stubs, &zones).expect("a set of stubs");
        let service = DnsService::new().built_with(Settings {
            forwarding: Forwarding::to(vec![Upstream::udp([ordinary])]),
            forwards: tadoru_core::Forwards::of(forwards),
            walk: Some(WalkBase::Stubs(base)),
            stubs: Arc::new(stubs),
            zones,
            ..settings()
        });
        let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
        let message = answer_from(&service, &query).await;
        assert_eq!(message.rcode(), Rcode::NOERROR, "{under}");
        assert_eq!(
            asked.load(Ordering::SeqCst),
            1,
            "{under}: the server of the stub"
        );
        assert_eq!(
            forwarded.load(Ordering::SeqCst),
            0,
            "{under}: the ordinary forwarders"
        );
        let private_asked = heard.load(Ordering::SeqCst);
        match under {
            "zone" => assert_eq!(private_asked, 0, "the zone answers"),
            _ => assert!(private_asked >= 1, "{under}: the route of the name"),
        }
    }
}

/// The publish of new zones reads the address of a server of a stub from the zones in
/// force: once the zone holds none, the server is passed over.
#[tokio::test]
async fn the_publish_of_a_zone_reads_the_address_of_a_server_again() {
    let (server, asked) = dc1().await;
    let lab = |address: &str| {
        let text = format!(
            "$TTL 300\n\
             @  IN SOA ns.lab.test. admin.lab.test. ( 1 3600 600 604800 300 )\n\
             @  IN NS  ns.lab.test.\n\
             {address}"
        );
        let zone = zone::Zone::read(
            zone::ZoneId::new("lab-test").expect("an id"),
            name("lab.test"),
            &text,
        )
        .expect("a zone");
        Arc::new(zone::Zones::new(vec![zone], zone::Served::Upstream).expect("zones"))
    };
    let zones = lab(&format!("ns IN A {DC1}\n"));
    // An ordinary route, which a stub whose servers are all named outside it needs.
    let (ordinary, forwarded) = answering_with(DC1).await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([ordinary])]),
        ..with_stubs(
            server,
            vec![stub_served_by("corp.example", "ns.lab.test", true)],
            zones,
        )
    });
    let www = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::NOERROR);
    service.reload_zones(lab(""), None);
    let ftp = query_for(b"\x03ftp\x04corp\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&service, &ftp).await.rcode(), Rcode::SERVFAIL);
    assert_eq!(asked.load(Ordering::SeqCst), 1, "the old address was asked");
    assert_eq!(forwarded.load(Ordering::SeqCst), 0);
}

/// The secondary `copy.test`, which holds `ns.copy.test` at [`DC1`], before any stop, and the same
/// set with the published stop `expired`. A service of the stub starts with the copy serving, as a
/// server of a stub needs an address when the stub is built, and the stop comes with a publish.
fn copy_of_a_server() -> (Arc<zone::Zones>, Arc<zone::Zones>) {
    use crate::tests::expired::{Stop, expired, secondaries, stopped_as};
    let text = format!(
        "$TTL 300\n\
         @  IN SOA ns.copy.test. admin.copy.test. ( 7 3600 600 604800 300 )\n\
         @  IN NS  ns.copy.test.\n\
         ns IN A   {DC1}\n"
    );
    let before = secondaries(
        &zones_from(&[("copy-test", "copy.test.", &text)]),
        &["copy.test"],
    );
    let (stopped, _) = stopped_as(&before, &[expired("copy.test")], Stop::Published);
    (before, Arc::new(stopped))
}

/// What a published stop left behind goes with its recovery. The stub `corp.test` has one server,
/// `ns.copy.test`, whose address is in the secondary `copy.test`, and a publish gives the copy the
/// stop `expired`. A query of `www.corp.test` then fails. The stop marks the stub, so the failure
/// goes into no store. A check publishes the copy again through `reload_zones`, which still moves
/// the cache generation for a secondary, and the same query gets NOERROR from the server, which
/// hears one question. A publish of a serving copy again, and a stop of a primary, keep the
/// generation. A snapshot taken under the stop is refused by a restore after the recovery. Breaks:
/// drop the check of `stops_moved` in `reload_zones`, and the generation stays; drop the list of
/// stopped secondaries from the identity, and the snapshot loads.
#[tokio::test]
async fn the_recovery_of_a_copy_drops_what_its_stop_left() {
    use crate::tests::expired::recovered;
    let (server, asked) = dc1().await;
    let (before, stopped) = copy_of_a_server();
    // An ordinary route, which a stub whose servers are all named outside it needs. It is never
    // asked.
    let (ordinary, forwarded) = answering_with(DC1).await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([ordinary])]),
        ..with_stubs(
            server,
            vec![stub_served_by("corp.test", "ns.copy.test", true)],
            Arc::clone(&before),
        )
    });
    service.reload_zones(stopped, None);
    let www = query_for(b"\x03www\x04corp\x04test\x00", RecordType::A);
    let failed = answer_from(&service, &www).await;
    assert_eq!(
        failed.rcode(),
        Rcode::SERVFAIL,
        "the server is in a stopped copy"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 0);

    let set = RecordSet::new(vec![record(
        "www.example.",
        RData::A([192, 0, 2, 70].into()),
    )])
    .unwrap();
    service.cache().insert(
        service.cache_generation(),
        set,
        tadoru_core::Kept::UNCHECKED,
        std::time::Instant::now(),
    );
    let snapshot = service.cache_snapshot().expect("store_names is on");

    let generation = service.cache_generation();
    let (lifted, _cell) = recovered(&before, "copy.test");
    service.reload_zones(lifted, None);
    assert_ne!(
        service.cache_generation(),
        generation,
        "the recovery moves the generation"
    );
    let answered = answer_from(&service, &www).await;
    assert_eq!(answered.rcode(), Rcode::NOERROR, "{answered:?}");
    assert_eq!(
        asked.load(Ordering::SeqCst),
        1,
        "the server heard the question"
    );
    assert_eq!(
        forwarded.load(Ordering::SeqCst),
        0,
        "the ordinary route heard nothing"
    );
    assert!(
        matches!(
            service.restore_cache(snapshot, || true),
            Err(crate::restore::RestoreProblem::OtherConfiguration)
        ),
        "a snapshot under the stop does not load after the recovery"
    );

    // The controls of the cost: the copy published again while it serves, and a stop of a primary.
    let generation = service.cache_generation();
    let (again, _cell) = recovered(&before, "copy.test");
    service.reload_zones(again, None);
    assert_eq!(
        service.cache_generation(),
        generation,
        "a serving copy again"
    );
    let primary = zones_from(&[(
        "home-test",
        "home.test.",
        "$TTL 300\n@ IN SOA ns.home.test. admin.home.test. ( 1 3600 600 604800 300 )\n\
         @ IN NS ns.home.test.\nns IN A 192.0.2.9\n",
    )]);
    let service =
        DnsService::new().built_with(with_stubs(server, Vec::new(), Arc::clone(&primary)));
    let generation = service.cache_generation();
    let home = (zone::ZoneId::new("home-test").unwrap(), Arc::from("off"));
    service.reload_zones(Arc::new(primary.with_stopped(&[home])), None);
    assert_eq!(
        service.cache_generation(),
        generation,
        "a stop of a primary"
    );
}

/// A flight that a published stop failed is not joined after the recovery. The hook of the flights
/// keeps the failed flight of `www.corp.test` in the table after its send, and there the copy
/// recovers through `reload_zones`. The recovery gives a new table of flights and a new cache
/// generation. The same question, asked while the flight is held, leads a new flight under the new
/// policy and gets NOERROR from the server. The stop marks the stub, so a waiter retries a
/// touched SERVFAIL too, and the answers alone do not prove the new table. Break: drop the check of
/// `stops_moved` in `reload_zones`, and the table and the generation both stay.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_flight_of_a_stop_is_not_joined_after_the_recovery() {
    use crate::tests::expired::recovered;
    let (server, asked) = dc1().await;
    let (before, stopped) = copy_of_a_server();
    // An ordinary route, which a stub whose servers are all named outside it needs. It is never
    // asked.
    let (ordinary, forwarded) = answering_with(DC1).await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([ordinary])]),
        ..with_stubs(
            server,
            vec![stub_served_by("corp.test", "ns.copy.test", true)],
            Arc::clone(&before),
        )
    });
    service.reload_zones(stopped, None);
    let www = query_for(b"\x03www\x04corp\x04test\x00", RecordType::A);
    let (lifted, cell) = recovered(&before, "copy.test");
    let (recovered_tx, recovered_rx) = tokio::sync::oneshot::channel::<()>();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let flights = Arc::clone(&service.inner.policy.load().asking);
    let generation = service.cache_generation();
    let publisher = service.clone();
    flights.after_send(move || {
        tokio::task::block_in_place(|| {
            publisher.reload_zones(lifted, None);
            let _ = recovered_tx.send(());
            let _ = done_rx.recv_timeout(Duration::from_secs(5));
        });
    });
    let first = {
        let (service, www) = (service.clone(), www.clone());
        tokio::spawn(async move { answer_from(&service, &www).await })
    };
    tokio::time::timeout(Duration::from_secs(5), recovered_rx)
        .await
        .expect("the flight of the stop finished within 5 s")
        .expect("the hook ran");
    let second = tokio::time::timeout(Duration::from_secs(5), answer_from(&service, &www))
        .await
        .expect("the second query answered within 5 s");
    let _ = done_tx.send(());
    let first = first.await.expect("the first query");
    drop(cell);
    assert!(
        !Arc::ptr_eq(&flights, &service.inner.policy.load().asking),
        "the recovery gave a new table of flights"
    );
    assert_ne!(
        service.cache_generation(),
        generation,
        "the recovery moved the generation"
    );
    assert_eq!(first.rcode(), Rcode::SERVFAIL, "the flight of the stop");
    assert_eq!(second.rcode(), Rcode::NOERROR, "a new flight: {second:?}");
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(
        forwarded.load(Ordering::SeqCst),
        0,
        "the ordinary route heard nothing"
    );
}

/// The primary `copy.test`, which holds `ns.copy.test` at [`DC1`] and carries no notifiers, before
/// any stop, and the same set with the published stop `witness`.
fn primary_of_a_server() -> (Arc<zone::Zones>, Arc<zone::Zones>) {
    let text = format!(
        "$TTL 300\n\
         @  IN SOA ns.copy.test. admin.copy.test. ( 7 3600 600 604800 300 )\n\
         @  IN NS  ns.copy.test.\n\
         ns IN A   {DC1}\n"
    );
    let before = zones_from(&[("copy-test", "copy.test.", &text)]);
    let stop = (
        zone::ZoneId::new("copy-test").unwrap(),
        Arc::from("witness"),
    );
    let stopped = Arc::new(before.with_stopped(&[stop]));
    (before, stopped)
}

/// What the stop of a primary shaped for a stub goes into no store. The stub `corp.test` has one
/// server, `ns.copy.test`, whose address is in the primary `copy.test`, and a publish gives the
/// primary the stop `witness`. A query of `www.corp.test` gets SERVFAIL, and S hears nothing. The
/// lift publishes the set before the stop, and the cache generation stays, as for each stop of a
/// primary. The same query then gets NOERROR, and S hears one question. A second query comes from
/// the cache. Last, the mark: the stub is marked under the stop, and not after the lift. Break: drop
/// the arm of a published stop from the mark in `route_stub_servers`, and the query after the lift
/// reads the failure that the stop left.
#[tokio::test]
async fn the_stop_of_a_primary_leaves_no_failure_of_a_stub() {
    let (server, asked) = dc1().await;
    let (ordinary, forwarded) = answering_with(DC1).await;
    let (before, stopped) = primary_of_a_server();
    let service = corp_over(server, ordinary, Arc::clone(&before));
    service.reload_zones(Arc::clone(&stopped), None);
    let marked_under_the_stop = rests_on_stop(&service);
    let www = query_for(b"\x03www\x04corp\x04test\x00", RecordType::A);
    let failed = answer_from(&service, &www).await;
    assert_eq!(
        failed.rcode(),
        Rcode::SERVFAIL,
        "under the stop: {failed:?}"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 0, "S under the stop");

    let generation = service.cache_generation();
    service.reload_zones(Arc::clone(&before), None);
    assert_eq!(
        service.cache_generation(),
        generation,
        "the lift of a primary keeps the generation"
    );
    let answered = answer_from(&service, &www).await;
    assert_eq!(
        answered.rcode(),
        Rcode::NOERROR,
        "after the lift: {answered:?}"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 1, "S after the lift");
    let again = answer_from(&service, &www).await;
    assert_eq!(again.rcode(), Rcode::NOERROR, "{again:?}");
    assert_eq!(
        asked.load(Ordering::SeqCst),
        1,
        "the second query from the cache"
    );
    assert_eq!(forwarded.load(Ordering::SeqCst), 0, "the ordinary route");

    assert!(marked_under_the_stop, "a published stop marks the stub");
    assert!(!rests_on_stop(&service), "the lift takes the mark away");
}

/// [`copy_of_a_server`] as a copy that serves by a deadline cell at `at`, with no stop, and the
/// cell, which a test moves with no publish and no build.
fn copy_of_a_server_until(
    at: std::time::SystemTime,
) -> (Arc<zone::Zones>, zone::copy::CopyDeadline) {
    use crate::tests::expired::{Stop, expired, stopped_as};
    let (before, _) = copy_of_a_server();
    let (set, cells) = stopped_as(&before, &[expired("copy.test")], Stop::Expired);
    let cell = cells.into_iter().next().expect("the cell of the copy");
    cell.set(at);
    (Arc::new(set), cell)
}

/// A moment 1,000 seconds ahead, where a cell lets its copy serve.
fn cell_ahead() -> std::time::SystemTime {
    std::time::SystemTime::now() + Duration::from_secs(1_000)
}

/// A moment 60 seconds past, where a cell stops its copy.
fn cell_passed() -> std::time::SystemTime {
    std::time::SystemTime::now() - Duration::from_secs(60)
}

/// A service of the stub `corp.test`, whose one server `ns.copy.test` is named in `zones`, with
/// the questions for [`DC1`] sent to `server`, and an ordinary route to `ordinary`, which a stub
/// whose servers are all named outside it needs.
fn corp_over(server: SocketAddr, ordinary: SocketAddr, zones: Arc<zone::Zones>) -> DnsService {
    DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([ordinary])]),
        ..with_stubs(
            server,
            vec![stub_served_by("corp.test", "ns.copy.test", true)],
            zones,
        )
    })
}

/// Whether the stub of `service` is marked as one whose work rests on a copy or a stopped zone.
fn rests_on_stop(service: &DnsService) -> bool {
    let policy = service.inner.policy.load_full();
    policy.stubs[0]
        .forwarder
        .as_ref()
        .expect("the stub has a route")
        .rests_on_stop
}

/// The route that a copy gave a server of a stub follows the cell of the copy on one built policy,
/// with no publish and no build. The stub `corp.test` has one server, `ns.copy.test`, outside the
/// stub, whose address is in the copy and is the counting server S. Each step asks a new name, so
/// the cache of the stub answers none of them: fresh, S hears one question; with the cell 60 s
/// past, the query is SERVFAIL and S hears none; with the cell 1,000 s ahead again, S hears one
/// more. The stub is marked. The baseline: a service built with the stop published sends S
/// nothing, and its stub is marked too. Break: drop the deadline of `route_stub_servers`, and S
/// hears a question in the second step.
#[tokio::test]
async fn a_route_that_a_copy_gave_follows_its_cell() {
    let (server, asked) = dc1().await;
    let (ordinary, forwarded) = answering_with(DC1).await;
    let (zones, cell) = copy_of_a_server_until(cell_ahead());
    let service = corp_over(server, ordinary, zones);
    assert!(rests_on_stop(&service), "the stub is marked");
    let www1 = query_for(b"\x04www1\x04corp\x04test\x00", RecordType::A);
    assert_eq!(answer_from(&service, &www1).await.rcode(), Rcode::NOERROR);
    assert_eq!(asked.load(Ordering::SeqCst), 1, "fresh");

    cell.set(cell_passed());
    let www2 = query_for(b"\x04www2\x04corp\x04test\x00", RecordType::A);
    assert_eq!(answer_from(&service, &www2).await.rcode(), Rcode::SERVFAIL);
    assert_eq!(asked.load(Ordering::SeqCst), 1, "past the cell");

    cell.set(cell_ahead());
    let www3 = query_for(b"\x04www3\x04corp\x04test\x00", RecordType::A);
    assert_eq!(answer_from(&service, &www3).await.rcode(), Rcode::NOERROR);
    assert_eq!(asked.load(Ordering::SeqCst), 2, "the cell moved later");

    let (_, stopped) = copy_of_a_server();
    let published = corp_over(server, ordinary, stopped);
    assert!(rests_on_stop(&published), "a published stop marks the stub");
    assert_eq!(
        answer_from(&published, &www1).await.rcode(),
        Rcode::SERVFAIL
    );
    assert_eq!(asked.load(Ordering::SeqCst), 2, "the published stop");
    assert_eq!(forwarded.load(Ordering::SeqCst), 0, "the ordinary route");
}

/// The reverse: a service built while the cell of the copy is 60 s past. The query is SERVFAIL
/// with no question to S. The cell moves 1,000 s ahead with no build, and the query is answered by
/// S. Break: judge the cell at the build, and the route stays empty.
#[tokio::test]
async fn a_route_built_past_the_cell_opens_when_the_cell_moves_later() {
    let (server, asked) = dc1().await;
    let (ordinary, forwarded) = answering_with(DC1).await;
    let (zones, cell) = copy_of_a_server_until(cell_passed());
    let service = corp_over(server, ordinary, zones);
    let www1 = query_for(b"\x04www1\x04corp\x04test\x00", RecordType::A);
    assert_eq!(answer_from(&service, &www1).await.rcode(), Rcode::SERVFAIL);
    assert_eq!(asked.load(Ordering::SeqCst), 0, "past the cell");

    cell.set(cell_ahead());
    let www2 = query_for(b"\x04www2\x04corp\x04test\x00", RecordType::A);
    assert_eq!(answer_from(&service, &www2).await.rcode(), Rcode::NOERROR);
    assert_eq!(asked.load(Ordering::SeqCst), 1, "the cell moved later");
    assert_eq!(forwarded.load(Ordering::SeqCst), 0, "the ordinary route");
}

/// The routes of a server of a stub named below the cut of a copy, on one built policy each: the
/// glue at the cut, and the `[[forward]]` past it. Each goes from fresh to expired to fresh again
/// by its cell alone, with the counts of F and S as in
/// [`a_route_that_a_copy_gave_follows_its_cell`]. Then the marks of the probe: the mark of the
/// server with the cell ahead differs from the mark with the cell passed, and the mark with the
/// cell passed equals the mark under the published stop. Breaks: give the route of a cut no
/// deadline, and S or F hears a question while the cell passed. Take the mark with no clock, and
/// the two marks are equal.
#[tokio::test]
async fn the_routes_of_a_cut_of_a_copy_follow_its_cell() {
    use crate::stop::Clock;
    use crate::tests::expired::routes::{PastTheCut, address_of, copy_published, copy_until};
    let ns = name("ns.lab.copy.test");
    for forward in [false, true] {
        let servers = PastTheCut::new().await;
        let (set, cell) = copy_until(cell_ahead());
        let service = servers.service(set, forward);
        let fresh = answer_from(&service, &address_of("www1.other.test.")).await;
        assert_eq!(fresh.rcode(), Rcode::NOERROR, "{forward}: fresh");
        let (f, s) = servers.heard();
        assert_eq!((f >= 1, s), (forward, 1), "{forward}: fresh");

        cell.set(cell_passed());
        let expired = answer_from(&service, &address_of("www2.other.test.")).await;
        assert_eq!(expired.rcode(), Rcode::SERVFAIL, "{forward}: expired");
        assert_eq!(servers.heard(), (f, s), "{forward}: expired");

        cell.set(cell_ahead());
        let again = answer_from(&service, &address_of("www3.other.test.")).await;
        assert_eq!(again.rcode(), Rcode::NOERROR, "{forward}: fresh again");
        assert_eq!(servers.heard().1, s + 1, "{forward}: fresh again");

        let policy = service.inner.policy.load_full();
        let now = std::time::SystemTime::now();
        let open = policy.server_mark(&ns, &Clock::fixed(now));
        let closed = policy.server_mark(&ns, &Clock::fixed(now + Duration::from_secs(2_000)));
        assert_ne!(open, closed, "{forward}: the marks across the cell");
        let published = servers.service(copy_published(), forward);
        let stopped = published
            .inner
            .policy
            .load_full()
            .server_mark(&ns, &Clock::fixed(now));
        assert_eq!(closed, stopped, "{forward}: the mark of the published stop");
    }
}

/// The same question across an expiry and an extension, with no alias and no validator, on one
/// built service. Fresh, S hears it. With the cell 60 s past, it is SERVFAIL with no question to S:
/// the answer before was stored nowhere, because the route is marked. With the cell 1,000 s ahead
/// again, S hears it once more: no failure of the step before answers it. The baseline: a service
/// with the stop published gets SERVFAIL and sends S nothing. Break: drop the mark of the route,
/// and the second step answers NOERROR from the cache, and the third gets the failure entry.
#[tokio::test]
async fn the_same_question_follows_the_cell_of_its_route() {
    let (server, asked) = dc1().await;
    let (ordinary, forwarded) = answering_with(DC1).await;
    let (zones, cell) = copy_of_a_server_until(cell_ahead());
    let service = corp_over(server, ordinary, zones);
    let www = query_for(b"\x03www\x04corp\x04test\x00", RecordType::A);
    assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::NOERROR);
    assert_eq!(asked.load(Ordering::SeqCst), 1, "fresh");

    cell.set(cell_passed());
    let failed = answer_from(&service, &www).await;
    assert_eq!(failed.rcode(), Rcode::SERVFAIL, "past the cell: {failed:?}");
    assert_eq!(asked.load(Ordering::SeqCst), 1, "past the cell");

    cell.set(cell_ahead());
    let again = answer_from(&service, &www).await;
    assert_eq!(again.rcode(), Rcode::NOERROR, "the cell later: {again:?}");
    assert_eq!(asked.load(Ordering::SeqCst), 2, "the cell later");

    let (_, stopped) = copy_of_a_server();
    let published = corp_over(server, ordinary, stopped);
    assert_eq!(answer_from(&published, &www).await.rcode(), Rcode::SERVFAIL);
    assert_eq!(asked.load(Ordering::SeqCst), 2, "the published stop");
    assert_eq!(forwarded.load(Ordering::SeqCst), 0, "the ordinary route");
}

/// A shared flight across an extension. The cell is 60 s past. The hook of the flights holds the
/// flight of W1 open after it answered, and there the cell moves 1,000 s ahead. W2 joins the held
/// flight, whose answer is touched, so when the flight ends W2 takes its retry at its own clock and
/// gets NOERROR from S. W1 gets SERVFAIL. S hears one question. W2 runs on the thread of the test,
/// which holds its retry: only a waiter that read the touched answer retries, so the retry proves
/// that W2 joined the held flight. Every wait has a bound of 5 s. Breaks: drop the mark of the
/// route, or let a waiter take a touched answer, and W2 takes the SERVFAIL of the flight with no
/// retry.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiter_on_a_flight_that_met_a_closed_route_asks_again() {
    let (server, asked) = dc1().await;
    let (ordinary, _) = answering_with(DC1).await;
    let (zones, cell) = copy_of_a_server_until(cell_passed());
    let service = corp_over(server, ordinary, zones);
    let www = query_for(b"\x03www\x04corp\x04test\x00", RecordType::A);
    let (moved_tx, moved_rx) = tokio::sync::oneshot::channel::<()>();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let flights = Arc::clone(&service.inner.policy.load().asking);
    let held = cell.clone();
    flights.after_send(move || {
        tokio::task::block_in_place(|| {
            held.set(cell_ahead());
            let _ = moved_tx.send(());
            let _ = done_rx.recv_timeout(Duration::from_secs(5));
        });
    });
    let w1 = {
        let (service, www) = (service.clone(), www.clone());
        tokio::spawn(async move { answer_from(&service, &www).await })
    };
    tokio::time::timeout(Duration::from_secs(5), moved_rx)
        .await
        .expect("the flight of W1 answered within 5 s")
        .expect("the hook ran");
    let (retried, release) = crate::tests::hold_retry(Question {
        name: name("www.corp.test"),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let mut w2 = std::pin::pin!(answer_from(&service, &www));
    // W2 joins the held flight, reads its touched answer, and waits for it to leave before its
    // retry.
    let early = tokio::time::timeout(Duration::from_millis(200), &mut w2).await;
    assert!(early.is_err(), "W2 waits on the held flight: {early:?}");
    let _ = done_tx.send(());
    let retry = async {
        retried.notified().await;
        release.notify_one();
    };
    let (w2, ()) = tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(w2, retry) })
        .await
        .expect("W2 retried within 5 s, as a waiter that read the touched answer of the flight");
    let [w1] = joined([w1]).await;
    assert_eq!(w1.rcode(), Rcode::SERVFAIL, "the first waiter {w1:?}");
    assert_eq!(w2.rcode(), Rcode::NOERROR, "the second waiter {w2:?}");
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

/// A server on loopback that hears each question and answers none, until the switch turns: then
/// it answers each question REFUSED at once.
async fn silent() -> (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<std::sync::atomic::AtomicBool>,
) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let heard = Arc::new(AtomicUsize::new(0));
    let refusing = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (counted, refuses) = (Arc::clone(&heard), Arc::clone(&refusing));
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counted.fetch_add(1, Ordering::SeqCst);
            if !refuses.load(Ordering::SeqCst) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.set_rcode(Rcode::REFUSED);
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (local, heard, refusing)
}

/// The timeout hold across an expiry and an extension. The stub `corp.test` has two servers, both
/// named outside it: `ns.copy.test`, whose address in the copy is the counting server S, and
/// `dc2.home.test`, whose address in a primary is a silent server. The query deadline is shorter
/// than the wait of the walk on the silent server. One service is built once.
///
/// - The cell is 60 s past. The client asks `www.corp.test`. The walk finds no address of the
///   server in the copy and waits on the silent server, so the deadline of the query ends first:
///   SERVFAIL. The policy holds a copy with a cell, so no timeout hold is written, and S hears no
///   question. The silent server then refuses each question at once, and the test waits for the
///   flight to end.
/// - The cell moves 1,000 s ahead, with no publish. Within the second of a hold, the same client
///   asks the same question. The refusal of the other server sends the walk to S: NOERROR, and S
///   hears one question.
/// - The control: the same steps on a service whose zones hold no copy, with the silent server
///   alone. The timeout hold is written, and the second query gets SERVFAIL from it with no
///   question to the server.
///
/// Breaks: write the timeout hold whatever the zones, and the second query gets SERVFAIL from the
/// hold, with no question to S. Give the route of the copy no deadline, and S hears the first
/// question past the cell.
#[tokio::test]
async fn the_timeout_hold_is_not_written_over_a_copy() {
    const SILENT: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 0, 2, 55);
    let client = "192.0.2.10";
    for copy in [true, false] {
        let (server, asked) = dc1().await;
        let (quiet, heard, refusing) = silent().await;
        let (ordinary, _) = answering_with(DC1).await;
        let base = resolver::Iteration::new(
            resolver::UpstreamClient::new().with_timeout(Duration::from_millis(250)),
            Arc::new(resolver::Delegations::default()),
            resolver::Limits::default(),
        )
        .with_hints(Vec::new())
        .with_route(std::net::IpAddr::V4(DC1), server)
        .with_route(std::net::IpAddr::V4(SILENT), quiet);
        let home = format!(
            "$TTL 300\n@ IN SOA ns.home.test. admin.home.test. ( 1 3600 600 604800 300 )\n\
             @ IN NS ns.home.test.\nns IN A 192.0.2.9\ndc2 IN A {SILENT}\n"
        );
        let (zones, cell, text) = match copy {
            true => {
                use crate::tests::expired::{Stop, expired, secondaries, stopped_as};
                let copied = format!(
                    "$TTL 300\n@ IN SOA ns.copy.test. admin.copy.test. ( 7 3600 600 604800 300 )\n\
                     @ IN NS ns.copy.test.\nns IN A {DC1}\n"
                );
                let set = secondaries(
                    &zones_from(&[
                        ("copy-test", "copy.test.", &copied),
                        ("home-test", "home.test.", &home),
                    ]),
                    &["copy.test"],
                );
                let (set, cells) = stopped_as(&set, &[expired("copy.test")], Stop::Expired);
                let cell = cells.into_iter().next().expect("the cell of the copy");
                cell.set(cell_passed());
                let text =
                    "corp.test. 300 IN NS ns.copy.test.\ncorp.test. 300 IN NS dc2.home.test.\n";
                (Arc::new(set), Some(cell), text)
            }
            false => (
                zones_from(&[("home-test", "home.test.", &home)]),
                None,
                "corp.test. 300 IN NS dc2.home.test.\n",
            ),
        };
        let servers = zone::StubServers::read(&name("corp.test"), text).expect("a stub");
        let stub = zone::StubZone::new(
            zone::ZoneId::new("corp-test").expect("an id"),
            name("corp.test"),
            true,
            zone::StubSource::Static(servers),
        )
        .expect("a stub zone");
        let stubs = zone::Stubs::new(vec![stub], &zones).expect("a set of stubs");
        let service = DnsService::new().built_with(Settings {
            forwarding: Forwarding::to(vec![Upstream::udp([ordinary])]),
            walk: Some(WalkBase::Stubs(base)),
            stubs: Arc::new(stubs),
            zones,
            deadline: Duration::from_millis(100),
            ..settings()
        });
        let www = query_for(b"\x03www\x04corp\x04test\x00", RecordType::A);
        let first = answer_as(&service, &www, client).await;
        assert_eq!(first.rcode(), Rcode::SERVFAIL, "{copy}: the deadline");
        refusing.store(true, Ordering::SeqCst);
        let policy = service.inner.policy.load_full();
        tokio::time::timeout(Duration::from_secs(1), async {
            while !policy.asking.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the flight ended within 1 s");
        let request = Message::parse(&www).expect("a query this test wrote");
        let held = service.inner.suppressed.holds(
            client.parse().expect("an address"),
            &request.questions[0],
            policy.cache_generation,
            Instant::now(),
        );
        assert_eq!(held, !copy, "{copy}: the timeout hold");
        assert_eq!(asked.load(Ordering::SeqCst), 0, "{copy}: S past the cell");
        let heard_before = heard.load(Ordering::SeqCst);
        assert!(heard_before >= 1, "{copy}: the silent server");
        if let Some(cell) = &cell {
            cell.set(cell_ahead());
        }
        let second = answer_as(&service, &www, client).await;
        match copy {
            true => {
                assert_eq!(second.rcode(), Rcode::NOERROR, "the cell later: {second:?}");
                assert_eq!(asked.load(Ordering::SeqCst), 1, "S");
            }
            false => {
                assert_eq!(second.rcode(), Rcode::SERVFAIL, "the hold");
                assert_eq!(heard.load(Ordering::SeqCst), heard_before, "the hold");
            }
        }
    }
}

/// The zone `lab.example.net` of the operator, which holds `ns.lab.example.net` at
/// [`DC1`], on where `enabled`.
fn lab_net(enabled: bool) -> Arc<zone::Zones> {
    let text = format!(
        "$TTL 300\n\
         @  IN SOA ns.lab.example.net. admin.lab.example.net. ( 1 3600 600 604800 300 )\n\
         @  IN NS  ns.lab.example.net.\n\
         ns IN A   {DC1}\n"
    );
    let zone = zone::Zone::read(
        zone::ZoneId::new("lab-example-net").expect("an id"),
        name("lab.example.net"),
        &text,
    )
    .expect("a zone")
    .with_enabled(enabled);
    Arc::new(zone::Zones::new(vec![zone], zone::Served::Upstream).expect("zones"))
}

/// A publish of zones without the zone of a server of a stub drops the route that the walk
/// of the stub kept, so the old address is not asked again.
#[tokio::test]
async fn a_publish_without_the_zone_of_a_server_drops_its_route() {
    let (server, asked) = dc1().await;
    let (ordinary, _) = answering_with(std::net::Ipv4Addr::new(192, 0, 2, 99)).await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([ordinary])]),
        ..with_stubs(
            server,
            vec![stub_served_by("corp.example", "ns.lab.example.net", true)],
            lab_net(true),
        )
    });
    let www = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::NOERROR);
    service.reload_zones(Arc::default(), None);
    let ftp = query_for(b"\x03ftp\x04corp\x07example\x00", RecordType::A);
    answer_from(&service, &ftp).await;
    assert_eq!(asked.load(Ordering::SeqCst), 1, "the old address was asked");
}

/// A zone of a server of a stub turned off and on again moves the server between the route
/// of the zone and the ordinary route, in both modes. The ordinary forwarders know the
/// server, and the walk from the root has nowhere to start.
#[tokio::test]
async fn a_zone_of_a_server_turned_off_and_on_moves_its_route() {
    for recursive in [false, true] {
        let (server, asked) = dc1().await;
        let (ordinary, forwarded) = answering_with(DC1).await;
        let settings = |enabled: bool| {
            let settings = Settings {
                forwarding: Forwarding::to(vec![Upstream::udp([ordinary])]),
                ..with_stubs(
                    server,
                    vec![stub_served_by("corp.example", "ns.lab.example.net", true)],
                    lab_net(enabled),
                )
            };
            match (recursive, settings.walk) {
                (true, Some(WalkBase::Stubs(walk))) => Settings {
                    walk: Some(WalkBase::Root(walk)),
                    ..settings
                },
                (_, walk) => Settings { walk, ..settings },
            }
        };
        let service = DnsService::new().built_with(settings(true));
        let ask = |label: &[u8]| {
            let mut wire = label.to_vec();
            wire.extend_from_slice(b"\x04corp\x07example\x00");
            query_for(&wire, RecordType::A)
        };
        let counts = || {
            (
                asked.load(Ordering::SeqCst),
                forwarded.load(Ordering::SeqCst),
            )
        };
        answer_from(&service, &ask(b"\x03one")).await;
        assert_eq!(counts(), (1, 0), "{recursive}: the zone");
        service.reload(Revision::new(2), settings(false));
        answer_from(&service, &ask(b"\x03two")).await;
        let off = match recursive {
            true => (1, 0),
            false => (2, 1),
        };
        assert_eq!(counts(), off, "{recursive}: the ordinary route");
        service.reload(Revision::new(3), settings(true));
        answer_from(&service, &ask(b"\x05three")).await;
        assert_eq!(counts(), (off.0 + 1, off.1), "{recursive}: the zone again");
    }
}

/// A server of a stub named below a cut of a zone of the operator takes the stub at the
/// cut, as the cut step of a question of a client does, rather than the glue of the cut.
/// With no stub there, the glue gives its address.
#[tokio::test]
async fn a_server_below_a_cut_takes_the_stub_at_the_cut_before_the_glue() {
    let two = std::net::Ipv4Addr::new(192, 0, 2, 54);
    let glue = std::net::Ipv4Addr::new(192, 168, 5, 2);
    let (server, asked) = dc1().await;
    // The server of the stub at the cut, which knows where the server is.
    let (private, heard) = answering_with(DC1).await;
    let (at_glue, glued) = answering_with(DC1).await;
    // An ordinary route, which a stub whose servers are all named outside it needs.
    let (ordinary, forwarded) = answering_with(DC1).await;
    let base = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(Vec::new())
    .with_route(std::net::IpAddr::V4(DC1), server)
    .with_route(std::net::IpAddr::V4(two), private)
    .with_route(std::net::IpAddr::V4(glue), at_glue);
    let zones = cut_zone("");
    let text = format!(
        "lab.example.test. 300 IN NS dc2.lab.example.test.\n\
         dc2.lab.example.test. 300 IN A {two}\n"
    );
    let lab = zone::StubZone::new(
        zone::ZoneId::new("lab-example-test").expect("an id"),
        name("lab.example.test"),
        true,
        zone::StubSource::Static(
            zone::StubServers::read(&name("lab.example.test"), &text).expect("a stub"),
        ),
    )
    .expect("a stub zone");
    let corp = stub_served_by("corp.example", "ns.lab.example.test", true);
    let served = |stubs: Vec<zone::StubZone>| {
        let stubs = zone::Stubs::new(stubs, &zones).expect("a set of stubs");
        DnsService::new().built_with(Settings {
            forwarding: Forwarding::to(vec![Upstream::udp([ordinary])]),
            walk: Some(WalkBase::Stubs(base.clone())),
            stubs: Arc::new(stubs),
            zones: Arc::clone(&zones),
            ..settings()
        })
    };
    let service = served(vec![lab, corp.clone()]);
    let www = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::NOERROR);
    assert_eq!(asked.load(Ordering::SeqCst), 1, "the server of the stub");
    assert!(heard.load(Ordering::SeqCst) >= 1, "the stub at the cut");
    assert_eq!(glued.load(Ordering::SeqCst), 0, "the glue");
    // With no stub at the cut, the glue gives the address.
    let service = served(vec![corp]);
    assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::NOERROR);
    assert_eq!(glued.load(Ordering::SeqCst), 1, "the glue");
    assert_eq!(asked.load(Ordering::SeqCst), 1, "the server of the stub");
    assert_eq!(forwarded.load(Ordering::SeqCst), 0, "the ordinary route");
}

/// A server of a stub named below a cut that delegates a zone of this build, here
/// `home.arpa` from a zone `arpa` of the operator, takes the route of that zone rather than
/// the glue of the cut. The zone holds no address for it, so it is passed over, and the
/// address in the glue is never asked.
#[tokio::test]
async fn a_server_below_a_cut_to_a_zone_of_this_build_takes_no_glue() {
    let glue = std::net::Ipv4Addr::new(192, 0, 2, 99);
    let (at_glue, glued) = answering_with(DC1).await;
    let (ordinary, forwarded) = answering_with(DC1).await;
    let (server, asked) = dc1().await;
    let text = format!(
        "$TTL 300\n\
         @  IN SOA ns.example.net. admin.example.net. ( 1 3600 600 604800 300 )\n\
         @  IN NS  ns.example.net.\n\
         home IN NS ns.home.arpa.\n\
         ns.home IN A {glue}\n"
    );
    let arpa = zone::Zone::read(
        zone::ZoneId::new("arpa").expect("an id"),
        name("arpa"),
        &text,
    )
    .expect("a zone");
    let zones = Arc::new(zone::Zones::new(vec![arpa], zone::Served::Upstream).expect("zones"));
    assert!(
        zones
            .covering_in(&name("ns.home.arpa"), zone::Origin::BuiltIn)
            .is_some(),
        "this build serves home.arpa"
    );
    let settings = with_stubs(
        server,
        vec![stub_served_by("corp.example", "ns.home.arpa", true)],
        zones,
    );
    let walk = match settings.walk {
        Some(WalkBase::Stubs(walk)) => walk.with_route(std::net::IpAddr::V4(glue), at_glue),
        _ => unreachable!("the walk of the stubs"),
    };
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([ordinary])]),
        walk: Some(WalkBase::Stubs(walk)),
        ..settings
    });
    let www = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::SERVFAIL);
    assert_eq!(glued.load(Ordering::SeqCst), 0, "the glue");
    assert_eq!(forwarded.load(Ordering::SeqCst), 0, "the ordinary route");
    assert_eq!(asked.load(Ordering::SeqCst), 0);
}

/// The stub `corp.example` that learns its servers from the primary `primary`.
fn learning_stub(primary: SocketAddr) -> zone::StubZone {
    zone::StubZone::new(
        zone::ZoneId::new("corp-example").expect("an id"),
        name("corp.example"),
        true,
        zone::StubSource::Learned {
            primaries: vec![primary],
        },
    )
    .expect("a stub zone")
}

/// What `corp.example` learned at `refreshed`: the server `dc1.corp.example` at `address`,
/// with a refresh of an hour and an expire of a day.
fn learned_at(address: std::net::Ipv4Addr, refreshed: std::time::SystemTime) -> zone::LearnedStub {
    let text = format!(
        "corp.example. 300 IN NS dc1.corp.example.\ndc1.corp.example. 300 IN A {address}\n"
    );
    let servers = zone::StubServers::read(&name("corp.example"), &text).expect("servers");
    let soa = dns_proto::Soa {
        mname: name("dc1.corp.example"),
        rname: name("admin.corp.example"),
        serial: dns_proto::Serial::new(1),
        refresh: 3600,
        retry: 600,
        expire: 86_400,
        minimum: 300,
    };
    let primary: SocketAddr = "192.0.2.53:53".parse().expect("an address");
    zone::LearnedStub::new(
        servers,
        refreshed,
        zone::StubTimers::of_soa(&soa),
        &[primary],
    )
}

fn corp() -> zone::ZoneId {
    zone::ZoneId::new("corp-example").expect("an id")
}

/// A stub that learns its servers walks from the servers of its last refresh. Before the
/// first one it has nobody to ask, and answers SERVFAIL with code 22.
#[tokio::test]
async fn a_learned_stub_walks_from_its_learned_servers() {
    let (server, asked) = dc1().await;
    let learned = Arc::new(LearnedStubs::default());
    let service = DnsService::new()
        .with_learned_stubs(Arc::clone(&learned))
        .built_with(with_stubs(
            server,
            vec![learning_stub(server)],
            Arc::default(),
        ));
    let www = query_with_edns(b"\x03www\x04corp\x07example\x00", RecordType::A, 1232);
    let message = answer_from(&service, &www).await;
    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    assert_eq!(codes(&message), [22]);
    learned.put(corp(), learned_at(DC1, std::time::SystemTime::now()));
    service.reload_learned_stubs();
    let ftp = query_with_edns(b"\x03ftp\x04corp\x07example\x00", RecordType::A, 1232);
    assert_eq!(answer_from(&service, &ftp).await.rcode(), Rcode::NOERROR);
    assert_eq!(asked.load(Ordering::SeqCst), 1, "the learned server");
}

/// The report of the stub routes in force follows the policy, not the map of what the
/// stubs learned: a refresh that the map holds shows once `reload_learned_stubs` puts it
/// in force. A stub that is off has no route, and a reload brings its revision. Review
/// found the API reading the map, ahead of the routes.
#[test]
fn the_stubs_in_force_follow_the_policy() {
    let primary: SocketAddr = "192.0.2.53:53".parse().expect("an address");
    let learned = Arc::new(LearnedStubs::default());
    let off = zone::StubZone::new(
        zone::ZoneId::new("lab-example").expect("an id"),
        name("lab.example"),
        false,
        zone::StubSource::Learned {
            primaries: vec![primary],
        },
    )
    .expect("a stub zone");
    let service = DnsService::new()
        .with_learned_stubs(Arc::clone(&learned))
        .built_with(with_stubs(
            primary,
            vec![learning_stub(primary), off],
            Arc::default(),
        ));
    let in_force = service.stubs_in_force();
    let routed: Vec<zone::ZoneId> = in_force.load().stubs.keys().cloned().collect();
    assert_eq!(routed, [corp()], "a stub that is off has no route");
    assert_eq!(in_force.load().stubs[&corp()].learned, None);
    let now = std::time::SystemTime::now();
    learned.put(corp(), learned_at(DC1, now));
    learned.put(
        zone::ZoneId::new("lab-example").expect("an id"),
        learned_at(DC1, now),
    );
    assert_eq!(
        in_force.load().stubs[&corp()].learned,
        None,
        "the map alone"
    );
    service.reload_learned_stubs();
    let report = in_force.load();
    assert_eq!(
        report.stubs[&corp()].learned.as_deref(),
        Some(&learned_at(DC1, now))
    );
    assert_eq!(report.stubs.len(), 1, "a stub that is off has no route");
    service.reload(Revision::new(4), service.settings());
    assert_eq!(in_force.load().revision, 4);
    assert!(Arc::ptr_eq(&service.clone().stubs_in_force(), &in_force));
}

/// Past the expire of what it learned, the walk of a learned stub asks nobody and answers
/// SERVFAIL with code 22, while a cached answer under the stub still answers until its
/// lifetime ends. A later refresh brings the walk back.
#[tokio::test]
async fn a_learned_stub_past_its_expire_walks_nowhere() {
    let (server, asked) = dc1().await;
    let learned = Arc::new(LearnedStubs::default());
    let now = std::time::SystemTime::now();
    learned.put(corp(), learned_at(DC1, now));
    let service = DnsService::new()
        .with_learned_stubs(Arc::clone(&learned))
        .built_with(with_stubs(
            server,
            vec![learning_stub(server)],
            Arc::default(),
        ));
    let www = query_with_edns(b"\x03www\x04corp\x07example\x00", RecordType::A, 1232);
    assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::NOERROR);
    let two_days = std::time::Duration::from_secs(2 * 86_400);
    learned.put(corp(), learned_at(DC1, now - two_days));
    service.reload_learned_stubs();
    assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::NOERROR);
    let ftp = query_with_edns(b"\x03ftp\x04corp\x07example\x00", RecordType::A, 1232);
    let message = answer_from(&service, &ftp).await;
    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    assert_eq!(codes(&message), [22]);
    assert_eq!(
        asked.load(Ordering::SeqCst),
        1,
        "an expired server was asked"
    );
    learned.put(corp(), learned_at(DC1, now));
    service.reload_learned_stubs();
    assert_eq!(answer_from(&service, &ftp).await.rcode(), Rcode::NOERROR);
    assert_eq!(asked.load(Ordering::SeqCst), 2);
}

/// The probe of a negative trust anchor under a learned stub past its expire asks nobody
/// and decides nothing: `Failed`, as a probe with no reply, and not `Skipped`, which says
/// that nothing was there to ask.
#[tokio::test]
async fn a_probe_under_an_expired_stub_fails() {
    let (server, asked) = dc1().await;
    let learned = Arc::new(LearnedStubs::default());
    let two_days = std::time::Duration::from_secs(2 * 86_400);
    learned.put(
        corp(),
        learned_at(DC1, std::time::SystemTime::now() - two_days),
    );
    let root = resolver::testing::Signed::around_now(".");
    let service = DnsService::new()
        .with_learned_stubs(Arc::clone(&learned))
        .built_with(Settings {
            dnssec: Some(validating(root.anchor())),
            ..with_stubs(server, vec![learning_stub(server)], Arc::default())
        });
    assert_eq!(service.probe(&name("corp.example")).await, Probed::Failed);
    assert_eq!(
        asked.load(Ordering::SeqCst),
        0,
        "an expired server was asked"
    );
}

/// A refresh that learns the same servers keeps the store and the trust epoch of the stub,
/// and one that learns other servers gives a new store at the next epoch, with no
/// validation and with the generation of the cache where it was: the servers are no part
/// of the revision.
#[tokio::test]
async fn a_learned_stub_moves_its_epoch_with_its_servers() {
    let (server, _) = dc1().await;
    let learned = Arc::new(LearnedStubs::default());
    let now = std::time::SystemTime::now();
    learned.put(corp(), learned_at(DC1, now));
    let service = DnsService::new()
        .with_learned_stubs(Arc::clone(&learned))
        .built_with(with_stubs(
            server,
            vec![learning_stub(server)],
            Arc::default(),
        ));
    let route = |service: &DnsService| {
        let policy = service.inner.policy.load();
        let forwarder = policy.stubs[0].forwarder.clone().expect("a walk");
        let store = match &forwarder.walk {
            Some(RouteWalk::Stub(walk)) => Arc::clone(walk.delegations()),
            other => panic!("{other:?}"),
        };
        (forwarder.epoch, store, policy.cache_generation)
    };
    let (epoch, store, generation) = route(&service);
    learned.put(
        corp(),
        learned_at(DC1, now + std::time::Duration::from_secs(60)),
    );
    service.reload_learned_stubs();
    let (same, kept, unmoved) = route(&service);
    assert_eq!((same, unmoved), (epoch, generation));
    assert!(Arc::ptr_eq(&store, &kept), "the store went");
    learned.put(
        corp(),
        learned_at(std::net::Ipv4Addr::new(192, 0, 2, 54), now),
    );
    service.reload_learned_stubs();
    let (moved, new, unmoved) = route(&service);
    assert_eq!((moved, unmoved), (epoch + 1, generation));
    assert!(!Arc::ptr_eq(&store, &new), "the store stayed");
}

/// Two services built from one over its cache, each with a refresh of its learned stub that
/// brings other servers, get two trust epochs of the stub at one generation, so neither
/// reads what the servers of the other answered. Review found both given the epoch after
/// the one they were built from.
#[tokio::test]
async fn two_builders_over_one_cache_share_no_epoch_of_a_stub() {
    let (server, _) = dc1().await;
    let learned = Arc::new(LearnedStubs::default());
    let now = std::time::SystemTime::now();
    learned.put(corp(), learned_at(DC1, now));
    let service = DnsService::new()
        .with_learned_stubs(Arc::clone(&learned))
        .built_with(with_stubs(
            server,
            vec![learning_stub(server)],
            Arc::default(),
        ));
    let epoch = |service: &DnsService| service.inner.policy.load().stubs[0].epoch;
    let start = epoch(&service);
    let sibling = service.clone().built_with(service.settings());
    assert_eq!(epoch(&sibling), start, "a builder keeps the epoch");
    learned.put(
        corp(),
        learned_at(std::net::Ipv4Addr::new(192, 0, 2, 54), now),
    );
    sibling.reload_learned_stubs();
    learned.put(
        corp(),
        learned_at(std::net::Ipv4Addr::new(192, 0, 2, 55), now),
    );
    service.reload_learned_stubs();
    assert_eq!(service.cache_generation(), sibling.cache_generation());
    assert!(epoch(&sibling) > start && epoch(&service) > start);
    assert_ne!(epoch(&sibling), epoch(&service));
}

/// Two services built apart, each with the stub `corp.example` at the same generation and
/// epoch and its own server, and then given one cache, read none of each other's answers:
/// the cache gives each one a generation of its own. Review found the two sharing one part.
#[tokio::test]
async fn two_stub_services_built_apart_share_no_part_of_one_cache() {
    let (one, one_asked) = dc1().await;
    let (two, two_asked) = dc1().await;
    let one_service =
        DnsService::new().built_with(with_stubs(one, vec![stub("corp.example")], Arc::default()));
    let two_service =
        DnsService::new().built_with(with_stubs(two, vec![stub("corp.example")], Arc::default()));
    let part = |service: &DnsService| {
        let policy = service.inner.policy.load();
        (policy.cache_generation, policy.stubs[0].epoch)
    };
    assert_eq!(
        part(&one_service),
        part(&two_service),
        "one part before the cache"
    );
    let cache = Arc::new(Cache::new(
        TtlLimits::default(),
        cache::StaleLimits::OFF,
        Cache::DEFAULT_BYTES,
    ));
    let one_service = one_service.with_cache(Arc::clone(&cache));
    let two_service = two_service.with_cache(cache);
    assert_ne!(part(&one_service), part(&two_service));
    let www = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    assert_eq!(
        answer_from(&one_service, &www).await.rcode(),
        Rcode::NOERROR
    );
    assert_eq!(
        answer_from(&two_service, &www).await.rcode(),
        Rcode::NOERROR
    );
    assert_eq!(
        (
            one_asked.load(Ordering::SeqCst),
            two_asked.load(Ordering::SeqCst)
        ),
        (1, 1),
        "the answer of the other service read"
    );
}

/// A refresh of a learned stub that brings other servers, over a cache with no trust epoch
/// left, moves the generation instead, so the answers of the servers before are not read.
#[tokio::test]
async fn a_refresh_of_a_learned_stub_with_no_epoch_left_moves_the_generation() {
    let (server, _) = dc1().await;
    let learned = Arc::new(LearnedStubs::default());
    let now = std::time::SystemTime::now();
    learned.put(corp(), learned_at(DC1, now));
    let service = DnsService::new()
        .with_learned_stubs(Arc::clone(&learned))
        .built_with(with_stubs(
            server,
            vec![learning_stub(server)],
            Arc::default(),
        ));
    let generation = service.cache_generation();
    assert_eq!(service.inner.cache.next_epoch(u64::MAX - 1), Some(u64::MAX));
    learned.put(
        corp(),
        learned_at(std::net::Ipv4Addr::new(192, 0, 2, 54), now),
    );
    service.reload_learned_stubs();
    assert_ne!(service.cache_generation(), generation);
    assert_eq!(
        service.inner.cache.next_epoch(0),
        None,
        "an epoch given past the last"
    );
}

/// The epoch of a learned stub keeps rising across a time with no servers to start at, so
/// an answer of the servers before is not read when the same servers come back. The table
/// of questions in flight is new where an epoch moved, and kept where none did, so no
/// question joins a flight to the servers before.
#[tokio::test]
async fn a_learned_stub_keeps_its_epoch_rising_across_no_servers() {
    let (server, asked) = dc1().await;
    let learned = Arc::new(LearnedStubs::default());
    let now = std::time::SystemTime::now();
    learned.put(corp(), learned_at(DC1, now));
    let service = DnsService::new()
        .with_learned_stubs(Arc::clone(&learned))
        .built_with(with_stubs(
            server,
            vec![learning_stub(server)],
            Arc::default(),
        ));
    let epoch = |service: &DnsService| service.inner.policy.load().stubs[0].epoch;
    let asking = |service: &DnsService| Arc::clone(&service.inner.policy.load().asking);
    let www = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::NOERROR);
    let first = epoch(&service);
    let flights = asking(&service);
    learned.put(corp(), learned_at(DC1, now));
    service.reload_learned_stubs();
    assert_eq!(epoch(&service), first);
    assert!(
        Arc::ptr_eq(&flights, &asking(&service)),
        "a new table for no move"
    );
    learned.remove(&corp());
    service.reload_learned_stubs();
    assert!(service.inner.policy.load().stubs[0].forwarder.is_none());
    assert_eq!(epoch(&service), first + 1);
    // With no servers the part of the stub is at the new epoch, so the browse shows the
    // answer of the epoch before as older, and not at the name. Review found it shown.
    let page = cached::Page::new(100, None).unwrap();
    let browsed = service.survey(&name("www.corp.example"), &page, Instant::now());
    assert!(browsed.entries.is_empty(), "{:?}", browsed.entries);
    assert_eq!(browsed.totals.answers.names, 0, "{:?}", browsed.totals);
    assert_eq!(browsed.totals.answers.older, 1, "{:?}", browsed.totals);
    assert!(
        !Arc::ptr_eq(&flights, &asking(&service)),
        "the table stayed"
    );
    learned.put(corp(), learned_at(DC1, now));
    service.reload_learned_stubs();
    assert_eq!(epoch(&service), first + 2);
    assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::NOERROR);
    assert_eq!(
        asked.load(Ordering::SeqCst),
        2,
        "the answer of the epoch before"
    );
}

/// An alias of a zone of the operator into a stub with no servers to start at answers
/// SERVFAIL with code 22 behind the alias, for a recursive client. Review found it read as
/// nobody to ask, which answered NOERROR with the alias alone.
#[tokio::test]
async fn an_alias_into_a_stub_without_servers_answers_servfail() {
    let (server, asked) = dc1().await;
    let learned = zone::StubZone::new(
        zone::ZoneId::new("corp-example").expect("an id"),
        name("corp.example"),
        true,
        zone::StubSource::Learned {
            primaries: vec![server],
        },
    )
    .expect("a stub zone");
    let zones = cut_zone("alias IN CNAME www.corp.example.\n");
    let service = DnsService::new().built_with(with_stubs(server, vec![learned], zones));
    let query = query_with_edns(b"\x05alias\x07example\x04test\x00", RecordType::A, 1232);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    assert_eq!(codes(&message), [22]);
    let types: Vec<RecordType> = message.answers.iter().map(Record::record_type).collect();
    assert_eq!(types, [RecordType::CNAME]);
    assert_eq!(asked.load(Ordering::SeqCst), 0);
}

/// The DNSSEC of the route of a stub.
mod dnssec {
    use super::*;
    use resolver::testing::Signed;

    /// A `[[forward]]` through the outbound proxy, with the fixtures of this module,
    /// in
    /// `src/tests/stub_route/dnssec/proxied.rs`.
    mod proxied;

    /// An alias of the ordinary route whose answer carries data of a name of a `[[forward]]`,
    /// with the fixtures of this module, in `src/tests/stub_route/dnssec/forged.rs`.
    mod forged;

    /// The walk from the root under validation into a name of a `[[forward]]`, with the fixtures
    /// of this module, in `src/tests/stub_route/dnssec/recursed.rs`.
    mod recursed;

    /// The NSEC3 proof of a wildcard alias in the answer of a validating stub or forward, with
    /// the fixtures of this module, in `src/tests/stub_route/dnssec/wildcards.rs`.
    mod wildcards;

    /// The proof of a wildcard alias in the stores of a validating forward, with the fixtures of
    /// this module, in `src/tests/stub_route/dnssec/stores.rs`.
    mod stores;

    type Table = std::collections::HashMap<(Name<'static>, RecordType), Vec<Record<'static>>>;

    type Heard = Vec<(Name<'static>, RecordType, bool, bool)>;

    /// One test server: the sets it answers by the name and the type asked, or the alias at
    /// the name, with AA set, NXDOMAIN for every other question, and every question it heard with the DO and CD
    /// bits of its query. A signature goes with DO set alone, as a server sends it (RFC
    /// 4035 section 3.1.1). A silent server hears and answers nothing. The walk of a stub
    /// reaches it at `192.0.2.<last>`.
    #[derive(Clone)]
    struct Served {
        last: u8,
        table: Arc<std::sync::Mutex<Table>>,
        heard: Arc<std::sync::Mutex<Heard>>,
        /// The authority section of an NXDOMAIN, for every name the table does not hold.
        denial: Arc<std::sync::Mutex<Vec<Record<'static>>>>,
        silent: Arc<std::sync::atomic::AtomicBool>,
        /// A name whose replies wait until the switch turns, after the bell rings once.
        hold: Hold,
        /// Whether each reply carries a client subnet option with a scope nobody asked for.
        scoped: Arc<std::sync::atomic::AtomicBool>,
        /// The response code and the authority section of the reply for a name and a type of
        /// the table, where it is not NOERROR with none.
        said: Arc<std::sync::Mutex<std::collections::HashMap<(Name<'static>, RecordType), Said>>>,
        /// Whether it sits behind a path that drops each datagram over 1232 bytes, with 100
        /// records of padding in each reply so every reply passes it, and serves TCP on
        /// the same port. A reply
        /// larger than the offer of its datagram goes back cut, with TC set.
        lossy: Arc<std::sync::atomic::AtomicBool>,
        /// The size each query offered, and whether it came over TCP, in order.
        offers: Arc<std::sync::Mutex<Vec<(bool, u16)>>>,
        /// How many of the queries it heard carried a client subnet option.
        subnets: Arc<std::sync::atomic::AtomicUsize>,
        /// The additional section of each reply with records, such as the glue of a root.
        glue: Arc<std::sync::Mutex<Vec<Record<'static>>>>,
        /// The zones it refers to, with AA clear: each apex, its NS set and its glue. A
        /// question at or below an apex gets the referral.
        refers: Arc<std::sync::Mutex<Vec<Referral>>>,
    }

    /// A referral: the apex of a child zone, its NS set and its glue.
    type Referral = (Name<'static>, Vec<Record<'static>>, Vec<Record<'static>>);

    /// A response code, and an authority section.
    type Said = (Rcode, Vec<Record<'static>>);

    type Hold = Arc<
        std::sync::Mutex<
            Option<(
                Name<'static>,
                Arc<tokio::sync::Notify>,
                tokio::sync::watch::Receiver<bool>,
            )>,
        >,
    >;

    impl Served {
        fn at(last: u8) -> Self {
            Self {
                last,
                table: Arc::default(),
                heard: Arc::default(),
                denial: Arc::default(),
                silent: Arc::default(),
                hold: Arc::default(),
                scoped: Arc::default(),
                said: Arc::default(),
                lossy: Arc::default(),
                offers: Arc::default(),
                subnets: Arc::default(),
                glue: Arc::default(),
                refers: Arc::default(),
            }
        }

        /// The size of each query that came over `tcp`, in order.
        fn offered(&self, tcp: bool) -> Vec<u16> {
            let offers = self.offers.lock().unwrap();
            offers
                .iter()
                .filter(|(over_tcp, _)| *over_tcp == tcp)
                .map(|(_, offer)| *offer)
                .collect()
        }

        /// Answer the records of `owner` and `qtype` with `rcode` and `authorities`.
        fn say(
            &self,
            owner: &str,
            qtype: RecordType,
            rcode: Rcode,
            authorities: Vec<Record<'static>>,
        ) {
            self.said
                .lock()
                .unwrap()
                .insert((name(owner), qtype), (rcode, authorities));
        }

        /// Hold every reply for `owner` until the sender turns true, and ring the bell that
        /// comes back as the first question for it arrives.
        fn hold(
            &self,
            owner: &str,
        ) -> (Arc<tokio::sync::Notify>, tokio::sync::watch::Sender<bool>) {
            let arrived = Arc::new(tokio::sync::Notify::new());
            let (release, held) = tokio::sync::watch::channel(false);
            *self.hold.lock().unwrap() = Some((name(owner), Arc::clone(&arrived), held));
            (arrived, release)
        }

        fn ip(&self) -> std::net::Ipv4Addr {
            std::net::Ipv4Addr::new(192, 0, 2, self.last)
        }

        /// Answer `records` for the name and the type of the set among them.
        fn put(&self, records: Vec<Record<'static>>) {
            let set = records
                .iter()
                .find(|record| record.record_type() != RecordType::RRSIG)
                .expect("a set");
            let key = (set.name.clone().into_owned(), set.record_type());
            self.table.lock().unwrap().insert(key, records);
        }

        /// Answer the keys and the SOA of `zone`, and the addresses of `www` and `ftp` in
        /// it, each set signed.
        fn put_zone(&self, zone: &Signed) {
            self.put(zone.key_set());
            self.put(zone.sign(vec![soa_at(&zone.apex)]));
            for host in ["www", "ftp"] {
                self.put(zone.sign(vec![host_in(host, &zone.apex)]));
            }
        }

        /// Deny every name the table does not hold with `records` as the authority section.
        fn deny(&self, records: Vec<Record<'static>>) {
            *self.denial.lock().unwrap() = records;
        }

        /// Answer nothing for `owner` of `qtype`.
        fn remove(&self, owner: &str, qtype: RecordType) {
            self.table.lock().unwrap().remove(&(name(owner), qtype));
        }

        /// How many questions for `owner` of `qtype` it heard.
        fn heard(&self, owner: &str, qtype: RecordType) -> usize {
            let owner = name(owner);
            let heard = self.heard.lock().unwrap();
            heard
                .iter()
                .filter(|(name, asked, ..)| *name == owner && *asked == qtype)
                .count()
        }

        /// How many questions for a name at or below `apex` it heard.
        fn heard_under(&self, apex: &str) -> usize {
            let apex = name(apex);
            let heard = self.heard.lock().unwrap();
            heard
                .iter()
                .filter(|(name, ..)| name.is_subdomain_of(&apex))
                .count()
        }

        /// The DO and CD bits of each query it heard.
        fn bits(&self) -> Vec<(bool, bool)> {
            let heard = self.heard.lock().unwrap();
            heard
                .iter()
                .map(|(.., dnssec_ok, cd)| (*dnssec_ok, *cd))
                .collect()
        }

        /// Serve on loopback, and give the address. A lossy server serves TCP on the same
        /// port too.
        async fn serve(&self) -> SocketAddr {
            let lossy = self.lossy.load(Ordering::SeqCst);
            let (socket, listener) = 'pair: {
                for _ in 0..20 {
                    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
                    if !lossy {
                        break 'pair (socket, None);
                    }
                    let port = socket.local_addr().unwrap().port();
                    if let Ok(listener) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
                        break 'pair (socket, Some(listener));
                    }
                }
                panic!("no port was free for both UDP and TCP");
            };
            let local = socket.local_addr().unwrap();
            if let Some(listener) = listener {
                let served = self.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    while let Ok((mut stream, _)) = listener.accept().await {
                        let served = served.clone();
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
                                let query = Message::parse(&body).unwrap();
                                let Some(out) = served.reply_over(&query, true) else {
                                    continue;
                                };
                                let length = u16::try_from(out.len()).unwrap();
                                let _ = stream.write_all(&length.to_be_bytes()).await;
                                let _ = stream.write_all(&out).await;
                            }
                        });
                    }
                });
            }
            let served = self.clone();
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                    if crate::not_a_query(&buffer[..len]) {
                        continue;
                    }
                    let Ok(query) = Message::parse(&buffer[..len]) else {
                        continue;
                    };
                    let held =
                        served
                            .hold
                            .lock()
                            .unwrap()
                            .as_ref()
                            .and_then(|(owner, arrived, held)| {
                                (*owner == query.questions[0].name)
                                    .then(|| (Arc::clone(arrived), held.clone()))
                            });
                    if let Some((arrived, mut held)) = held {
                        arrived.notify_one();
                        let _ = held.wait_for(|go| *go).await;
                    }
                    if let Some(out) = served.reply_over(&query, false) {
                        let _ = socket.send_to(&out, from).await;
                    }
                }
            });
            local
        }

        /// The reply to `query`, which came over TCP where `tcp` says so, as the path of
        /// a lossy server lets it through: whole, cut with TC, or lost.
        fn reply_over(&self, query: &Message<'_>, tcp: bool) -> Option<Vec<u8>> {
            let offer = query.edns.as_ref().map_or(512, |edns| edns.payload_size);
            self.offers.lock().unwrap().push((tcp, offer));
            let out = self.reply(query)?;
            if tcp || !self.lossy.load(Ordering::SeqCst) {
                return Some(out);
            }
            if out.len() > usize::from(offer) {
                let mut cut = Message::response_to(query, 1232).into_owned();
                cut.flags = cut.flags.with_truncated(true);
                let mut bytes = Vec::new();
                cut.write(&mut bytes).unwrap();
                return Some(bytes);
            }
            // The fragments of a reply over 1232 bytes are lost on the way.
            (out.len() <= 1232).then_some(out)
        }

        fn reply(&self, query: &Message<'_>) -> Option<Vec<u8>> {
            let question = query.questions[0].clone().into_owned();
            let dnssec_ok = query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok);
            if query
                .edns
                .as_ref()
                .is_some_and(|edns| edns.client_subnet().is_some())
            {
                self.subnets.fetch_add(1, Ordering::SeqCst);
            }
            self.heard.lock().unwrap().push((
                question.name.clone(),
                question.qtype,
                dnssec_ok,
                query.flags.checking_disabled(),
            ));
            if self.silent.load(Ordering::SeqCst) {
                return None;
            }
            let mut reply = Message::response_to(query, 1232).into_owned();
            let referral = self
                .refers
                .lock()
                .unwrap()
                .iter()
                .find(|(apex, ..)| {
                    // The DS set of the apex belongs to the zone here (RFC 4035 section 3.1.4.1).
                    question.name.is_subdomain_of(apex)
                        && !(question.qtype == RecordType::DS && question.name == *apex)
                })
                .cloned();
            if let Some((_, servers, glue)) = referral {
                reply.authorities = servers;
                reply.additionals = glue;
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                return Some(out);
            }
            reply.flags = reply.flags.with_authoritative(true);
            let said = {
                let said = self.said.lock().unwrap();
                said.get(&(question.name.clone(), question.qtype))
                    .or_else(|| said.get(&(question.name.clone(), RecordType::CNAME)))
                    .cloned()
            };
            // An alias at the name answers every other type, as a server gives it.
            let table = self.table.lock().unwrap();
            let found = table
                .get(&(question.name.clone(), question.qtype))
                .or_else(|| table.get(&(question.name, RecordType::CNAME)));
            match found {
                Some(records) => {
                    let unsigned = |record: &&Record<'static>| {
                        dnssec_ok || record.record_type() != RecordType::RRSIG
                    };
                    reply.answers = records.iter().filter(unsigned).cloned().collect();
                    reply.additionals = self.glue.lock().unwrap().clone();
                    if let Some((rcode, authorities)) = said {
                        reply.set_rcode(rcode);
                        reply.authorities = authorities.iter().filter(unsigned).cloned().collect();
                    }
                }
                None => {
                    reply.set_rcode(Rcode::NXDOMAIN);
                    reply.authorities = self
                        .denial
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|record| dnssec_ok || record.record_type() != RecordType::RRSIG)
                        .cloned()
                        .collect();
                }
            }
            if self.scoped.load(Ordering::SeqCst)
                && let Some(edns) = reply.edns.take()
            {
                let network = "93.184.216.0".parse().expect("an address");
                let option = dns_proto::ClientSubnet::new(network, 24).with_scope(24);
                reply.edns = Some(edns.with_client_subnet(Some(&option)));
            }
            if self.lossy.load(Ordering::SeqCst) {
                for at in 0..100u8 {
                    reply.additionals.push(record(
                        &format!("x{at}.padding.test"),
                        RData::A(std::net::Ipv4Addr::new(198, 51, 100, at)),
                    ));
                }
            }
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            Some(out)
        }
    }

    fn soa_at(apex: &Name<'_>) -> Record<'static> {
        Record::new(
            apex.clone().into_owned(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Soa(dns_proto::Soa {
                mname: name(&format!("ns0.{apex}")),
                rname: name(&format!("admin.{apex}")),
                serial: dns_proto::Serial::new(1),
                refresh: 3600,
                retry: 600,
                expire: 604_800,
                minimum: 300,
            }),
        )
    }

    const GOOD: std::net::Ipv4Addr = std::net::Ipv4Addr::new(203, 0, 113, 80);
    const BAD: std::net::Ipv4Addr = std::net::Ipv4Addr::new(203, 0, 113, 81);

    /// The address of `host` in the zone at `apex`.
    fn host_in(host: &str, apex: &Name<'_>) -> Record<'static> {
        record(&format!("{host}.{apex}"), RData::A(GOOD))
    }

    /// The same records, with the first set changed after its signature was made.
    fn tampered(mut records: Vec<Record<'static>>) -> Vec<Record<'static>> {
        let set = records
            .iter_mut()
            .find(|record| record.record_type() != RecordType::RRSIG)
            .expect("a set");
        set.rdata = match &set.rdata {
            RData::A(_) => RData::A(BAD),
            RData::Cname(_) => RData::Cname(name("www.elsewhere")),
            RData::Soa(soa) => RData::Soa(dns_proto::Soa {
                serial: soa.serial.plus(1),
                ..soa.clone()
            }),
            other => panic!("no change for {other:?}"),
        };
        records
    }

    /// A signed zone at `apex`, delegated with a DS record in `parent`, which `above`
    /// serves, and served by `servers`.
    fn delegated(parent: &Signed, above: &Served, apex: &str, servers: &[&Served]) -> Signed {
        let zone = Signed::around_now(apex);
        above.put(parent.sign(vec![zone.ds()]));
        for server in servers {
            server.put_zone(&zone);
        }
        zone
    }

    /// The settings of a server that validates with `root` as its anchor and forwards to
    /// `public`, with a stub at each apex of `stubs` whose servers are `ns<i>.<apex>`, under
    /// `rules` and with `zones`. `public` answers the keys of the root.
    async fn signed_settings(
        root: &Signed,
        public: &Served,
        stubs: &[(&str, &[&Served])],
        rules: Vec<tadoru_core::StubRule>,
        zones: Arc<zone::Zones>,
    ) -> Settings {
        sized_settings(1232, root, public, stubs, rules, zones).await
    }

    /// [`signed_settings`], with each query to `public` and to a server of a stub offering
    /// `size`.
    async fn sized_settings(
        size: u16,
        root: &Signed,
        public: &Served,
        stubs: &[(&str, &[&Served])],
        rules: Vec<tadoru_core::StubRule>,
        zones: Arc<zone::Zones>,
    ) -> Settings {
        public.put(root.key_set());
        let upstream = public.serve().await;
        let mut base = resolver::Iteration::new(
            resolver::UpstreamClient::new()
                .with_timeout(Duration::from_millis(300))
                .with_payload_size(size),
            Arc::new(resolver::Delegations::default()),
            resolver::Limits::default(),
        )
        .with_hints(Vec::new());
        let mut written = Vec::new();
        for (apex, servers) in stubs {
            let mut text = String::new();
            for (at, server) in servers.iter().enumerate() {
                let address = server.serve().await;
                base = base.with_route(std::net::IpAddr::V4(server.ip()), address);
                text.push_str(&format!(
                    "{apex}. 300 IN NS ns{at}.{apex}.\nns{at}.{apex}. 300 IN A {}\n",
                    server.ip()
                ));
            }
            let servers = zone::StubServers::read(&name(apex), &text).expect("a stub");
            written.push(
                zone::StubZone::new(
                    zone::ZoneId::new(&apex.replace('.', "-")).expect("an id"),
                    name(apex),
                    true,
                    zone::StubSource::Static(servers),
                )
                .expect("a stub zone"),
            );
        }
        let stubs = zone::Stubs::new(written, &zones).expect("a set of stubs");
        let mut forwarding = Forwarding::to(vec![Upstream::udp([upstream])]);
        forwarding.resolution = Resolution::new(
            resolver::UpstreamClient::new().with_payload_size(size),
            resolver::RetryPolicy::default(),
        );
        Settings {
            forwarding,
            dnssec: Some(validating(root.anchor())),
            stub_rules: rules,
            walk: Some(WalkBase::Stubs(base)),
            stubs: Arc::new(stubs),
            zones,
            ..settings()
        }
    }

    /// A signed root on `public`, a signed `corp` on `dc`, and the settings of a stub
    /// there, under `rules`.
    async fn one_stub(rules: Vec<tadoru_core::StubRule>) -> (Signed, Served, Served, Settings) {
        let root = Signed::around_now(".");
        let (public, dc) = (Served::at(60), Served::at(61));
        let corp = delegated(&root, &public, "corp", &[&dc]);
        let settings =
            signed_settings(&root, &public, &[("corp", &[&dc])], rules, Arc::default()).await;
        (corp, public, dc, settings)
    }

    /// A validating stub whose server drops each reply over 1232 bytes, asked at 4096: the
    /// walk of the stub loses its datagram, asks the one server again at 1232, and reads
    /// the answer over TCP. The chase of its reply then asks each chain question at 1232:
    /// the keys of `corp` on the stub, and the DS of `corp` and the keys of the root on the
    /// forwarder. The answer carries AD. The control, a server that carries 4096, is asked
    /// at 4096 throughout. Breaks: walk the stub with an offer of its own, or ask a chain
    /// question of the stub with a new offer, and the stub hears 4096 again.
    #[tokio::test]
    async fn a_stub_whose_answer_fell_back_asks_its_chain_at_1232() {
        for lossy in [true, false] {
            let root = Signed::around_now(".");
            let (public, dc) = (Served::at(60), Served::at(61));
            dc.lossy.store(lossy, Ordering::SeqCst);
            delegated(&root, &public, "corp", &[&dc]);
            let settings = sized_settings(
                4096,
                &root,
                &public,
                &[("corp", &[&dc])],
                Vec::new(),
                Arc::default(),
            )
            .await;
            let service = DnsService::new().built_with(settings);
            let message = answer_from(&service, &www_corp(true, false)).await;
            assert_eq!(message.rcode(), Rcode::NOERROR, "{lossy}");
            assert!(message.flags.authentic_data(), "{lossy}: no AD");
            assert_eq!(dc.heard("corp", RecordType::DNSKEY), 1 + usize::from(lossy));
            let (stub, forwarded) = match lossy {
                true => (vec![4096, 1232, 1232], 1232),
                false => (vec![4096, 4096], 4096),
            };
            assert_eq!(dc.offered(false), stub, "{lossy}");
            let public_offers = public.offered(false);
            assert!(!public_offers.is_empty(), "{lossy}");
            assert!(
                public_offers.iter().all(|offer| *offer == forwarded),
                "{lossy}: {public_offers:?}"
            );
        }
    }

    /// The settings of [`signed_settings`] with the stub `corp` on three servers, whose
    /// walk asks `parallel` at once and sends no hedge, so a walk at one asks one server
    /// while a reply is held. `extra` is the `[[forward]]` of the test, where it has one.
    async fn three_servers(
        root: &Signed,
        public: &Served,
        dcs: &[Served; 3],
        parallel: resolver::Parallel,
        extra: Vec<tadoru_core::Forward>,
    ) -> DnsService {
        let servers = [&dcs[0], &dcs[1], &dcs[2]];
        let settings = signed_settings(
            root,
            public,
            &[("corp", &servers)],
            Vec::new(),
            Arc::default(),
        )
        .await;
        let walk = settings.walk.map(|walk| match walk {
            WalkBase::Stubs(base) => {
                WalkBase::Stubs(base.with_parallel(parallel).with_hedge(false))
            }
            WalkBase::Root(base) => WalkBase::Root(base.with_parallel(parallel).with_hedge(false)),
        });
        DnsService::new().built_with(Settings {
            walk,
            forwards: tadoru_core::Forwards::of(extra),
            ..settings
        })
    }

    /// Run `fetch` while each of `dcs` holds its replies for `owner`. Once `members` of the
    /// servers rang for it, release them all, and answer how many questions of `qtype` for
    /// it they heard when the fetch ended and the rung ones had logged. Each wait has a deadline of 10 s.
    async fn heard_while_held(
        dcs: &[Served; 3],
        owner: &str,
        qtype: RecordType,
        members: usize,
        fetch: impl std::future::Future<Output = Answer<'static>> + Send + 'static,
    ) -> usize {
        let holds: Vec<_> = dcs.iter().map(|dc| dc.hold(owner)).collect();
        let fetching = tokio::spawn(fetch);
        let [first, second, third] = [&holds[0].0, &holds[1].0, &holds[2].0];
        tokio::time::timeout(Duration::from_secs(10), async {
            match members {
                3 => {
                    first.notified().await;
                    second.notified().await;
                    third.notified().await;
                }
                _ => tokio::select! {
                    () = first.notified() => {}
                    () = second.notified() => {}
                    () = third.notified() => {}
                },
            }
        })
        .await
        .expect("the servers hear the questions within 10 s");
        for (_, release) in &holds {
            release.send(true).unwrap();
        }
        let answer = tokio::time::timeout(Duration::from_secs(10), fetching)
            .await
            .expect("the fetch ends within 10 s")
            .unwrap();
        assert!(!answer.failed, "the route answered");
        // The fetch ends with the first reply. A server that was released with it logs its
        // question a moment later, so wait until the rung members are all logged. Nothing
        // waits for more than that: a server that nobody rang for logs nothing.
        let heard = || dcs.iter().map(|dc| dc.heard(owner, qtype)).sum::<usize>();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while heard() < members && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        heard()
    }

    /// The question of a stub that validates, with DO and CD set as the route sets them.
    fn checked(text: &str) -> resolver::Request<'static> {
        resolver::Request {
            dnssec_ok: true,
            checking_disabled: true,
            ..resolver::Request::new(Question {
                name: name(text),
                qtype: RecordType::A,
                qclass: Class::IN,
            })
        }
    }

    /// A prefetch and the work of the server send no group, the chain questions of their
    /// chase included. The stub `corp` walks with `Three` and no hedge. Its first exchange
    /// for the question is one query for a prefetch and for work of the server. The keys of
    /// `corp`, a chain question of the answer of the stub, are asked of one server for
    /// those two, and of all three at once for a question that a client waits for. Breaks:
    /// pass `true` for `waited` in `fetch` (the prefetch asks three), or build the offer of
    /// the judgement without `waited` (the chain question asks three).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_chain_question_of_background_work_asks_one_server() {
        let client = std::net::IpAddr::from([192, 0, 2, 9]);
        for trigger in [
            Trigger::Prefetch { client },
            Trigger::Background,
            Trigger::Query { client },
        ] {
            let root = Signed::around_now(".");
            let public = Served::at(60);
            let dcs = [Served::at(61), Served::at(62), Served::at(63)];
            delegated(&root, &public, "corp", &[&dcs[0], &dcs[1], &dcs[2]]);
            let service =
                three_servers(&root, &public, &dcs, resolver::Parallel::Three, Vec::new()).await;
            let policy = service.inner.policy.load_full();
            let stub = policy.stubs[0].forwarder.clone().expect("a route");
            let members = match trigger.waited_on() {
                true => 3,
                false => 1,
            };
            let asking = service.clone();
            let fetch = async move {
                asking
                    .fetch(
                        &stub,
                        &checked("www.corp"),
                        false,
                        policy,
                        trigger,
                        None,
                        &crate::stop::Clock::new(),
                    )
                    .await
            };
            let heard =
                heard_while_held(&dcs, "corp", RecordType::DNSKEY, members, Box::pin(fetch)).await;
            assert_eq!(heard, members, "{trigger:?}");
            // The question itself: one query at the first exchange of work that nobody
            // waits on. A group of a question that a client waits on is not counted here,
            // because a member that has not sent at the read sends nothing.
            let asked: usize = dcs
                .iter()
                .map(|dc| dc.heard("www.corp", RecordType::A))
                .sum();
            if !trigger.waited_on() {
                assert_eq!(asked, 1, "{trigger:?}");
            }
        }
    }

    /// A prefetch of a `[[forward]]` that validates asks the DS of its zone of the stub
    /// above it, with `Three`, of one server, and a question that a client waits for asks
    /// all three. Break: build the offer of the judgement without `waited` (the prefetch
    /// asks three).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_chain_question_of_a_forward_prefetch_asks_one_server() {
        let client = std::net::IpAddr::from([192, 0, 2, 9]);
        for trigger in [Trigger::Prefetch { client }, Trigger::Query { client }] {
            let root = Signed::around_now(".");
            let (public, lab) = (Served::at(60), Served::at(64));
            let dcs = [Served::at(61), Served::at(62), Served::at(63)];
            let corp = delegated(&root, &public, "corp", &[&dcs[0], &dcs[1], &dcs[2]]);
            let zone = Signed::around_now("lab.corp");
            for dc in &dcs {
                dc.put(corp.sign(vec![zone.ds()]));
            }
            lab.put_zone(&zone);
            let at = lab.serve().await;
            let forward = tadoru_core::Forward::new(
                name("lab.corp"),
                tadoru_core::Forwarder::Plain(at),
                Vec::new(),
                tadoru_core::Dnssec::Validate,
                true,
            );
            let service = three_servers(
                &root,
                &public,
                &dcs,
                resolver::Parallel::Three,
                vec![forward],
            )
            .await;
            let policy = service.inner.policy.load_full();
            let forwarder = Arc::clone(&policy.by_suffix[0].1);
            let members = match trigger.waited_on() {
                true => 3,
                false => 1,
            };
            let asking = service.clone();
            let fetch = async move {
                asking
                    .fetch(
                        &forwarder,
                        &checked("www.lab.corp"),
                        false,
                        policy,
                        trigger,
                        None,
                        &crate::stop::Clock::new(),
                    )
                    .await
            };
            let heard =
                heard_while_held(&dcs, "lab.corp", RecordType::DS, members, Box::pin(fetch)).await;
            assert_eq!(heard, members, "{trigger:?}");
        }
    }

    /// How many of `bells` rang, each once at most, while the test waits.
    fn ringing(bells: &[Arc<tokio::sync::Notify>]) -> Arc<AtomicUsize> {
        let rung = Arc::new(AtomicUsize::new(0));
        for bell in bells {
            let (bell, rung) = (Arc::clone(bell), Arc::clone(&rung));
            tokio::spawn(async move {
                bell.notified().await;
                rung.fetch_add(1, Ordering::SeqCst);
            });
        }
        rung
    }

    /// Wait until `rung` reaches `count`, 10 s at most.
    async fn until_rung(rung: &AtomicUsize, count: usize) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while rung.load(Ordering::SeqCst) < count {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the servers hear the questions within 10 s");
    }

    /// A race of forwarders whose candidate's chain question goes to a walk with a group
    /// holds four sockets at once. The `[[forward]]` `lab.corp` races its two forwarders.
    /// The first answers, and the chase of its candidate asks the DS of `lab.corp` of the
    /// stub `corp`, whose walk asks its three servers at once, while the second forwarder
    /// still holds the question. With a shared budget of four sockets, the second forwarder
    /// and the three servers of the stub all hold a query at once. With a budget of three,
    /// the group gets the two sockets that are left, the refusal of the third member is
    /// local, and the answer still comes, Secure. Break: let a group take a socket past the
    /// budget (the third member is asked).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_race_whose_chain_goes_to_a_group_holds_four_sockets() {
        for (sockets, members) in [(4, 3), (3, 2)] {
            let root = Signed::around_now(".");
            let public = Served::at(60);
            let dcs = [Served::at(61), Served::at(62), Served::at(63)];
            let (first, second) = (Served::at(64), Served::at(65));
            let corp = delegated(&root, &public, "corp", &[&dcs[0], &dcs[1], &dcs[2]]);
            let zone = Signed::around_now("lab.corp");
            for dc in &dcs {
                dc.put(corp.sign(vec![zone.ds()]));
            }
            for forwarder in [&first, &second] {
                forwarder.put_zone(&zone);
                forwarder.put(zone.sign(vec![host_in("x", &zone.apex)]));
            }
            let budget = resolver::SocketBudget::new(sockets);
            let to = [first.serve().await, second.serve().await];
            public.put(root.key_set());
            let upstream = public.serve().await;
            let mut base = resolver::Iteration::new(
                resolver::UpstreamClient::new()
                    .with_timeout(Duration::from_secs(5))
                    .with_budget(budget.clone()),
                Arc::new(resolver::Delegations::default()),
                resolver::Limits::default(),
            )
            .with_hints(Vec::new())
            .with_parallel(resolver::Parallel::Three)
            .with_hedge(false);
            let mut text = String::new();
            for (at, dc) in dcs.iter().enumerate() {
                base = base.with_route(std::net::IpAddr::V4(dc.ip()), dc.serve().await);
                text.push_str(&format!(
                    "corp. 300 IN NS ns{at}.corp.\nns{at}.corp. 300 IN A {}\n",
                    dc.ip()
                ));
            }
            let servers = zone::StubServers::read(&name("corp"), &text).expect("a stub");
            let stub = zone::StubZone::new(
                zone::ZoneId::new("corp").expect("an id"),
                name("corp"),
                true,
                zone::StubSource::Static(servers),
            )
            .expect("a stub zone");
            let stubs = zone::Stubs::new(vec![stub], &Arc::default()).expect("stubs");
            let mut forwarding = Forwarding::to(vec![Upstream::udp([upstream])]);
            forwarding.resolution = Resolution::new(
                resolver::UpstreamClient::new()
                    .with_timeout(Duration::from_secs(5))
                    .with_budget(budget.clone()),
                resolver::RetryPolicy::default(),
            );
            forwarding.concurrency = Concurrency::Two;
            let forward = tadoru_core::Forward::new(
                name("lab.corp"),
                tadoru_core::Forwarder::Plain(to[0]),
                vec![tadoru_core::Forwarder::Plain(to[1])],
                tadoru_core::Dnssec::Validate,
                true,
            );
            let service = DnsService::new().built_with(Settings {
                forwarding,
                dnssec: Some(validating(root.anchor())),
                walk: Some(WalkBase::Stubs(base)),
                stubs: Arc::new(stubs),
                forwards: tadoru_core::Forwards::of(vec![forward]),
                ..settings()
            });
            // Two questions sample both forwarders, so the third races. A flush then
            // empties the chain, so the third chases a cold one.
            for host in [b"\x03www", b"\x03ftp"] {
                let mut wire = host.to_vec();
                wire.extend_from_slice(b"\x03lab\x04corp\x00");
                let answer =
                    answer_from(&service, &query_with_dnssec_ok(&wire, RecordType::A)).await;
                assert_eq!(answer.rcode(), Rcode::NOERROR, "{sockets}: the warm-up");
            }
            service.flush(&tadoru_core::cached::Flush::All);
            let ds_asked = || -> usize {
                dcs.iter()
                    .map(|dc| dc.heard("lab.corp", RecordType::DS))
                    .sum()
            };
            let warmed = ds_asked();
            let held: Vec<_> = dcs.iter().map(|dc| dc.hold("lab.corp")).collect();
            let (pending, release) = second.hold("x.lab.corp");
            let rung = ringing(
                &held
                    .iter()
                    .map(|(bell, _)| Arc::clone(bell))
                    .collect::<Vec<_>>(),
            );
            let asking = service.clone();
            let answer = tokio::spawn(async move {
                answer_from(
                    &asking,
                    &query_with_dnssec_ok(b"\x01x\x03lab\x04corp\x00", RecordType::A),
                )
                .await
            });
            tokio::time::timeout(Duration::from_secs(10), pending.notified())
                .await
                .expect("the second forwarder hears the question");
            // The second forwarder holds its query, and the group holds `members` more.
            until_rung(&rung, members).await;
            for (_, release) in &held {
                release.send(true).unwrap();
            }
            release.send(true).unwrap();
            let answer = tokio::time::timeout(Duration::from_secs(20), answer)
                .await
                .expect("the question ends within 20 s")
                .unwrap();
            assert_eq!(answer.rcode(), Rcode::NOERROR, "{sockets}");
            assert!(answer.flags.authentic_data(), "{sockets}: Secure");
            assert_eq!(
                ds_asked() - warmed,
                members,
                "{sockets}: the members that got a socket"
            );
        }
    }

    /// The steps of `answer`'s path as zone, name and purpose, in order.
    fn path_steps(answer: &Answer<'_>) -> Vec<(String, String, resolver::path::Purpose)> {
        answer
            .path
            .as_deref()
            .map(|path| {
                path.steps()
                    .iter()
                    .map(|step| {
                        let zone = step
                            .zone
                            .as_ref()
                            .map(ToString::to_string)
                            .unwrap_or_default();
                        (zone, step.name.to_string(), step.purpose)
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The answer of a validating stub carries the steps of its walk, each with the zone
    /// asked, and the chain questions of the chase of its reply, marked `chain`. Breaks:
    /// walk the stub untraced, and the walk's steps are gone. Chase its reply untraced, and
    /// the chain steps are gone.
    #[tokio::test]
    async fn a_stub_answer_carries_its_walk_and_its_chain_questions() {
        use resolver::path::Purpose;
        let (_corp, _public, _dc, settings) = one_stub(Vec::new()).await;
        let service = DnsService::new().built_with(settings);
        let answer = answer_inside(&service, &www_corp(true, false)).await;
        assert_eq!(answer.rcode, Rcode::NOERROR);
        let steps = path_steps(&answer);
        assert!(
            steps.contains(&(
                "corp.".to_string(),
                "www.corp.".to_string(),
                Purpose::Answer
            )),
            "{steps:?}"
        );
        assert!(
            steps
                .iter()
                .any(|(_, _, purpose)| *purpose == Purpose::Chain),
            "{steps:?}"
        );
    }

    /// A chain from a stub into a zone of this server keeps the path of the stub: the zone
    /// answers the end of the chain from memory, and the walk of the stub is what reached
    /// it. Found by review of the path of a forward, and testable once a stub records its
    /// walk. Break: take the path of the zone's answer alone in `follow_target`.
    #[tokio::test]
    async fn a_chain_from_a_stub_into_a_local_zone_keeps_the_path_of_the_stub() {
        let (corp, _public, dc, settings) = one_stub(Vec::new()).await;
        dc.remove("www.corp", RecordType::A);
        dc.put(corp.sign(vec![record(
            "www.corp",
            RData::Cname(name("nas.example.test")),
        )]));
        // The check of rebinding on, with `www.corp` in its allow list, so the alias into
        // the zone is followed rather than refused.
        let service = DnsService::new().built_with(Settings {
            zones: zoned(),
            rebinding: tadoru_core::Rebinding::new(
                true,
                vec![name("www.corp")],
                Vec::new(),
                Vec::new(),
            ),
            ..settings
        });
        let answer = answer_inside(&service, &www_corp(true, false)).await;
        assert_eq!(answer.rcode, Rcode::NOERROR);
        assert!(
            answer
                .records
                .iter()
                .any(|record| record.name.to_string() == "nas.example.test."),
            "the zone answered the end of the chain"
        );
        let steps = path_steps(&answer);
        assert!(
            steps.contains(&(
                "corp.".to_string(),
                "www.corp.".to_string(),
                resolver::path::Purpose::Answer
            )),
            "{:?} {steps:?}",
            answer.rcode
        );
    }

    fn insecure(apex: &str) -> tadoru_core::StubRule {
        tadoru_core::StubRule::new(
            name(apex),
            tadoru_core::Dnssec::Insecure { note: None },
            true,
        )
    }

    /// The question `www.corp A` with DO set where `dnssec_ok` and CD set where
    /// `checking_disabled`.
    fn www_corp(dnssec_ok: bool, checking_disabled: bool) -> Vec<u8> {
        let mut query = match dnssec_ok {
            true => query_with_dnssec_ok(b"\x03www\x04corp\x00", RecordType::A),
            false => query_for(b"\x03www\x04corp\x00", RecordType::A),
        };
        if checking_disabled {
            query[3] |= 0x10;
        }
        query
    }

    fn signed(message: &Message<'_>) -> bool {
        message
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::RRSIG)
    }

    /// A stub that validates checks its answers by the chain of trust: the DS record from
    /// the route above its apex, its keys from its own servers. A signed answer carries AD,
    /// and one whose signature does not hold answers SERVFAIL, to a client with DO and to
    /// one without. The walk asks with DO and CD whatever the client set, and a client
    /// with CD gets the data that failed.
    #[tokio::test]
    async fn a_stub_that_validates_checks_the_chain_of_trust() {
        let (corp, public, dc, settings) = one_stub(Vec::new()).await;
        let service = DnsService::new().built_with(settings.clone());
        let message = answer_from(&service, &www_corp(true, false)).await;
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert!(message.flags.authentic_data(), "AD");
        assert!(signed(&message));
        assert_eq!(public.heard("corp", RecordType::DS), 1, "the DS from above");
        assert_eq!(public.heard_under("www.corp"), 0);
        let message =
            answer_from(&service, &query_for(b"\x03ftp\x04corp\x00", RecordType::A)).await;
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert!(!signed(&message));
        assert!(
            dc.bits().iter().all(|&bits| bits == (true, true)),
            "{:?}",
            dc.bits()
        );

        dc.put(tampered(corp.sign(vec![host_in("www", &corp.apex)])));
        for (dnssec_ok, checking_disabled, rcode) in [
            (true, false, Rcode::SERVFAIL),
            (false, false, Rcode::SERVFAIL),
            (true, true, Rcode::NOERROR),
        ] {
            let service = DnsService::new().built_with(settings.clone());
            let message = answer_from(&service, &www_corp(dnssec_ok, checking_disabled)).await;
            assert_eq!(message.rcode(), rcode, "{dnssec_ok} {checking_disabled}");
            if checking_disabled {
                assert!(private_in(&message, BAD), "the data that failed");
            }
        }
    }

    /// A stub that is `insecure` checks no chain, and sends the DO and CD bits of the client
    /// as they are, as an `insecure` forward does: a client with DO gets the signatures, a
    /// signature that does not hold passes, and nothing carries AD. Review found
    /// the bits cleared.
    #[tokio::test]
    async fn an_insecure_stub_checks_no_chain() {
        let (corp, public, dc, settings) = one_stub(vec![insecure("corp")]).await;
        dc.put(tampered(corp.sign(vec![host_in("www", &corp.apex)])));
        for (dnssec_ok, checking_disabled) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            dc.heard.lock().unwrap().clear();
            let service = DnsService::new().built_with(settings.clone());
            let message = answer_from(&service, &www_corp(dnssec_ok, checking_disabled)).await;
            let case = format!("{dnssec_ok} {checking_disabled}");
            assert_eq!(message.rcode(), Rcode::NOERROR, "{case}");
            assert!(!message.flags.authentic_data(), "{case}");
            assert_eq!(signed(&message), dnssec_ok, "{case}");
            assert!(
                dc.bits()
                    .iter()
                    .all(|&bits| bits == (dnssec_ok, checking_disabled)),
                "{case}: {:?}",
                dc.bits()
            );
        }
        assert_eq!(public.heard_under("corp"), 0, "a chain question went out");
    }

    /// A stub at a cut of a zone of this server reads Insecure: the unsigned zone above
    /// takes the place of a signed parent, as for a forward there. The client with DO gets
    /// the signatures, and AD stays clear. Review found it `unchecked`.
    #[tokio::test]
    async fn a_stub_below_a_cut_reads_insecure() {
        let root = Signed::around_now(".");
        let (public, dc) = (Served::at(60), Served::at(61));
        let lab = delegated(&root, &public, "lab.example.test", &[&dc]);
        dc.put(tampered(lab.sign(vec![host_in("www", &lab.apex)])));
        let settings = signed_settings(
            &root,
            &public,
            &[("lab.example.test", &[&dc])],
            Vec::new(),
            cut_zone(""),
        )
        .await;
        let dir = tempfile::tempdir().expect("a directory");
        let telemetry = query_log(dir.path());
        let service = DnsService::new()
            .built_with(settings)
            .with_query_log(telemetry.log.clone());
        let query = query_with_dnssec_ok(b"\x03www\x03lab\x07example\x04test\x00", RecordType::A);
        let message = answer_from(&service, &query).await;
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert!(!message.flags.authentic_data());
        assert!(signed(&message));
        assert_eq!(public.heard_under("example.test"), 0);
        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(rows[0].dnssec.as_deref(), Some("insecure"));
    }

    /// The DS question at the apex of a stub goes to the route above, which holds the DS set
    /// of the cut (RFC 4035 section 5), and the servers of the stub hear nothing.
    #[tokio::test]
    async fn the_ds_question_at_the_apex_of_a_stub_goes_above() {
        let (_, public, dc, settings) = one_stub(Vec::new()).await;
        let service = DnsService::new().built_with(settings);
        let message = answer_from(&service, &query_for(b"\x04corp\x00", RecordType::DS)).await;
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(types(&message), [RecordType::DS]);
        assert_eq!(public.heard("corp", RecordType::DS), 1);
        assert_eq!(dc.heard_under("corp"), 0);
    }

    /// A signed zone one label below a stub takes its DS set from the servers of the stub,
    /// which hold the cut, and the public route hears nothing of it. Review found the DS
    /// question moved up twice, to the public route.
    #[tokio::test]
    async fn a_zone_below_a_stub_takes_its_ds_from_the_stub() {
        let root = Signed::around_now(".");
        let (public, dc) = (Served::at(60), Served::at(61));
        let corp = delegated(&root, &public, "corp", &[&dc]);
        let _sub = delegated(&corp, &dc, "sub.corp", &[&dc]);
        let settings = signed_settings(
            &root,
            &public,
            &[("corp", &[&dc])],
            Vec::new(),
            Arc::default(),
        )
        .await;
        let service = DnsService::new().built_with(settings);
        let query = query_with_dnssec_ok(b"\x03www\x03sub\x04corp\x00", RecordType::A);
        let message = answer_from(&service, &query).await;
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert!(message.flags.authentic_data(), "AD");
        assert_eq!(dc.heard("sub.corp", RecordType::DS), 1);
        assert_eq!(public.heard_under("sub.corp"), 0, "a private name went out");
    }

    /// A stub inside another one takes its DS set from the outer stub, on the chain of trust
    /// and for a client, and the public route hears nothing of it.
    #[tokio::test]
    async fn a_stub_inside_a_stub_takes_its_ds_from_the_outer_one() {
        let root = Signed::around_now(".");
        let (public, outer, inner) = (Served::at(60), Served::at(61), Served::at(62));
        let corp = delegated(&root, &public, "corp", &[&outer]);
        let _lab = delegated(&corp, &outer, "lab.corp", &[&inner]);
        let settings = signed_settings(
            &root,
            &public,
            &[("corp", &[&outer]), ("lab.corp", &[&inner])],
            Vec::new(),
            Arc::default(),
        )
        .await;
        let service = DnsService::new().built_with(settings);
        let query = query_with_dnssec_ok(b"\x03www\x03lab\x04corp\x00", RecordType::A);
        let message = answer_from(&service, &query).await;
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert!(message.flags.authentic_data(), "AD");
        assert_eq!(outer.heard("lab.corp", RecordType::DS), 1);
        let message =
            answer_from(&service, &query_for(b"\x03lab\x04corp\x00", RecordType::DS)).await;
        assert_eq!(types(&message), [RecordType::DS]);
        assert_eq!(outer.heard("lab.corp", RecordType::DS), 2);
        assert_eq!(inner.heard("lab.corp", RecordType::DS), 0);
        assert_eq!(public.heard_under("lab.corp"), 0, "a private name went out");
    }

    /// A stub or a forward inside an `insecure` stub validates nothing, because its chain
    /// runs through a name the operator took out of validation. Review found it checking a
    /// chain through the insecure stub.
    #[tokio::test]
    async fn a_route_inside_an_insecure_stub_validates_nothing() {
        let root = Signed::around_now(".");
        let (public, outer, inner) = (Served::at(60), Served::at(61), Served::at(62));
        let corp = delegated(&root, &public, "corp", &[&outer]);
        let lab = delegated(&corp, &outer, "lab.corp", &[&inner]);
        inner.put(tampered(lab.sign(vec![host_in("www", &lab.apex)])));
        let mut settings = signed_settings(
            &root,
            &public,
            &[("corp", &[&outer]), ("lab.corp", &[&inner])],
            vec![insecure("corp")],
            Arc::default(),
        )
        .await;
        settings.forwards = tadoru_core::Forwards::of(vec![tadoru_core::Forward::new(
            name("dev.corp"),
            tadoru_core::Forwarder::Plain("127.0.0.1:9".parse().unwrap()),
            Vec::new(),
            tadoru_core::Dnssec::Validate,
            true,
        )]);
        let service = DnsService::new().built_with(settings);
        let policy = service.inner.policy.load_full();
        assert!(policy.by_suffix[0].1.validator.is_none(), "the forward");
        let query = query_with_dnssec_ok(b"\x03www\x03lab\x04corp\x00", RecordType::A);
        let message = answer_from(&service, &query).await;
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert!(!message.flags.authentic_data());
        assert_eq!(outer.heard_under("corp"), 0);
        assert_eq!(public.heard_under("corp"), 0);
    }

    /// A stub inside a learned stub with no servers to start at has nobody to ask the DS
    /// question above it. The chain cannot be built, so a signature that does not hold
    /// answers SERVFAIL. Review found such a route read as a zone of this server, Insecure,
    /// so the answer passed.
    #[tokio::test]
    async fn a_stub_under_a_stub_with_no_servers_fails_closed() {
        let root = Signed::around_now(".");
        let (public, inner) = (Served::at(60), Served::at(62));
        let corp = Signed::around_now("corp");
        let lab = delegated(&corp, &inner, "lab.corp", &[&inner]);
        inner.put(tampered(lab.sign(vec![host_in("www", &lab.apex)])));
        let mut nested = signed_settings(
            &root,
            &public,
            &[("lab.corp", &[&inner])],
            Vec::new(),
            Arc::default(),
        )
        .await;
        let learned = zone::StubZone::new(
            zone::ZoneId::new("corp").expect("an id"),
            name("corp"),
            true,
            zone::StubSource::Learned {
                primaries: vec!["127.0.0.1:9".parse().unwrap()],
            },
        )
        .expect("a stub zone");
        let mut all: Vec<zone::StubZone> = nested.stubs.iter().cloned().collect();
        all.push(learned);
        nested.stubs = Arc::new(zone::Stubs::new(all, &nested.zones).expect("stubs"));
        let service = DnsService::new().built_with(nested);
        let query = query_with_dnssec_ok(b"\x03www\x03lab\x04corp\x00", RecordType::A);
        let message = answer_from(&service, &query).await;
        assert_eq!(message.rcode(), Rcode::SERVFAIL);
    }

    /// A chain question to a learned stub past its expire has nobody to ask. A stub inside
    /// it, whose DS question goes to it, answers SERVFAIL with code 22, as the walk of the
    /// expired stub itself does, and no server of the expired stub is asked.
    #[tokio::test]
    async fn a_chain_question_to_an_expired_stub_answers_code_22() {
        let root = Signed::around_now(".");
        let (public, inner) = (Served::at(60), Served::at(62));
        let corp = Signed::around_now("corp");
        let lab = delegated(&corp, &inner, "lab.corp", &[&inner]);
        inner.put(lab.sign(vec![host_in("www", &lab.apex)]));
        let mut nested = signed_settings(
            &root,
            &public,
            &[("lab.corp", &[&inner])],
            Vec::new(),
            Arc::default(),
        )
        .await;
        let primary: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let id = zone::ZoneId::new("corp").expect("an id");
        let learned = zone::StubZone::new(
            id.clone(),
            name("corp"),
            true,
            zone::StubSource::Learned {
                primaries: vec![primary],
            },
        )
        .expect("a stub zone");
        let mut all: Vec<zone::StubZone> = nested.stubs.iter().cloned().collect();
        all.push(learned);
        nested.stubs = Arc::new(zone::Stubs::new(all, &nested.zones).expect("stubs"));
        let servers = zone::StubServers::read(
            &name("corp"),
            "corp. 300 IN NS dc1.corp.\ndc1.corp. 300 IN A 192.0.2.61\n",
        )
        .expect("servers");
        let soa = dns_proto::Soa {
            mname: name("dc1.corp"),
            rname: name("admin.corp"),
            serial: dns_proto::Serial::new(1),
            refresh: 3600,
            retry: 600,
            expire: 86_400,
            minimum: 300,
        };
        let held = Arc::new(LearnedStubs::default());
        let two_days = std::time::Duration::from_secs(2 * 86_400);
        held.put(
            id,
            zone::LearnedStub::new(
                servers,
                std::time::SystemTime::now() - two_days,
                zone::StubTimers::of_soa(&soa),
                &[primary],
            ),
        );
        let service = DnsService::new()
            .with_learned_stubs(held)
            .built_with(nested);
        let query = query_with_dnssec_ok(b"\x03www\x03lab\x04corp\x00", RecordType::A);
        let message = answer_from(&service, &query).await;
        assert_eq!(message.rcode(), Rcode::SERVFAIL);
        assert_eq!(codes(&message), [22]);
        assert!(
            inner.heard("www.lab.corp", RecordType::A) >= 1,
            "the inner stub"
        );
    }

    /// A forwarded reply whose chain question goes to a learned stub past its expire is
    /// judged `Unjudged(StubExpired)`, SERVFAIL with code 22, with `alone` and without it:
    /// only `Unknown` becomes `Spent`. The fixture is the one of
    /// `a_chain_question_to_an_expired_stub_answers_code_22`, judged through
    /// `Forwarder::judge` on the ordinary route. Break: make every `Unjudged` with `alone`
    /// `Spent`.
    #[tokio::test]
    async fn a_forwarded_reply_with_an_expired_stub_is_unjudged_with_alone_too() {
        let root = Signed::around_now(".");
        let (public, inner) = (Served::at(60), Served::at(62));
        let corp = Signed::around_now("corp");
        let lab = delegated(&corp, &inner, "lab.corp", &[&inner]);
        let mut nested = signed_settings(
            &root,
            &public,
            &[("lab.corp", &[&inner])],
            Vec::new(),
            Arc::default(),
        )
        .await;
        let primary: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let id = zone::ZoneId::new("corp").expect("an id");
        let learned = zone::StubZone::new(
            id.clone(),
            name("corp"),
            true,
            zone::StubSource::Learned {
                primaries: vec![primary],
            },
        )
        .expect("a stub zone");
        let mut all: Vec<zone::StubZone> = nested.stubs.iter().cloned().collect();
        all.push(learned);
        nested.stubs = Arc::new(zone::Stubs::new(all, &nested.zones).expect("stubs"));
        let servers = zone::StubServers::read(
            &name("corp"),
            "corp. 300 IN NS dc1.corp.\ndc1.corp. 300 IN A 192.0.2.61\n",
        )
        .expect("servers");
        let soa = dns_proto::Soa {
            mname: name("dc1.corp"),
            rname: name("admin.corp"),
            serial: dns_proto::Serial::new(1),
            refresh: 3600,
            retry: 600,
            expire: 86_400,
            minimum: 300,
        };
        let held = Arc::new(LearnedStubs::default());
        let two_days = std::time::Duration::from_secs(2 * 86_400);
        held.put(
            id,
            zone::LearnedStub::new(
                servers,
                std::time::SystemTime::now() - two_days,
                zone::StubTimers::of_soa(&soa),
                &[primary],
            ),
        );
        let service = DnsService::new()
            .with_learned_stubs(held)
            .built_with(nested);
        let policy = service.inner.policy.load_full();
        let forwarder = Forwarder {
            validator: policy.settings.dnssec.clone(),
            ..forwarder_of(
                &policy.settings.forwarding,
                crate::forward::Running::default(),
            )
        };
        let wire = query_with_dnssec_ok(b"\x03www\x03lab\x04corp\x00", RecordType::A);
        let query = Message::parse(&wire).unwrap();
        let mut reply = Message::response_to(&query, 1232).into_owned();
        reply.answers = lab.sign(vec![host_in("www", &lab.apex)]);
        let request = Request::new(Question {
            name: name("www.lab.corp"),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        for alone in [false, true] {
            let judged = forwarder
                .judge(
                    reply.clone(),
                    Instant::now(),
                    &forwarder.judging(None, true),
                    alone,
                    &request,
                    (&policy, &crate::stop::Clock::new()),
                    None,
                    None,
                    &mut resolver::Path::off(),
                )
                .await;
            assert_eq!(
                judged.failure,
                Some(Failure::Unjudged(Unjudged::StubExpired)),
                "alone {alone}"
            );
            assert_eq!(judged.answer.rcode, Rcode::SERVFAIL);
            assert_eq!(
                judged.answer.extended,
                [ExtendedError::new(InfoCode::NO_REACHABLE_AUTHORITY)],
                "alone {alone}"
            );
        }
    }

    /// A forward on a server with no ordinary upstream has nobody to ask the DS question
    /// above its suffix, so a signature that does not hold answers SERVFAIL there too.
    #[tokio::test]
    async fn a_forward_with_no_ordinary_upstream_fails_closed() {
        let root = Signed::around_now(".");
        let dc = Served::at(61);
        let corp = Signed::around_now("corp");
        dc.put_zone(&corp);
        dc.put(tampered(corp.sign(vec![host_in("www", &corp.apex)])));
        let address = dc.serve().await;
        let service = DnsService::new().built_with(Settings {
            forwarding: Forwarding::to(Vec::new()),
            forwards: tadoru_core::Forwards::of(vec![tadoru_core::Forward::new(
                name("corp"),
                tadoru_core::Forwarder::Plain(address),
                Vec::new(),
                tadoru_core::Dnssec::Validate,
                true,
            )]),
            dnssec: Some(validating(root.anchor())),
            ..settings()
        });
        let message = answer_from(&service, &www_corp(true, false)).await;
        assert_eq!(message.rcode(), Rcode::SERVFAIL);
        assert!(
            dc.heard("www.corp", RecordType::A) >= 1,
            "the forward was asked"
        );
    }

    /// A reload keeps the chain store of a stub where its servers and the route above its
    /// apex stay. A stub that moves to other servers, or whose route above gets a new chain
    /// store, gets a new one, and proves its keys again. Review found the store kept by
    /// apex alone.
    #[tokio::test]
    async fn a_reload_keeps_the_chain_of_a_stub_while_its_proof_holds() {
        let root = Signed::around_now(".");
        let (public, one, two) = (Served::at(60), Served::at(61), Served::at(62));
        let corp = delegated(&root, &public, "corp", &[&one]);
        two.put_zone(&corp);
        let first = signed_settings(
            &root,
            &public,
            &[("corp", &[&one])],
            Vec::new(),
            Arc::default(),
        )
        .await;
        let service = DnsService::new().built_with(first);
        let ask = |host: &[u8]| {
            let mut wire = vec![u8::try_from(host.len()).unwrap()];
            wire.extend_from_slice(host);
            wire.extend_from_slice(b"\x04corp\x00");
            query_with_dnssec_ok(&wire, RecordType::A)
        };
        assert!(
            answer_from(&service, &ask(b"www"))
                .await
                .flags
                .authentic_data()
        );
        assert_eq!(one.heard("corp", RecordType::DNSKEY), 1);
        // The same settings: the keys stay proved.
        service.reload(Revision::new(2), service.settings());
        assert!(
            answer_from(&service, &ask(b"ftp"))
                .await
                .flags
                .authentic_data()
        );
        assert_eq!(one.heard("corp", RecordType::DNSKEY), 1, "kept");
        // A new chain store for the route above.
        service.reload(
            Revision::new(3),
            Settings {
                dnssec: Some(validating(root.anchor())),
                ..service.settings()
            },
        );
        // The answer of `www` is in the cache, so a name not asked yet.
        one.put(corp.sign(vec![host_in("mail", &corp.apex)]));
        assert!(
            answer_from(&service, &ask(b"mail"))
                .await
                .flags
                .authentic_data()
        );
        assert_eq!(
            one.heard("corp", RecordType::DNSKEY),
            2,
            "the route above changed"
        );
        // Other servers.
        let second = signed_settings(
            &root,
            &public,
            &[("corp", &[&two])],
            Vec::new(),
            Arc::default(),
        )
        .await;
        service.reload(
            Revision::new(4),
            Settings {
                walk: second.walk,
                stubs: second.stubs,
                ..service.settings()
            },
        );
        two.put(corp.sign(vec![host_in("news", &corp.apex)]));
        assert!(
            answer_from(&service, &ask(b"news"))
                .await
                .flags
                .authentic_data()
        );
        assert_eq!(two.heard("corp", RecordType::DNSKEY), 1, "other servers");
    }

    /// An alias out of a stub that validates is judged as aliases, and its target on the
    /// route of its own name: a chain of two Secure parts carries AD, into a public zone and
    /// into another stub. A signature that does not hold in either part answers SERVFAIL.
    /// Review found the alias read as a denial, and the chain capped at `unchecked`.
    #[tokio::test]
    async fn an_alias_out_of_a_stub_is_secure_where_both_parts_are() {
        for (target, into_stub) in [("www.example", false), ("www.two", true)] {
            for broken in [None, Some(false), Some(true)] {
                let root = Signed::around_now(".");
                let (public, dc, other) = (Served::at(60), Served::at(61), Served::at(62));
                let corp = delegated(&root, &public, "corp", &[&dc]);
                let holder = match into_stub {
                    true => &other,
                    false => &public,
                };
                let apex = target.trim_start_matches("www.");
                let zone = delegated(&root, &public, apex, &[holder]);
                let alias = corp.sign(vec![record("www.corp", RData::Cname(name(target)))]);
                dc.remove("www.corp", RecordType::A);
                let data = zone.sign(vec![host_in("www", &zone.apex)]);
                match broken {
                    Some(false) => dc.put(tampered(alias)),
                    Some(true) => {
                        dc.put(alias);
                        holder.put(tampered(data));
                    }
                    None => dc.put(alias),
                }
                let (corp_servers, two_servers) = ([&dc], [&other]);
                let mut stubs: Vec<(&str, &[&Served])> = vec![("corp", &corp_servers)];
                if into_stub {
                    stubs.push(("two", &two_servers));
                }
                let settings =
                    signed_settings(&root, &public, &stubs, Vec::new(), Arc::default()).await;
                let service = DnsService::new().built_with(settings);
                let message = answer_from(&service, &www_corp(true, false)).await;
                let case = format!("{target} {broken:?}");
                match broken {
                    None => {
                        assert_eq!(message.rcode(), Rcode::NOERROR, "{case}");
                        assert!(message.flags.authentic_data(), "{case}");
                        let types = types(&message);
                        assert!(types.contains(&RecordType::CNAME), "{case}");
                        assert!(types.contains(&RecordType::A), "{case}");
                    }
                    Some(_) => assert_eq!(message.rcode(), Rcode::SERVFAIL, "{case}"),
                }
            }
        }
    }

    /// An alias out of a stub that validates, into a signed zone of this server that cannot prove its
    /// answer: each query reaches the proof and gets a bare SERVFAIL, because the chase holds no
    /// failure of this server. Break: mark the failure as one of the network.
    #[test]
    fn a_validating_stub_holds_no_failed_proof_of_a_zone() {
        use crate::tests::signed_zone::{assert_bare, home, only};
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let root = Signed::around_now(".");
        let (public, dc) = (Served::at(60), Served::at(61));
        let corp = delegated(&root, &public, "corp", &[&dc]);
        dc.remove("www.corp", RecordType::A);
        let target = RData::Cname(name("none.home.test"));
        dc.put(corp.sign(vec![record("www.corp", target)]));
        let zones = only(zone::testing::without_chain(home()));
        let rules = vec![unprotected("corp")];
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        metrics::with_local_recorder(&recorder, || {
            runtime.block_on(async {
                let settings =
                    signed_settings(&root, &public, &[("corp", &[&dc])], rules, zones).await;
                let service = DnsService::new().built_with(settings);
                for turn in 1..=2 {
                    let reply = answer_from(&service, &www_corp(true, false)).await;
                    assert_bare(&reply, &format!("query {turn}"));
                    assert!(!reply.flags.authentic_data(), "query {turn}");
                }
            });
        });
        let page = recorder.handle().render();
        let line = "dns_zone_proof_failed_total{reason=\"not-signed\"} 2";
        assert!(page.lines().any(|held| held == line), "{page}");
        // The stub validates: its chain of trust was asked.
        assert_eq!(public.heard("corp", RecordType::DS), 1);
    }

    /// A chain of three routes, from a stub through a second stub to a public name, carries
    /// AD only where each part is Secure. An `insecure` stub in the middle clears AD, and a
    /// signature that does not hold there answers SERVFAIL. Review found the part in the
    /// middle left out.
    #[tokio::test]
    async fn a_chain_of_three_routes_is_as_weak_as_its_middle() {
        for (middle, ad, rcode) in [
            ("secure", true, Rcode::NOERROR),
            ("insecure", false, Rcode::NOERROR),
            ("tampered", false, Rcode::SERVFAIL),
        ] {
            let root = Signed::around_now(".");
            let (public, dc, other) = (Served::at(60), Served::at(61), Served::at(62));
            let corp = delegated(&root, &public, "corp", &[&dc]);
            let two = delegated(&root, &public, "two", &[&other]);
            delegated(&root, &public, "example", &[&public]);
            dc.remove("www.corp", RecordType::A);
            dc.put(corp.sign(vec![record("www.corp", RData::Cname(name("www.two")))]));
            other.remove("www.two", RecordType::A);
            let alias = two.sign(vec![record("www.two", RData::Cname(name("www.example")))]);
            other.put(match middle {
                "tampered" => tampered(alias),
                _ => alias,
            });
            let rules = match middle {
                "insecure" => vec![insecure("two")],
                _ => Vec::new(),
            };
            let (corp_servers, two_servers) = ([&dc], [&other]);
            let stubs: [(&str, &[&Served]); 2] = [("corp", &corp_servers), ("two", &two_servers)];
            let settings = signed_settings(&root, &public, &stubs, rules, Arc::default()).await;
            let service = DnsService::new().built_with(settings);
            let message = answer_from(&service, &www_corp(true, false)).await;
            assert_eq!(message.rcode(), rcode, "{middle}");
            assert_eq!(message.flags.authentic_data(), ad, "{middle}");
            if rcode == Rcode::NOERROR {
                assert!(private_in(&message, GOOD), "{middle}");
            }
        }
    }

    /// A Secure denial under a stub keeps the spans of its proof on the route of the stub,
    /// `Via::Stub`, and a second name in the gap is answered from them, with no question to
    /// the stub. The spans answer nothing on another route, a forward at the same apex
    /// included.
    #[tokio::test]
    async fn a_denial_under_a_stub_keeps_its_spans_on_the_route_of_the_stub() {
        let (corp, _, dc, settings) = one_stub(Vec::new()).await;
        dc.deny(denial_of(&corp, "www.corp"));
        let service = DnsService::new().built_with(settings);
        let nx = query_with_dnssec_ok(b"\x02nx\x04corp\x00", RecordType::A);
        let message = answer_from(&service, &nx).await;
        assert_eq!(message.rcode(), Rcode::NXDOMAIN);
        assert!(message.flags.authentic_data(), "AD");
        let spanned = |via: &tadoru_core::Via<'_>| {
            let wall = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap();
            service.inner.cache.read_spans(
                &name("corp"),
                via,
                service.cache_generation(),
                Instant::now(),
                u32::try_from(wall.as_secs()).unwrap(),
                |spans| spans.nsec_at_or_before(&name("nx.corp")).is_some(),
            )
        };
        assert_eq!(
            spanned(&tadoru_core::Via::Stub(name("corp"), 0)),
            Some(true)
        );
        assert_eq!(
            spanned(&tadoru_core::Via::Forward(name("corp"), 0)),
            None,
            "forward"
        );
        assert_eq!(spanned(&tadoru_core::Via::Upstream), None, "ordinary");
        let before = dc.heard_under("corp");
        let other = query_with_dnssec_ok(b"\x05other\x04corp\x00", RecordType::A);
        let message = answer_from(&service, &other).await;
        assert_eq!(message.rcode(), Rcode::NXDOMAIN);
        assert_eq!(dc.heard_under("corp"), before, "the stub was asked");
    }

    /// The NSEC record of `zone` from its apex to `next`, and the SOA of `zone`, each signed:
    /// the authority section of an NXDOMAIN for a name between the two.
    fn denial_of(zone: &Signed, next: &str) -> Vec<Record<'static>> {
        let nsec = Record::new(
            zone.apex.clone(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Nsec(dns_proto::Nsec {
                next_domain_name: name(next),
                type_bit_maps: dns_proto::TypeBitmap::from_types(&[
                    RecordType::SOA,
                    RecordType::NS,
                    RecordType::DNSKEY,
                ]),
            }),
        );
        let mut denial = zone.sign(vec![soa_at(&zone.apex)]);
        denial.extend(zone.sign(vec![nsec]));
        denial
    }

    /// A reload that gives a stub a new chain store leaves the spans of the stub unread,
    /// because they rest on the links of the old store: the trust epoch of the stub moves.
    /// Here a zone of this server comes to hold a cut over the stub, so the stub reads
    /// Insecure: the next name in the gap goes to the stub and carries no AD. Review found
    /// the old Secure span answering.
    #[tokio::test]
    async fn a_new_chain_of_a_stub_drops_its_spans() {
        let root = Signed::around_now(".");
        let (public, dc) = (Served::at(60), Served::at(61));
        let corp = delegated(&root, &public, "corp.test", &[&dc]);
        dc.deny(denial_of(&corp, "www.corp.test"));
        let settings = signed_settings(
            &root,
            &public,
            &[("corp.test", &[&dc])],
            Vec::new(),
            Arc::default(),
        )
        .await;
        let service = DnsService::new().built_with(settings);
        let nx = query_with_dnssec_ok(b"\x02nx\x04corp\x04test\x00", RecordType::A);
        let message = answer_from(&service, &nx).await;
        assert_eq!(message.rcode(), Rcode::NXDOMAIN);
        assert!(message.flags.authentic_data(), "the stub proved its denial");
        // A zone of this server above the stub, with a cut at it.
        let text = "$TTL 300\n\
                    @    IN SOA ns.test. admin.test. ( 1 3600 600 604800 300 )\n\
                    @    IN NS  ns.test.\n\
                    ns   IN A   192.168.1.1\n\
                    corp IN NS  ns0.corp.test.\n\
                    ns0.corp IN A 192.0.2.61\n";
        let test = zone::Zone::read(
            zone::ZoneId::new("test").expect("an id"),
            name("test"),
            text,
        )
        .expect("a zone");
        let zones = Arc::new(zone::Zones::new(vec![test], zone::Served::Upstream).expect("zones"));
        let running = service.settings();
        let stubs: Vec<zone::StubZone> = running.stubs.iter().cloned().collect();
        service.reload(
            Revision::new(2),
            Settings {
                stubs: Arc::new(zone::Stubs::new(stubs, &zones).expect("stubs")),
                zones,
                ..running
            },
        );
        let before = dc.heard_under("corp.test");
        let other = query_with_dnssec_ok(b"\x05other\x04corp\x04test\x00", RecordType::A);
        let message = answer_from(&service, &other).await;
        assert_eq!(message.rcode(), Rcode::NXDOMAIN);
        assert!(!message.flags.authentic_data(), "the old span answered");
        assert!(
            dc.heard_under("corp.test") > before,
            "the stub was not asked"
        );
    }

    /// A denial that the old chain store of a stub proves after a reload gave the stub a
    /// new store is read under the old trust epoch alone. Its spans and its answer land
    /// after the reload, and the next name in the gap still goes to the stub and reads
    /// Insecure, with AD clear. Review found the proof landing after the drop of the spans.
    #[tokio::test]
    async fn a_proof_that_lands_after_a_new_chain_answers_nothing() {
        let root = Signed::around_now(".");
        let (public, dc) = (Served::at(60), Served::at(61));
        let corp = delegated(&root, &public, "corp.test", &[&dc]);
        dc.deny(denial_of(&corp, "www.corp.test"));
        let settings = signed_settings(
            &root,
            &public,
            &[("corp.test", &[&dc])],
            Vec::new(),
            Arc::default(),
        )
        .await;
        let service = Arc::new(DnsService::new().built_with(settings));
        // The keys of the stub are proved first, so the held denial is the last step.
        let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
        assert!(answer_from(&service, &www).await.flags.authentic_data());
        let (arrived, release) = dc.hold("nx.corp.test");
        let asking = {
            let service = Arc::clone(&service);
            tokio::spawn(async move {
                let nx = query_with_dnssec_ok(b"\x02nx\x04corp\x04test\x00", RecordType::A);
                answer_from(&service, &nx).await
            })
        };
        arrived.notified().await;
        // A zone of this server above the stub, with a cut at it: a new chain store.
        let text = "$TTL 300\n\
                    @    IN SOA ns.test. admin.test. ( 1 3600 600 604800 300 )\n\
                    @    IN NS  ns.test.\n\
                    ns   IN A   192.168.1.1\n\
                    corp IN NS  ns0.corp.test.\n\
                    ns0.corp IN A 192.0.2.61\n";
        let test = zone::Zone::read(
            zone::ZoneId::new("test").expect("an id"),
            name("test"),
            text,
        )
        .expect("a zone");
        let zones = Arc::new(zone::Zones::new(vec![test], zone::Served::Upstream).expect("zones"));
        let running = service.settings();
        let stubs: Vec<zone::StubZone> = running.stubs.iter().cloned().collect();
        service.reload(
            Revision::new(2),
            Settings {
                stubs: Arc::new(zone::Stubs::new(stubs, &zones).expect("stubs")),
                zones,
                ..running
            },
        );
        release.send(true).expect("the server holds");
        let old = asking.await.expect("the question ended");
        assert_eq!(old.rcode(), Rcode::NXDOMAIN);
        assert!(old.flags.authentic_data(), "proved under the old store");
        let before = dc.heard_under("corp.test");
        let other = query_with_dnssec_ok(b"\x05other\x04corp\x04test\x00", RecordType::A);
        let message = answer_from(&service, &other).await;
        assert_eq!(message.rcode(), Rcode::NXDOMAIN);
        assert!(!message.flags.authentic_data(), "the old proof answered");
        assert!(
            dc.heard_under("corp.test") > before,
            "the stub was not asked"
        );
        let again = answer_from(
            &service,
            &query_with_dnssec_ok(b"\x02nx\x04corp\x04test\x00", RecordType::A),
        )
        .await;
        assert!(!again.flags.authentic_data(), "the old answer was read");
    }

    /// The zone `test` of this server with a cut at `corp`, over the suffix `corp.test`: the
    /// DS question at `corp.test` then goes to this zone, and the chain of the route under
    /// it no longer rests on the DS set of the public root.
    fn cut_over_corp() -> Arc<zone::Zones> {
        let text = "$TTL 300\n\
                    @    IN SOA ns.test. admin.test. ( 1 3600 600 604800 300 )\n\
                    @    IN NS  ns.test.\n\
                    ns   IN A   192.168.1.1\n\
                    corp IN NS  ns0.corp.test.\n\
                    ns0.corp IN A 192.0.2.61\n";
        let test = zone::Zone::read(
            zone::ZoneId::new("test").expect("an id"),
            name("test"),
            text,
        )
        .expect("a zone");
        Arc::new(zone::Zones::new(vec![test], zone::Served::Upstream).expect("zones"))
    }

    /// A validating `[[forward]]` for `corp.test` to `dc`, which serves a signed `corp.test`
    /// delegated from a signed root on `public`, with `dnssec` as its word. Gives `corp.test`,
    /// `dc` and the service.
    async fn corp_forward(dnssec: tadoru_core::Dnssec) -> (Signed, Served, DnsService) {
        let root = Signed::around_now(".");
        let (public, dc) = (Served::at(60), Served::at(61));
        let corp = delegated(&root, &public, "corp.test", &[&dc]);
        let at = dc.serve().await;
        let settings = signed_settings(&root, &public, &[], Vec::new(), Arc::default()).await;
        let forward = tadoru_core::Forward::new(
            name("corp.test"),
            tadoru_core::Forwarder::Plain(at),
            Vec::new(),
            dnssec,
            false,
        );
        let service = DnsService::new().built_with(Settings {
            forwards: tadoru_core::Forwards::of(vec![forward]),
            ..settings
        });
        (corp, dc, service)
    }

    /// The chain store of the forward at `suffix`, where it validates.
    fn forward_links(service: &DnsService, suffix: &str) -> Option<Arc<resolver::Chain>> {
        let policy = service.inner.policy.load_full();
        let (_, forwarder) = policy
            .by_suffix
            .iter()
            .find(|(forward, _)| *forward.suffix() == name(suffix))?;
        Some(Arc::clone(&forwarder.validator.as_ref()?.chain))
    }

    /// The trust epoch of the forward at `suffix`.
    fn forward_epoch_of(service: &DnsService, suffix: &str) -> u64 {
        let policy = service.inner.policy.load_full();
        let (_, forwarder) = policy
            .by_suffix
            .iter()
            .find(|(forward, _)| *forward.suffix() == name(suffix))
            .expect("the forward");
        forwarder.epoch
    }

    /// Put a marker set into the shared part of the cache of `service` under its
    /// generation, and give a check that reads it there: the rest of the cache, which a
    /// new trust epoch of a forward leaves as it is.
    fn shared_marker(service: &DnsService) -> impl Fn(&DnsService) -> bool {
        let owner = name("marker.example");
        let set = RecordSet::new(vec![Record::new(
            owner.clone(),
            Class::IN,
            Ttl::new(3600).expect("a lifetime"),
            RData::A([192, 0, 2, 99].into()),
        )])
        .expect("a set");
        let generation = service.cache_generation();
        assert!(service.inner.cache.insert(
            generation,
            set,
            tadoru_core::Kept::UNCHECKED,
            Instant::now()
        ));
        move |service: &DnsService| {
            let key =
                tadoru_core::CacheKey::new(owner.clone(), Class::IN, service.cache_generation());
            service
                .inner
                .cache
                .get(&key, RecordType::A, Instant::now())
                .is_some()
        }
    }

    /// The chain store of the stub at `apex`.
    fn stub_links(service: &DnsService, apex: &str) -> Arc<resolver::Chain> {
        let policy = service.inner.policy.load_full();
        let stub = policy
            .stubs
            .iter()
            .find(|stub| stub.apex == name(apex))
            .expect("the stub");
        Arc::clone(
            &stub
                .forwarder
                .as_ref()
                .unwrap()
                .validator
                .as_ref()
                .unwrap()
                .chain,
        )
    }

    /// A reload that puts a zone of this server over the suffix of a validating forward,
    /// a cut at the forward, gives the forward a new chain store, as a stub gets one: its
    /// links rest on the DS set of the route above, which changed. The forward moves its
    /// trust epoch, and the cache generation stays, so the rest of the cache stays. Review
    /// found the links kept, and then the answers.
    #[tokio::test]
    async fn a_new_route_above_a_forward_gives_it_a_new_chain_store() {
        let (_, _, service) = corp_forward(tadoru_core::Dnssec::Validate).await;
        let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
        assert!(answer_from(&service, &www).await.flags.authentic_data());
        let first = forward_links(&service, "corp.test").expect("a validating forward");
        assert!(first.get(&name("corp.test"), Instant::now()).is_some());
        let generation = service.cache_generation();
        let epoch = forward_epoch_of(&service, "corp.test");
        let marker = shared_marker(&service);
        service.reload(
            Revision::new(2),
            Settings {
                zones: cut_over_corp(),
                ..service.settings()
            },
        );
        assert_eq!(
            service.cache_generation(),
            generation,
            "the same generation"
        );
        assert_eq!(forward_epoch_of(&service, "corp.test"), epoch + 1);
        assert!(marker(&service), "the shared part stays");
        let renewed = forward_links(&service, "corp.test").expect("a validating forward");
        assert!(!Arc::ptr_eq(&renewed, &first), "the old store kept");
        assert!(renewed.get(&name("corp.test"), Instant::now()).is_none());
    }

    /// The same reload leaves what the forward proved under the old route unread: its
    /// cached Secure answer and its span. The next question for the name is asked again
    /// and reads Insecure, and a name in the old gap goes to the forward rather than to the
    /// span. A reload that changes nothing keeps the store, the generation and the answer.
    #[tokio::test]
    async fn a_new_route_above_a_forward_leaves_its_answers_and_spans_unread() {
        let (corp, dc, service) = corp_forward(tadoru_core::Dnssec::Validate).await;
        dc.deny(denial_of(&corp, "www.corp.test"));
        let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
        let nx = query_with_dnssec_ok(b"\x02nx\x04corp\x04test\x00", RecordType::A);
        assert!(answer_from(&service, &www).await.flags.authentic_data());
        let denied = answer_from(&service, &nx).await;
        assert_eq!(denied.rcode(), Rcode::NXDOMAIN);
        assert!(
            denied.flags.authentic_data(),
            "the forward proved its denial"
        );

        let first = forward_links(&service, "corp.test");
        let generation = service.cache_generation();
        service.reload(Revision::new(2), service.settings());
        assert_eq!(service.cache_generation(), generation);
        assert!(Arc::ptr_eq(
            &forward_links(&service, "corp.test").unwrap(),
            first.as_ref().unwrap()
        ));
        assert!(answer_from(&service, &www).await.flags.authentic_data());
        assert_eq!(
            dc.heard("www.corp.test", RecordType::A),
            1,
            "from the cache"
        );

        service.reload(
            Revision::new(3),
            Settings {
                zones: cut_over_corp(),
                ..service.settings()
            },
        );
        let again = answer_from(&service, &www).await;
        assert_eq!(again.rcode(), Rcode::NOERROR);
        assert!(!again.flags.authentic_data(), "the old answer read");
        assert_eq!(dc.heard("www.corp.test", RecordType::A), 2, "asked again");
        let before = dc.heard_under("corp.test");
        let other = query_with_dnssec_ok(b"\x05other\x04corp\x04test\x00", RecordType::A);
        let message = answer_from(&service, &other).await;
        assert_eq!(message.rcode(), Rcode::NXDOMAIN);
        assert!(!message.flags.authentic_data(), "the old span answered");
        assert!(
            dc.heard_under("corp.test") > before,
            "the forward not asked"
        );
    }

    /// A question of the old policy that the old store proves while the reload runs writes
    /// under the old trust epoch of the forward, which no later question reads, so the
    /// next question is asked again.
    #[tokio::test]
    async fn a_proof_that_lands_after_the_renewal_of_a_forward_is_not_kept() {
        let (corp, dc, service) = corp_forward(tadoru_core::Dnssec::Validate).await;
        dc.deny(denial_of(&corp, "www.corp.test"));
        let service = Arc::new(service);
        let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
        assert!(answer_from(&service, &www).await.flags.authentic_data());
        let (arrived, release) = dc.hold("nx.corp.test");
        let asking = {
            let service = Arc::clone(&service);
            tokio::spawn(async move {
                let nx = query_with_dnssec_ok(b"\x02nx\x04corp\x04test\x00", RecordType::A);
                answer_from(&service, &nx).await
            })
        };
        arrived.notified().await;
        service.reload(
            Revision::new(2),
            Settings {
                zones: cut_over_corp(),
                ..service.settings()
            },
        );
        release.send(true).expect("the server holds");
        let old = asking.await.expect("the question ended");
        assert_eq!(old.rcode(), Rcode::NXDOMAIN);
        let again = answer_from(
            &service,
            &query_with_dnssec_ok(b"\x02nx\x04corp\x04test\x00", RecordType::A),
        )
        .await;
        assert!(!again.flags.authentic_data(), "the old proof was read");
        assert_eq!(dc.heard("nx.corp.test", RecordType::A), 2, "asked again");
    }

    /// A task that took the old policy before the reload and starts its resolution after
    /// it, as a refresh or a prefetch can, writes under the old trust epoch too. Review
    /// found a flush after the store missing it.
    #[tokio::test]
    async fn a_resolution_of_the_old_policy_after_the_reload_is_not_read() {
        let (_, dc, service) = corp_forward(tadoru_core::Dnssec::Validate).await;
        let old = service.inner.policy.load_full();
        let forwarder = Arc::clone(&old.by_suffix[0].1);
        service.reload(
            Revision::new(2),
            Settings {
                zones: cut_over_corp(),
                ..service.settings()
            },
        );
        let request = resolver::Request {
            dnssec_ok: true,
            checking_disabled: true,
            ..resolver::Request::new(Question {
                name: name("www.corp.test"),
                qtype: RecordType::A,
                qclass: Class::IN,
            })
        };
        let fetched = service
            .fetch(
                &forwarder,
                &request,
                false,
                old,
                Trigger::Background,
                None,
                &crate::stop::Clock::new(),
            )
            .await;
        assert!(!fetched.failed, "the old route answered");
        let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
        let again = answer_from(&service, &www).await;
        assert!(!again.flags.authentic_data(), "the old proof was read");
        assert_eq!(dc.heard("www.corp.test", RecordType::A), 2, "asked again");
    }

    /// A snapshot holds what a validating forward answered, in the part of the forward at
    /// its trust epoch, and a new service under the same routes files it there and answers
    /// from it. After the epoch of the forward moves, the next snapshot holds nothing of the
    /// epoch before.
    #[tokio::test]
    async fn a_snapshot_keeps_the_answers_of_a_validating_forward() {
        let (_, dc, service) = corp_forward(tadoru_core::Dnssec::Validate).await;
        let www = query_for(b"\x03www\x04corp\x04test\x00", RecordType::A);
        assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::NOERROR);
        let bytes = service.cache_snapshot().expect("store_names is on");
        let read = cache::snapshot::decode(&bytes).expect("a snapshot");
        assert!(
            read.blocks
                .iter()
                .any(|block| block.name == name("www.corp.test")
                    && block.forward == Some(name("corp.test"))),
            "{:?}",
            read.blocks
                .iter()
                .map(|block| &block.name)
                .collect::<Vec<_>>()
        );
        let again = DnsService::new().built_with(service.settings());
        again.restore_cache(bytes, || true).expect("a load");
        assert_eq!(answer_from(&again, &www).await.rcode(), Rcode::NOERROR);
        assert_eq!(
            dc.heard("www.corp.test", RecordType::A),
            1,
            "from the snapshot"
        );

        let mut settings = service.settings();
        settings.forwarding.latency_alpha += 10;
        service.reload(Revision::new(2), settings);
        let bytes = service.cache_snapshot().expect("store_names is on");
        let read = cache::snapshot::decode(&bytes).expect("a snapshot");
        assert!(
            read.blocks.iter().all(|block| block.forward.is_none()),
            "the epoch before is in the snapshot"
        );
    }

    /// The part of a validating forward holds every name of its answers, an alias out of
    /// its suffix and its target included, and a snapshot of it reads back, and loads into
    /// a new service, which answers from it. Review found the reader refusing such a name,
    /// which made every start cold while the entry lived.
    #[tokio::test]
    async fn a_snapshot_keeps_an_alias_of_a_forward_out_of_its_suffix() {
        let root = Signed::around_now(".");
        let (public, dc) = (Served::at(60), Served::at(61));
        let corp = delegated(&root, &public, "corp.test", &[&dc]);
        let cloud = delegated(&root, &public, "cloud.example", &[&public]);
        let mut chain = corp.sign(vec![record(
            "app.corp.test",
            RData::Cname(name("app.cloud.example")),
        )]);
        chain.extend(cloud.sign(vec![record("app.cloud.example", RData::A(GOOD))]));
        dc.put(chain);
        let service = forward_over(&root, &public, &dc).await;
        let app = query_for(b"\x03app\x04corp\x04test\x00", RecordType::A);
        let want = [RData::Cname(name("app.cloud.example")), RData::A(GOOD)];
        assert_eq!(data_of(&answer_from(&service, &app).await), want);
        let bytes = service.cache_snapshot().expect("store_names is on");
        let read = cache::snapshot::decode(&bytes).expect("a snapshot");
        assert!(
            read.blocks
                .iter()
                .any(|block| block.name == name("app.cloud.example")
                    && block.forward == Some(name("corp.test"))),
            "{:?}",
            read.blocks
                .iter()
                .map(|block| (&block.name, &block.forward))
                .collect::<Vec<_>>()
        );
        let again = DnsService::new().built_with(service.settings());
        again.restore_cache(bytes, || true).expect("a load");
        assert_eq!(data_of(&answer_from(&again, &app).await), want);
        assert_eq!(
            dc.heard("app.corp.test", RecordType::A),
            1,
            "from the snapshot"
        );
    }

    /// A forward that does not validate has a part of its own at epoch 0, and no trust
    /// epoch that moves: its answers are in the part of its suffix, a snapshot names that
    /// part, and a zone put over its suffix leaves them, so the next question is answered
    /// from the cache. The first version kept them in the shared part, where the ordinary
    /// route read them.
    #[tokio::test]
    async fn a_forward_that_does_not_validate_keeps_its_answers_in_its_part() {
        let (_, dc, service) = corp_forward(tadoru_core::Dnssec::Insecure { note: None }).await;
        let www = query_for(b"\x03www\x04corp\x04test\x00", RecordType::A);
        assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::NOERROR);
        assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::NOERROR);
        assert_eq!(dc.heard("www.corp.test", RecordType::A), 1, "cached");
        assert_eq!(forward_epoch_of(&service, "corp.test"), 0);
        let bytes = service.cache_snapshot().expect("store_names is on");
        let parts: Vec<_> = cache::snapshot::decode(&bytes)
            .expect("a snapshot")
            .blocks
            .into_iter()
            .filter(|block| block.name == name("www.corp.test"))
            .map(|block| block.forward)
            .collect();
        assert_eq!(parts, [Some(name("corp.test"))]);
        let generation = service.cache_generation();
        service.reload(
            Revision::new(2),
            Settings {
                zones: cut_over_corp(),
                ..service.settings()
            },
        );
        assert_eq!(forward_epoch_of(&service, "corp.test"), 0);
        assert_eq!(service.cache_generation(), generation);
        assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::NOERROR);
        assert_eq!(
            dc.heard("www.corp.test", RecordType::A),
            1,
            "from the cache"
        );
    }

    /// A reload that gives a validating forward a new chain store with no change of the
    /// route above, here another latency alpha, moves its trust epoch, as a stub that gets
    /// a new store does, and not the generation. A reload that keeps the store keeps the
    /// epoch.
    #[tokio::test]
    async fn a_new_chain_store_of_a_forward_moves_its_epoch_alone() {
        let (_, _, service) = corp_forward(tadoru_core::Dnssec::Validate).await;
        let generation = service.cache_generation();
        service.reload(Revision::new(2), service.settings());
        assert_eq!(forward_epoch_of(&service, "corp.test"), 0, "the store kept");
        let mut settings = service.settings();
        settings.forwarding.latency_alpha += 10;
        service.reload(Revision::new(3), settings);
        assert_eq!(forward_epoch_of(&service, "corp.test"), 1, "a new store");
        assert_eq!(service.cache_generation(), generation);
    }

    /// `service` again with a forward that gives up on a silent server at once, and a
    /// stale answer that waits 100 milliseconds for its refresh. The forward gets a new
    /// chain store, as at any build that changes its resolution.
    fn quick(service: DnsService) -> DnsService {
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
        service.built_with(settings)
    }

    /// A reload that gives the forward a new chain store and so a new trust epoch, with
    /// no change of the route above: another latency alpha.
    fn move_the_epoch(service: &DnsService, revision: u64) {
        let mut settings = service.settings();
        settings.forwarding.latency_alpha += 10;
        service.reload(Revision::new(revision), settings);
    }

    /// A stale answer of a validating forward is of its trust epoch. With serve-stale on, a
    /// silent forward gets the stale answer of its epoch, and after a new chain store moves
    /// the epoch it gets none, because the old store proved it.
    #[tokio::test]
    async fn a_stale_answer_of_a_forward_is_not_served_after_its_epoch_moves() {
        let (corp, dc, service) = corp_forward(tadoru_core::Dnssec::Validate).await;
        let service = quick(service);
        let stale =
            cache::StaleLimits::new(Ttl::new(60).unwrap(), Ttl::new(30).unwrap()).expect("limits");
        service
            .inner
            .cache
            .reload(TtlLimits::default(), stale, Cache::DEFAULT_BYTES);
        let short = Record::new(
            name("www.corp.test"),
            Class::IN,
            Ttl::new(1).unwrap(),
            RData::A(GOOD),
        );
        dc.put(corp.sign(vec![short]));
        let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
        assert!(answer_from(&service, &www).await.flags.authentic_data());
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        dc.silent.store(true, Ordering::SeqCst);
        let served = answer_from(&service, &www).await;
        assert_eq!(
            served.rcode(),
            Rcode::NOERROR,
            "the stale answer of the epoch"
        );
        let addresses = |message: &Message<'_>| {
            message
                .answers
                .iter()
                .filter(|record| record.record_type() == RecordType::A)
                .count()
        };
        assert_eq!(addresses(&served), 1);
        move_the_epoch(&service, 2);
        let after = answer_from(&service, &www).await;
        assert_eq!(
            (after.rcode(), addresses(&after)),
            (Rcode::SERVFAIL, 0),
            "the stale answer of the old epoch"
        );
    }

    /// A failure hold of a validating forward is of its trust epoch. A silent forward is
    /// held for its question at its epoch, so the question waits, and after a new chain
    /// store moves the epoch the question is asked again.
    #[tokio::test]
    async fn a_failure_hold_of_a_forward_is_not_read_after_its_epoch_moves() {
        let (_, dc, service) = corp_forward(tadoru_core::Dnssec::Validate).await;
        let service = quick(service);
        let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
        assert!(answer_from(&service, &www).await.flags.authentic_data());
        dc.silent.store(true, Ordering::SeqCst);
        let nx = query_with_dnssec_ok(b"\x02nx\x04corp\x04test\x00", RecordType::A);
        assert_eq!(answer_from(&service, &nx).await.rcode(), Rcode::SERVFAIL);
        let asked = dc.heard("nx.corp.test", RecordType::A);
        assert_eq!(answer_from(&service, &nx).await.rcode(), Rcode::SERVFAIL);
        assert_eq!(dc.heard("nx.corp.test", RecordType::A), asked, "held");
        move_the_epoch(&service, 2);
        assert_eq!(answer_from(&service, &nx).await.rcode(), Rcode::SERVFAIL);
        assert!(
            dc.heard("nx.corp.test", RecordType::A) > asked,
            "the hold of the old epoch read"
        );
    }

    /// A service that validates with `root` and forwards to `public`, with a validating
    /// `[[forward]]` for `corp.test` to `dc` that keeps the check of rebinding, because an
    /// alias of the outside into a forward with the check off is the attack, and is
    /// refused.
    async fn forward_over(root: &Signed, public: &Served, dc: &Served) -> DnsService {
        forward_over_checking(root, public, dc, true, Vec::new()).await
    }

    /// `forward_over` with the check of rebinding of the forward set by the caller, and
    /// with `allowed` as the `rebind_allow` list where it is not empty.
    async fn forward_over_checking(
        root: &Signed,
        public: &Served,
        dc: &Served,
        rebind_protection: bool,
        allowed: Vec<Name<'static>>,
    ) -> DnsService {
        let at = dc.serve().await;
        let mut settings = signed_settings(root, public, &[], Vec::new(), Arc::default()).await;
        if !allowed.is_empty() {
            settings.rebinding = tadoru_core::Rebinding::new(true, allowed, Vec::new(), Vec::new());
        }
        let forward = tadoru_core::Forward::new(
            name("corp.test"),
            tadoru_core::Forwarder::Plain(at),
            Vec::new(),
            tadoru_core::Dnssec::Validate,
            rebind_protection,
        );
        DnsService::new().built_with(Settings {
            forwards: tadoru_core::Forwards::of(vec![forward]),
            ..settings
        })
    }

    /// The data of the answer section, without the signatures.
    fn data_of(message: &Message<'_>) -> Vec<RData<'static>> {
        message
            .answers
            .iter()
            .filter(|record| record.record_type() != RecordType::RRSIG)
            .map(|record| record.rdata.clone().into_owned())
            .collect()
    }

    /// The test of the line: an alias of the ordinary route whose target is under a validating
    /// forward takes the target of the forward, though the ordinary route gave a target too,
    /// signed under the public delegation of `corp.test`. The data of the ordinary route at the
    /// name of the forward goes, the forward is asked, and the answer is the alias and the
    /// forward's address, with AD, both halves being Secure. Nothing of the half of the ordinary
    /// route is cached, so a second question asks it again, and reads the target from the part
    /// of the forward: the forward hears one question. A question for the target itself reads
    /// that part too. Break: keep the rule of today in `Policy::exit_of`, an answered chain
    /// kept whole, and the client gets `BAD` and the forward hears nothing.
    #[tokio::test]
    async fn an_alias_into_a_validating_forward_takes_the_target_of_the_forward() {
        let root = Signed::around_now(".");
        let (public, dc) = (Served::at(60), Served::at(61));
        let corp = delegated(&root, &public, "corp.test", &[&dc]);
        let example = delegated(&root, &public, "example", &[&public]);
        let mut chain = example.sign(vec![record(
            "alias.example",
            RData::Cname(name("www.corp.test")),
        )]);
        chain.extend(corp.sign(vec![record("www.corp.test", RData::A(BAD))]));
        public.put(chain);
        let service = forward_over(&root, &public, &dc).await;
        let alias = query_with_dnssec_ok(b"\x05alias\x07example\x00", RecordType::A);
        let want = [RData::Cname(name("www.corp.test")), RData::A(GOOD)];
        for _ in 0..2 {
            let answer = answer_from(&service, &alias).await;
            assert_eq!(data_of(&answer), want);
            assert!(answer.flags.authentic_data(), "both halves Secure");
        }
        assert_eq!(
            public.heard("alias.example", RecordType::A),
            2,
            "the half of the ordinary route is not cached"
        );
        assert_eq!(
            dc.heard("www.corp.test", RecordType::A),
            1,
            "the forward's part"
        );
        let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
        assert_eq!(
            data_of(&answer_from(&service, &www).await),
            [RData::A(GOOD)]
        );
        assert_eq!(dc.heard("www.corp.test", RecordType::A), 1);
    }

    /// An alias of the ordinary route into a validating forward with the check of rebinding
    /// off answers SERVFAIL, and the forward is not asked for the target. With the check
    /// on, the same chain answers the alias and the forward's address, and reads Secure, so
    /// the setting is the only cause. A signature proves who wrote a name, not that the name is
    /// safe to follow. `rebind_allow` with the question lets the alias through, and the forward
    /// answers the target. The ordinary route's own target never reaches the client.
    #[tokio::test]
    async fn an_alias_into_a_validating_forward_without_rebinding_checks_is_refused() {
        let full = [RData::Cname(name("www.corp.test")), RData::A(GOOD)];
        for (rebind_protection, allowed, want) in [
            (true, Vec::new(), Rcode::NOERROR),
            (false, Vec::new(), Rcode::SERVFAIL),
            (false, vec![name("alias.example")], Rcode::NOERROR),
        ] {
            let label = format!("rebind_protection {rebind_protection}, allowed {allowed:?}");
            let root = Signed::around_now(".");
            let (public, dc) = (Served::at(60), Served::at(61));
            let corp = delegated(&root, &public, "corp.test", &[&dc]);
            let example = delegated(&root, &public, "example", &[&public]);
            let mut chain = example.sign(vec![record(
                "alias.example",
                RData::Cname(name("www.corp.test")),
            )]);
            chain.extend(corp.sign(vec![record("www.corp.test", RData::A(BAD))]));
            public.put(chain);
            let service =
                forward_over_checking(&root, &public, &dc, rebind_protection, allowed).await;
            let alias = query_with_dnssec_ok(b"\x05alias\x07example\x00", RecordType::A);
            let answer = answer_from(&service, &alias).await;
            assert_eq!(answer.rcode(), want, "{label}");
            let asked = dc.heard("www.corp.test", RecordType::A);
            if want == Rcode::NOERROR {
                assert_eq!(data_of(&answer), full, "{label}");
                assert!(answer.flags.authentic_data(), "{label}: not Secure");
                assert_eq!(asked, 1, "{label}");
            } else {
                assert!(data_of(&answer).is_empty(), "{label}");
                assert_eq!(asked, 0, "{label}");
            }
        }
    }

    /// The browse reads a name of a validating forward in the part of the forward at its
    /// trust epoch, and names the forward, for the name and for each entry. After the epoch
    /// moves, the entry of the old epoch is not shown.
    #[tokio::test]
    async fn a_browse_reads_the_part_of_a_validating_forward() {
        let (_, _, service) = corp_forward(tadoru_core::Dnssec::Validate).await;
        let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
        assert!(answer_from(&service, &www).await.flags.authentic_data());
        let page = cached::Page::new(100, None).unwrap();
        let survey = service.survey(&name("www.corp.test"), &page, Instant::now());
        assert_eq!(survey.forward, Some(name("corp.test")));
        assert_eq!(survey.stub, None);
        let a = survey
            .entries
            .iter()
            .find(|entry| entry.rtype == RecordType::A)
            .expect("the answer of the forward");
        assert_eq!(a.forward, Some(name("corp.test")));
        service.reload(
            Revision::new(2),
            Settings {
                zones: cut_over_corp(),
                ..service.settings()
            },
        );
        let older = survey.totals.answers.older;
        let survey = service.survey(&name("www.corp.test"), &page, Instant::now());
        assert!(
            survey
                .entries
                .iter()
                .all(|entry| entry.rtype != RecordType::A),
            "the old epoch shown: {:?}",
            survey.entries
        );
        // The names of the epoch before count as older, though the generation stayed.
        assert!(survey.totals.answers.older > older, "{:?}", survey.totals);
    }

    /// A builder that puts a zone over the suffix moves the trust epoch of the forward of
    /// the service it makes, over the cache it shares, so the new service reads none of the
    /// answers of the forward, and the service it was cloned from still reads them. Review
    /// found a builder flushing the shared cache.
    #[tokio::test]
    async fn a_builder_over_a_new_route_above_a_forward_reads_none_of_its_answers() {
        let (_, dc, service) = corp_forward(tadoru_core::Dnssec::Validate).await;
        let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
        assert!(answer_from(&service, &www).await.flags.authentic_data());
        let built = service.clone().with_zones(cut_over_corp());
        assert_eq!(built.cache_generation(), service.cache_generation());
        assert_ne!(
            forward_epoch_of(&built, "corp.test"),
            forward_epoch_of(&service, "corp.test")
        );
        assert!(!answer_from(&built, &www).await.flags.authentic_data());
        assert_eq!(dc.heard("www.corp.test", RecordType::A), 2, "asked again");
        assert!(answer_from(&service, &www).await.flags.authentic_data());
        assert_eq!(
            dc.heard("www.corp.test", RecordType::A),
            2,
            "from the cache"
        );
    }

    /// Two services built from one over its cache, each with a change that gives the
    /// forward a new chain store and leaves the generation, get two trust epochs: one that
    /// puts a zone over the suffix, and one with another latency alpha. The Insecure answer
    /// that the first stores is no answer of the second, which asks again and reads Secure.
    /// Review found both given the epoch after the one they were built from, as it found
    /// both given the generation after it before.
    #[tokio::test]
    async fn two_builders_over_one_cache_share_no_epoch_of_a_forward() {
        let (_, dc, service) = corp_forward(tadoru_core::Dnssec::Validate).await;
        let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
        let cut = service.clone().with_zones(cut_over_corp());
        let mut settings = service.settings();
        settings.forwarding.latency_alpha += 10;
        let alpha = service.clone().built_with(settings);
        let part = |service: &DnsService| {
            let policy = service.inner.policy.load_full();
            let (_, forwarder) = policy
                .by_suffix
                .iter()
                .find(|(forward, _)| *forward.suffix() == name("corp.test"))
                .expect("the forward");
            forwarder.partition(policy.cache_generation).into_owned()
        };
        assert_eq!(cut.cache_generation(), alpha.cache_generation());
        assert_ne!(part(&cut), part(&alpha));
        assert_ne!(part(&cut), part(&service));
        assert!(!answer_from(&cut, &www).await.flags.authentic_data());
        assert!(
            answer_from(&alpha, &www).await.flags.authentic_data(),
            "the answer of the other builder read"
        );
        assert_eq!(dc.heard("www.corp.test", RecordType::A), 2, "asked again");
    }

    /// The part of the cache of the forward of `corp.test` in `service`.
    fn forward_part(service: &DnsService) -> tadoru_core::Partition<'static> {
        let policy = service.inner.policy.load_full();
        let (_, forwarder) = policy
            .by_suffix
            .iter()
            .find(|(forward, _)| *forward.suffix() == name("corp.test"))
            .expect("the forward");
        forwarder.partition(policy.cache_generation).into_owned()
    }

    /// Two services built apart, each with a validating forward for `corp.test` at the same
    /// generation and epoch, and then given one cache, read none of each other's answers:
    /// the cache gives each one a generation of its own. One reads the forward Insecure
    /// under a zone over the suffix, and the other asks its own server and reads Secure.
    /// Review found the two sharing one part.
    #[tokio::test]
    async fn two_services_built_apart_share_no_part_of_one_cache() {
        let (_, dc, plain) = corp_forward(tadoru_core::Dnssec::Validate).await;
        let (_, _, other) = corp_forward(tadoru_core::Dnssec::Validate).await;
        let cut = DnsService::new().built_with(Settings {
            zones: cut_over_corp(),
            ..other.settings()
        });
        assert_eq!(forward_part(&cut), forward_part(&plain), "one part before");
        let cache = Arc::new(Cache::new(
            TtlLimits::default(),
            cache::StaleLimits::OFF,
            Cache::DEFAULT_BYTES,
        ));
        let cut = cut.with_cache(Arc::clone(&cache));
        let plain = plain.with_cache(cache);
        assert_ne!(forward_part(&cut), forward_part(&plain));
        let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
        assert!(!answer_from(&cut, &www).await.flags.authentic_data());
        assert!(
            answer_from(&plain, &www).await.flags.authentic_data(),
            "the answer of the other service read"
        );
        assert_eq!(dc.heard("www.corp.test", RecordType::A), 1);
    }

    /// A cache with no trust epoch left gives a build that needs one a generation of its
    /// own instead. Two builders of one service, one with a zone over the suffix and one
    /// with another latency alpha, then share no part, and the second asks again and reads
    /// Secure. A reload and a publish of a cut move the generation too, and no epoch is
    /// given twice.
    #[tokio::test]
    async fn a_cache_with_no_epoch_left_moves_the_generation() {
        let (_, dc, service) = corp_forward(tadoru_core::Dnssec::Validate).await;
        let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
        assert_eq!(service.inner.cache.next_epoch(u64::MAX - 1), Some(u64::MAX));
        let generation = service.cache_generation();
        let cut = service.clone().with_zones(cut_over_corp());
        let mut settings = service.settings();
        settings.forwarding.latency_alpha += 10;
        let alpha = service.clone().built_with(settings.clone());
        let generations = [generation, cut.cache_generation(), alpha.cache_generation()];
        assert!(
            generations[1] != generations[0]
                && generations[2] != generations[0]
                && generations[1] != generations[2],
            "{generations:?}"
        );
        assert!(!answer_from(&cut, &www).await.flags.authentic_data());
        assert!(
            answer_from(&alpha, &www).await.flags.authentic_data(),
            "the answer of the other builder read"
        );
        assert_eq!(dc.heard("www.corp.test", RecordType::A), 2, "asked again");
        service.reload(Revision::new(2), settings);
        let reloaded = service.cache_generation();
        assert_ne!(reloaded, generation);
        service.reload_zones(cut_over_corp(), None);
        assert_ne!(service.cache_generation(), reloaded);
        assert_eq!(
            service.inner.cache.next_epoch(0),
            None,
            "an epoch given past the last"
        );
    }

    /// The reverse: a reload that takes the zone over the suffix away sends the DS
    /// question to the public route again, so the Insecure answers of the time under the
    /// zone go, and the next question reads Secure.
    #[tokio::test]
    async fn a_route_above_a_forward_that_goes_back_to_the_root_validates_again() {
        let (_, dc, service) = corp_forward(tadoru_core::Dnssec::Validate).await;
        let plain = service.settings();
        service.reload(
            Revision::new(2),
            Settings {
                zones: cut_over_corp(),
                ..plain.clone()
            },
        );
        let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
        assert!(!answer_from(&service, &www).await.flags.authentic_data());
        let generation = service.cache_generation();
        let epoch = forward_epoch_of(&service, "corp.test");
        service.reload(Revision::new(3), plain);
        assert_eq!(service.cache_generation(), generation);
        assert_eq!(forward_epoch_of(&service, "corp.test"), epoch + 1);
        assert!(
            answer_from(&service, &www).await.flags.authentic_data(),
            "the Insecure answer read"
        );
        assert_eq!(dc.heard("www.corp.test", RecordType::A), 2, "asked again");
    }

    /// A reload that changes the latency alpha gives the forward a new store, which is no
    /// store that the reload kept. With a new cut over the suffix in the same revision, the
    /// answers of the forward still go: the move of the generation reads the route above,
    /// not whether the store was kept. Review found them kept.
    #[tokio::test]
    async fn a_new_cut_over_a_forward_with_another_alpha_leaves_its_answers_unread() {
        let (_, dc, service) = corp_forward(tadoru_core::Dnssec::Validate).await;
        let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
        assert!(answer_from(&service, &www).await.flags.authentic_data());
        let mut settings = service.settings();
        settings.zones = cut_over_corp();
        settings.forwarding.latency_alpha += 10;
        settings.forwarding.resolution = Resolution::new(
            resolver::UpstreamClient::new().with_timeout(Duration::from_millis(900)),
            resolver::RetryPolicy::default(),
        );
        service.reload(Revision::new(2), settings);
        let again = answer_from(&service, &www).await;
        assert!(!again.flags.authentic_data(), "the old answer read");
        assert_eq!(dc.heard("www.corp.test", RecordType::A), 2, "asked again");
    }

    /// A snapshot written under one route above a validating forward does not load under
    /// another, so a restart after the revision serves none of the old proofs. Under the
    /// same route it loads.
    #[tokio::test]
    async fn a_snapshot_of_another_route_above_a_forward_does_not_load() {
        let (_, dc, service) = corp_forward(tadoru_core::Dnssec::Validate).await;
        let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
        assert!(answer_from(&service, &www).await.flags.authentic_data());
        let bytes = service.cache_snapshot().expect("store_names is on");
        let same = DnsService::new().built_with(service.settings());
        assert!(same.restore_cache(bytes.clone(), || true).is_ok());
        let cut = DnsService::new().built_with(Settings {
            zones: cut_over_corp(),
            ..service.settings()
        });
        assert_eq!(
            cut.restore_cache(bytes, || true),
            Err(RestoreProblem::OtherConfiguration)
        );
        assert!(!answer_from(&cut, &www).await.flags.authentic_data());
        assert_eq!(dc.heard("www.corp.test", RecordType::A), 2, "asked again");
    }

    /// A reload that gives the ordinary route a new chain store, with the same SHA-1 word, so
    /// no new generation.
    fn new_ordinary_store(service: &DnsService, revision: u64) {
        let running = service.settings();
        let old = running.dnssec.clone().expect("a validator");
        let fresh = Arc::new(resolver::Validator {
            chain: Arc::new(resolver::Chain::default()),
            ..resolver::Validator::clone(&old)
        });
        service.reload(
            Revision::new(revision),
            Settings {
                dnssec: Some(fresh),
                ..running
            },
        );
    }

    /// The routes renew outer first, stubs and forwards in one pass: a stub inside a forward
    /// that got a new store gets one too, and so does a forward inside a stub that got one.
    /// The outer route renews because the ordinary route above it got a new store. The inner
    /// one renews only because the outer one did.
    #[tokio::test]
    async fn a_route_inside_a_renewed_one_is_renewed_too() {
        // A stub `lab.corp.test` inside the forward for `corp.test`.
        let root = Signed::around_now(".");
        let (public, dc, lab) = (Served::at(60), Served::at(61), Served::at(62));
        let corp = delegated(&root, &public, "corp.test", &[&dc]);
        delegated(&corp, &dc, "lab.corp.test", &[&lab]);
        let at = dc.serve().await;
        let settings = signed_settings(
            &root,
            &public,
            &[("lab.corp.test", &[&lab])],
            Vec::new(),
            Arc::default(),
        )
        .await;
        let service = DnsService::new().built_with(Settings {
            forwards: tadoru_core::Forwards::of(vec![forward_to("corp.test", at)]),
            ..settings
        });
        let outer = forward_links(&service, "corp.test").expect("a validating forward");
        let inner = stub_links(&service, "lab.corp.test");
        new_ordinary_store(&service, 2);
        assert!(!Arc::ptr_eq(
            &forward_links(&service, "corp.test").unwrap(),
            &outer
        ));
        assert!(
            !Arc::ptr_eq(&stub_links(&service, "lab.corp.test"), &inner),
            "a stub inside a renewed forward"
        );

        // A forward for `lab.corp.test` inside the stub `corp.test`.
        let root = Signed::around_now(".");
        let (public, dc, lab) = (Served::at(60), Served::at(61), Served::at(62));
        let corp = delegated(&root, &public, "corp.test", &[&dc]);
        delegated(&corp, &dc, "lab.corp.test", &[&lab]);
        let at = lab.serve().await;
        let settings = signed_settings(
            &root,
            &public,
            &[("corp.test", &[&dc])],
            Vec::new(),
            Arc::default(),
        )
        .await;
        let service = DnsService::new().built_with(Settings {
            forwards: tadoru_core::Forwards::of(vec![forward_to("lab.corp.test", at)]),
            ..settings
        });
        let outer = stub_links(&service, "corp.test");
        let inner = forward_links(&service, "lab.corp.test").expect("a validating forward");
        new_ordinary_store(&service, 2);
        assert!(!Arc::ptr_eq(&stub_links(&service, "corp.test"), &outer));
        assert!(
            !Arc::ptr_eq(&forward_links(&service, "lab.corp.test").unwrap(), &inner),
            "a forward inside a renewed stub"
        );
    }

    /// A forward that validates nothing has no chain store, so a new route above it moves
    /// no generation: its cached answer answers after the reload.
    #[tokio::test]
    async fn a_forward_that_validates_nothing_is_passed_over() {
        let (_, dc, service) = corp_forward(tadoru_core::Dnssec::Insecure { note: None }).await;
        assert!(forward_links(&service, "corp.test").is_none());
        // No DO bit, because a route that checks no signature caches no answer to a DO query.
        let www = query_for(b"\x03www\x04corp\x04test\x00", RecordType::A);
        assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::NOERROR);
        service.reload(
            Revision::new(2),
            Settings {
                zones: cut_over_corp(),
                ..service.settings()
            },
        );
        assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::NOERROR);
        assert_eq!(
            dc.heard("www.corp.test", RecordType::A),
            1,
            "from the cache"
        );
    }

    /// The zone `test` of this server, with a cut at `corp` where `cut` says so.
    fn over_corp(cut: bool) -> Arc<zone::Zones> {
        let mut text = "$TTL 300\n\
                        @    IN SOA ns.test. admin.test. ( 1 3600 600 604800 300 )\n\
                        @    IN NS  ns.test.\n\
                        ns   IN A   192.168.1.1\n"
            .to_owned();
        if cut {
            text.push_str("corp IN NS  ns0.corp.test.\nns0.corp IN A 192.0.2.61\n");
        }
        let test = zone::Zone::read(
            zone::ZoneId::new("test").expect("an id"),
            name("test"),
            &text,
        )
        .expect("a zone");
        Arc::new(zone::Zones::new(vec![test], zone::Served::Upstream).expect("zones"))
    }

    /// A validating route for `lab.corp.test` to `lab`, a `[[forward]]` where `forward`
    /// says so and a stub otherwise, inside a validating stub `corp.test` that learns its
    /// servers, at first `dc1`, and that sits at a cut of the zone `test` of this server
    /// where `cut` says so. `dc1` and `dc2` both serve a signed `corp.test`, delegated from
    /// a signed root on `public`, with the DS set of `lab.corp.test`. Gives `lab`, `dc2`,
    /// the held servers, the id of the stub, what a refresh learns from `dc2`, and the
    /// service.
    async fn inside_learned_stub(
        forward: bool,
        cut: bool,
    ) -> (
        Served,
        Served,
        Arc<LearnedStubs>,
        zone::ZoneId,
        zone::LearnedStub,
        DnsService,
    ) {
        let root = Signed::around_now(".");
        let (public, dc1, dc2, lab) = (
            Served::at(60),
            Served::at(61),
            Served::at(62),
            Served::at(63),
        );
        let corp = delegated(&root, &public, "corp.test", &[&dc1, &dc2]);
        let inner = delegated(&corp, &dc1, "lab.corp.test", &[&lab]);
        dc2.put(corp.sign(vec![inner.ds()]));
        let zones = match cut {
            true => over_corp(true),
            false => Arc::default(),
        };
        let static_stubs: &[(&str, &[&Served])] = match forward {
            true => &[],
            false => &[("lab.corp.test", &[&lab])],
        };
        let mut settings =
            signed_settings(&root, &public, static_stubs, Vec::new(), Arc::clone(&zones)).await;
        let Some(WalkBase::Stubs(mut base)) = settings.walk.take() else {
            panic!("the walk of the stubs");
        };
        for server in [&dc1, &dc2] {
            let address = server.serve().await;
            base = base.with_route(std::net::IpAddr::V4(server.ip()), address);
        }
        settings.walk = Some(WalkBase::Stubs(base));
        let id = zone::ZoneId::new("corp-test").expect("an id");
        let primary: SocketAddr = "192.0.2.53:53".parse().expect("an address");
        let learning = zone::StubZone::new(
            id.clone(),
            name("corp.test"),
            true,
            zone::StubSource::Learned {
                primaries: vec![primary],
            },
        )
        .expect("a stub zone");
        let mut all: Vec<zone::StubZone> = settings.stubs.iter().cloned().collect();
        all.push(learning);
        settings.stubs = Arc::new(zone::Stubs::new(all, &zones).expect("stubs"));
        let learned_of = |server: &Served| {
            let text = format!(
                "corp.test. 300 IN NS dc.corp.test.\ndc.corp.test. 300 IN A {}\n",
                server.ip()
            );
            let servers = zone::StubServers::read(&name("corp.test"), &text).expect("servers");
            let soa = dns_proto::Soa {
                mname: name("dc.corp.test"),
                rname: name("admin.corp.test"),
                serial: dns_proto::Serial::new(1),
                refresh: 3600,
                retry: 600,
                expire: 86_400,
                minimum: 300,
            };
            zone::LearnedStub::new(
                servers,
                std::time::SystemTime::now(),
                zone::StubTimers::of_soa(&soa),
                &[primary],
            )
        };
        let held = Arc::new(LearnedStubs::default());
        held.put(id.clone(), learned_of(&dc1));
        if forward {
            settings.forwards =
                tadoru_core::Forwards::of(vec![forward_to("lab.corp.test", lab.serve().await)]);
        }
        let service = DnsService::new()
            .with_learned_stubs(Arc::clone(&held))
            .built_with(settings);
        let moved = learned_of(&dc2);
        (lab, dc2, held, id, moved, service)
    }

    /// A refresh of a learned stub that gives it other servers moves the trust epoch of a
    /// validating forward inside it: its answers rest on the DS set of the servers before.
    /// The cache generation stays, so the rest of the cache stays, which is a cost. The new
    /// servers prove the answer again.
    #[tokio::test]
    async fn a_refresh_of_a_learned_stub_above_a_forward_leaves_its_answers_unread() {
        let (lab, dc2, held, id, moved, service) = inside_learned_stub(true, false).await;
        let www = query_with_dnssec_ok(b"\x03www\x03lab\x04corp\x04test\x00", RecordType::A);
        assert!(answer_from(&service, &www).await.flags.authentic_data());
        let first = forward_links(&service, "lab.corp.test").expect("a validating forward");
        let generation = service.cache_generation();
        let epoch = forward_epoch_of(&service, "lab.corp.test");
        let marker = shared_marker(&service);
        held.put(id, moved);
        service.reload_learned_stubs();
        assert_eq!(
            service.cache_generation(),
            generation,
            "the same generation"
        );
        // A new epoch from the cache, which gave the stub one first.
        assert!(forward_epoch_of(&service, "lab.corp.test") > epoch);
        assert!(marker(&service), "the shared part stays");
        assert!(!Arc::ptr_eq(
            &forward_links(&service, "lab.corp.test").unwrap(),
            &first
        ));
        assert!(
            answer_from(&service, &www).await.flags.authentic_data(),
            "the new servers prove it"
        );
        assert_eq!(
            lab.heard("www.lab.corp.test", RecordType::A),
            2,
            "asked again"
        );
        assert!(
            dc2.heard("lab.corp.test", RecordType::DS) >= 1,
            "the new servers"
        );
    }

    /// A route below a cut of a zone of this server takes the route of the child of the cut
    /// for its DS question, as the query path sends a name there: here the learned stub at
    /// the cut. So a refresh of that stub renews a forward below it, and a stub below it,
    /// and their answers are asked again. Review found both read as the zone, so the
    /// refresh went unseen.
    #[tokio::test]
    async fn a_route_below_a_cut_follows_the_route_of_the_child() {
        let (lab, _, held, id, moved, service) = inside_learned_stub(true, true).await;
        let above = service.inner.policy.load_full().routes_above();
        assert!(
            above.contains(&(
                "lab.corp.test.".to_owned(),
                "stub corp.test. dc.corp.test. 192.0.2.61".to_owned()
            )),
            "{above:?}"
        );
        let www = query_with_dnssec_ok(b"\x03www\x03lab\x04corp\x04test\x00", RecordType::A);
        assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::NOERROR);
        held.put(id, moved);
        service.reload_learned_stubs();
        assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::NOERROR);
        assert_eq!(
            lab.heard("www.lab.corp.test", RecordType::A),
            2,
            "a forward"
        );

        let (lab, _, held, id, moved, service) = inside_learned_stub(false, true).await;
        let epoch = |service: &DnsService| {
            let policy = service.inner.policy.load_full();
            let stub = policy
                .stubs
                .iter()
                .find(|stub| stub.apex == name("lab.corp.test"));
            stub.expect("the stub").epoch
        };
        let before = epoch(&service);
        assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::NOERROR);
        held.put(id, moved);
        service.reload_learned_stubs();
        assert_ne!(epoch(&service), before, "the epoch of the inner stub");
        assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::NOERROR);
        assert!(lab.heard("www.lab.corp.test", RecordType::A) >= 2, "a stub");
    }

    /// A forward and a stub below a cut of a zone of this server, on a server with no
    /// ordinary upstream: the route of the child of the cut has nobody to ask, so the
    /// unsigned zone that holds the cut is the boundary, and the answers read Insecure
    /// rather than SERVFAIL. Review found them SERVFAIL.
    #[tokio::test]
    async fn a_route_below_a_cut_with_nobody_above_reads_insecure() {
        for forward in [true, false] {
            let root = Signed::around_now(".");
            let (public, lab) = (Served::at(60), Served::at(63));
            let corp = delegated(&root, &public, "corp.test", &[&public]);
            delegated(&corp, &public, "lab.corp.test", &[&lab]);
            let stubs: &[(&str, &[&Served])] = match forward {
                true => &[],
                false => &[("lab.corp.test", &[&lab])],
            };
            let mut settings =
                signed_settings(&root, &public, stubs, Vec::new(), over_corp(true)).await;
            settings.forwarding = Forwarding::to(Vec::new());
            if forward {
                settings.forwards =
                    tadoru_core::Forwards::of(vec![forward_to("lab.corp.test", lab.serve().await)]);
            }
            let service = DnsService::new().built_with(settings);
            let www = query_with_dnssec_ok(b"\x03www\x03lab\x04corp\x04test\x00", RecordType::A);
            let message = answer_from(&service, &www).await;
            assert_eq!(message.rcode(), Rcode::NOERROR, "forward {forward}");
            assert!(!message.flags.authentic_data(), "forward {forward}");
            assert!(lab.heard("www.lab.corp.test", RecordType::A) >= 1);
        }
    }

    /// A dynamic update that removes the cut above a validating forward sends its DS
    /// question to the zone of this server rather than to the route of the child, so the
    /// publish gives the forward a new chain store at the next trust epoch, as a reload
    /// does, and the generation stays.
    #[tokio::test]
    async fn a_publish_that_moves_a_cut_above_a_forward_moves_its_epoch() {
        let root = Signed::around_now(".");
        let (public, lab) = (Served::at(60), Served::at(63));
        let corp = delegated(&root, &public, "corp.test", &[&public]);
        delegated(&corp, &public, "lab.corp.test", &[&lab]);
        let settings = signed_settings(&root, &public, &[], Vec::new(), over_corp(true)).await;
        let service = DnsService::new().built_with(Settings {
            forwards: tadoru_core::Forwards::of(vec![forward_to(
                "lab.corp.test",
                lab.serve().await,
            )]),
            ..settings
        });
        let first = forward_links(&service, "lab.corp.test").expect("a validating forward");
        let generation = service.cache_generation();
        let epoch = forward_epoch_of(&service, "lab.corp.test");
        service.reload_zones(over_corp(true), None);
        assert_eq!(
            forward_epoch_of(&service, "lab.corp.test"),
            epoch,
            "the same cut"
        );
        service.reload_zones(over_corp(false), None);
        assert_eq!(
            service.cache_generation(),
            generation,
            "the generation stays"
        );
        assert_eq!(
            forward_epoch_of(&service, "lab.corp.test"),
            epoch + 1,
            "the cut removed"
        );
        assert!(!Arc::ptr_eq(
            &forward_links(&service, "lab.corp.test").unwrap(),
            &first
        ));
    }

    /// The chain above a forward counts to its end: a zone of this server put over the stub
    /// that the DS question of the forward goes to changes the route above the stub, not
    /// the one above the forward, and the Secure answers of the forward still go, because
    /// they rest on the DS set of the stub. The next question reads Insecure.
    #[tokio::test]
    async fn a_new_route_above_the_stub_above_a_forward_leaves_its_answers_unread() {
        let root = Signed::around_now(".");
        let (public, dc, lab) = (Served::at(60), Served::at(61), Served::at(63));
        let corp = delegated(&root, &public, "corp.test", &[&dc]);
        delegated(&corp, &dc, "lab.corp.test", &[&lab]);
        let settings = signed_settings(
            &root,
            &public,
            &[("corp.test", &[&dc])],
            Vec::new(),
            Arc::default(),
        )
        .await;
        let service = DnsService::new().built_with(Settings {
            forwards: tadoru_core::Forwards::of(vec![forward_to(
                "lab.corp.test",
                lab.serve().await,
            )]),
            ..settings
        });
        let www = query_with_dnssec_ok(b"\x03www\x03lab\x04corp\x04test\x00", RecordType::A);
        assert!(answer_from(&service, &www).await.flags.authentic_data());
        service.reload(
            Revision::new(2),
            Settings {
                zones: over_corp(true),
                ..service.settings()
            },
        );
        let again = answer_from(&service, &www).await;
        assert_eq!(again.rcode(), Rcode::NOERROR);
        assert!(!again.flags.authentic_data(), "the old answer read");
        assert_eq!(
            lab.heard("www.lab.corp.test", RecordType::A),
            2,
            "asked again"
        );
    }

    /// The stub of a test of a new chain store: a signed `corp.test` on `dc`, delegated
    /// from a signed root on `public`.
    async fn corp_test(
        tweak: impl FnOnce(Settings) -> Settings,
    ) -> (Signed, Served, Served, DnsService) {
        let root = Signed::around_now(".");
        let (public, dc) = (Served::at(60), Served::at(61));
        let corp = delegated(&root, &public, "corp.test", &[&dc]);
        let settings = signed_settings(
            &root,
            &public,
            &[("corp.test", &[&dc])],
            Vec::new(),
            Arc::default(),
        )
        .await;
        (
            corp,
            public,
            dc,
            DnsService::new().built_with(tweak(settings)),
        )
    }

    /// The settings in force with a zone `test` of this server that holds a cut at the
    /// stub `corp.test`, or with no zone where `zone` is false.
    fn with_test_zone(running: Settings, zone: bool) -> Settings {
        let zones = match zone {
            true => {
                let text = "$TTL 300\n\
                            @    IN SOA ns.test. admin.test. ( 1 3600 600 604800 300 )\n\
                            @    IN NS  ns.test.\n\
                            ns   IN A   192.168.1.1\n\
                            corp IN NS  ns0.corp.test.\n\
                            ns0.corp IN A 192.0.2.61\n";
                let test = zone::Zone::read(
                    zone::ZoneId::new("test").expect("an id"),
                    name("test"),
                    text,
                )
                .expect("a zone");
                Arc::new(zone::Zones::new(vec![test], zone::Served::Upstream).expect("zones"))
            }
            false => Arc::default(),
        };
        let stubs: Vec<zone::StubZone> = running.stubs.iter().cloned().collect();
        Settings {
            stubs: Arc::new(zone::Stubs::new(stubs, &zones).expect("stubs")),
            zones,
            ..running
        }
    }

    fn epoch_of(service: &DnsService) -> u64 {
        service.inner.policy.load().stubs[0]
            .forwarder
            .as_ref()
            .expect("a route")
            .epoch
    }

    /// The route of a stub stores no tailored answer, even where a server of the stub gives
    /// a scope nobody asked for. The answer goes to the part of the stub, and after a new
    /// chain store it is read under the new trust epoch alone. The route sends no option to
    /// a stub, so the next test reaches the guard with a request that carries one.
    #[tokio::test]
    async fn a_stub_route_stores_no_tailored_answer() {
        let (_, _, dc, service) = corp_test(|settings| Settings {
            subnets: tadoru_core::SubnetPolicy::new(
                Some(tadoru_core::SendBits { v4: 24, v6: 56 }),
                false,
                Vec::new(),
            ),
            ..settings
        })
        .await;
        dc.scoped.store(true, Ordering::SeqCst);
        let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
        let message = answer_as(&service, &www, "93.184.216.34").await;
        assert!(message.flags.authentic_data());
        assert!(
            service.inner.scoped.is_empty(),
            "a tailored answer of a stub"
        );
        assert_eq!(dc.heard("www.corp.test", RecordType::A), 1);
        service.reload(Revision::new(2), with_test_zone(service.settings(), true));
        let message = answer_as(&service, &www, "93.184.216.34").await;
        assert!(!message.flags.authentic_data(), "the old epoch was read");
        assert_eq!(dc.heard("www.corp.test", RecordType::A), 2);
    }

    /// The guard itself: a request on the route of a stub that carries a subnet, as no
    /// route sends it today, stores no tailored answer. The same request on a walk from the
    /// root does, as the control.
    #[tokio::test]
    async fn a_stub_route_stores_no_tailored_answer_for_a_request_with_a_subnet() {
        let (_, _, dc, service) = corp_test(|settings| Settings {
            subnets: tadoru_core::SubnetPolicy::new(
                Some(tadoru_core::SendBits { v4: 24, v6: 56 }),
                false,
                Vec::new(),
            ),
            ..settings
        })
        .await;
        dc.scoped.store(true, Ordering::SeqCst);
        let policy = service.inner.policy.load_full();
        // DO and CD set, as the route sets them where it validates.
        let with_subnet = |text: &str| resolver::Request {
            dnssec_ok: true,
            checking_disabled: true,
            client_subnet: Some(dns_proto::ClientSubnet::new(
                "93.184.216.0".parse().expect("an address"),
                24,
            )),
            ..resolver::Request::new(Question {
                name: name(text),
                qtype: RecordType::A,
                qclass: Class::IN,
            })
        };
        let stub = policy.stubs[0].forwarder.clone().expect("a route");
        let request = with_subnet("www.corp.test");
        let fetched = service
            .fetch(
                &stub,
                &request,
                false,
                Arc::clone(&policy),
                Trigger::Background,
                None,
                &crate::stop::Clock::new(),
            )
            .await;
        assert!(!fetched.failed, "the stub answered");
        assert!(
            service.inner.scoped.is_empty(),
            "a tailored answer of a stub"
        );
        let (control, _) = super::super::recursing::tailoring_service(24, "10.0.0.0/8").await;
        let policy = control.inner.policy.load_full();
        let root = policy.forwarder.clone().expect("a route");
        let request = with_subnet("www.example.test");
        control
            .fetch(
                &root,
                &request,
                false,
                Arc::clone(&policy),
                Trigger::Background,
                None,
                &crate::stop::Clock::new(),
            )
            .await;
        assert!(
            !control.inner.scoped.is_empty(),
            "the control stored nothing"
        );
    }

    /// A builder keeps the trust epoch of each stub, so after a reload that moved it the
    /// answers of the old epoch stay unread.
    #[tokio::test]
    async fn a_builder_keeps_the_epoch_of_a_stub() {
        let (_, _, dc, service) = corp_test(|settings| settings).await;
        let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
        assert!(answer_from(&service, &www).await.flags.authentic_data());
        service.reload(Revision::new(2), with_test_zone(service.settings(), true));
        assert_eq!(epoch_of(&service), 1);
        let service = service.with_deadline(Duration::from_secs(5));
        assert_eq!(epoch_of(&service), 1, "the builder");
        let message = answer_from(&service, &www).await;
        assert!(!message.flags.authentic_data(), "the old epoch was read");
        assert_eq!(dc.heard("www.corp.test", RecordType::A), 2);
    }

    /// A builder keeps the chain store of a validating `[[forward]]` over a stub, so the
    /// stub keeps its trust epoch and its answers: the next question is read from the
    /// cache.
    #[tokio::test]
    async fn a_builder_keeps_the_epoch_of_a_stub_under_a_forward() {
        let root = Signed::around_now(".");
        let (public, dc) = (Served::at(60), Served::at(61));
        let corp = delegated(&root, &public, "corp.test", &[&dc]);
        dc.put(corp.sign(vec![host_in("www", &corp.apex)]));
        let settings = signed_settings(
            &root,
            &public,
            &[("corp.test", &[&dc])],
            Vec::new(),
            Arc::default(),
        )
        .await;
        let forward = tadoru_core::Forward::new(
            name("test"),
            tadoru_core::Forwarder::Plain(public.serve().await),
            Vec::new(),
            tadoru_core::Dnssec::Validate,
            true,
        );
        let settings = Settings {
            forwards: tadoru_core::Forwards::of(vec![forward]),
            ..settings
        };
        let service = DnsService::new().built_with(settings);
        let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
        answer_from(&service, &www).await;
        assert_eq!(dc.heard("www.corp.test", RecordType::A), 1);
        let epoch = epoch_of(&service);
        let service = service.with_deadline(Duration::from_secs(5));
        assert_eq!(epoch_of(&service), epoch, "the builder moved the epoch");
        answer_from(&service, &www).await;
        assert_eq!(
            dc.heard("www.corp.test", RecordType::A),
            1,
            "the cache was not read"
        );
    }

    /// A builder that puts a zone of this server above a stub, with a cut at it, gives the
    /// stub a new chain store and moves its trust epoch, as a reload does: the DS question
    /// at its apex went to the ordinary route, and now this server answers it.
    #[tokio::test]
    async fn a_builder_that_changes_the_route_above_a_stub_moves_its_epoch() {
        let (_, _, _, service) = corp_test(|settings| settings).await;
        let first = epoch_of(&service);
        let zones = with_test_zone(service.settings(), true).zones;
        let built = service.clone().with_zones(zones);
        assert_eq!(
            epoch_of(&built),
            first + 1,
            "the builder kept the old store"
        );
        assert_eq!(epoch_of(&service), first, "the clone changed");
    }

    /// A change between a zone of this server above a stub and a route with nobody to ask
    /// moves the trust epoch of the stub, both ways.
    #[tokio::test]
    async fn local_and_unreachable_above_a_stub_are_two_states() {
        let (_, _, _, service) = corp_test(|settings| Settings {
            forwarding: Forwarding::to(Vec::new()),
            ..settings
        })
        .await;
        let first = epoch_of(&service);
        service.reload(Revision::new(2), with_test_zone(service.settings(), true));
        let local = epoch_of(&service);
        assert_eq!(local, first + 1, "unreachable to local");
        service.reload(Revision::new(3), with_test_zone(service.settings(), false));
        assert_eq!(epoch_of(&service), local + 1, "local to unreachable");
    }

    /// A span that the public route proved over the apex of a stub answers no name under
    /// the stub: the servers of the stub are asked, and their answer goes out. Two rules
    /// hold it: the read of the spans stops at the apex, which the walk of the stub holds as
    /// a cut, and `Via::Stub` keeps the spans of the routes apart. The test fails only with
    /// both gone, and the second stands where the store of the stub lost its start.
    #[tokio::test]
    async fn a_public_span_answers_no_name_of_a_stub() {
        let root = Signed::around_now(".");
        let (public, dc) = (Served::at(60), Served::at(61));
        let example = delegated(&root, &public, "example", &[&public]);
        let corp = delegated(&example, &public, "corp.example", &[&dc]);
        dc.put(corp.sign(vec![host_in("a", &corp.apex)]));
        // The public `example` denies the names from its apex to `www.example`, and the
        // names of the stub sort among them.
        public.deny(denial_of(&example, "www.example"));
        let settings = signed_settings(
            &root,
            &public,
            &[("corp.example", &[&dc])],
            Vec::new(),
            Arc::default(),
        )
        .await;
        let service = DnsService::new().built_with(settings);
        let nx = query_with_dnssec_ok(b"\x02nx\x07example\x00", RecordType::A);
        let message = answer_from(&service, &nx).await;
        assert_eq!(message.rcode(), Rcode::NXDOMAIN);
        assert!(message.flags.authentic_data(), "the public proof");
        let under = query_with_dnssec_ok(b"\x01a\x04corp\x07example\x00", RecordType::A);
        let message = answer_from(&service, &under).await;
        assert_eq!(message.rcode(), Rcode::NOERROR, "the public span answered");
        assert!(private_in(&message, GOOD));
        assert_eq!(
            dc.heard("a.corp.example", RecordType::A),
            1,
            "the stub was asked"
        );
    }

    /// A reload that moves a stub to other servers moves the generation, so a span that the
    /// old servers proved answers nothing for the new ones: the name in the old gap goes to
    /// the new servers. Review found the old span answering.
    #[tokio::test]
    async fn the_spans_of_old_servers_answer_nothing_after_a_move() {
        let root = Signed::around_now(".");
        let (public, one, two) = (Served::at(60), Served::at(61), Served::at(62));
        let corp = delegated(&root, &public, "corp", &[&one]);
        one.deny(denial_of(&corp, "www.corp"));
        two.put_zone(&corp);
        two.put(corp.sign(vec![host_in("other", &corp.apex)]));
        let first = signed_settings(
            &root,
            &public,
            &[("corp", &[&one])],
            Vec::new(),
            Arc::default(),
        )
        .await;
        let service = DnsService::new().built_with(first);
        let nx = query_with_dnssec_ok(b"\x02nx\x04corp\x00", RecordType::A);
        assert!(answer_from(&service, &nx).await.flags.authentic_data());
        let second = signed_settings(
            &root,
            &public,
            &[("corp", &[&two])],
            Vec::new(),
            Arc::default(),
        )
        .await;
        service.reload(
            Revision::new(2),
            Settings {
                walk: second.walk,
                stubs: second.stubs,
                ..service.settings()
            },
        );
        let other = query_with_dnssec_ok(b"\x05other\x04corp\x00", RecordType::A);
        let message = answer_from(&service, &other).await;
        assert_eq!(message.rcode(), Rcode::NOERROR, "the old span answered");
        assert!(private_in(&message, GOOD));
        assert_eq!(two.heard("other.corp", RecordType::A), 1);
    }

    /// A flush of every name, and of the names below the apex, reaches the chain store of
    /// a stub, so its keys are proved again, as the change of a trust anchor and a negative
    /// trust anchor flush them. Review found the stores of the stubs left out.
    #[tokio::test]
    async fn a_flush_reaches_the_chain_store_of_a_stub() {
        let (_, _, dc, settings) = one_stub(Vec::new()).await;
        let service = DnsService::new().built_with(settings);
        assert!(
            answer_from(&service, &www_corp(true, false))
                .await
                .flags
                .authentic_data()
        );
        assert_eq!(dc.heard("corp", RecordType::DNSKEY), 1);
        let flushes = [
            tadoru_core::cached::Flush::All,
            tadoru_core::cached::Flush::Below(name("corp")),
        ];
        for (at, flush) in flushes.iter().enumerate() {
            service.flush(flush);
            let message = answer_from(&service, &www_corp(true, false)).await;
            assert!(message.flags.authentic_data(), "{flush:?}");
            assert_eq!(dc.heard("corp", RecordType::DNSKEY), at + 2, "{flush:?}");
        }
    }

    /// The probe of a negative trust anchor under a stub that validates asks the stub, and
    /// reads the chain as it is.
    #[tokio::test]
    async fn a_probe_under_a_stub_that_validates_reads_the_chain() {
        let (_, _, dc, settings) = one_stub(Vec::new()).await;
        let service = DnsService::new().built_with(settings);
        assert_eq!(service.probe(&name("corp")).await, Probed::Fixed);
        assert!(dc.heard("corp", RecordType::SOA) >= 1);
    }

    /// The probe under a stub asks each of its servers, as the probe of the walk from the
    /// root does (RFC 7646 section 4). One server with a signature that does not hold keeps
    /// the entry, and a silent one does not. Review found one server asked.
    #[tokio::test]
    async fn a_probe_under_a_stub_asks_each_server() {
        for silent in [false, true] {
            let root = Signed::around_now(".");
            let (public, one, two) = (Served::at(60), Served::at(61), Served::at(62));
            let corp = delegated(&root, &public, "corp", &[&one, &two]);
            match silent {
                true => two.silent.store(true, Ordering::SeqCst),
                false => two.put(tampered(corp.sign(vec![soa_at(&corp.apex)]))),
            }
            let settings = signed_settings(
                &root,
                &public,
                &[("corp", &[&one, &two])],
                Vec::new(),
                Arc::default(),
            )
            .await;
            let service = DnsService::new().built_with(settings);
            let probed = service.probe(&name("corp")).await;
            let want = match silent {
                true => Probed::Fixed,
                false => Probed::Broken,
            };
            assert_eq!(probed, want, "silent {silent}");
            assert!(one.heard("corp", RecordType::SOA) >= 1, "silent {silent}");
            assert!(two.heard("corp", RecordType::SOA) >= 1, "silent {silent}");
        }
    }

    /// A server of the stub whose reply is an alias makes the probe Failed, beside a server
    /// with a Secure reply, so the negative trust anchor stays until it ends. The probe
    /// follows no alias: nothing is asked of the target, and no link of the target is
    /// dropped. Review found the alias of a server read as a silent server.
    #[tokio::test]
    async fn an_alias_reply_fails_the_probe_under_a_stub() {
        let root = Signed::around_now(".");
        let (public, one, two) = (Served::at(60), Served::at(61), Served::at(62));
        let corp = delegated(&root, &public, "corp", &[&one, &two]);
        delegated(&root, &public, "example", &[&public]);
        two.remove("corp", RecordType::SOA);
        two.put(corp.sign(vec![record("corp", RData::Cname(name("example")))]));
        let settings = signed_settings(
            &root,
            &public,
            &[("corp", &[&one, &two])],
            Vec::new(),
            Arc::default(),
        )
        .await;
        let service = DnsService::new().built_with(settings);
        // A link of the target in the store of the ordinary route.
        let www = query_with_dnssec_ok(b"\x03www\x07example\x00", RecordType::A);
        assert!(answer_from(&service, &www).await.flags.authentic_data());
        assert_eq!(service.probe(&name("corp")).await, Probed::Failed);
        assert!(one.heard("corp", RecordType::SOA) >= 1);
        assert!(two.heard("corp", RecordType::SOA) >= 1);
        assert_eq!(
            public.heard("example", RecordType::SOA),
            0,
            "the target asked"
        );
        let policy = service.inner.policy.load_full();
        let ordinary = &policy.settings.dnssec.as_ref().unwrap().chain;
        assert!(
            ordinary.get(&name("example"), Instant::now()).is_some(),
            "a link of the target dropped"
        );
    }

    /// The probe under a stub that is `insecure` seeks the proof that the rule of the
    /// operator does not ask for, with a chain store of its own: broken keys keep the
    /// entry, and the repaired keys lift it. No link of the private zone reaches the store
    /// of the ordinary route. Review found such an entry never probed.
    #[tokio::test]
    async fn a_probe_under_an_insecure_stub_seeks_the_proof() {
        let (corp, _, dc, settings) = one_stub(vec![insecure("corp")]).await;
        dc.put(Signed::around_now("corp").key_set());
        let service = DnsService::new().built_with(settings);
        assert_eq!(service.probe(&name("corp")).await, Probed::Broken);
        dc.put(corp.key_set());
        assert_eq!(service.probe(&name("corp")).await, Probed::Fixed);
        let policy = service.inner.policy.load_full();
        let ordinary = &policy.settings.dnssec.as_ref().unwrap().chain;
        assert!(ordinary.get(&name("corp"), Instant::now()).is_none());
    }

    /// The probe under a stub that validates drops the links that an earlier failure left in
    /// the chain store of the stub, so repaired keys lift the entry. Review found the store
    /// of the stub left out of the flush of the probe.
    #[tokio::test]
    async fn a_probe_under_a_stub_reads_repaired_keys() {
        let (corp, _, dc, settings) = one_stub(Vec::new()).await;
        dc.put(Signed::around_now("corp").key_set());
        let service = DnsService::new().built_with(settings);
        let message = answer_from(&service, &www_corp(true, false)).await;
        assert_eq!(message.rcode(), Rcode::SERVFAIL, "broken keys");
        dc.put(corp.key_set());
        assert_eq!(service.probe(&name("corp")).await, Probed::Fixed);
    }

    /// The probe of `suffix`, with `change` made to `service` while `held` keeps back its
    /// first reply for the suffix.
    async fn probe_across(
        service: &DnsService,
        held: &Served,
        suffix: &str,
        change: impl FnOnce(&DnsService),
    ) -> Probed {
        let (arrived, release) = held.hold(suffix);
        let probing = tokio::spawn({
            let (service, suffix) = (service.clone(), name(suffix));
            async move { service.probe(&suffix).await }
        });
        arrived.notified().await;
        change(service);
        release.send(true).unwrap();
        let probed = probing.await.unwrap();
        *held.hold.lock().unwrap() = None;
        probed
    }

    /// A probe that runs across a move of its stub to other servers decides nothing: its
    /// replies came from the servers before, and the route of the suffix is at another
    /// trust epoch at its end. The next probe asks the new servers and lifts. An `insecure`
    /// stub has no chain store of its own: the probe keeps its links in a store of the
    /// probe alone, and the trust notes the store of the ordinary route, which stays. So
    /// there the epoch alone tells the move.
    #[tokio::test]
    async fn a_probe_across_a_move_of_its_stub_decides_nothing() {
        for rules in [Vec::new(), vec![insecure("corp")]] {
            let root = Signed::around_now(".");
            let (public, one, two) = (Served::at(60), Served::at(61), Served::at(62));
            let corp = delegated(&root, &public, "corp", &[&one]);
            two.put_zone(&corp);
            let stubs: [(&str, &[&Served]); 2] = [("corp", &[&one]), ("corp", &[&two])];
            let first =
                signed_settings(&root, &public, &stubs[..1], rules.clone(), Arc::default()).await;
            let second =
                signed_settings(&root, &public, &stubs[1..], rules.clone(), Arc::default()).await;
            let service = DnsService::new().built_with(first);
            let probed = probe_across(&service, &one, "corp", |service| {
                service.reload(
                    Revision::new(2),
                    Settings {
                        walk: second.walk,
                        stubs: second.stubs,
                        ..service.settings()
                    },
                );
            })
            .await;
            assert_eq!(probed, Probed::Failed, "{rules:?}");
            assert_eq!(
                service.probe(&name("corp")).await,
                Probed::Fixed,
                "{rules:?}"
            );
            assert!(two.heard("corp", RecordType::SOA) >= 1, "{rules:?}");
        }
    }

    /// An `insecure` stub that ends during a probe under it leaves the suffix to the
    /// ordinary route, at the same trust epoch and with the same chain store, so the kind
    /// of the route alone tells the change. The probe decides nothing.
    #[tokio::test]
    async fn a_probe_across_the_end_of_its_stub_decides_nothing() {
        let root = Signed::around_now(".");
        let (public, dc) = (Served::at(60), Served::at(61));
        delegated(&root, &public, "corp", &[&dc]);
        let rules = vec![insecure("corp")];
        let first =
            signed_settings(&root, &public, &[("corp", &[&dc])], rules, Arc::default()).await;
        let second = signed_settings(&root, &public, &[], Vec::new(), Arc::default()).await;
        let service = DnsService::new().built_with(first);
        assert_eq!(service.probe(&name("corp")).await, Probed::Fixed);
        let probed = probe_across(&service, &dc, "corp", |service| {
            service.reload(
                Revision::new(2),
                Settings {
                    walk: second.walk,
                    stubs: second.stubs,
                    stub_rules: Vec::new(),
                    ..service.settings()
                },
            );
        })
        .await;
        assert_eq!(probed, Probed::Failed);
    }

    /// A probe under the ordinary route that runs across a new chain store of that route
    /// decides nothing, because the links it read are of the store before. A change of the
    /// zones that leaves the route as it is puts a new policy in force, and the probe
    /// stands, so a busy server still lifts.
    #[tokio::test]
    async fn a_probe_across_a_new_chain_store_decides_nothing() {
        let root = Signed::around_now(".");
        let public = Served::at(60);
        delegated(&root, &public, "example", &[&public]);
        let settings = signed_settings(&root, &public, &[], Vec::new(), Arc::default()).await;
        let service = DnsService::new().built_with(settings);
        let kept = probe_across(&service, &public, "example", |service| {
            service.reload_zones(service.settings().zones, None);
        })
        .await;
        assert_eq!(kept, Probed::Fixed, "the same route");
        let renewed = probe_across(&service, &public, "example", |service| {
            service.reload(
                Revision::new(2),
                Settings {
                    dnssec: Some(validating(root.anchor())),
                    ..service.settings()
                },
            );
        })
        .await;
        assert_eq!(renewed, Probed::Failed, "a new store");
        assert_eq!(service.probe(&name("example")).await, Probed::Fixed);
    }

    /// A refresh of a learned stub that gives it other servers moves the trust epoch of the
    /// stub inside it, with no revision of the configuration, so the NTA task does not drop
    /// its round. A probe under the inner stub that runs across the refresh decides nothing,
    /// and the next one lifts on the new servers.
    #[tokio::test]
    async fn a_probe_across_a_refresh_of_a_learned_stub_decides_nothing() {
        let (lab, _, held, id, moved, service) = inside_learned_stub(false, false).await;
        let suffix = name("lab.corp.test");
        assert_eq!(service.probe(&suffix).await, Probed::Fixed);
        let probed = probe_across(&service, &lab, "lab.corp.test", |service| {
            held.put(id, moved);
            service.reload_learned_stubs();
        })
        .await;
        assert_eq!(probed, Probed::Failed);
        assert_eq!(service.probe(&suffix).await, Probed::Fixed);
    }

    /// A refresh of a learned stub that gives it other servers gives a validating forward
    /// inside it a new chain store at the next trust epoch, with no revision of the
    /// configuration. A probe under the forward that runs across it decides nothing.
    #[tokio::test]
    async fn a_probe_across_a_new_route_above_a_forward_decides_nothing() {
        let (lab, _, held, id, moved, service) = inside_learned_stub(true, false).await;
        let suffix = name("lab.corp.test");
        assert_eq!(service.probe(&suffix).await, Probed::Fixed);
        let probed = probe_across(&service, &lab, "lab.corp.test", |service| {
            held.put(id, moved);
            service.reload_learned_stubs();
        })
        .await;
        assert_eq!(probed, Probed::Failed);
        assert_eq!(service.probe(&suffix).await, Probed::Fixed);
    }

    /// A forward with `dnssec = "insecure"` has no chain store of its own, and the probe
    /// under it judges with the validator of the ordinary route. A new validator of the
    /// ordinary route during the probe leaves the forward as it is, and the probe decides
    /// nothing.
    #[tokio::test]
    async fn a_probe_under_an_insecure_forward_across_a_new_validator_decides_nothing() {
        let root = Signed::around_now(".");
        let (public, lab) = (Served::at(60), Served::at(63));
        let corp = delegated(&root, &public, "corp.test", &[&public]);
        delegated(&corp, &public, "lab.corp.test", &[&lab]);
        let settings = signed_settings(&root, &public, &[], Vec::new(), Arc::default()).await;
        let forward = tadoru_core::Forward::new(
            name("lab.corp.test"),
            tadoru_core::Forwarder::Plain(lab.serve().await),
            Vec::new(),
            tadoru_core::Dnssec::Insecure { note: None },
            true,
        );
        let service = DnsService::new().built_with(Settings {
            forwards: tadoru_core::Forwards::of(vec![forward]),
            ..settings
        });
        let suffix = name("lab.corp.test");
        assert_eq!(service.probe(&suffix).await, Probed::Fixed);
        let probed = probe_across(&service, &lab, "lab.corp.test", |service| {
            service.reload(
                Revision::new(2),
                Settings {
                    dnssec: Some(validating(root.anchor())),
                    ..service.settings()
                },
            );
        })
        .await;
        assert_eq!(probed, Probed::Failed);
        assert_eq!(service.probe(&suffix).await, Probed::Fixed);
    }

    /// A change of the trust anchors comes with no revision of the configuration, and its
    /// flush drops links that the probe read. A probe that runs across one decides nothing,
    /// even where the anchors stored are the same.
    #[tokio::test]
    async fn a_probe_across_a_change_of_the_anchors_decides_nothing() {
        let (_, _, dc, settings) = one_stub(Vec::new()).await;
        let service = DnsService::new().built_with(settings);
        let probed = probe_across(&service, &dc, "corp", |service| {
            let validator = service.settings().dnssec.expect("a validator");
            let change = validator.anchors.change();
            change.store(resolver::TrustAnchors::clone(&validator.anchors.load()));
            change.finish();
        })
        .await;
        assert_eq!(probed, Probed::Failed);
        assert_eq!(service.probe(&name("corp")).await, Probed::Fixed);
    }

    /// A change of the zones that gives a server of a stub named outside it another
    /// address leaves the start, the trust epoch and the chain store of the stub as they
    /// are, and moves the route of that server. A probe that runs across it decides
    /// nothing, and the next one asks the server at its new address.
    #[tokio::test]
    async fn a_probe_across_a_new_route_of_a_server_decides_nothing() {
        let root = Signed::around_now(".");
        let (public, one, two) = (Served::at(60), Served::at(61), Served::at(62));
        delegated(&root, &public, "corp", &[&one, &two]);
        let lab = |server: &Served| {
            let text = format!(
                "$TTL 300\n\
                 @  IN SOA ns.lab.test. admin.lab.test. ( 1 3600 600 604800 300 )\n\
                 @  IN NS  ns.lab.test.\n\
                 ns IN A   {}\n",
                server.ip()
            );
            let zone = zone::Zone::read(
                zone::ZoneId::new("lab-test").expect("an id"),
                name("lab.test"),
                &text,
            )
            .expect("a zone");
            Arc::new(zone::Zones::new(vec![zone], zone::Served::Upstream).expect("zones"))
        };
        let zones = lab(&one);
        let settings = signed_settings(
            &root,
            &public,
            &[("corp", &[&one, &two])],
            Vec::new(),
            Arc::clone(&zones),
        )
        .await;
        let stubs = zone::Stubs::new(vec![stub_served_by("corp", "ns.lab.test", true)], &zones)
            .expect("a set of stubs");
        let service = DnsService::new().built_with(Settings {
            stubs: Arc::new(stubs),
            ..settings
        });
        let epoch = |service: &DnsService| service.inner.policy.load_full().stubs[0].epoch;
        let before = epoch(&service);
        assert_eq!(service.probe(&name("corp")).await, Probed::Fixed);
        // A new set of zones that holds the same address gives the same route of the
        // server, so the probe stands.
        let kept = probe_across(&service, &one, "corp", |service| {
            service.reload_zones(lab(&one), None);
        })
        .await;
        assert_eq!(kept, Probed::Fixed, "the same address");
        let probed = probe_across(&service, &one, "corp", |service| {
            service.reload_zones(lab(&two), None);
        })
        .await;
        assert_eq!(epoch(&service), before, "the same epoch");
        assert_eq!(probed, Probed::Failed);
        assert_eq!(service.probe(&name("corp")).await, Probed::Fixed);
        assert!(two.heard("corp", RecordType::SOA) >= 1, "the new address");
    }

    /// A probe under a stub whose DS question loses its route while the probe runs, as the
    /// ordinary route loses its upstreams, decides nothing.
    #[tokio::test]
    async fn a_probe_across_the_loss_of_the_route_above_decides_nothing() {
        let (_, _, dc, settings) = one_stub(Vec::new()).await;
        let service = DnsService::new().built_with(settings);
        let probed = probe_across(&service, &dc, "corp", |service| {
            service.reload(
                Revision::new(2),
                Settings {
                    forwarding: Forwarding::to(Vec::new()),
                    ..service.settings()
                },
            );
        })
        .await;
        assert_eq!(probed, Probed::Failed);
    }

    /// A probe under the ordinary route that runs across new upstreams of that route, with
    /// the same validator, decides nothing: its reply came from the upstream before. The
    /// next probe asks the new one.
    #[tokio::test]
    async fn a_probe_across_new_upstreams_decides_nothing() {
        let root = Signed::around_now(".");
        let (public, other) = (Served::at(60), Served::at(64));
        let example = delegated(&root, &public, "example", &[&public]);
        other.put(root.key_set());
        other.put(root.sign(vec![example.ds()]));
        other.put_zone(&example);
        let settings = signed_settings(&root, &public, &[], Vec::new(), Arc::default()).await;
        let service = DnsService::new().built_with(settings);
        let moved = other.serve().await;
        let probed = probe_across(&service, &public, "example", |service| {
            service.reload(
                Revision::new(2),
                Settings {
                    forwarding: Forwarding::to(vec![Upstream::udp([moved])]),
                    ..service.settings()
                },
            );
        })
        .await;
        assert_eq!(probed, Probed::Failed);
        assert_eq!(service.probe(&name("example")).await, Probed::Fixed);
        assert!(
            other.heard("example", RecordType::SOA) >= 1,
            "the new upstream"
        );
    }

    /// The trust of the probe reads the addresses of a server of a stub in one order. So a
    /// new set of zones that holds the same two addresses in the other order gives a trust
    /// that stands, and one that holds another address gives one that does not.
    #[tokio::test]
    async fn the_trust_reads_the_addresses_of_a_server_in_one_order() {
        let root = Signed::around_now(".");
        let (public, one, two) = (Served::at(60), Served::at(61), Served::at(62));
        delegated(&root, &public, "corp", &[&one, &two]);
        let lab = |addresses: &[std::net::Ipv4Addr]| {
            let mut text = String::from(
                "$TTL 300\n\
                 @  IN SOA ns.lab.test. admin.lab.test. ( 1 3600 600 604800 300 )\n\
                 @  IN NS  ns.lab.test.\n",
            );
            for address in addresses {
                text.push_str(&format!("ns IN A {address}\n"));
            }
            let zone = zone::Zone::read(
                zone::ZoneId::new("lab-test").expect("an id"),
                name("lab.test"),
                &text,
            )
            .expect("a zone");
            Arc::new(zone::Zones::new(vec![zone], zone::Served::Upstream).expect("zones"))
        };
        let zones = lab(&[one.ip(), two.ip()]);
        let settings = signed_settings(
            &root,
            &public,
            &[("corp", &[&one, &two])],
            Vec::new(),
            Arc::clone(&zones),
        )
        .await;
        let stubs = zone::Stubs::new(vec![stub_served_by("corp", "ns.lab.test", true)], &zones)
            .expect("a set of stubs");
        let service = DnsService::new().built_with(Settings {
            stubs: Arc::new(stubs),
            ..settings
        });
        let question = Question {
            name: name("corp"),
            qtype: RecordType::SOA,
            qclass: Class::IN,
        };
        let trust = |service: &DnsService| {
            let policy = service.inner.policy.load_full();
            let (_, _, trust) = policy
                .probed_route(&question, &crate::stop::Clock::new())
                .expect("a route to probe");
            trust
        };
        let before = trust(&service);
        service.reload_zones(lab(&[two.ip(), one.ip()]), None);
        assert!(before.stands_in(&trust(&service)), "the same addresses");
        service.reload_zones(lab(&[one.ip()]), None);
        assert!(
            !before.stands_in(&trust(&service)),
            "another set of addresses"
        );
    }

    /// A stub whose servers named outside it come in another order, as a primary that turns
    /// its NS set gives them, keeps its start, its epoch and its store, and the trust of
    /// the probe reads its servers in one order. So the probe stands.
    #[tokio::test]
    async fn a_probe_across_servers_in_another_order_stands() {
        let root = Signed::around_now(".");
        let (public, one, two) = (Served::at(60), Served::at(61), Served::at(62));
        delegated(&root, &public, "corp", &[&one, &two]);
        let text = format!(
            "$TTL 300\n\
             @   IN SOA ns.lab.test. admin.lab.test. ( 1 3600 600 604800 300 )\n\
             @   IN NS  ns.lab.test.\n\
             ns  IN A   {}\n\
             ns2 IN A   {}\n",
            one.ip(),
            two.ip()
        );
        let lab = zone::Zone::read(
            zone::ZoneId::new("lab-test").expect("an id"),
            name("lab.test"),
            &text,
        )
        .expect("a zone");
        let zones = Arc::new(zone::Zones::new(vec![lab], zone::Served::Upstream).expect("zones"));
        let stubs = |servers: [&str; 2]| {
            let text = servers
                .iter()
                .map(|server| format!("corp. 300 IN NS {server}.\n"))
                .collect::<String>();
            let servers = zone::StubServers::read(&name("corp"), &text).expect("a stub");
            let stub = zone::StubZone::new(
                zone::ZoneId::new("corp").expect("an id"),
                name("corp"),
                true,
                zone::StubSource::Static(servers),
            )
            .expect("a stub zone");
            Arc::new(zone::Stubs::new(vec![stub], &zones).expect("a set of stubs"))
        };
        let settings = signed_settings(
            &root,
            &public,
            &[("corp", &[&one, &two])],
            Vec::new(),
            Arc::clone(&zones),
        )
        .await;
        let service = DnsService::new().built_with(Settings {
            stubs: stubs(["ns.lab.test", "ns2.lab.test"]),
            ..settings
        });
        let epoch = |service: &DnsService| service.inner.policy.load_full().stubs[0].epoch;
        let before = epoch(&service);
        let probed = probe_across(&service, &one, "corp", |service| {
            service.reload(
                Revision::new(2),
                Settings {
                    stubs: stubs(["ns2.lab.test", "ns.lab.test"]),
                    ..service.settings()
                },
            );
        })
        .await;
        assert_eq!(epoch(&service), before, "the same start");
        assert_eq!(probed, Probed::Fixed);
    }

    /// A reply of the upstreams of a `[[forward]]` that holds an alias makes the probe
    /// Failed, as one of a stub does: the chain of its target takes routes that the trust
    /// of the probe does not note. Review found the target judged.
    #[tokio::test]
    async fn an_alias_reply_of_a_forward_fails_the_probe() {
        let root = Signed::around_now(".");
        let (public, lab) = (Served::at(60), Served::at(63));
        let corp = delegated(&root, &public, "corp.test", &[&public]);
        let inner = delegated(&corp, &public, "lab.corp.test", &[&lab]);
        // The upstream answers as a resolver does: the alias, and the signed SOA of its
        // target, which a chase of the whole reply reads as Secure.
        lab.remove("lab.corp.test", RecordType::SOA);
        let mut chain = inner.sign(vec![record(
            "lab.corp.test",
            RData::Cname(name("corp.test")),
        )]);
        chain.extend(corp.sign(vec![soa_at(&corp.apex)]));
        lab.put(chain);
        let settings = signed_settings(&root, &public, &[], Vec::new(), Arc::default()).await;
        let service = DnsService::new().built_with(Settings {
            forwards: tadoru_core::Forwards::of(vec![forward_to(
                "lab.corp.test",
                lab.serve().await,
            )]),
            ..settings
        });
        assert_eq!(service.probe(&name("lab.corp.test")).await, Probed::Failed);
        assert!(lab.heard("lab.corp.test", RecordType::SOA) >= 1);
    }

    /// An `insecure` `[[forward]]` inside a learned stub has no chain store, so a refresh
    /// of the stub to other servers moves neither its epoch nor a store. Only the route of
    /// the DS question at its suffix, which goes to the stub, tells the move, and the probe
    /// is Failed.
    #[tokio::test]
    async fn a_probe_under_an_insecure_forward_across_a_refresh_above_decides_nothing() {
        let (lab, _, held, id, moved, service) = inside_learned_stub(true, false).await;
        let forward = tadoru_core::Forward::new(
            name("lab.corp.test"),
            tadoru_core::Forwarder::Plain(lab.serve().await),
            Vec::new(),
            tadoru_core::Dnssec::Insecure { note: None },
            true,
        );
        service.reload(
            Revision::new(2),
            Settings {
                forwards: tadoru_core::Forwards::of(vec![forward]),
                ..service.settings()
            },
        );
        let suffix = name("lab.corp.test");
        assert_eq!(service.probe(&suffix).await, Probed::Fixed);
        let probed = probe_across(&service, &lab, "lab.corp.test", |service| {
            held.put(id, moved);
            service.reload_learned_stubs();
        })
        .await;
        assert_eq!(probed, Probed::Failed);
        assert_eq!(service.probe(&suffix).await, Probed::Fixed);
    }

    /// A change of the trust anchors that runs from before a probe to after it reads as no
    /// count at both ends, and the probe is Failed: the links it read can be the ones that
    /// the flush of the change has yet to drop. Once the change ends, the probe lifts.
    #[tokio::test]
    async fn a_probe_inside_a_change_of_the_anchors_decides_nothing() {
        let (_, _, _, settings) = one_stub(Vec::new()).await;
        let service = DnsService::new().built_with(settings);
        let validator = service.settings().dnssec.expect("a validator");
        let change = validator.anchors.change();
        change.store(resolver::TrustAnchors::clone(&validator.anchors.load()));
        assert_eq!(service.probe(&name("corp")).await, Probed::Failed);
        change.finish();
        assert_eq!(service.probe(&name("corp")).await, Probed::Fixed);
    }

    /// A server of a stub named under another stub takes the walk of that stub. A move of
    /// that stub to other servers leaves the start, the epoch and the store of the first
    /// stub as they are, and moves the epoch of the route of its server alone. A probe that
    /// runs across it decides nothing.
    #[tokio::test]
    async fn a_probe_across_a_move_of_the_stub_of_a_server_decides_nothing() {
        let root = Signed::around_now(".");
        let (public, one, two) = (Served::at(60), Served::at(61), Served::at(62));
        delegated(&root, &public, "office", &[&one, &two]);
        for server in [&one, &two] {
            server.put(vec![record("ns0.lab.test", RData::A(server.ip()))]);
        }
        let with_lab = |settings: Settings| {
            let mut all: Vec<zone::StubZone> = settings.stubs.iter().cloned().collect();
            all.push(stub_served_by("office", "ns0.lab.test", true));
            let stubs = zone::Stubs::new(all, &settings.zones).expect("stubs");
            Settings {
                stubs: Arc::new(stubs),
                ..settings
            }
        };
        let first = with_lab(
            signed_settings(
                &root,
                &public,
                &[("lab.test", &[&one])],
                Vec::new(),
                Arc::default(),
            )
            .await,
        );
        let second = with_lab(
            signed_settings(
                &root,
                &public,
                &[("lab.test", &[&two])],
                Vec::new(),
                Arc::default(),
            )
            .await,
        );
        let service = DnsService::new().built_with(first);
        let office = |service: &DnsService| {
            let policy = service.inner.policy.load_full();
            let stub = policy.stubs.iter().find(|stub| stub.apex == name("office"));
            stub.expect("the stub").epoch
        };
        let before = office(&service);
        assert_eq!(service.probe(&name("office")).await, Probed::Fixed);
        let probed = probe_across(&service, &one, "office", |service| {
            service.reload(
                Revision::new(2),
                Settings {
                    walk: second.walk,
                    stubs: second.stubs,
                    ..service.settings()
                },
            );
        })
        .await;
        assert_eq!(office(&service), before, "the same epoch of the stub");
        assert_eq!(probed, Probed::Failed);
        assert_eq!(service.probe(&name("office")).await, Probed::Fixed);
        assert!(two.heard("office", RecordType::SOA) >= 1, "the new servers");
    }

    /// An alias that comes alone into another route, under validation.
    mod alone {
        use super::*;

        /// Each question `served` heard, as name and type, in order.
        fn questions(served: &Served) -> Vec<(String, RecordType)> {
            let heard = served.heard.lock().unwrap();
            heard
                .iter()
                .map(|(name, qtype, ..)| (name.to_string().to_ascii_lowercase(), *qtype))
                .collect()
        }

        fn asked(list: &[(&str, RecordType)]) -> Vec<(String, RecordType)> {
            list.iter()
                .map(|(name, qtype)| ((*name).to_owned(), *qtype))
                .collect()
        }

        /// A signed root, `example` on `public` and `corp.test` on `dc`, with
        /// `alias.example. CNAME www.corp.test.` on `public` and nothing at its target
        /// there.
        fn alias_alone() -> (Signed, Served, Served) {
            let root = Signed::around_now(".");
            let (public, dc) = (Served::at(60), Served::at(61));
            delegated(&root, &public, "corp.test", &[&dc]);
            let example = delegated(&root, &public, "example", &[&public]);
            public.put(example.sign(vec![record(
                "alias.example",
                RData::Cname(name("www.corp.test")),
            )]));
            (root, public, dc)
        }

        /// A service that validates with `root` and forwards to `public`, with a
        /// `[[forward]]` for `corp.test` to `dc` that keeps the check of rebinding and says
        /// `dnssec`.
        async fn forward_saying(
            root: &Signed,
            public: &Served,
            dc: &Served,
            dnssec: tadoru_core::Dnssec,
        ) -> DnsService {
            let at = dc.serve().await;
            let settings = signed_settings(root, public, &[], Vec::new(), Arc::default()).await;
            let forward = tadoru_core::Forward::new(
                name("corp.test"),
                tadoru_core::Forwarder::Plain(at),
                Vec::new(),
                dnssec,
                true,
            );
            DnsService::new().built_with(Settings {
                forwards: tadoru_core::Forwards::of(vec![forward]),
                ..settings
            })
        }

        fn alias_query() -> Vec<u8> {
            query_with_dnssec_ok(b"\x05alias\x07example\x00", RecordType::A)
        }

        /// The test of the line: an answer of the ordinary route that holds a signed alias
        /// and not its target, where the target sits under a validating forward that keeps
        /// the check of rebinding. The alias is judged on the ordinary route and the target
        /// is asked on the forward, so the answer is the target with AD, both halves being
        /// Secure. The ordinary route is never asked for the target, and the forward never
        /// for a question of the alias. Before, the chase asked the forward for the SOA of
        /// the target and answered SERVFAIL. The half that leaves is not cached, so a second
        /// question asks the ordinary route again, and reads the target from the part of
        /// the forward.
        #[tokio::test]
        async fn a_signed_alias_alone_into_a_forward_is_chased_there() {
            let (root, public, dc) = alias_alone();
            let service = forward_over(&root, &public, &dc).await;
            let want = [RData::Cname(name("www.corp.test")), RData::A(GOOD)];
            let answer = answer_from(&service, &alias_query()).await;
            assert_eq!(answer.rcode(), Rcode::NOERROR);
            assert_eq!(data_of(&answer), want);
            assert!(answer.flags.authentic_data(), "both halves Secure");
            assert!(codes(&answer).is_empty(), "{:?}", codes(&answer));
            assert_eq!(
                questions(&public),
                asked(&[
                    ("alias.example.", RecordType::A),
                    ("example.", RecordType::DS),
                    (".", RecordType::DNSKEY),
                    ("example.", RecordType::DNSKEY),
                    ("corp.test.", RecordType::DS),
                ])
            );
            assert_eq!(
                questions(&dc),
                asked(&[
                    ("www.corp.test.", RecordType::A),
                    ("corp.test.", RecordType::DNSKEY),
                ])
            );
            let again = answer_from(&service, &alias_query()).await;
            assert_eq!(data_of(&again), want);
            assert!(again.flags.authentic_data());
            assert_eq!(
                public.heard("alias.example", RecordType::A),
                2,
                "not cached"
            );
            assert_eq!(
                dc.heard("www.corp.test", RecordType::A),
                1,
                "the forward's part"
            );
        }

        /// [`alias_alone`] with `public` behind a path that drops each datagram over 1232
        /// bytes where `lossy` says so, and a service that validates with `root`, forwards
        /// to `public` and asks `corp.test` on `dc`: as a `[[forward]]`, or as a stub
        /// where `stub` says so. Each query offers 4096 and waits 300 ms an attempt.
        async fn lossy_alias(lossy: bool, stub: bool) -> (Served, DnsService) {
            let (root, public, dc) = alias_alone();
            public.lossy.store(lossy, Ordering::SeqCst);
            let stubs: &[(&str, &[&Served])] = match stub {
                true => &[("corp.test", &[&dc])],
                false => &[],
            };
            let mut settings =
                sized_settings(4096, &root, &public, stubs, Vec::new(), Arc::default()).await;
            settings.forwarding.resolution = Resolution::new(
                resolver::UpstreamClient::new()
                    .with_payload_size(4096)
                    .with_timeout(Duration::from_millis(300)),
                resolver::RetryPolicy::default(),
            );
            if !stub {
                let forward = tadoru_core::Forward::new(
                    name("corp.test"),
                    tadoru_core::Forwarder::Plain(dc.serve().await),
                    Vec::new(),
                    tadoru_core::Dnssec::Validate,
                    true,
                );
                settings.forwards = tadoru_core::Forwards::of(vec![forward]);
            }
            (dc, DnsService::new().built_with(settings))
        }

        /// An alias that leaves the ordinary route after a lost datagram asks the route of
        /// its target at 1232. The first datagram to `public`, at 4096, is lost,
        /// and the second, at 1232, comes back cut and is read over TCP. The alias leaves
        /// for the `[[forward]]` of `corp.test`, and every datagram to `dc`, the target and
        /// the keys of its chase, offers 1232, because the halves of the question share
        /// one offer. The control, a path that carries 4096, offers `dc` 4096. Break: give
        /// a later half an offer of its own in `Forwarder::forward_traced`, and `dc` hears
        /// 4096 after the loss.
        #[tokio::test]
        async fn an_alias_that_leaves_a_route_after_a_lost_datagram_asks_its_target_at_1232() {
            for (lossy, size) in [(true, 1232), (false, 4096)] {
                let (dc, service) = lossy_alias(lossy, false).await;
                let answer = answer_from(&service, &alias_query()).await;
                assert_eq!(answer.rcode(), Rcode::NOERROR, "{lossy}");
                assert_eq!(
                    data_of(&answer),
                    [RData::Cname(name("www.corp.test")), RData::A(GOOD)],
                    "{lossy}"
                );
                let offered = dc.offered(false);
                assert!(!offered.is_empty(), "{lossy}");
                assert!(
                    offered.iter().all(|offer| *offer == size),
                    "{lossy}: {offered:?}"
                );
            }
        }

        /// The same where the target sits in a stub: the walk of the stub, a later half,
        /// offers its server 1232 after the loss on the ordinary route. Break: give the
        /// walk of a stub in `Forwarder::recurse` an offer of its own, and `dc` hears 4096.
        #[tokio::test]
        async fn an_alias_into_a_stub_after_a_lost_datagram_asks_the_stub_at_1232() {
            for (lossy, size) in [(true, 1232), (false, 4096)] {
                let (dc, service) = lossy_alias(lossy, true).await;
                let answer = answer_from(&service, &alias_query()).await;
                assert_eq!(answer.rcode(), Rcode::NOERROR, "{lossy}");
                let offered = dc.offered(false);
                assert!(!offered.is_empty(), "{lossy}");
                assert!(
                    offered.iter().all(|offer| *offer == size),
                    "{lossy}: {offered:?}"
                );
            }
        }

        /// The service of a chain across three routes: the ordinary route's alias into
        /// `corp.test`, the forward of `corp.test` with an alias into `two.test`, and the
        /// forward of `two.test` with the answer. With the address of each forward.
        async fn three_routes() -> (DnsService, std::net::SocketAddr, std::net::SocketAddr) {
            let root = Signed::around_now(".");
            let (public, dc, other) = (Served::at(60), Served::at(61), Served::at(62));
            let corp = delegated(&root, &public, "corp.test", &[&dc]);
            delegated(&root, &public, "two.test", &[&other]);
            let example = delegated(&root, &public, "example", &[&public]);
            public.put(example.sign(vec![record(
                "alias.example",
                RData::Cname(name("www.corp.test")),
            )]));
            dc.remove("www.corp.test", RecordType::A);
            dc.put(corp.sign(vec![record(
                "www.corp.test",
                RData::Cname(name("www.two.test")),
            )]));
            let (dc_at, other_at) = (dc.serve().await, other.serve().await);
            let settings = signed_settings(&root, &public, &[], Vec::new(), Arc::default()).await;
            let forward = |suffix: &str, at| {
                tadoru_core::Forward::new(
                    name(suffix),
                    tadoru_core::Forwarder::Plain(at),
                    Vec::new(),
                    tadoru_core::Dnssec::Validate,
                    true,
                )
            };
            let service = DnsService::new().built_with(Settings {
                forwards: tadoru_core::Forwards::of(vec![
                    forward("corp.test", dc_at),
                    forward("two.test", other_at),
                ]),
                ..settings
            });
            (service, dc_at, other_at)
        }

        /// A chain across three routes carries the path of each, in order: the ordinary
        /// route's alias into `corp.test`, the forward of `corp.test`'s alias into
        /// `two.test`, and the forward of `two.test`'s answer. Break: keep the path of the
        /// routes before alone where the chain crosses a second time, and the forward of
        /// `corp.test` drops out.
        #[tokio::test]
        async fn a_chain_across_three_routes_carries_the_path_of_each() {
            let (service, dc_at, other_at) = three_routes().await;
            let answer = answer_inside(&service, &alias_query()).await;
            assert_eq!(answer.rcode, Rcode::NOERROR);
            let path = answer.path.as_deref().expect("a path");
            let answering: Vec<(String, std::net::SocketAddr)> = path
                .steps()
                .iter()
                .filter(|step| step.purpose == resolver::path::Purpose::Answer)
                .map(|step| (step.name.to_string(), socket_of(step)))
                .collect();
            assert_eq!(answering.len(), 3, "{answering:?}");
            assert_eq!(answering[0].0, "alias.example.");
            assert_eq!(answering[1], ("www.corp.test.".to_string(), dc_at));
            assert_eq!(answering[2], ("www.two.test.".to_string(), other_at));
        }

        /// The upstream of a chain across three routes is the server of the last route that
        /// a server replied to. Where the third route answers from its cache, so that its
        /// half holds no step that a server replied to, it is the forward of the middle
        /// route, and not the server of the first route. The control asks with a cold
        /// cache, and names the forward of the third route. Break: keep the upstream of the
        /// first route where the chain crosses the second time.
        #[tokio::test]
        async fn a_chain_across_three_routes_names_the_last_route_that_replied() {
            let (service, _, other_at) = three_routes().await;
            let answer = answer_inside(&service, &alias_query()).await;
            assert_eq!(answer.rcode, Rcode::NOERROR);
            assert_eq!(
                answer.upstream,
                Some(tadoru_core::Destination::Address(other_at))
            );

            let (service, dc_at, _) = three_routes().await;
            let warm = query_with_dnssec_ok(b"\x03www\x03two\x04test\x00", RecordType::A);
            assert_eq!(answer_inside(&service, &warm).await.rcode, Rcode::NOERROR);
            let answer = answer_inside(&service, &alias_query()).await;
            assert_eq!(answer.rcode, Rcode::NOERROR);
            let path = answer.path.as_deref().expect("a path");
            assert!(
                path.steps()
                    .iter()
                    .all(|step| !step.name.to_string().starts_with("www.two.test")),
                "the third route answered from its cache: {:?}",
                path.steps()
            );
            assert_eq!(
                answer.upstream,
                Some(tadoru_core::Destination::Address(dc_at))
            );
        }

        /// With validation off the same answer is chased too: the alias of the ordinary route
        /// leads into a name of the forward, which is the forward's to answer. So the answer is
        /// the alias and the forward's address, with no AD, and the forward hears one question.
        /// Break: keep the filter of the validator in `Forwarder::judge`, and the answer is the
        /// alias alone.
        #[tokio::test]
        async fn with_validation_off_an_alias_alone_is_chased_into_the_forward() {
            let (root, public, dc) = alias_alone();
            let service = forward_over(&root, &public, &dc).await;
            let service = DnsService::new().built_with(Settings {
                dnssec: None,
                ..service.settings()
            });
            let answer = answer_from(&service, &alias_query()).await;
            assert_eq!(answer.rcode(), Rcode::NOERROR);
            assert_eq!(
                data_of(&answer),
                [RData::Cname(name("www.corp.test")), RData::A(GOOD)]
            );
            assert!(!answer.flags.authentic_data());
            assert_eq!(dc.heard("www.corp.test", RecordType::A), 1);
        }

        /// A forward with `dnssec = "insecure"` that answers an alias to a public name and
        /// nothing at it validates nothing, so its answer is what it was: the alias alone,
        /// and the ordinary route is not asked for the target.
        #[tokio::test]
        async fn an_insecure_forward_keeps_its_alias_alone() {
            let root = Signed::around_now(".");
            let (public, dc) = (Served::at(60), Served::at(61));
            delegated(&root, &public, "corp.test", &[&dc]);
            let example = delegated(&root, &public, "example", &[&public]);
            public.put(example.sign(vec![record("pub.example", RData::A(GOOD))]));
            dc.remove("www.corp.test", RecordType::A);
            dc.put(vec![record(
                "www.corp.test",
                RData::Cname(name("pub.example")),
            )]);
            let service = forward_saying(
                &root,
                &public,
                &dc,
                tadoru_core::Dnssec::Insecure { note: None },
            )
            .await;
            let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
            let answer = answer_from(&service, &www).await;
            assert_eq!(answer.rcode(), Rcode::NOERROR);
            assert_eq!(data_of(&answer), [RData::Cname(name("pub.example"))]);
            assert!(!answer.flags.authentic_data());
            assert_eq!(public.heard("pub.example", RecordType::A), 0);
        }

        /// A Bogus alias whose reply goes on past the name of the forward gives a client
        /// with CD the alias alone, fresh and from the failure entry: what the ordinary
        /// route said about the forward's name is the forward's to say. A client without CD
        /// gets SERVFAIL. Review found the whole reply in the entry.
        #[tokio::test]
        async fn a_client_with_cd_gets_only_the_half_of_the_first_route() {
            let root = Signed::around_now(".");
            let (public, dc) = (Served::at(60), Served::at(61));
            let corp = delegated(&root, &public, "corp.test", &[&dc]);
            delegated(&root, &public, "example", &[&public]);
            let mut reply = vec![record("alias.example", RData::Cname(name("www.corp.test")))];
            let mut past = corp.sign(vec![record(
                "www.corp.test",
                RData::Cname(name("x.example")),
            )]);
            reply.append(&mut past);
            public.put(reply);
            let service = forward_over(&root, &public, &dc).await;
            let mut unchecked = alias_query();
            unchecked[3] |= 0x10;
            for round in ["fresh", "from the entry"] {
                let answer = answer_from(&service, &unchecked).await;
                assert_eq!(answer.rcode(), Rcode::NOERROR, "{round}");
                assert_eq!(
                    data_of(&answer),
                    [RData::Cname(name("www.corp.test"))],
                    "{round}"
                );
            }
            assert_eq!(public.heard("alias.example", RecordType::A), 1);
            let answer = answer_from(&service, &alias_query()).await;
            assert_eq!(answer.rcode(), Rcode::SERVFAIL);
            assert_eq!(dc.heard_under("corp.test"), 0, "the target asked");
        }

        /// An alias alone, judged under one policy, that a waiter reads under a policy where
        /// its target is a zone of this server: no route takes the half, so it is SERVFAIL,
        /// and not the alias with AD. Review found the rule read again under the new zones,
        /// which sent the half of the ordinary route as the whole answer.
        #[tokio::test]
        async fn a_half_that_no_route_takes_is_no_answer() {
            let (root, public, dc) = alias_alone();
            let service = forward_over(&root, &public, &dc).await;
            let (arrived, release) = public.hold("alias.example");
            let leader = {
                let service = service.clone();
                tokio::spawn(async move { answer_from(&service, &alias_query()).await })
            };
            arrived.notified().await;
            let text = "$TTL 300\n\
                        @ IN SOA ns.corp.test. admin.corp.test. ( 1 3600 600 604800 300 )\n\
                        @ IN NS  ns.corp.test.\n\
                        @ IN A   192.0.2.80\n";
            let www = zone::Zone::read(
                zone::ZoneId::new("www-corp-test").expect("an id"),
                name("www.corp.test"),
                text,
            )
            .expect("a zone");
            let zones = zone::Zones::new(vec![www], zone::Served::Upstream).expect("zones");
            // The zones change and the questions in flight stay, as a publish of the
            // zones keeps them where no route above a forward moves.
            let running = service.inner.policy.load_full();
            service.inner.policy.store(Arc::new(Policy {
                revision: running.revision,
                settings: Settings {
                    zones: Arc::new(zones),
                    ..running.settings.clone()
                },
                forwarder: running.forwarder.clone(),
                by_suffix: running.by_suffix.clone(),
                stubs: running.stubs.clone(),
                cache_generation: running.cache_generation,
                asking: Arc::clone(&running.asking),
                names_epoch: Arc::clone(&running.names_epoch),
            }));
            let waiter = {
                let service = service.clone();
                tokio::spawn(async move { answer_from(&service, &alias_query()).await })
            };
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = release.send(true);
            let waited = waiter.await.expect("the waiter");
            assert_eq!(waited.rcode(), Rcode::SERVFAIL);
            assert!(!waited.flags.authentic_data());
            assert_eq!(
                public.heard("alias.example", RecordType::A),
                1,
                "one flight"
            );
            let led = leader.await.expect("the leader");
            assert_eq!(led.rcode(), Rcode::NOERROR, "the policy of the leader");
        }

        /// The rule reads the chain in the class of the question, as the end of the chain is
        /// read: a CNAME of another class before the alias of the question is not a step, the
        /// order of the records does not matter, a DNAME and its CNAME are one step, and a
        /// question of class ANY reads every class. Review found the rule blind to the class.
        #[tokio::test]
        async fn the_rule_of_an_alias_alone_reads_the_class_of_the_question() {
            let root = Signed::around_now(".");
            let (public, dc, lab) = (Served::at(60), Served::at(61), Served::at(62));
            delegated(&root, &public, "corp.test", &[&dc]);
            let settings =
                signed_settings(&root, &public, &[("lab", &[&lab])], Vec::new(), zoned()).await;
            let at = dc.serve().await;
            let forward = tadoru_core::Forward::new(
                name("corp.test"),
                tadoru_core::Forwarder::Plain(at),
                Vec::new(),
                tadoru_core::Dnssec::Validate,
                true,
            );
            let service = DnsService::new().built_with(Settings {
                forwards: tadoru_core::Forwards::of(vec![forward]),
                ..settings
            });
            let policy = service.inner.policy.load_full();
            let in_class = |class: Class, owner: &str, rdata: RData<'static>| {
                Record::new(name(owner), class, Ttl::new(300).unwrap(), rdata)
            };
            let cname =
                |owner: &str, target: &str| in_class(Class::IN, owner, RData::Cname(name(target)));
            let exit = |records: &[Record<'static>], qclass: Class| {
                let question = Question {
                    name: name("q.example"),
                    qtype: RecordType::A,
                    qclass,
                };
                policy
                    .exit_of(
                        records,
                        &[],
                        Rcode::NOERROR,
                        &question,
                        (true, true),
                        (&RouteKind::Ordinary, &crate::stop::Clock::new()),
                    )
                    .map(|exit| (exit.target.to_string(), exit.used))
            };
            let chaos = in_class(Class::CH, "q.example", RData::Cname(name("f1.corp.test")));
            let mixed = [chaos.clone(), cname("q.example", "s1.lab")];
            assert_eq!(
                exit(&mixed, Class::IN),
                Some(("s1.lab.".to_owned(), vec![1]))
            );
            assert_eq!(exit(&[chaos], Class::IN), None, "a step of another class");
            let reversed = [
                cname("o1.example", "f1.corp.test"),
                cname("q.example", "o1.example"),
            ];
            assert_eq!(
                exit(&reversed, Class::IN),
                Some(("f1.corp.test.".to_owned(), vec![1, 0]))
            );
            let dname = in_class(Class::IN, "example", RData::Dname(name("corp.test")));
            let made = [dname, cname("q.example", "q.corp.test")];
            assert_eq!(
                exit(&made, Class::IN),
                Some(("q.corp.test.".to_owned(), vec![0, 1]))
            );
            assert_eq!(
                exit(&[cname("q.example", "s1.lab")], Class::ANY),
                Some(("s1.lab.".to_owned(), vec![0]))
            );
        }

        /// A signed root, `corp.test` on `dc` and `example` on `public`, with nothing at
        /// `www.corp.test` yet. Gives the root, the two servers and the two zones.
        fn two_zones() -> (Signed, Served, Served, Signed, Signed) {
            let root = Signed::around_now(".");
            let (public, dc) = (Served::at(60), Served::at(61));
            let corp = delegated(&root, &public, "corp.test", &[&dc]);
            let example = delegated(&root, &public, "example", &[&public]);
            dc.remove("www.corp.test", RecordType::A);
            (root, public, dc, corp, example)
        }

        fn alias_into_corp(example: &Signed) -> Vec<Record<'static>> {
            example.sign(vec![record(
                "alias.example",
                RData::Cname(name("www.corp.test")),
            )])
        }

        /// `alias_query` with CD set too.
        fn alias_query_unchecked() -> Vec<u8> {
            let mut query = alias_query();
            query[3] |= 0x10;
            query
        }

        /// An alias that is Bogus is not followed: SERVFAIL with the code of its fault, and
        /// the forward is never asked. A client with CD gets the alias that failed, and
        /// still no target.
        #[tokio::test]
        async fn a_bogus_alias_alone_is_not_chased() {
            let (root, public, dc, _, _) = two_zones();
            // The signed zone `example` sends its alias without a signature.
            public.put(vec![record(
                "alias.example",
                RData::Cname(name("www.corp.test")),
            )]);
            let service = forward_over(&root, &public, &dc).await;
            let answer = answer_from(&service, &alias_query()).await;
            assert_eq!(answer.rcode(), Rcode::SERVFAIL);
            assert_eq!(codes(&answer), [10], "RRSIGs missing");
            let unchecked = answer_from(&service, &alias_query_unchecked()).await;
            assert_eq!(unchecked.rcode(), Rcode::NOERROR);
            assert_eq!(data_of(&unchecked), [RData::Cname(name("www.corp.test"))]);
            assert!(!unchecked.flags.authentic_data());
            assert_eq!(dc.heard_under("corp.test"), 0, "the forward asked");
        }

        /// A target that is Bogus makes the whole answer SERVFAIL, with the code that the
        /// forward gives for the target itself. A client with CD gets the alias and the
        /// target that failed, in that order. A target that is Secure behind a Secure alias
        /// carries AD, which the test of the line holds.
        #[tokio::test]
        async fn a_bogus_target_of_an_alias_alone_fails_the_answer() {
            let (root, public, dc, corp, example) = two_zones();
            public.put(alias_into_corp(&example));
            dc.put(tampered(corp.sign(vec![host_in("www", &corp.apex)])));
            let service = forward_over(&root, &public, &dc).await;
            let answer = answer_from(&service, &alias_query()).await;
            assert_eq!(answer.rcode(), Rcode::SERVFAIL);
            let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
            let direct = answer_from(&service, &www).await;
            assert_eq!(direct.rcode(), Rcode::SERVFAIL);
            assert!(!codes(&direct).is_empty());
            assert_eq!(codes(&answer), codes(&direct));
            let unchecked = answer_from(&service, &alias_query_unchecked()).await;
            assert_eq!(unchecked.rcode(), Rcode::NOERROR);
            assert_eq!(
                data_of(&unchecked),
                [RData::Cname(name("www.corp.test")), RData::A(BAD)]
            );
            assert!(!unchecked.flags.authentic_data());
        }

        /// The check of rebinding reads the alias before the target is followed. With the
        /// check of the forward on, the target is asked and answers. With it off, the alias
        /// into the forward is refused and the forward is never asked for the target, and
        /// `rebind_allow` with the question lets it through.
        #[tokio::test]
        async fn the_check_of_rebinding_stops_the_chase_of_an_alias_alone() {
            for (rebind_protection, allowed, want) in [
                (true, Vec::new(), Rcode::NOERROR),
                (false, Vec::new(), Rcode::SERVFAIL),
                (false, vec![name("alias.example")], Rcode::NOERROR),
            ] {
                let label = format!("rebind_protection {rebind_protection}, allowed {allowed:?}");
                let (root, public, dc, corp, example) = two_zones();
                public.put(alias_into_corp(&example));
                dc.put(corp.sign(vec![host_in("www", &corp.apex)]));
                let service =
                    forward_over_checking(&root, &public, &dc, rebind_protection, allowed).await;
                let answer = answer_from(&service, &alias_query()).await;
                assert_eq!(answer.rcode(), want, "{label}");
                let asked = dc.heard("www.corp.test", RecordType::A);
                match want {
                    Rcode::NOERROR => {
                        assert_eq!(
                            data_of(&answer),
                            [RData::Cname(name("www.corp.test")), RData::A(GOOD)],
                            "{label}"
                        );
                        assert_eq!(asked, 1, "{label}");
                    }
                    _ => assert_eq!(asked, 0, "{label}"),
                }
            }
        }

        /// An alias out of a validating forward to a public name, with nothing at its
        /// target, is chased on the ordinary route, and both halves Secure give AD.
        #[tokio::test]
        async fn an_alias_alone_out_of_a_forward_is_chased_on_the_ordinary_route() {
            let (root, public, dc, corp, example) = two_zones();
            public.put(example.sign(vec![record("pub.example", RData::A(GOOD))]));
            dc.put(corp.sign(vec![record(
                "www.corp.test",
                RData::Cname(name("pub.example")),
            )]));
            let service = forward_over(&root, &public, &dc).await;
            let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
            let answer = answer_from(&service, &www).await;
            assert_eq!(answer.rcode(), Rcode::NOERROR);
            assert_eq!(
                data_of(&answer),
                [RData::Cname(name("pub.example")), RData::A(GOOD)]
            );
            assert!(answer.flags.authentic_data());
            assert_eq!(public.heard("pub.example", RecordType::A), 1);
            assert_eq!(dc.heard("pub.example", RecordType::A), 0);
        }

        /// An alias of the ordinary route into the forward, whose alias leads back to the
        /// name asked, is a loop across the routes: SERVFAIL, with each route asked once.
        #[tokio::test]
        async fn an_alias_alone_back_out_of_the_forward_is_a_loop() {
            let (root, public, dc, corp, example) = two_zones();
            public.put(alias_into_corp(&example));
            dc.put(corp.sign(vec![record(
                "www.corp.test",
                RData::Cname(name("alias.example")),
            )]));
            let service = forward_over(&root, &public, &dc).await;
            let answer = answer_from(&service, &alias_query()).await;
            assert_eq!(answer.rcode(), Rcode::SERVFAIL);
            assert!(answer.answers.is_empty(), "{:?}", answer.answers);
            assert_eq!(public.heard("alias.example", RecordType::A), 1);
            assert_eq!(dc.heard("www.corp.test", RecordType::A), 1);
            assert_eq!(dc.heard("alias.example", RecordType::A), 0);
        }

        /// The SOA of the root, which a denial of the public tree carries.
        fn root_soa() -> Record<'static> {
            Record::new(
                Name::root(),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Soa(dns_proto::Soa {
                    mname: name("a.root.test"),
                    rname: name("admin.root.test"),
                    serial: dns_proto::Serial::new(1),
                    refresh: 3600,
                    retry: 600,
                    expire: 604_800,
                    minimum: 300,
                }),
            )
        }

        /// A denial of the ordinary route at a name of the forward starts the same chase,
        /// NXDOMAIN and NODATA alike: a public resolver that follows the alias cannot see
        /// the zone behind the forward, and denies the target under the signed SOA of the
        /// root. The answer is the forward's target, with AD. This is the validating
        /// twin of `the_ordinary_routes_alias_answers_no_question_of_a_forward`, which runs
        /// with validation off and keeps its counts. Here the half that leaves is not
        /// cached, so the second question asks the ordinary route again, and a question for
        /// the target itself reads the forward's part.
        #[tokio::test]
        async fn a_denial_of_the_ordinary_route_at_a_name_of_a_forward_is_chased() {
            for rcode in [Rcode::NXDOMAIN, Rcode::NOERROR] {
                let (root, public, dc, corp, example) = two_zones();
                public.put(alias_into_corp(&example));
                public.say(
                    "alias.example",
                    RecordType::CNAME,
                    rcode,
                    root.sign(vec![root_soa()]),
                );
                dc.put(corp.sign(vec![host_in("www", &corp.apex)]));
                let service = forward_over(&root, &public, &dc).await;
                let want = [RData::Cname(name("www.corp.test")), RData::A(GOOD)];
                for round in 1..=2 {
                    let answer = answer_from(&service, &alias_query()).await;
                    let label = format!("{rcode} round {round}");
                    assert_eq!(answer.rcode(), Rcode::NOERROR, "{label}");
                    assert_eq!(data_of(&answer), want, "{label}");
                    assert!(answer.flags.authentic_data(), "{label}");
                    assert_eq!(
                        public.heard("alias.example", RecordType::A),
                        round,
                        "{label}"
                    );
                }
                let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
                assert_eq!(
                    data_of(&answer_from(&service, &www).await),
                    [RData::A(GOOD)]
                );
                assert_eq!(dc.heard("www.corp.test", RecordType::A), 1, "{rcode}");
                assert_eq!(public.heard("www.corp.test", RecordType::A), 0, "{rcode}");
            }
        }

        /// How many questions `served` heard in all.
        fn all_heard(served: &Served) -> usize {
            served.heard.lock().unwrap().len()
        }

        /// A target that is Bogus holds the question of the alias off for `failure_ttl`:
        /// the second question, and a third with CD, send nothing upstream. The first and
        /// the second carry the same code, and the client with CD reads the alias and the
        /// target that failed from the entry (RFC 9520 section 3.2).
        #[tokio::test]
        async fn a_failed_target_holds_the_question_of_its_alias_off() {
            let (root, public, dc, corp, example) = two_zones();
            public.put(alias_into_corp(&example));
            dc.put(tampered(corp.sign(vec![host_in("www", &corp.apex)])));
            let service = forward_over(&root, &public, &dc).await;
            let first = answer_from(&service, &alias_query()).await;
            assert_eq!(first.rcode(), Rcode::SERVFAIL);
            let heard = (all_heard(&public), all_heard(&dc));
            let again = answer_from(&service, &alias_query()).await;
            assert_eq!(again.rcode(), Rcode::SERVFAIL);
            assert_eq!(codes(&again), codes(&first));
            let unchecked = answer_from(&service, &alias_query_unchecked()).await;
            assert_eq!(unchecked.rcode(), Rcode::NOERROR);
            assert_eq!(
                data_of(&unchecked),
                [RData::Cname(name("www.corp.test")), RData::A(BAD)]
            );
            assert_eq!(
                (all_heard(&public), all_heard(&dc)),
                heard,
                "a question went upstream"
            );
        }

        /// Every upstream of `service`'s forward rests, after three silences and a probe
        /// that heard nothing.
        fn rest_the_forward(service: &DnsService) {
            let policy = service.inner.policy.load();
            let forward = &policy.by_suffix[0].1;
            let socket = socket_at(&forward.upstreams[0].addresses()[0]);
            let health = &forward.health;
            let now = tokio::time::Instant::now();
            for _ in 0..3 {
                health.heard(
                    0,
                    &tadoru_core::Destination::Address(socket),
                    "udp",
                    resolver::health::Heard::Silence(None),
                    now,
                );
            }
            let probe = health.claim(0, now, Duration::from_secs(2));
            assert!(probe.is_some(), "a suspect is due its probe");
            health.heard(
                0,
                &tadoru_core::Destination::Address(socket),
                "udp",
                resolver::health::Heard::Silence(probe),
                now,
            );
        }

        /// An alias of the ordinary route into a forward whose every upstream rests ends
        /// SERVFAIL, and the chase holds it, so the second question of the alias sends
        /// nothing upstream. A question for the target itself writes no failure entry: once
        /// the forward answers again, it resolves. Break: hold only a failure that sets
        /// `failed`, and the second alias question asks the ordinary route again.
        #[tokio::test]
        async fn a_target_on_a_route_at_rest_holds_the_question_of_its_alias_off() {
            let (root, public, dc, corp, example) = two_zones();
            public.put(alias_into_corp(&example));
            dc.put(corp.sign(vec![host_in("www", &corp.apex)]));
            let service = forward_over(&root, &public, &dc).await;
            rest_the_forward(&service);
            let first = answer_from(&service, &alias_query()).await;
            assert_eq!(first.rcode(), Rcode::SERVFAIL);
            assert_eq!(all_heard(&dc), 0, "the forward rests");
            let heard = all_heard(&public);
            let again = answer_from(&service, &alias_query()).await;
            assert_eq!(again.rcode(), Rcode::SERVFAIL);
            assert_eq!(all_heard(&public), heard, "the hold answered");

            let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
            assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::SERVFAIL);
            let policy = service.inner.policy.load();
            let forward = &policy.by_suffix[0].1;
            let socket = socket_at(&forward.upstreams[0].addresses()[0]);
            forward.health.heard(
                0,
                &tadoru_core::Destination::Address(socket),
                "udp",
                resolver::health::Heard::Reply,
                tokio::time::Instant::now(),
            );
            assert_eq!(
                data_of(&answer_from(&service, &www).await),
                [RData::A(GOOD)],
                "no failure entry was written for the target"
            );
        }

        /// The same chase with validation off writes no hold, because only a route that
        /// validates reads one: the alias still takes the exit into the resting forward and
        /// ends SERVFAIL, and the second question of the alias asks the ordinary route again.
        /// With validation on, the table holds the one hold of the test above. Break: write
        /// the hold on every route, and the table holds one with validation off.
        #[tokio::test]
        async fn a_chase_with_validation_off_writes_no_hold() {
            for validates in [true, false] {
                let (root, public, dc, corp, example) = two_zones();
                public.put(alias_into_corp(&example));
                dc.put(corp.sign(vec![host_in("www", &corp.apex)]));
                let service = forward_over(&root, &public, &dc).await;
                let service = match validates {
                    true => service,
                    false => DnsService::new().built_with(Settings {
                        dnssec: None,
                        ..service.settings()
                    }),
                };
                rest_the_forward(&service);
                let first = answer_from(&service, &alias_query()).await;
                assert_eq!(first.rcode(), Rcode::SERVFAIL, "{validates}");
                assert_eq!(all_heard(&dc), 0, "{validates}: the forward rests");
                assert_eq!(
                    service.inner.holds.len(),
                    usize::from(validates),
                    "{validates}"
                );
                let heard = public.heard("alias.example", RecordType::A);
                answer_from(&service, &alias_query()).await;
                let again = public.heard("alias.example", RecordType::A);
                match validates {
                    true => assert_eq!(again, heard, "the hold answered"),
                    false => assert_eq!(again, heard + 1, "no hold"),
                }
            }
        }

        /// A loop across the routes holds the question off too, so the second question
        /// sends nothing upstream.
        #[tokio::test]
        async fn a_loop_across_the_routes_holds_its_question_off() {
            let (root, public, dc, corp, example) = two_zones();
            public.put(alias_into_corp(&example));
            dc.put(corp.sign(vec![record(
                "www.corp.test",
                RData::Cname(name("alias.example")),
            )]));
            let service = forward_over(&root, &public, &dc).await;
            assert_eq!(
                answer_from(&service, &alias_query()).await.rcode(),
                Rcode::SERVFAIL
            );
            let heard = (all_heard(&public), all_heard(&dc));
            assert_eq!(
                answer_from(&service, &alias_query()).await.rcode(),
                Rcode::SERVFAIL
            );
            assert_eq!((all_heard(&public), all_heard(&dc)), heard);
        }

        /// A chain whose middle half, a stub, read a cell holds nothing where it ends in a
        /// zone of this server. U answers `alias.example.` with a CNAME to `www.corp.test.`,
        /// the stub `corp.test` answers that name with a CNAME to `www.end.test.`, and the zone
        /// `end.test` of this server answers it with a CNAME back to `alias.example.`, so the
        /// chain loops. The stub is marked as a route that a copy gave, so its work is touched
        /// and the clock of the query is not. The query gets SERVFAIL, and the chase holds
        /// nothing. The control, with no mark, holds the failure. Breaks: drop the touch of the
        /// aliases before a zone at the end of a chase, and the failure is held. Take the touch
        /// of the routes before alone where the chain crosses into the zone, and it is held too.
        #[tokio::test]
        async fn a_loop_into_a_zone_after_a_touched_stub_holds_nothing() {
            for marked in [false, true] {
                let (root, public, dc, corp, example) = two_zones();
                public.put(alias_into_corp(&example));
                dc.put(corp.sign(vec![record(
                    "www.corp.test",
                    RData::Cname(name("www.end.test")),
                )]));
                let zones = zones_from(&[(
                    "end-test",
                    "end.test.",
                    "$TTL 300\n@ IN SOA ns.end.test. admin.end.test. ( 1 3600 600 604800 300 )\n\
                     @ IN NS ns.end.test.\nns IN A 192.0.2.9\nwww IN CNAME alias.example.\n",
                )]);
                let stubs: [(&str, &[&Served]); 1] = [("corp.test", &[&dc])];
                let settings = signed_settings(&root, &public, &stubs, Vec::new(), zones).await;
                let service = DnsService::new().built_with(settings);
                if marked {
                    crate::tests::expired::chains::mark(&service, &[], &["corp.test"]);
                }
                let message = answer_from(&service, &alias_query()).await;
                assert_eq!(message.rcode(), Rcode::SERVFAIL, "{marked}: {message:?}");
                assert_eq!(dc.heard("www.corp.test", RecordType::A), 1, "{marked}");
                let policy = service.inner.policy.load_full();
                let forwarder = Arc::clone(policy.forwarder.as_ref().expect("forwarders"));
                let question = Question {
                    name: name("alias.example"),
                    qtype: RecordType::A,
                    qclass: Class::IN,
                };
                let held = service
                    .held_chase(&forwarder, &question, &policy, None)
                    .is_some();
                assert_eq!(held, !marked, "{marked}: the hold of the chase");
            }
        }

        /// [`signed_settings`] with the stub `corp.test` served by `dc` under the name
        /// `ns.copy.test`, outside the stub, whose address is in the copy `copy.test` of this
        /// server, with a deadline cell at `at`. Gives the settings, the cell, and the same set
        /// with the stop of the copy published.
        async fn corp_in_a_copy(
            root: &Signed,
            public: &Served,
            dc: &Served,
            at: std::time::SystemTime,
        ) -> (Settings, zone::copy::CopyDeadline, Arc<zone::Zones>) {
            use crate::tests::expired::{Stop, expired, secondaries, stopped_as};
            let stubs: [(&str, &[&Served]); 1] = [("corp.test", &[dc])];
            let settings = signed_settings(root, public, &stubs, Vec::new(), Arc::default()).await;
            let text = format!(
                "$TTL 300\n@ IN SOA ns.copy.test. admin.copy.test. ( 7 3600 600 604800 300 )\n\
                 @ IN NS ns.copy.test.\nns IN A {}\n",
                dc.ip()
            );
            let before = secondaries(
                &zones_from(&[("copy-test", "copy.test.", &text)]),
                &["copy.test"],
            );
            let (set, cells) = stopped_as(&before, &[expired("copy.test")], Stop::Expired);
            let cell = cells.into_iter().next().expect("the cell of the copy");
            cell.set(at);
            let (published, _) = stopped_as(&before, &[expired("copy.test")], Stop::Published);
            let zones = Arc::new(set);
            let stubs = zone::Stubs::new(
                vec![stub_served_by("corp.test", "ns.copy.test", true)],
                &zones,
            )
            .expect("a set of stubs");
            let settings = Settings {
                stubs: Arc::new(stubs),
                zones,
                ..settings
            };
            (settings, cell, Arc::new(published))
        }

        /// The hold of a chase across an expiry and an extension. U answers `alias.example.`
        /// with a signed CNAME to `www.corp.test.`, which the chase asks on the stub
        /// `corp.test`, whose one server is named in a copy. The control: a fresh service with
        /// the cell 1,000 s ahead answers NOERROR, and the server of the stub hears one
        /// question, so the fixture fails for its cell alone. With the cell 60 s past, the
        /// query is SERVFAIL, the server of the stub hears no question more, and nothing is
        /// held. With the cell moved 1,000 s ahead, with no publish, the same query gets the
        /// target with NOERROR, and the server of the stub hears one question more. Breaks: let
        /// `hold_failed_chase` write a hold whatever the marks, and the second query gets the
        /// held SERVFAIL with no question to the stub. Give the route of the copy no deadline,
        /// and the first query past the cell is NOERROR.
        #[tokio::test]
        async fn a_chase_into_a_route_past_its_cell_holds_nothing() {
            let (root, public, dc, corp, example) = two_zones();
            public.put(alias_into_corp(&example));
            dc.put(corp.sign(vec![host_in("www", &corp.apex)]));
            let (open, _, _) = corp_in_a_copy(&root, &public, &dc, cell_ahead()).await;
            let control = answer_from(&DnsService::new().built_with(open), &alias_query()).await;
            assert_eq!(control.rcode(), Rcode::NOERROR, "the control: {control:?}");
            assert_eq!(dc.heard("www.corp.test", RecordType::A), 1, "the control");
            let (settings, cell, _) = corp_in_a_copy(&root, &public, &dc, cell_passed()).await;
            let service = DnsService::new().built_with(settings);
            let failed = answer_from(&service, &alias_query()).await;
            assert_eq!(failed.rcode(), Rcode::SERVFAIL, "past the cell: {failed:?}");
            assert_eq!(dc.heard("www.corp.test", RecordType::A), 1, "past the cell");
            let policy = service.inner.policy.load_full();
            let forwarder = Arc::clone(policy.forwarder.as_ref().expect("forwarders"));
            let question = Question {
                name: name("alias.example"),
                qtype: RecordType::A,
                qclass: Class::IN,
            };
            let held = service.held_chase(&forwarder, &question, &policy, None);
            assert!(held.is_none(), "the hold of the chase");

            cell.set(cell_ahead());
            let again = answer_from(&service, &alias_query()).await;
            assert_eq!(again.rcode(), Rcode::NOERROR, "the cell later: {again:?}");
            assert_eq!(
                data_of(&again),
                [RData::Cname(name("www.corp.test")), RData::A(GOOD)]
            );
            assert_eq!(
                dc.heard("www.corp.test", RecordType::A),
                2,
                "the cell later"
            );
        }

        /// The read of the chain store of a stub whose route a copy gave marks the clock of the
        /// read, as a question on the route does: a step of a chase can judge by a link of
        /// that store with no question asked. The control, a stub given by its address, marks
        /// nothing. Each read gives the store of the stub. Break: drop the mark of
        /// `chain_store`, and the read of the marked stub leaves its clock unmarked.
        #[tokio::test]
        async fn a_read_of_the_chain_store_of_a_marked_stub_marks_the_clock() {
            for copy in [true, false] {
                let (root, public, dc, _, _) = two_zones();
                let settings = match copy {
                    true => corp_in_a_copy(&root, &public, &dc, cell_ahead()).await.0,
                    false => {
                        let stubs: [(&str, &[&Served]); 1] = [("corp.test", &[&dc])];
                        signed_settings(&root, &public, &stubs, Vec::new(), Arc::default()).await
                    }
                };
                let service = DnsService::new().built_with(settings);
                let policy = service.inner.policy.load_full();
                let fallback = resolver::Chain::new(resolver::Chain::FORWARD_BYTES);
                let clock = crate::stop::Clock::fixed(std::time::SystemTime::now());
                let store = policy.chain_store(&name("corp.test"), &fallback, &clock);
                let stub = stub_links(&service, "corp.test");
                assert!(std::ptr::eq(store, &*stub), "{copy}: the store of the stub");
                assert_eq!(clock.touched(), copy, "{copy}: the mark");
            }
        }

        /// A probe that crosses the deadline of the copy that gave the route of its stub. The
        /// probe of `corp.test` goes over the stub, whose one server is named in a copy, so its
        /// trust holds the mark of that route. The cell stays at T + 1,000 s, and the first
        /// look takes a clock fixed at T. The server of the stub holds its reply until the test
        /// lets it go. With the last look at T + 2,000 s, past the cell, the route reads
        /// closed, and the probe is Failed. The control, with the last look at T + 10 s, is
        /// Fixed. The baseline, with the last look at T + 10 s and the stop of the copy
        /// published while the reply is held, is Failed. Each wait has a bound of 5 s, and a
        /// probe that ends before the server of the stub hears it fails the test. Break: take the
        /// last look with the first clock, and the first case is Fixed.
        #[tokio::test]
        async fn a_probe_across_the_deadline_of_its_route_decides_nothing() {
            use crate::stop::Clock;
            let t = std::time::SystemTime::now();
            let at = |seconds: u64| Clock::fixed(t + Duration::from_secs(seconds));
            for (last, publish, want) in [
                (2_000, false, Probed::Failed),
                (10, false, Probed::Fixed),
                (10, true, Probed::Failed),
            ] {
                let (root, public, dc, _, _) = two_zones();
                let (settings, _cell, published) =
                    corp_in_a_copy(&root, &public, &dc, t + Duration::from_secs(1_000)).await;
                let service = DnsService::new().built_with(settings);
                let (arrived, release) = dc.hold("corp.test");
                let mut probing = tokio::spawn({
                    let (service, first, last) = (service.clone(), at(0), at(last));
                    async move { service.probe_at(&name("corp.test"), first, last).await }
                });
                tokio::select! {
                    () = arrived.notified() => {}
                    ended = &mut probing => {
                        panic!("the probe ended before the stub heard it: {ended:?}")
                    }
                    () = tokio::time::sleep(Duration::from_secs(5)) => {
                        panic!("the server of the stub heard no probe within 5 s")
                    }
                }
                if publish {
                    service.reload_zones(Arc::clone(&published), None);
                }
                release.send(true).unwrap();
                let probed = tokio::time::timeout(Duration::from_secs(5), probing)
                    .await
                    .expect("the probe ended within 5 s")
                    .expect("the probe task");
                assert_eq!(probed, want, "T + {last} s, published {publish}");
            }
        }

        /// A target that the check of rebinding refuses is not held: the check decides
        /// again on each answer that leaves, so the second question asks both routes again.
        #[tokio::test]
        async fn a_refused_target_does_not_hold_its_alias_off() {
            let (root, public, dc, corp, example) = two_zones();
            public.put(alias_into_corp(&example));
            let private = std::net::Ipv4Addr::new(192, 168, 1, 5);
            dc.put(corp.sign(vec![record("www.corp.test", RData::A(private))]));
            let service = forward_over(&root, &public, &dc).await;
            for round in 1..=2 {
                let answer = answer_from(&service, &alias_query()).await;
                assert_eq!(answer.rcode(), Rcode::SERVFAIL, "round {round}");
                assert_eq!(public.heard("alias.example", RecordType::A), round);
                assert_eq!(dc.heard("www.corp.test", RecordType::A), round);
            }
        }

        /// A held failure rests on the trust epoch of every route: after the forward of the
        /// target gets a new epoch, the question of the alias asks again, and the fixed
        /// target answers, to a client with CD too. Review found the hold outliving the
        /// epoch that its target was judged under.
        #[tokio::test]
        async fn a_new_epoch_of_the_target_drops_the_hold_of_its_alias() {
            let (root, public, dc, corp, example) = two_zones();
            public.put(alias_into_corp(&example));
            dc.put(tampered(corp.sign(vec![host_in("www", &corp.apex)])));
            let service = forward_over(&root, &public, &dc).await;
            let first = answer_from(&service, &alias_query()).await;
            assert_eq!(first.rcode(), Rcode::SERVFAIL);
            let held = answer_from(&service, &alias_query()).await;
            assert_eq!(held.rcode(), Rcode::SERVFAIL);
            assert_eq!(public.heard("alias.example", RecordType::A), 1, "held");
            dc.put(corp.sign(vec![host_in("www", &corp.apex)]));
            move_the_epoch(&service, 2);
            let want = [RData::Cname(name("www.corp.test")), RData::A(GOOD)];
            let again = answer_from(&service, &alias_query()).await;
            assert_eq!(again.rcode(), Rcode::NOERROR);
            assert_eq!(data_of(&again), want);
            let unchecked = answer_from(&service, &alias_query_unchecked()).await;
            assert_eq!(unchecked.rcode(), Rcode::NOERROR);
            assert_eq!(data_of(&unchecked), want);
        }

        /// A flush drops every hold, so the question of the alias asks again after it.
        #[tokio::test]
        async fn a_flush_drops_the_hold_of_a_chase() {
            let (root, public, dc, corp, example) = two_zones();
            public.put(alias_into_corp(&example));
            dc.put(tampered(corp.sign(vec![host_in("www", &corp.apex)])));
            let service = forward_over(&root, &public, &dc).await;
            answer_from(&service, &alias_query()).await;
            answer_from(&service, &alias_query()).await;
            assert_eq!(public.heard("alias.example", RecordType::A), 1, "held");
            service.flush(&cached::Flush::Name(name("unrelated.example")));
            assert_eq!(
                answer_from(&service, &alias_query()).await.rcode(),
                Rcode::SERVFAIL
            );
            assert_eq!(
                public.heard("alias.example", RecordType::A),
                2,
                "asked again"
            );
        }

        /// Two stubs that validate, whose signed aliases lead to each other, end in a loop,
        /// and the stub holds the question off: a second question asks neither stub. A stub
        /// that validates nothing answers as before, which
        /// `two_stubs_whose_aliases_loop_end_in_servfail` holds.
        #[tokio::test]
        async fn a_loop_out_of_a_stub_that_validates_holds_its_question_off() {
            let root = Signed::around_now(".");
            let (public, dc, other) = (Served::at(60), Served::at(61), Served::at(62));
            let corp = delegated(&root, &public, "corp", &[&dc]);
            let two = delegated(&root, &public, "two", &[&other]);
            dc.remove("www.corp", RecordType::A);
            dc.put(corp.sign(vec![record("www.corp", RData::Cname(name("www.two")))]));
            other.remove("www.two", RecordType::A);
            other.put(two.sign(vec![record("www.two", RData::Cname(name("www.corp")))]));
            let (corp_servers, two_servers) = ([&dc], [&other]);
            let stubs: [(&str, &[&Served]); 2] = [("corp", &corp_servers), ("two", &two_servers)];
            let settings =
                signed_settings(&root, &public, &stubs, Vec::new(), Arc::default()).await;
            let service = DnsService::new().built_with(settings);
            let message = answer_from(&service, &www_corp(true, false)).await;
            assert_eq!(message.rcode(), Rcode::SERVFAIL);
            let heard = (all_heard(&dc), all_heard(&other));
            let again = answer_from(&service, &www_corp(true, false)).await;
            assert_eq!(again.rcode(), Rcode::SERVFAIL);
            assert_eq!(
                (all_heard(&dc), all_heard(&other)),
                heard,
                "a stub asked again"
            );
        }

        /// A hold is keyed by the client subnet option that a walk from the root sends for
        /// the client, so a failure held for one network is not read by another, which
        /// asks again. Review found a tailored Bogus target of one network served to the
        /// next. The pipeline has no signed walk from the root, so this reads the table
        /// through the two methods that the query path calls.
        #[tokio::test]
        async fn a_hold_of_one_network_is_not_read_by_another() {
            let (root, public, dc) = alias_alone();
            let service = forward_over(&root, &public, &dc).await;
            let policy = service.inner.policy.load_full();
            let forwarder = Arc::clone(policy.forwarder.as_ref().expect("forwarders"));
            let question = Question {
                name: name("alias.example"),
                qtype: RecordType::A,
                qclass: Class::IN,
            };
            let network =
                |text: &str| dns_proto::ClientSubnet::new(text.parse().expect("an address"), 24);
            let (near, far) = (network("93.184.216.0"), network("94.1.1.0"));
            let failed = chain_failure();
            let seen = service.inner.flushes.seen();
            service.hold_failed_chase(
                &forwarder,
                &question,
                &policy,
                (&failed, &crate::stop::Clock::new()),
                seen,
                Some(near),
            );
            assert!(
                service
                    .held_chase(&forwarder, &question, &policy, Some(near))
                    .is_some()
            );
            assert!(
                service
                    .held_chase(&forwarder, &question, &policy, Some(far))
                    .is_none(),
                "another network read the hold"
            );
            assert!(
                service
                    .held_chase(&forwarder, &question, &policy, None)
                    .is_none()
            );
        }

        /// The chain questions that `served` heard: DS, DNSKEY and SOA.
        fn chain_heard(served: &Served) -> usize {
            let heard = served.heard.lock().unwrap();
            heard
                .iter()
                .filter(|(_, qtype, ..)| {
                    matches!(
                        *qtype,
                        RecordType::DS | RecordType::DNSKEY | RecordType::SOA
                    )
                })
                .count()
        }

        /// A chain of aliases that crosses between the ordinary route and the forward
        /// `crossings` times, each alias alone. Each name sits in two signed zones of its
        /// own, `g<i>` and `h<i>` below `example` or `corp.test`, so each half costs four
        /// chain questions, and the last name holds the address. Gives the two servers and
        /// the service.
        async fn crossings(crossings: usize) -> (Served, Served, DnsService) {
            let root = Signed::around_now(".");
            let (public, dc) = (Served::at(60), Served::at(61));
            let corp = delegated(&root, &public, "corp.test", &[&dc]);
            let example = delegated(&root, &public, "example", &[&public]);
            let base = |at: usize| match at % 2 {
                0 => "example",
                _ => "corp.test",
            };
            let names: Vec<String> = (0..=crossings)
                .map(|at| format!("n.h{at}.g{at}.{}", base(at)))
                .collect();
            for (at, owner) in names.iter().enumerate() {
                let (parent, server) = match at % 2 {
                    0 => (&example, &public),
                    _ => (&corp, &dc),
                };
                let g = delegated(parent, server, &format!("g{at}.{}", base(at)), &[server]);
                let h = delegated(&g, server, &format!("h{at}.g{at}.{}", base(at)), &[server]);
                let data = match names.get(at + 1) {
                    Some(next) => RData::Cname(name(next)),
                    None => RData::A(GOOD),
                };
                server.put(h.sign(vec![record(owner, data)]));
            }
            let service = forward_over(&root, &public, &dc).await;
            (public, dc, service)
        }

        /// One question has one budget of chain questions across all its crossings. Two
        /// crossings fit in it, and answer the address with AD. Eight crossings need more
        /// than 24 chain questions, which a budget for each crossing would give: the chase
        /// stops inside the one budget with SERVFAIL, and holds nothing, because the
        /// failure is this server's.
        #[tokio::test]
        async fn eight_crossings_stay_inside_one_budget() {
            let (public, dc, service) = crossings(2).await;
            let query = query_with_dnssec_ok(b"\x01n\x02h0\x02g0\x07example\x00", RecordType::A);
            let answer = answer_from(&service, &query).await;
            assert_eq!(answer.rcode(), Rcode::NOERROR);
            assert!(answer.flags.authentic_data());
            assert_eq!(data_of(&answer).last(), Some(&RData::A(GOOD)));
            assert!(chain_heard(&public) + chain_heard(&dc) <= resolver::MOST_QUESTIONS);
            let (public, dc, service) = crossings(8).await;
            let answer = answer_from(&service, &query).await;
            assert_eq!(answer.rcode(), Rcode::SERVFAIL);
            let spent = chain_heard(&public) + chain_heard(&dc);
            assert!(spent <= resolver::MOST_QUESTIONS, "{spent} chain questions");
            assert!(
                spent >= resolver::MOST_QUESTIONS - 4,
                "{spent} chain questions"
            );
            let first = public.heard("n.h0.g0.example", RecordType::A);
            answer_from(&service, &query).await;
            assert_eq!(
                public.heard("n.h0.g0.example", RecordType::A),
                first + 1,
                "a failure of this server held"
            );
        }

        /// A later half of a chase whose upstream is silent ends at its own deadline, where
        /// the deadline of the question comes later. It is a failure of the name as any
        /// timeout is: `failed`, a failure entry that holds the next question, and a sample
        /// of the upstream. Review found an outer timer that made it costly, with no entry
        /// and no sample.
        #[tokio::test]
        async fn a_later_half_that_times_out_on_its_own_clock_fails_the_name() {
            let (_, dc, service) = corp_forward(tadoru_core::Dnssec::Validate).await;
            // One attempt, whose own timeout is longer than the deadline, so the deadline
            // ends it.
            let mut settings = service.settings();
            settings.forwarding.resolution = Resolution::new(
                resolver::UpstreamClient::new().with_timeout(Duration::from_secs(1)),
                resolver::RetryPolicy {
                    deadline: Duration::from_millis(300),
                    max_retries: 0,
                    ..resolver::RetryPolicy::default()
                },
            );
            let service = service.built_with(settings);
            dc.silent.store(true, Ordering::SeqCst);
            let policy = service.inner.policy.load_full();
            let forwarder = Arc::clone(&policy.by_suffix[0].1);
            let spend = Spend::until(tokio::time::Instant::now() + Duration::from_secs(10));
            spend.follow();
            let request = Request {
                dnssec_ok: true,
                checking_disabled: true,
                ..Request::new(Question {
                    name: name("www.corp.test"),
                    qtype: RecordType::A,
                    qclass: Class::IN,
                })
            };
            let fetched = service
                .fetch(
                    &forwarder,
                    &request,
                    false,
                    Arc::clone(&policy),
                    Trigger::Background,
                    Some(&spend),
                    &crate::stop::Clock::new(),
                )
                .await;
            assert!(fetched.failed, "a failure of the name");
            assert_eq!(fetched.costly, None);
            assert!(forwarder.health.smoothed(0).is_some(), "no sample");
            let asked = dc.heard("www.corp.test", RecordType::A);
            let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
            assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::SERVFAIL);
            assert_eq!(dc.heard("www.corp.test", RecordType::A), asked, "no entry");
        }

        /// With validation off, a chase out of a stub whose stub and target are each slow
        /// answers as before: each route has its own deadline, and no deadline of the
        /// question cuts the target short. Review found the deadline of the question on
        /// every chase.
        #[tokio::test]
        async fn a_slow_chase_out_of_a_stub_with_validation_off_answers_as_before() {
            let root = Signed::around_now(".");
            let (public, dc) = (Served::at(60), Served::at(61));
            let corp = delegated(&root, &public, "corp", &[&dc]);
            delegated(&root, &public, "example", &[&public]);
            dc.remove("www.corp", RecordType::A);
            dc.put(corp.sign(vec![record("www.corp", RData::Cname(name("www.example")))]));
            let settings = signed_settings(
                &root,
                &public,
                &[("corp", &[&dc])],
                Vec::new(),
                Arc::default(),
            )
            .await;
            let service = quick(DnsService::new().built_with(Settings {
                dnssec: None,
                ..settings
            }));
            let (stub_arrived, stub_release) = dc.hold("www.corp");
            let (target_arrived, target_release) = public.hold("www.example");
            tokio::spawn(async move {
                stub_arrived.notified().await;
                tokio::time::sleep(Duration::from_millis(250)).await;
                let _ = stub_release.send(true);
                target_arrived.notified().await;
                tokio::time::sleep(Duration::from_millis(100)).await;
                let _ = target_release.send(true);
            });
            let message = answer_from(&service, &www_corp(false, false)).await;
            assert_eq!(message.rcode(), Rcode::NOERROR);
            assert_eq!(
                data_of(&message),
                [RData::Cname(name("www.example")), RData::A(GOOD)]
            );
        }

        /// A refresh that runs behind a stale answer is the first half of its question,
        /// even where the stale answer goes out before the refresh starts. So a silent
        /// validating forward is a failure of the name: its entry holds the next question,
        /// which gets the stale answer again and asks nobody. Review found a stale answer
        /// that made its own refresh a later half, whose timeout no entry held.
        #[tokio::test]
        async fn a_refresh_behind_a_stale_answer_keeps_its_failure_entry() {
            let (corp, dc, service) = corp_forward(tadoru_core::Dnssec::Validate).await;
            // One attempt, whose own timeout is longer than the deadline, so the deadline
            // ends it.
            let mut settings = service.settings();
            settings.forwarding.resolution = Resolution::new(
                resolver::UpstreamClient::new().with_timeout(Duration::from_secs(1)),
                resolver::RetryPolicy {
                    deadline: Duration::from_millis(300),
                    max_retries: 0,
                    ..resolver::RetryPolicy::default()
                },
            );
            settings.stale_wait = Duration::ZERO;
            let service = DnsService::new().built_with(settings);
            let stale = cache::StaleLimits::new(Ttl::new(60).unwrap(), Ttl::new(30).unwrap())
                .expect("limits");
            service
                .inner
                .cache
                .reload(TtlLimits::default(), stale, Cache::DEFAULT_BYTES);
            let short = Record::new(
                name("www.corp.test"),
                Class::IN,
                Ttl::new(1).unwrap(),
                RData::A(GOOD),
            );
            dc.put(corp.sign(vec![short]));
            let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
            assert!(answer_from(&service, &www).await.flags.authentic_data());
            tokio::time::sleep(Duration::from_millis(1_100)).await;
            dc.silent.store(true, Ordering::SeqCst);
            let first = answer_from(&service, &www).await;
            assert_eq!(first.rcode(), Rcode::NOERROR, "the stale answer");
            // The refresh behind it gives up at its deadline of 300 milliseconds.
            tokio::time::sleep(Duration::from_millis(600)).await;
            let asked = dc.heard("www.corp.test", RecordType::A);
            assert_eq!(asked, 2, "the refresh asked once");
            // A client of another network, which no hold-off of a prefix reaches: only the
            // failure entry keeps it from asking.
            let again = answer_as(&service, &www, "198.51.100.10").await;
            assert_eq!(again.rcode(), Rcode::NOERROR, "the stale answer again");
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(
                dc.heard("www.corp.test", RecordType::A),
                asked,
                "no failure entry held the question"
            );
        }

        /// Only the chase makes a later half. A resolution under a spend that no chase
        /// followed is the first half, so the spend's deadline does not bind it, even one
        /// already past: a silent upstream is a failure of the name on its own clock. Once
        /// the chase follows, the same spend ends the next resolution at once, costly.
        /// Review found the first half made a later half before its refresh began.
        #[tokio::test]
        async fn only_the_chase_makes_a_later_half() {
            let (_, dc, service) = corp_forward(tadoru_core::Dnssec::Validate).await;
            let mut settings = service.settings();
            settings.forwarding.resolution = Resolution::new(
                resolver::UpstreamClient::new().with_timeout(Duration::from_secs(1)),
                resolver::RetryPolicy {
                    deadline: Duration::from_millis(300),
                    max_retries: 0,
                    ..resolver::RetryPolicy::default()
                },
            );
            let service = service.built_with(settings);
            dc.silent.store(true, Ordering::SeqCst);
            let policy = service.inner.policy.load_full();
            let forwarder = Arc::clone(&policy.by_suffix[0].1);
            let request = |text: &str| Request {
                dnssec_ok: true,
                checking_disabled: true,
                ..Request::new(Question {
                    name: name(text),
                    qtype: RecordType::A,
                    qclass: Class::IN,
                })
            };
            let spend = Spend::until(tokio::time::Instant::now());
            let fetch = |request: Request<'static>| {
                let (service, forwarder, policy) =
                    (service.clone(), Arc::clone(&forwarder), Arc::clone(&policy));
                let spend = &spend;
                async move {
                    service
                        .fetch(
                            &forwarder,
                            &request,
                            false,
                            policy,
                            Trigger::Background,
                            Some(spend),
                            &crate::stop::Clock::new(),
                        )
                        .await
                }
            };
            let first = fetch(request("www.corp.test")).await;
            assert!(first.failed, "the first half failed the name");
            assert_eq!((first.costly, first.spent), (None, false));
            spend.follow();
            let later = fetch(request("ftp.corp.test")).await;
            assert!(!later.failed);
            assert_eq!((later.costly, later.spent), (Some(Cost::Machine), true));
        }

        /// The set at `owner` holding `rdata`, signed by `zone`, behind `bad` signatures of
        /// the same owner and type that do not hold for it. Each bad one costs a crypto call
        /// that fails.
        fn signed_behind(
            zone: &Signed,
            owner: &str,
            rdata: RData<'static>,
            bad: usize,
            other: impl Fn(usize) -> RData<'static>,
        ) -> Vec<Record<'static>> {
            let mut good = zone.sign(vec![record(owner, rdata)]);
            let set = good.remove(0);
            let mut records = vec![set];
            for at in 0..bad {
                records.extend(
                    zone.sign(vec![record(owner, other(at))])
                        .into_iter()
                        .filter(|record| record.record_type() == RecordType::RRSIG),
                );
            }
            records.extend(good);
            records
        }

        /// The crypto budget of a question is shared, so a target whose check would pass on
        /// a fresh budget can end Bogus on what the alias left of it. That is the
        /// question's failure alone: SERVFAIL, no hold of the alias, and no failure entry
        /// of the target, whose own question then asks again and answers with AD. Review
        /// found the target's Bogus failure held for every client.
        #[tokio::test]
        async fn a_target_that_the_shared_crypto_budget_ends_is_not_held() {
            let (root, public, dc, corp, example) = two_zones();
            let bad_alias = |at: usize| RData::Cname(name(&format!("bad{at}.example")));
            let mut chain = signed_behind(
                &example,
                "alias.example",
                RData::Cname(name("two.example")),
                6,
                bad_alias,
            );
            chain.extend(signed_behind(
                &example,
                "two.example",
                RData::Cname(name("www.corp.test")),
                6,
                bad_alias,
            ));
            public.put(chain);
            let bad_host = |at: usize| RData::A(std::net::Ipv4Addr::new(198, 51, 100, at as u8));
            dc.put(signed_behind(
                &corp,
                "www.corp.test",
                RData::A(GOOD),
                4,
                bad_host,
            ));
            let service = forward_over(&root, &public, &dc).await;
            for round in 1..=2 {
                let answer = answer_from(&service, &alias_query()).await;
                assert_eq!(answer.rcode(), Rcode::SERVFAIL, "round {round}");
                assert_eq!(public.heard("alias.example", RecordType::A), round);
            }
            let asked = dc.heard("www.corp.test", RecordType::A);
            let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
            let direct = answer_from(&service, &www).await;
            assert_eq!(direct.rcode(), Rcode::NOERROR);
            assert!(direct.flags.authentic_data());
            assert_eq!(dc.heard("www.corp.test", RecordType::A), asked + 1);
        }

        /// A later half that leads the flight of its target with almost no chain questions
        /// left fails for its own question alone. A client that asks the target itself at
        /// that moment joins the flight, asks again on its own, and gets the answer with
        /// AD. Neither client's prefix is held off the target for it. Review found one
        /// client able to hand its spent budget to every client that waited.
        #[tokio::test]
        async fn a_spent_leader_fails_its_own_question_alone() {
            let root = Signed::around_now(".");
            let (public, dc) = (Served::at(60), Served::at(61));
            let corp = delegated(&root, &public, "corp.test", &[&dc]);
            // Ten zones below `example` take 23 of the 24 chain questions of the alias, so
            // the target has one left and needs two.
            let mut zone = delegated(&root, &public, "example", &[&public]);
            for depth in 1..=10 {
                let apex = format!("z{depth}.{}", zone.apex);
                let apex = apex.trim_end_matches('.').to_owned();
                zone = delegated(&zone, &public, &apex, &[&public]);
            }
            let alias = format!("alias.{}", zone.apex);
            let alias = alias.trim_end_matches('.').to_owned();
            public.put(zone.sign(vec![record(&alias, RData::Cname(name("www.corp.test")))]));
            dc.put(corp.sign(vec![host_in("www", &corp.apex)]));
            let service = forward_over(&root, &public, &dc).await;
            let (arrived, release) = dc.hold("www.corp.test");
            let mut wire = Vec::new();
            name(&alias).write(&mut wire);
            let chased = {
                let service = service.clone();
                let query = query_with_dnssec_ok(&wire, RecordType::A);
                tokio::spawn(async move { answer_as(&service, &query, "192.0.2.10").await })
            };
            arrived.notified().await;
            let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
            let direct = {
                let service = service.clone();
                let www = www.clone();
                tokio::spawn(async move { answer_as(&service, &www, "198.51.100.10").await })
            };
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = release.send(true);
            let chased = chased.await.expect("the chase");
            assert_eq!(chased.rcode(), Rcode::SERVFAIL, "the budget of the alias");
            let direct = direct.await.expect("the direct question");
            assert_eq!(direct.rcode(), Rcode::NOERROR);
            assert!(direct.flags.authentic_data());
            assert!(dc.heard("www.corp.test", RecordType::A) >= 2, "asked again");
            let target = Question {
                name: name("www.corp.test"),
                qtype: RecordType::A,
                qclass: Class::IN,
            };
            for client in ["192.0.2.10", "198.51.100.10"] {
                let client = client.parse().expect("an address");
                assert!(
                    !service.inner.suppressed.holds(
                        client,
                        &target,
                        service.inner.policy.load().cache_generation,
                        Instant::now()
                    ),
                    "{client} held off"
                );
            }
        }

        /// The ten zones of `a_spent_leader_fails_its_own_question_alone`: an alias whose
        /// chain of trust takes 23 of the 24 chain questions, to `www.corp.test`, which
        /// needs two. Gives the two servers, the service and the question of the alias.
        async fn deep_alias() -> (Served, Served, DnsService, Vec<u8>) {
            let root = Signed::around_now(".");
            let (public, dc) = (Served::at(60), Served::at(61));
            let corp = delegated(&root, &public, "corp.test", &[&dc]);
            let mut zone = delegated(&root, &public, "example", &[&public]);
            for depth in 1..=10 {
                let apex = format!("z{depth}.{}", zone.apex);
                let apex = apex.trim_end_matches('.').to_owned();
                zone = delegated(&zone, &public, &apex, &[&public]);
            }
            let alias = format!("alias.{}", zone.apex);
            let alias = alias.trim_end_matches('.').to_owned();
            public.put(zone.sign(vec![record(&alias, RData::Cname(name("www.corp.test")))]));
            dc.put(corp.sign(vec![host_in("www", &corp.apex)]));
            let service = forward_over(&root, &public, &dc).await;
            let mut wire = Vec::new();
            name(&alias).write(&mut wire);
            (
                public,
                dc,
                service,
                query_with_dnssec_ok(&wire, RecordType::A),
            )
        }

        /// A waiter that read the answer of a spent leader waits for that leader to leave
        /// before it asks again, so it leads a flight of its own. The hook of the flights
        /// holds the leader after its send. Review found the waiter joining the same flight
        /// again and reading the same answer.
        #[cfg(debug_assertions)]
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_waiter_on_a_spent_leader_waits_for_it_to_leave() {
            let (_public, dc, service, alias) = deep_alias().await;
            let (arrived, release) = dc.hold("www.corp.test");
            let chased = {
                let service = service.clone();
                tokio::spawn(async move { answer_as(&service, &alias, "192.0.2.10").await })
            };
            arrived.notified().await;
            let flights = Arc::clone(&service.inner.policy.load().asking);
            flights.after_send(|| {
                tokio::task::block_in_place(|| {
                    std::thread::sleep(Duration::from_millis(300));
                });
            });
            let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
            let direct = {
                let service = service.clone();
                tokio::spawn(async move { answer_as(&service, &www, "198.51.100.10").await })
            };
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = release.send(true);
            let chased = chased.await.expect("the chase");
            assert_eq!(chased.rcode(), Rcode::SERVFAIL, "the budget of the alias");
            let direct = direct.await.expect("the direct question");
            assert_eq!(
                direct.rcode(),
                Rcode::NOERROR,
                "read the spent answer again"
            );
            assert!(direct.flags.authentic_data());
        }

        /// A later half whose question waited on the first half of another client spends a
        /// whole budget, so a target that runs it out fails the name, as any question that
        /// runs out a whole budget does: its failure entry holds the next question. Nine
        /// bad signatures before the good one run out the calls of one set. Review found
        /// every later half's failure taken as the question's own.
        #[tokio::test]
        async fn a_later_half_on_a_whole_budget_fails_the_name() {
            let (root, public, dc, corp, example) = two_zones();
            let bad_host = |at: usize| RData::A(std::net::Ipv4Addr::new(198, 51, 100, at as u8));
            dc.put(signed_behind(
                &corp,
                "www.corp.test",
                RData::A(GOOD),
                9,
                bad_host,
            ));
            public.put(alias_into_corp(&example));
            let service = forward_over(&root, &public, &dc).await;
            let (arrived, release) = public.hold("alias.example");
            let ask = |client: &'static str| {
                let service = service.clone();
                tokio::spawn(async move { answer_as(&service, &alias_query(), client).await })
            };
            let leader = ask("192.0.2.10");
            arrived.notified().await;
            let waiter = ask("198.51.100.10");
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = release.send(true);
            assert_eq!(leader.await.expect("the leader").rcode(), Rcode::SERVFAIL);
            assert_eq!(waiter.await.expect("the waiter").rcode(), Rcode::SERVFAIL);
            assert_eq!(
                public.heard("alias.example", RecordType::A),
                1,
                "one flight"
            );
            let asked = dc.heard("www.corp.test", RecordType::A);
            let www = query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A);
            assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::SERVFAIL);
            assert_eq!(
                dc.heard("www.corp.test", RecordType::A),
                asked,
                "no failure entry of the target"
            );
        }

        /// The two rules of an exit over every chain of up to three links from a name of the
        /// ordinary route, through names of the ordinary route, a forward, a stub and a zone of
        /// this server, with every end, each with and without signatures, four types, and the
        /// route validating or not. A chain that meets a name of the forward exits at its first
        /// crossing, whatever its end and whether the route validates, and is chased for an
        /// address and cut with no chase for ANY and RRSIG. Where the route validates, a chain
        /// with nothing at its end, alone or under a denial of the ordinary route, exits too, for
        /// an address, where a name of the forward or the stub is on it. The target is the
        /// first such name, and the aliases before it are kept with their signatures. A question
        /// for a CNAME never exits, and a zone of this server is never a crossing out of the
        /// ordinary route. Breaks: the rule of today alone (an answered chain into the forward
        /// keeps its end), and the scan stopped at the first crossing (a stub before the forward
        /// keeps the end).
        #[tokio::test]
        async fn the_rule_of_an_alias_alone_holds_over_every_short_chain() {
            let root = Signed::around_now(".");
            let (public, dc, lab) = (Served::at(60), Served::at(61), Served::at(62));
            delegated(&root, &public, "corp.test", &[&dc]);
            let example = delegated(&root, &public, "example", &[&public]);
            let settings =
                signed_settings(&root, &public, &[("lab", &[&lab])], Vec::new(), zoned()).await;
            let at = dc.serve().await;
            let forward = tadoru_core::Forward::new(
                name("corp.test"),
                tadoru_core::Forwarder::Plain(at),
                Vec::new(),
                tadoru_core::Dnssec::Validate,
                true,
            );
            let service = DnsService::new().built_with(Settings {
                forwards: tadoru_core::Forwards::of(vec![forward]),
                ..settings
            });
            let policy = service.inner.policy.load_full();
            // The names, and whether each is of another route than the ordinary one.
            let pool = [
                ("o1.example", false),
                ("o2.example", false),
                ("f1.corp.test", true),
                ("f2.corp.test", true),
                ("s1.lab", true),
                ("z1.example.test", false),
            ];
            let mut chains: Vec<Vec<usize>> = Vec::new();
            for a in 0..pool.len() {
                chains.push(vec![a]);
                for b in (0..pool.len()).filter(|b| *b != a) {
                    chains.push(vec![a, b]);
                    for c in (0..pool.len()).filter(|c| *c != a && *c != b) {
                        chains.push(vec![a, b, c]);
                    }
                }
            }
            let soa = soa_at(&name("example"));
            let mut checked = 0;
            for chain in &chains {
                for (end, signed) in [
                    ("answered", false),
                    ("alone", false),
                    ("alone", true),
                    ("soa", false),
                    ("nxdomain", false),
                ] {
                    for qtype in [
                        RecordType::A,
                        RecordType::CNAME,
                        RecordType::ANY,
                        RecordType::RRSIG,
                    ] {
                        let mut owner = "q.example".to_owned();
                        let mut records = Vec::new();
                        for at in chain {
                            let link = record(&owner, RData::Cname(name(pool[*at].0)));
                            match signed {
                                true => records.extend(example.sign(vec![link])),
                                false => records.push(link),
                            }
                            owner = pool[*at].0.to_owned();
                        }
                        if end == "answered" {
                            records.push(record(&owner, RData::A(GOOD)));
                        }
                        let authorities = match end {
                            "soa" | "nxdomain" => vec![soa.clone()],
                            _ => Vec::new(),
                        };
                        let rcode = match end {
                            "nxdomain" => Rcode::NXDOMAIN,
                            _ => Rcode::NOERROR,
                        };
                        let question = Question {
                            name: name("q.example"),
                            qtype,
                            qclass: Class::IN,
                        };
                        let first = chain.iter().position(|at| pool[*at].1);
                        let forward = chain.iter().any(|at| pool[*at].0.ends_with("corp.test"));
                        let alone = !matches!(qtype, RecordType::ANY | RecordType::RRSIG);
                        for validates in [true, false] {
                            let found = policy.exit_of(
                                &records,
                                &authorities,
                                rcode,
                                &question,
                                (true, validates),
                                (&RouteKind::Ordinary, &crate::stop::Clock::new()),
                            );
                            let of_today = validates && end != "answered" && qtype == RecordType::A;
                            let applies = qtype != RecordType::CNAME && (forward || of_today);
                            let case = format!("{chain:?} {end} {signed} {qtype} {validates}");
                            match (applies, first) {
                                (true, Some(cut)) => {
                                    let exit = found.expect(&case);
                                    assert_eq!(exit.target, name(pool[chain[cut]].0), "{case}");
                                    assert_eq!(exit.chased, alone, "{case}");
                                    let kept = kept_before(&records, &exit.used);
                                    let links = cut + 1;
                                    let want = match signed {
                                        true => links * 2,
                                        false => links,
                                    };
                                    assert_eq!(kept.len(), want, "{case}");
                                    assert_eq!(kept, records[..want], "{case}");
                                }
                                _ => assert_eq!(found, None, "{case}"),
                            }
                            checked += 1;
                        }
                    }
                }
            }
            assert!(checked > 2_000, "{checked}");
            // A loop through a name of the forward exits there, and the link of the loop past it
            // goes, with validation on or off. A loop through no such name is judged whole.
            let looped = [
                record("q.example", RData::Cname(name("f1.corp.test"))),
                record("f1.corp.test", RData::Cname(name("q.example"))),
            ];
            let question = Question {
                name: name("q.example"),
                qtype: RecordType::A,
                qclass: Class::IN,
            };
            let through_the_forward = [
                record("q.example", RData::Cname(name("f1.corp.test"))),
                record("f1.corp.test", RData::Cname(name("o1.example"))),
                record("o1.example", RData::Cname(name("f1.corp.test"))),
            ];
            let public = [
                record("q.example", RData::Cname(name("o1.example"))),
                record("o1.example", RData::Cname(name("q.example"))),
            ];
            for validates in [true, false] {
                let loop_exit = |records: &[Record<'static>]| {
                    policy.exit_of(
                        records,
                        &[],
                        Rcode::NOERROR,
                        &question,
                        (true, validates),
                        (&RouteKind::Ordinary, &crate::stop::Clock::new()),
                    )
                };
                for records in [&looped[..], &through_the_forward[..]] {
                    let exit = loop_exit(records).expect("the loop meets the forward");
                    assert_eq!(exit.target, name("f1.corp.test"), "{validates}");
                    assert_eq!(exit.used, [0], "{validates}");
                    assert!(exit.chased, "{validates}");
                }
                assert_eq!(loop_exit(&public), None, "{validates}");
            }
            // Out of the forward, the ordinary route is the other route, and the forward's
            // own names are not. A forward's denial of a public name is its own answer.
            let question = Question {
                name: name("q.corp.test"),
                qtype: RecordType::A,
                qclass: Class::IN,
            };
            let forward = RouteKind::Forward(name("corp.test"));
            for (target, want) in [("o1.example", true), ("f1.corp.test", false)] {
                let records = [record("q.corp.test", RData::Cname(name(target)))];
                let found = policy.exit_of(
                    &records,
                    &[],
                    Rcode::NOERROR,
                    &question,
                    (true, true),
                    (&forward, &crate::stop::Clock::new()),
                );
                assert_eq!(found.is_some(), want, "{target}");
                let found = policy.exit_of(
                    &records,
                    &[],
                    Rcode::NXDOMAIN,
                    &question,
                    (true, true),
                    (&forward, &crate::stop::Clock::new()),
                );
                assert_eq!(found, None, "{target} denied");
            }
        }
    }
}

/// A stub inside a forward takes the names below its apex, and the forward the rest.
#[tokio::test]
async fn a_stub_inside_a_forward_takes_its_names() {
    let (server, asked) = dc1().await;
    let (forwarded, upstream_asked) = dc1().await;
    let forward = tadoru_core::Forward::new(
        name("corp.example"),
        tadoru_core::Forwarder::Plain(forwarded),
        Vec::new(),
        tadoru_core::Dnssec::Insecure { note: None },
        true,
    );
    let service = DnsService::new().built_with(Settings {
        forwards: tadoru_core::Forwards::of(vec![forward]),
        ..with_stubs(server, vec![stub("lab.corp.example")], Arc::default())
    });
    let lab = query_for(b"\x01x\x03lab\x04corp\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&service, &lab).await.rcode(), Rcode::NOERROR);
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(upstream_asked.load(Ordering::SeqCst), 0);
    let www = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&service, &www).await.rcode(), Rcode::NOERROR);
    assert_eq!(upstream_asked.load(Ordering::SeqCst), 1);
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

/// A stub that is off sends its names to the next class, here the forwarders, and its
/// servers hear nothing.
#[tokio::test]
async fn a_stub_that_is_off_sends_its_names_on() {
    let (server, asked) = dc1().await;
    let (forwarder, forwarded) = dc1().await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([forwarder])]),
        ..with_stubs(
            server,
            vec![stub_served_by("corp.example", "dc1.corp.example", false)],
            Arc::default(),
        )
    });
    let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);
    assert_eq!(forwarded.load(Ordering::SeqCst), 1);
    assert_eq!(asked.load(Ordering::SeqCst), 0);
}

/// A client outside the recursion list gets the referral of the cut above a stub, as any
/// client of the zone does, and the servers of the stub hear nothing.
#[tokio::test]
async fn a_client_outside_the_list_gets_the_referral_above_a_stub() {
    let (server, asked) = dc1().await;
    let service = DnsService::new().built_with(Settings {
        recursion: allowing(Vec::new()),
        ..with_stubs(server, vec![stub("lab.example.test")], cut_zone(""))
    });
    let name = b"\x03www\x03lab\x07example\x04test\x00";
    let message = answer_from(&service, &query_for(name, RecordType::A)).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(message.answers.is_empty());
    assert!(!message.authorities.is_empty(), "the referral");
    assert_eq!(asked.load(Ordering::SeqCst), 0);
}

/// The documentation address of the fake root of [`super::recursing::fake_root`].
const ROOT: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 0, 2, 1);

/// A recursive service whose walk primes from `root`, with the stub `corp.example` whose
/// server [`DC1`] is `dc1`, and `lab` at `192.0.2.54`.
fn recursing_with_a_stub(root: SocketAddr, dc1: SocketAddr, lab: SocketAddr) -> DnsService {
    let walk = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(vec![std::net::IpAddr::V4(ROOT)])
    .with_route(std::net::IpAddr::V4(ROOT), root)
    .with_route(std::net::IpAddr::V4(DC1), dc1)
    .with_route(std::net::IpAddr::from([192, 0, 2, 54]), lab);
    let stubs = zone::Stubs::new(vec![stub("corp.example")], &zone::Zones::default())
        .expect("a set of stubs");
    DnsService::new().built_with(Settings {
        walk: Some(WalkBase::Root(walk)),
        stubs: Arc::new(stubs),
        ..settings()
    })
}

/// The store of the walk from the root, and the store of the stub.
fn stores(service: &DnsService) -> (Arc<resolver::Delegations>, Arc<resolver::Delegations>) {
    let policy = service.inner.policy.load();
    let public = match &policy.forwarder.as_ref().expect("the ordinary route").walk {
        Some(RouteWalk::Root(walk)) => Arc::clone(walk.delegations()),
        other => panic!("{other:?}"),
    };
    let stub = match &policy.stubs[0].forwarder.as_ref().expect("a walk").walk {
        Some(RouteWalk::Stub(walk)) => Arc::clone(walk.delegations()),
        other => panic!("{other:?}"),
    };
    (public, stub)
}

/// The walk of a stub below a cut inside the stub keeps the cut in the store of the stub,
/// and the store of the walk from the root learns nothing of the zone of the stub.
#[tokio::test]
async fn the_walk_of_a_stub_does_not_enter_the_public_tree() {
    let (root, root_asked) = super::recursing::fake_root().await;
    let (dc1, _) = answering(|_, reply| {
        reply.flags = reply.flags.with_authoritative(false);
        reply.authorities.push(record(
            "lab.corp.example",
            RData::Ns(name("ns.lab.corp.example")),
        ));
        reply.additionals.push(record(
            "ns.lab.corp.example",
            RData::A(std::net::Ipv4Addr::new(192, 0, 2, 54)),
        ));
    })
    .await;
    let (lab, _) = answering(|query, reply| {
        let qname = query.questions[0].name.clone().into_owned();
        reply.answers.push(Record::new(
            qname,
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A(std::net::Ipv4Addr::new(203, 0, 113, 81)),
        ));
    })
    .await;
    let service = recursing_with_a_stub(root, dc1, lab);
    let query = query_for(b"\x04host\x03lab\x04corp\x07example\x00", RecordType::A);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 1);
    assert_eq!(
        root_asked.load(Ordering::SeqCst),
        0,
        "the root heard the stub"
    );
    let (public, stub) = stores(&service);
    let now = Instant::now();
    let host = name("host.lab.corp.example");
    assert!(
        public
            .closest(&host, RecordType::A, now)
            .is_none_or(|zone| zone.apex().is_root()),
        "the public store learned the stub"
    );
    assert_eq!(
        stub.closest(&host, RecordType::A, now)
            .map(|zone| zone.apex().clone()),
        Some(name("lab.corp.example"))
    );
}

/// An alias from inside a stub to a name outside it is chased on the route of the target,
/// here the walk from the root, and the answer holds both. The AA bit stays clear, and the
/// store of the stub learns nothing of the target.
#[tokio::test]
async fn an_alias_that_leaves_a_stub_is_chased_on_the_route_of_its_target() {
    let (root, root_asked) = super::recursing::fake_root().await;
    let (dc1, _) = answering(|query, reply| {
        let qname = query.questions[0].name.clone().into_owned();
        reply.answers.push(Record::new(
            qname,
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Cname(name("www.example.test")),
        ));
    })
    .await;
    let (lab, _) = answering(|_, _| {}).await;
    let service = recursing_with_a_stub(root, dc1, lab);
    let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    let types: Vec<RecordType> = message.answers.iter().map(Record::record_type).collect();
    assert_eq!(types, [RecordType::CNAME, RecordType::A]);
    assert_eq!(message.answers[1].name, name("www.example.test"));
    assert!(!message.flags.authoritative());
    assert!(
        root_asked.load(Ordering::SeqCst) >= 1,
        "the target was not chased"
    );
    let (_, stub) = stores(&service);
    assert!(
        stub.closest(&name("www.example.test"), RecordType::A, Instant::now())
            .is_none(),
        "the store of the stub learned the target"
    );
}

/// The end of a chain that leaves a stub is the name to chase: past every alias of the
/// answer, outside the apex, and with no record of the type asked. A chain that stays in the
/// stub, one that holds its target, a question for the alias itself, ANY at an ordinary
/// CNAME, and a loop are left as they are (RFC 1034 section 4.3.2).
#[test]
fn the_end_of_a_chain_that_leaves_a_stub_is_chased() {
    let apex = name("corp.example");
    let question = |qtype| Question {
        name: name("www.corp.example"),
        qtype,
        qclass: Class::IN,
    };
    let alias = |owner: &str, target: &str| record(owner, RData::Cname(name(target)));
    let address = |owner: &str| record(owner, RData::A(std::net::Ipv4Addr::new(203, 0, 113, 9)));
    let exit =
        |records: &[Record<'static>], qtype| chain_exit_outside(records, &question(qtype), &apex);
    let out = vec![
        alias("www.corp.example", "web.corp.example"),
        alias("web.corp.example", "cdn.example.net"),
    ];
    assert_eq!(exit(&out, RecordType::A), Some(name("cdn.example.net")));
    let inside = vec![alias("www.corp.example", "web.corp.example")];
    assert_eq!(exit(&inside, RecordType::A), None);
    let mut whole = out.clone();
    whole.push(address("cdn.example.net"));
    assert_eq!(exit(&whole, RecordType::A), None);
    assert_eq!(exit(&out, RecordType::CNAME), None);
    assert_eq!(exit(&out, RecordType::ANY), None);
    // An ANY question goes on through the alias a DNAME implies, to a name outside the
    // stub, with or without the CNAME sent. Review found it stopped at the asked name.
    let implied = [
        record("corp.example", RData::Dname(name("corp.example.net"))),
        alias("www.corp.example", "www.corp.example.net"),
    ];
    for records in [&implied[..], &implied[..1]] {
        assert_eq!(
            exit(records, RecordType::ANY),
            Some(name("www.corp.example.net"))
        );
    }
    let looping = vec![alias("www.corp.example", "www.corp.example")];
    assert_eq!(exit(&looping, RecordType::A), None);
    // A bare DNAME maps out of the stub too.
    let bare = vec![record(
        "corp.example",
        RData::Dname(name("corp.example.net")),
    )];
    assert_eq!(
        exit(&bare, RecordType::A),
        Some(name("www.corp.example.net"))
    );
}

/// A DNAME and the CNAME made from it are one step of a chase, and a bare DNAME is one too.
/// A chase stops at a name it passed and at a step past the bound. Review asked for steps
/// rather than records.
#[test]
fn a_chase_counts_steps_and_names() {
    let dname = record("old.corp.example", RData::Dname(name("example.net")));
    let made = record(
        "www.old.corp.example",
        RData::Cname(name("www.example.net")),
    );
    let step = alias_step(
        &[dname.clone(), made],
        &name("www.old.corp.example"),
        Class::IN,
    );
    assert_eq!(step, Some((name("www.example.net"), vec![0, 1])));
    let bare = alias_step(&[dname], &name("www.old.corp.example"), Class::IN);
    assert_eq!(bare, Some((name("www.example.net"), vec![0])));
    let mut state = ChaseState::starting_at(&name("q0.example"));
    for at in 1..=zone::MAX_CHAIN {
        assert!(state.step(&name(&format!("q{at}.example"))), "{at}");
    }
    assert!(!state.clone().step(&name("past.example")), "past the bound");
    let mut looped = ChaseState::starting_at(&name("q.example"));
    assert!(looped.step(&name("x.example")));
    assert!(!looped.step(&name("q.example")), "a name passed twice");
}

/// The answer that a client with CD set reads holds the aliases in front of a target that
/// failed validation. Review found it without them.
#[test]
fn a_held_answer_keeps_the_aliases_in_front() {
    let prefix = Answer {
        authoritative: false,
        ..Answer::authoritative(vec![record(
            "www.corp.example",
            RData::Cname(name("www.example.net")),
        )])
    };
    let target = record(
        "www.example.net",
        RData::A(std::net::Ipv4Addr::new(203, 0, 113, 9)),
    );
    let chased = Answer {
        held: Some(Box::new(tadoru_core::BadAnswer {
            rcode: Rcode::NOERROR,
            answers: vec![target],
            authorities: Vec::new(),
            proofs: None,
        })),
        ..Answer::code(Rcode::SERVFAIL)
    };
    let checking_disabled = Asked {
        dnssec_ok: false,
        checking_disabled: true,
        authentic_data: false,
    };
    let read = with_held(joined_chain(prefix, chased), checking_disabled);
    let types: Vec<RecordType> = read.records.iter().map(Record::record_type).collect();
    assert_eq!(types, [RecordType::CNAME, RecordType::A]);
    assert_eq!(read.rcode, Rcode::NOERROR);
}

/// A server of a stub that answers every name of it with an alias to `target`.
pub(super) async fn aliasing(target: &'static str) -> (SocketAddr, Arc<AtomicUsize>) {
    answering(move |query, reply| {
        let qname = query.questions[0].name.clone().into_owned();
        reply.answers.push(Record::new(
            qname,
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Cname(name(target)),
        ));
    })
    .await
}

fn types(message: &Message<'_>) -> Vec<RecordType> {
    message.answers.iter().map(Record::record_type).collect()
}

/// An alias that leaves a stub into a forward goes to the forward, whose suffix names it.
#[tokio::test]
async fn an_alias_that_leaves_a_stub_into_a_forward_goes_to_the_forward() {
    let (server, _) = aliasing("x.fwd.example").await;
    let (forwarded, upstream_asked) = dc1().await;
    let forward = tadoru_core::Forward::new(
        name("fwd.example"),
        tadoru_core::Forwarder::Plain(forwarded),
        Vec::new(),
        tadoru_core::Dnssec::Insecure { note: None },
        true,
    );
    let service = DnsService::new().built_with(Settings {
        forwards: tadoru_core::Forwards::of(vec![forward]),
        ..with_stubs(server, vec![stub("corp.example")], Arc::default())
    });
    let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    let message = answer_from(&service, &query).await;
    assert_eq!(types(&message), [RecordType::CNAME, RecordType::A]);
    assert!(!message.flags.authoritative());
    assert_eq!(upstream_asked.load(Ordering::SeqCst), 1);
}

/// An alias that leaves a stub into another stub goes to the walk of that stub.
#[tokio::test]
async fn an_alias_that_leaves_a_stub_into_another_stub_goes_to_its_walk() {
    let (server, _) = aliasing("www.other.example").await;
    let (other, other_asked) = dc1().await;
    let base = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(Vec::new())
    .with_route(std::net::IpAddr::V4(DC1), server)
    .with_route(std::net::IpAddr::from([192, 0, 2, 54]), other);
    let text = "other.example. 300 IN NS dc2.other.example.\n\
                dc2.other.example. 300 IN A 192.0.2.54\n";
    let second = zone::StubZone::new(
        zone::ZoneId::new("other-example").expect("an id"),
        name("other.example"),
        true,
        zone::StubSource::Static(
            zone::StubServers::read(&name("other.example"), text).expect("a stub"),
        ),
    )
    .expect("a stub zone");
    let stubs = zone::Stubs::new(vec![stub("corp.example"), second], &zone::Zones::default())
        .expect("a set of stubs");
    let service = DnsService::new().built_with(Settings {
        walk: Some(WalkBase::Stubs(base)),
        stubs: Arc::new(stubs),
        ..settings()
    });
    let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    let message = answer_from(&service, &query).await;
    assert_eq!(types(&message), [RecordType::CNAME, RecordType::A]);
    assert_eq!(other_asked.load(Ordering::SeqCst), 1);
}

/// An alias that leaves a stub into a zone of the operator is answered from the zone, with
/// the AA bit clear, because the name asked is under the stub.
#[tokio::test]
async fn an_alias_that_leaves_a_stub_into_a_zone_is_answered_from_the_zone() {
    let (server, _) = aliasing("ns.example.test").await;
    // With the protection of the stub off, an alias from the stub into a zone of this
    // server passes the check of rebinding, and the zone answers. With it on, the check
    // refuses it (`an_alias_from_a_stub_into_a_zone_is_refused_by_default`).
    let service = DnsService::new().built_with(Settings {
        stub_rules: vec![unprotected("corp.example")],
        ..with_stubs(server, vec![stub("corp.example")], cut_zone(""))
    });
    let dir = tempfile::tempdir().expect("a directory");
    let telemetry = query_log(dir.path());
    let service = service.with_query_log(telemetry.log.clone());
    let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(types(&message), [RecordType::CNAME, RecordType::A]);
    assert_eq!(message.answers[1].name, name("ns.example.test"));
    assert!(!message.flags.authoritative());
    // The row names the walk of the stub, which the chase took before the zone. Review
    // found it naming the zone alone.
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].source, query_log::Source::Recursed);
}

/// The rule of the stub at `apex` with its protection off.
pub(super) fn unprotected(apex: &str) -> tadoru_core::StubRule {
    tadoru_core::StubRule::new(name(apex), tadoru_core::Dnssec::Validate, false)
}

fn private_in(message: &Message<'_>, at: std::net::Ipv4Addr) -> bool {
    message
        .answers
        .iter()
        .any(|record| record.rdata == RData::A(at))
}

/// A stub with its protection on is held to the check of rebinding, so its private address
/// is refused. With its protection off, the address passes, as for a forward to a router
/// on this network. A stub with no rule is protected.
#[tokio::test]
async fn the_protection_of_a_stub_decides_its_private_addresses() {
    let private = std::net::Ipv4Addr::new(10, 0, 0, 5);
    for (rules, passes) in [
        (Vec::new(), false),
        (
            vec![tadoru_core::StubRule::new(
                name("corp.example"),
                tadoru_core::Dnssec::Validate,
                true,
            )],
            false,
        ),
        (vec![unprotected("corp.example")], true),
    ] {
        let (server, _) = answering_with(private).await;
        let service = DnsService::new().built_with(Settings {
            stub_rules: rules,
            ..with_stubs(server, vec![stub("corp.example")], Arc::default())
        });
        let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
        let message = answer_from(&service, &query).await;
        assert_eq!(
            private_in(&message, private),
            passes,
            "{:?}",
            message.answers
        );
    }
}

/// Sends `datagram` to `server` and waits at most five seconds for what comes back.
async fn exchange(client: &tokio::net::UdpSocket, server: SocketAddr, datagram: &[u8]) -> Vec<u8> {
    client.send_to(datagram, server).await.unwrap();
    let mut buffer = vec![0u8; 4096];
    let (len, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buffer))
        .await
        .expect("an answer within five seconds")
        .unwrap();
    buffer.truncate(len);
    buffer
}

/// A test server that is sent a query, a reply and a query counts two and answers two. A
/// reply of a client socket that closed in flight must not make two servers answer each
/// other, as they did on a port that another server bound after it.
#[tokio::test]
async fn a_test_server_skips_a_reply_before_it_counts_or_answers() {
    let name_bytes = b"\x01x\x04corp\x07example\x00";
    for which in 0..3 {
        let (server, asked) = match which {
            0 => dc1().await,
            1 => answering_with(std::net::Ipv4Addr::new(203, 0, 113, 81)).await,
            _ => answering(|_, _| {}).await,
        };
        let client = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let first = exchange(&client, server, &query_for(name_bytes, RecordType::A)).await;
        assert_eq!(first[..2], [0x12, 0x34], "server {which}: the first answer");
        // The answer, as a reply under another id, is what a stray sender can send.
        let mut stray = first.clone();
        stray[..2].copy_from_slice(&[0xBE, 0xEF]);
        client.send_to(&stray, server).await.unwrap();
        let second = exchange(&client, server, &query_for(name_bytes, RecordType::A)).await;
        assert_eq!(
            second[..2],
            [0x12, 0x34],
            "server {which}: the next datagram is the answer of the second query, not of the reply"
        );
        assert_eq!(asked.load(Ordering::SeqCst), 2, "server {which}: the count");
    }
}

/// A server that answers each name with an alias to `target` and `target`'s private address
/// `10.0.0.5`, and a count of its queries.
async fn aliasing_privately(target: &'static str) -> (SocketAddr, Arc<AtomicUsize>) {
    answering(move |query, reply| {
        reply.answers.push(Record::new(
            query.questions[0].name.clone().into_owned(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Cname(name(target)),
        ));
        reply.answers.push(record(
            target,
            RData::A(std::net::Ipv4Addr::new(10, 0, 0, 5)),
        ));
    })
    .await
}

/// An unprotected forward whose answer carries a private record of a name of a stub nested
/// in it gets SERVFAIL, whatever the protection of the stub: that name is the stub's to
/// answer. The stub is never asked.
#[tokio::test]
async fn an_unprotected_forward_does_not_answer_for_a_nested_stub() {
    for child in [true, false] {
        let (forwarded, forward_asked) = aliasing_privately("host.lab.corp.example").await;
        let (server, stub_asked) = dc1().await;
        let forward = tadoru_core::Forward::new(
            name("corp.example"),
            tadoru_core::Forwarder::Plain(forwarded),
            Vec::new(),
            tadoru_core::Dnssec::Insecure { note: None },
            false,
        );
        let rules = match child {
            true => Vec::new(),
            false => vec![unprotected("lab.corp.example")],
        };
        let service = DnsService::new().built_with(Settings {
            forwards: tadoru_core::Forwards::of(vec![forward]),
            stub_rules: rules,
            ..with_stubs(server, vec![stub("lab.corp.example")], Arc::default())
        });
        let query = query_for(b"\x01x\x04corp\x07example\x00", RecordType::A);
        let message = answer_from(&service, &query).await;
        assert_eq!(message.rcode(), Rcode::SERVFAIL, "child protected {child}");
        assert_eq!(
            forward_asked.load(Ordering::SeqCst),
            1,
            "child protected {child}"
        );
        assert_eq!(
            stub_asked.load(Ordering::SeqCst),
            0,
            "child protected {child}"
        );
    }
}

/// An unprotected stub whose reply carries a private record of a name of a forward nested in
/// it gets SERVFAIL, whatever the protection of the forward: that name is the forward's to
/// answer. The forward is never asked.
#[tokio::test]
async fn an_unprotected_stub_does_not_answer_for_a_nested_forward() {
    for child in [true, false] {
        let (server, stub_asked) = aliasing_privately("host.lab.corp.example").await;
        let (forwarded, forward_asked) = dc1().await;
        let forward = tadoru_core::Forward::new(
            name("lab.corp.example"),
            tadoru_core::Forwarder::Plain(forwarded),
            Vec::new(),
            tadoru_core::Dnssec::Insecure { note: None },
            child,
        );
        let service = DnsService::new().built_with(Settings {
            forwards: tadoru_core::Forwards::of(vec![forward]),
            stub_rules: vec![unprotected("corp.example")],
            ..with_stubs(server, vec![stub("corp.example")], Arc::default())
        });
        let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
        let message = answer_from(&service, &query).await;
        assert_eq!(message.rcode(), Rcode::SERVFAIL, "child protected {child}");
        assert_eq!(
            stub_asked.load(Ordering::SeqCst),
            1,
            "child protected {child}"
        );
        assert_eq!(
            forward_asked.load(Ordering::SeqCst),
            0,
            "child protected {child}"
        );
    }
}

/// An alias from outside into an unprotected stub leads into this network, so the check of
/// rebinding refuses it: a CNAME, an HTTPS record and an alias to the owner of an ANAME
/// whose target is under the stub. A protected stub is read as the outside, and the alias
/// passes. The testing item of 07.
#[tokio::test]
async fn an_outside_alias_into_an_unprotected_stub_is_refused() {
    let https = |query: &Message<'_>, reply: &mut Message<'static>| {
        reply.answers.push(Record::new(
            query.questions[0].name.clone().into_owned(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Https(
                dns_proto::ServiceBinding::new(1, name("dc1.corp.example"), Vec::new())
                    .expect("a binding"),
            ),
        ));
    };
    let zones = cut_zone("app IN ANAME dc1.corp.example.\n");
    for (protected, rcode) in [(false, Rcode::SERVFAIL), (true, Rcode::NOERROR)] {
        let rules = match protected {
            true => Vec::new(),
            false => vec![unprotected("corp.example")],
        };
        let (server, stub_asked) = dc1().await;
        let cases: [(&[u8], RecordType, &'static str); 2] = [
            (
                b"\x03www\x04evil\x07example\x00",
                RecordType::A,
                "dc1.corp.example",
            ),
            (
                b"\x03web\x04evil\x07example\x00",
                RecordType::A,
                "app.example.test",
            ),
        ];
        for (wire, qtype, target) in cases {
            let (public, _) = aliasing(target).await;
            let service = DnsService::new().built_with(Settings {
                forwarding: Forwarding::to(vec![Upstream::udp([public])]),
                stub_rules: rules.clone(),
                ..with_stubs(server, vec![stub("corp.example")], zones.clone())
            });
            let message = answer_from(&service, &query_for(wire, qtype)).await;
            assert_eq!(message.rcode(), rcode, "{target} protected {protected}");
        }
        let (public, _) = answering(https).await;
        let service = DnsService::new().built_with(Settings {
            forwarding: Forwarding::to(vec![Upstream::udp([public])]),
            stub_rules: rules,
            ..with_stubs(server, vec![stub("corp.example")], zones.clone())
        });
        let query = query_for(b"\x03svc\x04evil\x07example\x00", RecordType::HTTPS);
        let message = answer_from(&service, &query).await;
        assert_eq!(message.rcode(), rcode, "HTTPS protected {protected}");
        assert_eq!(stub_asked.load(Ordering::SeqCst), 0);
    }
}

/// A private answer of a stub with its protection off is not served from the cache once the
/// stub turns its protection on, or once it is off: the generation moves. Review found the
/// cache serving it.
#[tokio::test]
async fn a_stub_that_turns_protected_or_off_keeps_no_private_answer() {
    let private = std::net::Ipv4Addr::new(10, 0, 0, 5);
    let off = || {
        zone::StubZone::new(
            zone::ZoneId::new("corp-example").expect("an id"),
            name("corp.example"),
            false,
            zone::StubSource::Static(
                zone::StubServers::read(
                    &name("corp.example"),
                    &format!("corp.example. 300 IN NS dc1.corp.example.\ndc1.corp.example. 300 IN A {DC1}\n"),
                )
                .expect("a stub"),
            ),
        )
        .expect("a stub zone")
    };
    for turned in ["protected", "off"] {
        let (server, _) = answering_with(private).await;
        let service = DnsService::new().built_with(Settings {
            stub_rules: vec![unprotected("corp.example")],
            ..with_stubs(server, vec![stub("corp.example")], Arc::default())
        });
        let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
        assert!(
            private_in(&answer_from(&service, &query).await, private),
            "{turned}"
        );
        let next = match turned {
            "protected" => with_stubs(server, vec![stub("corp.example")], Arc::default()),
            _ => with_stubs(server, vec![off()], Arc::default()),
        };
        service.reload(Revision::new(2), next);
        let message = answer_from(&service, &query).await;
        assert!(
            !private_in(&message, private),
            "{turned}: {:?}",
            message.answers
        );
    }
}

/// Each stub that is on is in the identity of the answers: its servers, its primaries, its
/// `rebind_protection` and its `dnssec` word each move it, and so does a stub turned on or
/// off. The order of the stubs does not, nor does a rule for a stub that is not there.
/// Review found every stub left out.
#[test]
fn each_stub_that_is_on_is_in_the_identity() {
    let server: SocketAddr = "127.0.0.1:53".parse().unwrap();
    let zone_of = |apex: &str, enabled: bool, source: zone::StubSource| {
        zone::StubZone::new(
            zone::ZoneId::new(&apex.replace('.', "-")).expect("an id"),
            name(apex),
            enabled,
            source,
        )
        .expect("a stub zone")
    };
    let at = |apex: &str, address: &str| {
        let text = format!("{apex}. 300 IN NS dc1.{apex}.\ndc1.{apex}. 300 IN A {address}\n");
        zone::StubSource::Static(zone::StubServers::read(&name(apex), &text).expect("a stub"))
    };
    let learned = |primary: &str| zone::StubSource::Learned {
        primaries: vec![primary.parse().unwrap()],
    };
    let bytes = |stubs: Vec<zone::StubZone>, rules: Vec<tadoru_core::StubRule>| {
        let settings = Settings {
            stub_rules: rules,
            ..with_stubs(server, stubs, Arc::default())
        };
        identity::AnswerIdentity::of(&settings).to_bytes()
    };
    let corp = || zone_of("corp.example", true, at("corp.example", "192.0.2.53"));
    let two = || zone_of("two.example", true, at("two.example", "192.0.2.54"));
    let base = bytes(vec![corp()], Vec::new());
    assert_eq!(base, bytes(vec![corp()], Vec::new()));
    assert_ne!(base, bytes(Vec::new(), Vec::new()), "a stub that is on");
    let moved = zone_of("corp.example", true, at("corp.example", "192.0.2.99"));
    assert_ne!(base, bytes(vec![moved], Vec::new()), "another server");
    let first = zone_of("corp.example", true, learned("192.0.2.1:53"));
    let second = zone_of("corp.example", true, learned("192.0.2.2:53"));
    assert_ne!(
        bytes(vec![first], Vec::new()),
        bytes(vec![second], Vec::new()),
        "primaries"
    );
    assert_ne!(
        base,
        bytes(vec![corp()], vec![unprotected("corp.example")]),
        "protection"
    );
    let insecure = tadoru_core::StubRule::new(
        name("corp.example"),
        tadoru_core::Dnssec::Insecure { note: None },
        true,
    );
    assert_ne!(base, bytes(vec![corp()], vec![insecure]), "the dnssec word");
    let off = zone_of("corp.example", false, at("corp.example", "192.0.2.53"));
    assert_eq!(
        bytes(vec![off], Vec::new()),
        bytes(Vec::new(), Vec::new()),
        "a stub that is off"
    );
    assert_eq!(
        bytes(vec![corp(), two()], Vec::new()),
        bytes(vec![two(), corp()], Vec::new()),
        "the order of the stubs"
    );
    assert_eq!(
        base,
        bytes(vec![corp()], vec![unprotected("other.example")]),
        "a rule for a stub that is not there"
    );
}

/// A snapshot written under one set of stubs is refused under another, as the identity
/// says (form 5).
#[tokio::test]
async fn a_snapshot_of_other_stubs_is_refused() {
    let (server, _) = dc1().await;
    let filled = DnsService::new().built_with(Settings {
        privacy: query_log::Privacy {
            store_names: true,
            ..query_log::Privacy::STORE_ALL
        },
        ..with_stubs(server, vec![stub("corp.example")], Arc::default())
    });
    let bytes = filled.cache_snapshot().expect("store_names is on");
    let protected = DnsService::new().built_with(Settings {
        privacy: query_log::Privacy {
            store_names: true,
            ..query_log::Privacy::STORE_ALL
        },
        ..with_stubs(server, vec![stub("corp.example")], Arc::default())
    });
    assert!(
        protected.restore_cache(bytes.clone(), || true).is_ok(),
        "the same stubs"
    );
    let unprotected = DnsService::new().built_with(Settings {
        privacy: query_log::Privacy {
            store_names: true,
            ..query_log::Privacy::STORE_ALL
        },
        stub_rules: vec![unprotected("corp.example")],
        ..with_stubs(server, vec![stub("corp.example")], Arc::default())
    });
    assert!(matches!(
        unprotected.restore_cache(bytes, || true),
        Err(RestoreProblem::OtherConfiguration)
    ));
}

/// The records of a stub written in another order keep its start: the store of the walk,
/// the chain store and the trust epoch stay.
#[tokio::test]
async fn a_stub_written_in_another_order_keeps_its_start() {
    let (server, _) = dc1().await;
    let written = |text: &str| {
        zone::StubZone::new(
            zone::ZoneId::new("corp-example").expect("an id"),
            name("corp.example"),
            true,
            zone::StubSource::Static(
                zone::StubServers::read(&name("corp.example"), text).expect("a stub"),
            ),
        )
        .expect("a stub zone")
    };
    let first = format!(
        "corp.example. 300 IN NS dc1.corp.example.\n\
         corp.example. 300 IN NS dc2.corp.example.\n\
         dc1.corp.example. 300 IN A {DC1}\n\
         dc2.corp.example. 300 IN A 192.0.2.54\n"
    );
    let second = format!(
        "corp.example. 300 IN NS dc2.corp.example.\n\
         dc2.corp.example. 300 IN A 192.0.2.54\n\
         corp.example. 300 IN NS dc1.corp.example.\n\
         dc1.corp.example. 300 IN A {DC1}\n"
    );
    let anchor = resolver::testing::Signed::around_now(".").anchor();
    let settings = |text: &str| Settings {
        dnssec: Some(validating(anchor.clone())),
        ..with_stubs(server, vec![written(text)], Arc::default())
    };
    let service = DnsService::new().built_with(settings(&first));
    let held = |service: &DnsService| {
        let policy = service.inner.policy.load_full();
        let forwarder = Arc::clone(policy.stubs[0].forwarder.as_ref().expect("a route"));
        let chain = Arc::clone(&forwarder.validator.as_ref().expect("validates").chain);
        let Some(RouteWalk::Stub(walk)) = &forwarder.walk else {
            panic!("the walk of a stub");
        };
        (chain, Arc::clone(walk.delegations()), forwarder.epoch)
    };
    let (chain, store, epoch) = held(&service);
    let mut next = settings(&second);
    next.dnssec = service.settings().dnssec;
    service.reload(Revision::new(2), next);
    let (after, kept, moved) = held(&service);
    assert!(Arc::ptr_eq(&chain, &after), "the chain store");
    assert!(Arc::ptr_eq(&store, &kept), "the store of the walk");
    assert_eq!(epoch, moved, "the epoch");
}

/// The set of an ANAME owner whose target is under a stub with its protection off is
/// dropped once the stub turns its protection on (`dropped_after`). Review found the set
/// kept.
#[tokio::test]
async fn turning_on_the_protection_of_a_stub_drops_the_flattened_sets() {
    let (server, _) = dc1().await;
    let zones = zones_from(&[(
        "example-test",
        "example.test.",
        "$TTL 300\n\
         @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 60 )\n\
         @   IN NS  ns.example.test.\n\
         app IN ANAME dc1.corp.example.\n",
    )]);
    let service = DnsService::new().built_with(Settings {
        stub_rules: vec![unprotected("corp.example")],
        ..with_stubs(server, vec![stub("corp.example")], zones.clone())
    });
    flatten(
        &service,
        "app.example.test",
        &["10.0.0.5"],
        &[],
        Duration::from_secs(300),
    );
    let owner = flattened::OwnerKey::new(
        zone::ZoneId::new("example-test").expect("an id"),
        name("app.example.test"),
    );
    assert!(service.flattened().get(&owner).is_some());
    service.reload(
        Revision::new(2),
        with_stubs(server, vec![stub("corp.example")], zones),
    );
    assert!(service.flattened().get(&owner).is_none(), "the set stayed");
}
/// By default, the check of rebinding reads an alias from a stub into a zone of this server
/// as an alias from outside, and the answer is SERVFAIL. The `rebind_protection` of a stub
/// is to change this on purpose.
#[tokio::test]
async fn an_alias_from_a_stub_into_a_zone_is_refused_by_default() {
    let (server, _) = aliasing("ns.example.test").await;
    let service =
        DnsService::new().built_with(with_stubs(server, vec![stub("corp.example")], cut_zone("")));
    let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    assert!(message.answers.is_empty(), "{:?}", message.answers);
}

/// Where the route of the target has nobody to ask, the chain of the stub is no answer: the
/// client gets SERVFAIL with code 22, behind the chain. Review found NOERROR.
#[tokio::test]
async fn an_alias_that_leaves_a_stub_with_nobody_to_ask_answers_servfail() {
    let (server, _) = aliasing("www.example.net").await;
    let service = DnsService::new().built_with(with_stubs(
        server,
        vec![stub("corp.example")],
        Arc::default(),
    ));
    let query = query_with_edns(b"\x03www\x04corp\x07example\x00", RecordType::A, 1232);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    assert_eq!(codes(&message), [22]);
    assert_eq!(types(&message), [RecordType::CNAME]);
}

/// The chain that a stub walk stops with is not cached as the answer, so a second client
/// walks the stub again, and gets the whole chase. An alias of a zone into the stub gets it
/// too. Review asked for both.
#[tokio::test]
async fn the_chain_of_a_stub_walk_is_not_cached_as_the_answer() {
    let (server, asked) = aliasing("www.example.net").await;
    let (upstream, forwarded) = dc1().await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([upstream])]),
        ..with_stubs(
            server,
            vec![stub("corp.example")],
            cut_zone("alias IN CNAME www.corp.example.\n"),
        )
    });
    let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    for _ in 0..2 {
        let message = answer_from(&service, &query).await;
        assert_eq!(types(&message), [RecordType::CNAME, RecordType::A]);
    }
    assert_eq!(asked.load(Ordering::SeqCst), 2, "the chain was cached");
    let alias = query_for(b"\x05alias\x07example\x04test\x00", RecordType::A);
    let message = answer_from(&service, &alias).await;
    assert_eq!(
        types(&message),
        [RecordType::CNAME, RecordType::CNAME, RecordType::A]
    );
    assert!(
        message.flags.authoritative(),
        "the name asked is in the zone"
    );
    assert!(forwarded.load(Ordering::SeqCst) >= 1);
}

/// Two stubs, `corp.example` at [`DC1`] and `two.example` at `192.0.2.54`, over a forward-mode
/// base, with each server answering by `one` and `two`.
async fn two_stubs(
    one: impl Fn(&Message<'_>, &mut Message<'static>) + Send + Sync + 'static,
    two: impl Fn(&Message<'_>, &mut Message<'static>) + Send + Sync + 'static,
) -> (DnsService, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let (one, one_asked) = answering(one).await;
    let (two, two_asked) = answering(two).await;
    let base = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(Vec::new())
    .with_route(std::net::IpAddr::V4(DC1), one)
    .with_route(std::net::IpAddr::from([192, 0, 2, 54]), two);
    let text = "two.example. 300 IN NS dc2.two.example.\n\
                dc2.two.example. 300 IN A 192.0.2.54\n";
    let second = zone::StubZone::new(
        zone::ZoneId::new("two-example").expect("an id"),
        name("two.example"),
        true,
        zone::StubSource::Static(
            zone::StubServers::read(&name("two.example"), text).expect("a stub"),
        ),
    )
    .expect("a stub zone");
    let stubs = zone::Stubs::new(vec![stub("corp.example"), second], &zone::Zones::default())
        .expect("a set of stubs");
    let service = DnsService::new().built_with(Settings {
        walk: Some(WalkBase::Stubs(base)),
        stubs: Arc::new(stubs),
        ..settings()
    });
    (service, one_asked, two_asked)
}

/// Two stubs whose aliases lead to each other, `www.corp.example` to `www.two.example` and
/// back, end in SERVFAIL at the first name that the chase passed before. Each server is
/// asked once. Review found a cyclic NOERROR.
#[tokio::test]
async fn two_stubs_whose_aliases_loop_end_in_servfail() {
    let alias = |target: &'static str| {
        move |query: &Message<'_>, reply: &mut Message<'static>| {
            reply.answers.push(Record::new(
                query.questions[0].name.clone().into_owned(),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Cname(name(target)),
            ));
        }
    };
    let (service, one, two) = two_stubs(alias("www.two.example"), alias("www.corp.example")).await;
    let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    let message = tokio::time::timeout(Duration::from_secs(10), answer_from(&service, &query))
        .await
        .expect("the chase ended");
    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    assert!(message.answers.is_empty());
    assert_eq!(one.load(Ordering::SeqCst), 1);
    assert_eq!(two.load(Ordering::SeqCst), 1);
}

/// A chase across two stubs of eight steps answers, and one of nine answers SERVFAIL, before
/// the data at its end is taken. Each step is one alias, `qN` to `qN+1`, and `q8` or `q9`
/// holds the address. Review found the bound read in records and only between routes.
#[tokio::test]
async fn a_chase_of_eight_steps_answers_and_nine_do_not() {
    for (steps, rcode) in [
        (zone::MAX_CHAIN, Rcode::NOERROR),
        (zone::MAX_CHAIN + 1, Rcode::SERVFAIL),
    ] {
        let hop = move |next_suffix: &'static str| {
            move |query: &Message<'_>, reply: &mut Message<'static>| {
                let qname = query.questions[0].name.clone().into_owned();
                let text = qname.to_string();
                let at: usize = text[1..text.find('.').unwrap_or(1)].parse().unwrap_or(0);
                let rdata = match at == steps {
                    true => RData::A(std::net::Ipv4Addr::new(203, 0, 113, 99)),
                    false => RData::Cname(name(&format!("q{}.{next_suffix}", at + 1))),
                };
                reply
                    .answers
                    .push(Record::new(qname, Class::IN, Ttl::new(300).unwrap(), rdata));
            }
        };
        let (service, _, _) = two_stubs(hop("two.example"), hop("corp.example")).await;
        let query = query_for(b"\x02q0\x04corp\x07example\x00", RecordType::A);
        let message = answer_from(&service, &query).await;
        assert_eq!(message.rcode(), rcode, "{steps}");
        if rcode == Rcode::NOERROR {
            assert_eq!(message.answers.len(), steps + 1, "{steps}");
        }
    }
}

/// An alias that leaves a stub to a public name whose answer leads back under the stub
/// goes back to the stub for that name. The public route's records for it are dropped.
/// Review found the public data answering for a name under the stub.
#[tokio::test]
async fn a_chase_that_leads_back_into_the_stub_asks_the_stub() {
    let (server, asked) = answering(|query, reply| {
        let qname = query.questions[0].name.clone().into_owned();
        let rdata = match qname == name("www.corp.example") {
            true => RData::Cname(name("www.example.net")),
            false => RData::A(std::net::Ipv4Addr::new(203, 0, 113, 80)),
        };
        reply
            .answers
            .push(Record::new(qname, Class::IN, Ttl::new(300).unwrap(), rdata));
    })
    .await;
    let (public, _) = answering(|query, reply| {
        let qname = query.questions[0].name.clone().into_owned();
        reply.answers.push(Record::new(
            qname,
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Cname(name("back.corp.example")),
        ));
        reply.answers.push(record(
            "back.corp.example",
            RData::A(std::net::Ipv4Addr::new(198, 51, 100, 66)),
        ));
    })
    .await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([public])]),
        ..with_stubs(server, vec![stub("corp.example")], Arc::default())
    });
    let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        types(&message),
        [RecordType::CNAME, RecordType::CNAME, RecordType::A]
    );
    assert_eq!(
        message.answers[2].rdata,
        RData::A(std::net::Ipv4Addr::new(203, 0, 113, 80)),
        "the public route answered for the stub"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 2);
}

/// A forward of `suffix` to one server that answers by `answer`, and a count of its queries.
async fn forwarding_to(
    suffix: &str,
    answer: impl Fn(&Message<'_>, &mut Message<'static>) + Send + Sync + 'static,
) -> (tadoru_core::Forward, Arc<AtomicUsize>) {
    let (server, asked) = answering(answer).await;
    let forward = tadoru_core::Forward::new(
        name(suffix),
        tadoru_core::Forwarder::Plain(server),
        Vec::new(),
        tadoru_core::Dnssec::Insecure { note: None },
        true,
    );
    (forward, asked)
}

/// A server that answers each name with an alias to `target` and `target`'s address
/// `198.51.100.66`, which is what a route that does not serve `target` would say.
fn aliasing_with_data(target: &'static str) -> impl Fn(&Message<'_>, &mut Message<'static>) {
    move |query, reply| {
        reply.answers.push(Record::new(
            query.questions[0].name.clone().into_owned(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Cname(name(target)),
        ));
        reply.answers.push(record(
            target,
            RData::A(std::net::Ipv4Addr::new(198, 51, 100, 66)),
        ));
    }
}

/// An answer of the ordinary route that leads into a forward, and an answer of a forward
/// that leads into another forward, go on at the forward of the name they lead to. Each
/// route before says nothing for that name, so nothing of it is in the cache: what is
/// tested is the cut. Review found the forwards crossed uncut.
#[tokio::test]
async fn a_chase_into_a_forward_asks_that_forward() {
    let the_address = RData::A(std::net::Ipv4Addr::new(203, 0, 113, 80));
    // The ordinary route leads into `fwd.example`.
    let (server, _) = aliasing("www.example.net").await;
    let (public, _) = aliasing("x.fwd.example").await;
    let (forward, forwarded) = forwarding_to("fwd.example", |query, reply| {
        reply.answers.push(Record::new(
            query.questions[0].name.clone().into_owned(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A(std::net::Ipv4Addr::new(203, 0, 113, 80)),
        ));
    })
    .await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([public])]),
        forwards: tadoru_core::Forwards::of(vec![forward]),
        ..with_stubs(server, vec![stub("corp.example")], Arc::default())
    });
    let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    let message = answer_from(&service, &query).await;
    assert_eq!(
        types(&message),
        [RecordType::CNAME, RecordType::CNAME, RecordType::A]
    );
    assert_eq!(message.answers[2].rdata, the_address, "ordinary to forward");
    assert_eq!(forwarded.load(Ordering::SeqCst), 1);
    // One forward leads into another.
    let (server, _) = aliasing("x.one.example").await;
    let (one, _) = forwarding_to("one.example", |query, reply| {
        reply.answers.push(Record::new(
            query.questions[0].name.clone().into_owned(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Cname(name("y.two.example")),
        ));
    })
    .await;
    let (two, second) = forwarding_to("two.example", |query, reply| {
        reply.answers.push(Record::new(
            query.questions[0].name.clone().into_owned(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A(std::net::Ipv4Addr::new(203, 0, 113, 80)),
        ));
    })
    .await;
    let service = DnsService::new().built_with(Settings {
        forwards: tadoru_core::Forwards::of(vec![one, two]),
        ..with_stubs(server, vec![stub("corp.example")], Arc::default())
    });
    let message = answer_from(&service, &query).await;
    assert_eq!(
        types(&message),
        [RecordType::CNAME, RecordType::CNAME, RecordType::A]
    );
    assert_eq!(message.answers[2].rdata, the_address, "forward to forward");
    assert_eq!(second.load(Ordering::SeqCst), 1);
}

/// A denial is read as an answer is: a public NXDOMAIN whose alias leads back under the stub
/// goes back to the stub for that name. Review found the denial joined uncut.
#[tokio::test]
async fn a_denial_that_leads_into_the_stub_asks_the_stub() {
    let (server, asked) = answering(|query, reply| {
        let qname = query.questions[0].name.clone().into_owned();
        let rdata = match qname == name("www.corp.example") {
            true => RData::Cname(name("www.example.net")),
            false => RData::A(std::net::Ipv4Addr::new(203, 0, 113, 80)),
        };
        reply
            .answers
            .push(Record::new(qname, Class::IN, Ttl::new(300).unwrap(), rdata));
    })
    .await;
    let (public, _) = answering(|query, reply| {
        reply.set_rcode(Rcode::NXDOMAIN);
        reply.answers.push(Record::new(
            query.questions[0].name.clone().into_owned(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Cname(name("back.corp.example")),
        ));
    })
    .await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([public])]),
        ..with_stubs(server, vec![stub("corp.example")], Arc::default())
    });
    let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        types(&message),
        [RecordType::CNAME, RecordType::CNAME, RecordType::A]
    );
    assert_eq!(asked.load(Ordering::SeqCst), 2);
}

/// The answer that a client with CD set reads stops at the first name of another route,
/// and is dropped where its chain loops. Review found it read whole.
#[test]
fn a_held_answer_stops_at_another_route() {
    let held = tadoru_core::BadAnswer {
        rcode: Rcode::NOERROR,
        answers: vec![
            record("www.example.net", RData::Cname(name("back.corp.example"))),
            record(
                "back.corp.example",
                RData::A(std::net::Ipv4Addr::new(198, 51, 100, 66)),
            ),
        ],
        authorities: Vec::new(),
        proofs: None,
    };
    let from = name("www.example.net");
    let under_stub = |next: &Name<'_>| next.is_subdomain_of(&name("corp.example"));
    let state = ChaseState::starting_at(&name("www.corp.example"));
    let cut =
        held_within(held.clone(), &from, Class::IN, state.clone(), under_stub).expect("a chain");
    let types: Vec<RecordType> = cut.answers.iter().map(Record::record_type).collect();
    assert_eq!(types, [RecordType::CNAME]);
    let whole =
        held_within(held.clone(), &from, Class::IN, state, |_: &Name<'_>| false).expect("a chain");
    assert_eq!(whole.answers.len(), 2);
    let looped = ChaseState::starting_at(&name("back.corp.example"));
    assert!(held_within(held, &from, Class::IN, looped, |_: &Name<'_>| false).is_none());
}

/// A proof of the alias at `owner` with `signatures` signatures over its one set.
fn hop_of(owner: &str, signatures: usize) -> tadoru_core::hops::HopProof {
    let next_domain_name = name("z.example.net");
    let type_bit_maps = dns_proto::TypeBitmap::from_types(&[RecordType::A]);
    let nsec = RData::Nsec(dns_proto::Nsec {
        next_domain_name,
        type_bit_maps,
    });
    // Each with an inception of its own, so the set keeps every one.
    let signature = |inception: usize| {
        let rrsig = dns_proto::Rrsig::new(
            RecordType::NSEC,
            dns_proto::Algorithm::ED25519,
            3,
            300,
            u32::MAX,
            u32::try_from(inception).expect("a count"),
            7,
            name("example.net"),
            vec![1; 64],
        );
        record("a.example.net", RData::Rrsig(rrsig))
    };
    let signed = tadoru_core::RecordSet::new(vec![record("a.example.net", nsec)])
        .expect("a set")
        .with_signatures((0..signatures).map(signature).collect())
        .expect("signatures");
    tadoru_core::hops::HopProof {
        owner: name(owner),
        class: Class::IN,
        covered: RecordType::CNAME,
        judged: false,
        sets: tadoru_core::Evidence::new(vec![signed], Vec::new()).expect("evidence"),
        read: Instant::now(),
    }
}

/// The hold of a failed chase keeps small proofs, and none where 16 aliases stand beside one
/// large set. A held answer that stops at another route drops the proof of each alias that it cut.
#[test]
fn a_held_answer_bounds_its_proofs() {
    let held = |signatures: usize| {
        let mut proofs = tadoru_core::hops::HopProofs::default();
        for alias in 0..16 {
            proofs.push(hop_of(&format!("a{alias}.example.net"), signatures));
        }
        tadoru_core::BadAnswer {
            rcode: Rcode::NOERROR,
            answers: Vec::new(),
            authorities: Vec::new(),
            proofs: proofs.boxed(),
        }
    };
    assert!(crate::chase::within_hold(held(1)).proofs.is_some());
    assert!(crate::chase::within_hold(held(100)).proofs.is_none());

    let mut proofs = tadoru_core::hops::HopProofs::default();
    proofs.push(hop_of("www.example.net", 1));
    proofs.push(hop_of("back.corp.example", 1));
    let held = tadoru_core::BadAnswer {
        rcode: Rcode::NOERROR,
        answers: vec![
            record("www.example.net", RData::Cname(name("back.corp.example"))),
            record("back.corp.example", RData::Cname(name("end.example.net"))),
        ],
        authorities: Vec::new(),
        proofs: proofs.boxed(),
    };
    let under_stub = |next: &Name<'_>| next.is_subdomain_of(&name("corp.example"));
    let state = ChaseState::starting_at(&name("www.corp.example"));
    let from = name("www.example.net");
    let cut = held_within(held, &from, Class::IN, state, under_stub).expect("a chain");
    let proofs = cut.proofs.expect("the proof of the alias that stays");
    let of = |owner: &str| proofs.of(&name(owner), Class::IN, RecordType::CNAME);
    assert!(of("www.example.net").is_some() && of("back.corp.example").is_none());
}

/// A chain of a stub that goes through a zone of this server to a name with nobody to ask is
/// still the chain of a stub: SERVFAIL with code 22. Review found the zone making it read as
/// the aliases of the zone.
#[tokio::test]
async fn a_stub_chain_through_a_zone_with_nobody_to_ask_answers_servfail() {
    let (server, _) = aliasing("alias.example.test").await;
    let service = DnsService::new().built_with(Settings {
        rebinding: tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
        ..with_stubs(
            server,
            vec![stub("corp.example")],
            cut_zone("alias IN CNAME www.example.net.\n"),
        )
    });
    let query = query_with_edns(b"\x03www\x04corp\x07example\x00", RecordType::A, 1232);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    assert_eq!(codes(&message), [22]);
    assert!(!message.flags.authoritative());
}

/// A chain that loops between a stub and a zone of this server is a failure of this server,
/// and the row of the query log says local. Review found it named the walk.
#[tokio::test]
async fn a_loop_through_a_zone_is_a_local_failure() {
    let (server, _) = aliasing("loop.example.test").await;
    let dir = tempfile::tempdir().expect("a directory");
    let telemetry = query_log(dir.path());
    let service = DnsService::new()
        .built_with(Settings {
            rebinding: tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
            ..with_stubs(
                server,
                vec![stub("corp.example")],
                cut_zone("loop IN CNAME www.corp.example.\n"),
            )
        })
        .with_query_log(telemetry.log.clone());
    let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].source, query_log::Source::Local);
}

/// A tailored answer of the ordinary route whose alias leads under a stub is not stored in
/// the scoped store, as the plain cache keeps no set of a stub name for that route, so the
/// same question walks again. The address itself is served, because an answer of the
/// ordinary route that leads into a protected stub reads as the outside. Review found the
/// scoped store taking the set of the stub name.
#[tokio::test]
async fn a_tailored_answer_into_a_stub_is_not_stored() {
    let (stub_server, _) = dc1().await;
    let asked = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&asked);
    // A server on loopback that answers each query by `answer`.
    async fn serving(
        answer: impl Fn(&Message<'_>, &mut Message<'static>) + Send + 'static,
    ) -> SocketAddr {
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
                let mut reply = Message::response_to(&query, 1232).into_owned();
                answer(&query, &mut reply);
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            }
        });
        local
    }
    // The root, which refers `lab.example` to its server at 192.0.2.53. A zone of one label
    // hears no network of a client (RFC 7871 section 12.1).
    let root = serving(|query, reply| {
        if query.questions[0].name.is_root() {
            reply.flags = reply.flags.with_authoritative(true);
            reply
                .answers
                .push(record(".", RData::Ns(name("a.root-servers.net"))));
            reply
                .additionals
                .push(record("a.root-servers.net", RData::A(ROOT)));
        } else {
            reply
                .authorities
                .push(record("lab.example", RData::Ns(name("ns.lab.example"))));
            reply.additionals.push(record(
                "ns.lab.example",
                RData::A(std::net::Ipv4Addr::new(192, 0, 2, 53)),
            ));
        }
    })
    .await;
    // The server of `lab.example`, which tailors its alias into the stub to the network of the
    // client, and gives an address of its own for the target.
    let zone = serving(move |query, reply| {
        reply.flags = reply.flags.with_authoritative(true);
        let question = query.questions[0].clone().into_owned();
        if question.name != name("www.public.lab.example") {
            return;
        }
        counted.fetch_add(1, Ordering::SeqCst);
        reply.answers.push(Record::new(
            question.name,
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Cname(name("back.corp.lab.example")),
        ));
        reply.answers.push(record(
            "back.corp.lab.example",
            RData::A(std::net::Ipv4Addr::new(198, 51, 100, 66)),
        ));
        if let Some(Some(Ok(option))) = query.edns.as_ref().map(Edns::client_subnet) {
            reply.edns = Some(Edns::new(1232).with_client_subnet(Some(&option.with_scope(24))));
        }
    })
    .await;
    let walk = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(vec![std::net::IpAddr::V4(ROOT)])
    .with_route(std::net::IpAddr::V4(ROOT), root)
    .with_route(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 53)),
        zone,
    )
    .with_route(std::net::IpAddr::V4(DC1), stub_server);
    let stubs = zone::Stubs::new(vec![stub("corp.lab.example")], &zone::Zones::default())
        .expect("a set of stubs");
    let service = DnsService::new().built_with(Settings {
        walk: Some(WalkBase::Root(walk)),
        stubs: Arc::new(stubs),
        subnets: tadoru_core::SubnetPolicy::new(
            Some(tadoru_core::SendBits { v4: 24, v6: 56 }),
            false,
            Vec::new(),
        ),
        ..settings()
    });
    let query = query_for(b"\x03www\x06public\x03lab\x07example\x00", RecordType::A);
    // A client with a public address, whose network the walk names to the server.
    for client in ["93.184.216.34", "93.184.216.35"] {
        let message = answer_as(&service, &query, client).await;
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert!(private_in(
            &message,
            std::net::Ipv4Addr::new(198, 51, 100, 66)
        ));
    }
    assert_eq!(
        asked.load(Ordering::SeqCst),
        2,
        "the second query was not walked"
    );
    assert!(
        service.inner.scoped.is_empty(),
        "the scoped store took the answer"
    );
}

/// The answer of a stub is kept in the part of the cache of its stub, and the next question
/// of the route reads it there, so the servers of the stub hear one question. The shared
/// part holds nothing at the name.
#[tokio::test]
async fn a_stub_answer_is_kept_in_the_part_of_its_stub() {
    let (server, asked) = dc1().await;
    let service = DnsService::new().built_with(with_stubs(
        server,
        vec![stub("corp.example")],
        Arc::default(),
    ));
    let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    for _ in 0..2 {
        let message = answer_from(&service, &query).await;
        assert!(private_in(
            &message,
            std::net::Ipv4Addr::new(203, 0, 113, 80)
        ));
    }
    assert_eq!(
        asked.load(Ordering::SeqCst),
        1,
        "the second answer was not cached"
    );
    let generation = service.cache_generation();
    let owner = name("www.corp.example");
    let private =
        tadoru_core::CacheKey::in_stub(owner.clone(), Class::IN, generation, name("corp.example"));
    let shared = tadoru_core::CacheKey::new(owner, Class::IN, generation);
    let now = Instant::now();
    assert!(service.cache().get(&private, RecordType::A, now).is_some());
    assert!(service.cache().get(&shared, RecordType::A, now).is_none());
}

/// The browse reads a name of a stub in the part of the cache of the stub, as the query
/// reads it: the answer that the walk of the stub stored is shown, with the apex of the
/// stub, and the name counts below the names above it and in the totals. Before this the
/// browse read the shared part alone and showed nothing of a stub.
#[tokio::test]
async fn a_browse_reads_the_part_of_a_stub() {
    let (server, _asked) = dc1().await;
    let service = DnsService::new().built_with(with_stubs(
        server,
        vec![stub("corp.example")],
        Arc::default(),
    ));
    let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    answer_from(&service, &query).await;
    let now = Instant::now();
    let page = cached::Page::new(100, None).unwrap();
    let at = service.survey(&name("www.corp.example"), &page, now);
    assert_eq!(at.stub, Some(name("corp.example")));
    assert_eq!(at.entries.len(), 1, "{:?}", at.entries);
    let apex = service.survey(&name("corp.example"), &page, now);
    let labels: Vec<String> = apex.below.iter().map(|b| b.label.to_string()).collect();
    assert!(labels.contains(&String::from("www")), "{labels:?}");
    let root = service.survey(&Name::root(), &page, now);
    assert_eq!(root.stub, None);
    let labels: Vec<String> = root.below.iter().map(|b| b.label.to_string()).collect();
    assert!(labels.contains(&String::from("example")), "{labels:?}");
    assert_eq!(root.totals.answers.names, 1, "{:?}", root.totals);
    assert_eq!(root.totals.answers.older, 0, "{:?}", root.totals);
}

/// At the apex of a stub, a DS question goes to the route above it, so its entry is in the
/// shared part, and every other type is in the part of the stub. The browse shows each
/// entry from the part that a query of its type reads, and marks it with that part. Review
/// found the DS entry left out.
#[tokio::test]
async fn a_browse_reads_each_type_in_the_part_of_its_route() {
    let (server, _asked) = dc1().await;
    let service = DnsService::new().built_with(with_stubs(
        server,
        vec![stub("corp.example")],
        Arc::default(),
    ));
    let now = Instant::now();
    let generation = service.cache_generation();
    let apex = name("corp.example");
    let part = service.inner.policy.load().stubs[0]
        .partition(generation)
        .into_owned();
    let set = tadoru_core::RecordSet::new(vec![record(
        "corp.example",
        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 7)),
    )])
    .unwrap();
    assert!(
        service
            .inner
            .cache
            .insert(part, set, tadoru_core::Kept::UNCHECKED, now)
    );
    assert!(service.inner.cache.fail(
        generation,
        apex.clone(),
        Class::IN,
        RecordType::DS,
        Ttl::new(60).unwrap(),
        now
    ));
    let page = cached::Page::new(100, None).unwrap();
    let browsed = service.survey(&apex, &page, now);
    let shown: Vec<(RecordType, Option<Name<'static>>)> = browsed
        .entries
        .iter()
        .map(|entry| (entry.rtype, entry.stub.clone()))
        .collect();
    assert_eq!(
        shown,
        [(RecordType::A, Some(apex.clone())), (RecordType::DS, None)]
    );
}

/// A denial of the whole name that a DS question cached at the apex of a stub, in the part
/// of the route above it, is shown as an entry of type DS marked with that part, beside the
/// entries of the part of the stub, and not as the denial of the name. Review found it
/// dropped.
#[tokio::test]
async fn a_browse_shows_a_denial_that_a_ds_question_reads_at_a_stub_apex() {
    let (server, _asked) = dc1().await;
    let service = DnsService::new().built_with(with_stubs(
        server,
        vec![stub("corp.example")],
        Arc::default(),
    ));
    let now = Instant::now();
    let generation = service.cache_generation();
    let apex = name("corp.example");
    let part = service.inner.policy.load().stubs[0]
        .partition(generation)
        .into_owned();
    let set = tadoru_core::RecordSet::new(vec![record(
        "corp.example",
        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 7)),
    )])
    .unwrap();
    assert!(
        service
            .inner
            .cache
            .insert(part, set, tadoru_core::Kept::UNCHECKED, now)
    );
    let soa = record(
        "example",
        RData::Soa(dns_proto::Soa {
            mname: name("a.example"),
            rname: name("admin.example"),
            serial: dns_proto::Serial::new(1),
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 300,
        }),
    );
    assert!(service.inner.cache.deny(
        generation,
        &NegativeAnswer {
            name: apex.clone(),
            class: Class::IN,
            rtype: None,
            denial: tadoru_core::Denial::new(soa),
            ttl: Ttl::new(300).unwrap(),
        },
        tadoru_core::Kept::UNCHECKED,
        now
    ));
    let page = cached::Page::new(100, None).unwrap();
    let browsed = service.survey(&apex, &page, now);
    assert_eq!(
        browsed.does_not_exist, None,
        "the denial of the part of the name"
    );
    let shown: Vec<(RecordType, bool, Option<Name<'static>>)> = browsed
        .entries
        .iter()
        .map(|entry| {
            (
                entry.rtype,
                matches!(entry.kind, cached::Kind::NoName { .. }),
                entry.stub.clone(),
            )
        })
        .collect();
    assert_eq!(
        shown,
        [
            (RecordType::A, false, Some(apex.clone())),
            (RecordType::DS, true, None)
        ]
    );
}

/// A denial above a name of a stub is read in the part of the stub and up to its apex: a
/// denial at a name below the apex answers the names below it. The walk of the stub holds
/// its apex as a cut, so a denial at the apex answers no name below it, as the walk reads
/// it (`resolver::assemble`).
#[tokio::test]
async fn a_browse_reads_a_denial_above_a_name_of_a_stub() {
    let (server, _asked) = dc1().await;
    let service = DnsService::new().built_with(with_stubs(
        server,
        vec![stub("corp.example")],
        Arc::default(),
    ));
    let now = Instant::now();
    let part = service.inner.policy.load().stubs[0]
        .partition(service.cache_generation())
        .into_owned();
    let soa = record(
        "corp.example",
        RData::Soa(dns_proto::Soa {
            mname: name("ns.corp.example"),
            rname: name("admin.corp.example"),
            serial: dns_proto::Serial::new(1),
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 300,
        }),
    );
    let deny = |owner: &str| NegativeAnswer {
        name: name(owner),
        class: Class::IN,
        rtype: None,
        denial: tadoru_core::Denial::new(soa.clone()),
        ttl: Ttl::new(300).unwrap(),
    };
    assert!(service.inner.cache.deny(
        part.clone(),
        &deny("corp.example"),
        tadoru_core::Kept::UNCHECKED,
        now
    ));
    let page = cached::Page::new(100, None).unwrap();
    let below_apex = service.survey(&name("a.mid.corp.example"), &page, now);
    assert_eq!(below_apex.denied_by, None, "a denial at the apex");
    assert!(service.inner.cache.deny(
        part,
        &deny("mid.corp.example"),
        tadoru_core::Kept::UNCHECKED,
        now
    ));
    let below_mid = service.survey(&name("a.mid.corp.example"), &page, now);
    assert_eq!(below_mid.denied_by, Some(name("mid.corp.example")));
}

/// With `store_names` off, the browse names neither the apex of the stub, at the name and
/// at each entry, nor the servers of the cut, because they are names the caller did not
/// send.
#[tokio::test]
async fn a_browse_with_store_names_off_names_no_stub_and_no_server() {
    let (server, _asked) = dc1().await;
    let mut settings = with_stubs(server, vec![stub("corp.example")], Arc::default());
    settings.privacy.store_names = false;
    let service = DnsService::new().built_with(settings);
    let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    answer_from(&service, &query).await;
    let page = cached::Page::new(100, None).unwrap();
    let now = Instant::now();
    let at = service.survey(&name("www.corp.example"), &page, now);
    assert_eq!(at.entries.len(), 1, "{:?}", at.entries);
    assert_eq!(at.stub, None);
    assert!(at.entries.iter().all(|entry| entry.stub.is_none()));
    let apex = service.survey(&name("corp.example"), &page, now);
    let cut = apex
        .delegation
        .expect("the cut that the walk of the stub starts at");
    assert!(cut.servers.is_empty(), "{cut:?}");
    // A denial above the name sent names an ancestor, which the caller did not send.
    let part = service.inner.policy.load().stubs[0]
        .partition(service.cache_generation())
        .into_owned();
    let soa = record(
        "corp.example",
        RData::Soa(dns_proto::Soa {
            mname: name("ns.corp.example"),
            rname: name("admin.corp.example"),
            serial: dns_proto::Serial::new(1),
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 300,
        }),
    );
    assert!(service.inner.cache.deny(
        part,
        &NegativeAnswer {
            name: name("mid.corp.example"),
            class: Class::IN,
            rtype: None,
            denial: tadoru_core::Denial::new(soa),
            ttl: Ttl::new(300).unwrap(),
        },
        tadoru_core::Kept::UNCHECKED,
        now
    ));
    let below = service.survey(&name("a.mid.corp.example"), &page, now);
    assert_eq!(below.denied_by, None, "an ancestor named");
}

/// A failure of a stub is held in the part of the cache of its stub, where the next question
/// of the route reads it, and the shared part holds nothing at the name.
#[tokio::test]
async fn a_failure_of_a_stub_is_held_in_the_part_of_its_stub() {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let server = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, _)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counted.fetch_add(1, Ordering::SeqCst);
        }
    });
    let service = DnsService::new().built_with(with_stubs(
        server,
        vec![stub("corp.example")],
        Arc::default(),
    ));
    let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::SERVFAIL);
    assert!(asked.load(Ordering::SeqCst) >= 1);
    let generation = service.cache_generation();
    let owner = name("www.corp.example");
    let private =
        tadoru_core::CacheKey::in_stub(owner.clone(), Class::IN, generation, name("corp.example"));
    let shared = tadoru_core::CacheKey::new(owner, Class::IN, generation);
    let now = Instant::now();
    assert!(
        service.cache().get(&private, RecordType::A, now).is_some(),
        "no hold"
    );
    assert!(service.cache().get(&shared, RecordType::A, now).is_none());
}

/// A flush of every name, of one name, or of the names below one, reaches the cuts that the
/// walk of a stub learned, in the forwarding mode and in the recursive mode. Review found
/// the store of the root walk flushed alone, so a flushed cut under a stub led on.
#[tokio::test]
async fn a_flush_reaches_the_cuts_of_a_stub() {
    use tadoru_core::cached::Flush;
    let child = std::net::Ipv4Addr::new(192, 0, 2, 55);
    for recursive in [false, true] {
        for flush in [
            Flush::All,
            Flush::Name(name("sub.corp.example")),
            Flush::Below(name("corp.example")),
        ] {
            // The server of the stub refers `sub.corp.example` to its own server.
            let (parent, _) = answering(move |_, reply| {
                reply.flags = reply.flags.with_authoritative(false);
                reply.authorities.push(record(
                    "sub.corp.example",
                    RData::Ns(name("ns.sub.corp.example")),
                ));
                reply
                    .additionals
                    .push(record("ns.sub.corp.example", RData::A(child)));
            })
            .await;
            let (server, _) = dc1().await;
            let base = resolver::Iteration::new(
                resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
                Arc::new(resolver::Delegations::default()),
                resolver::Limits::default(),
            )
            .with_hints(Vec::new())
            .with_route(std::net::IpAddr::V4(DC1), parent)
            .with_route(std::net::IpAddr::V4(child), server);
            let stubs = zone::Stubs::new(vec![stub("corp.example")], &zone::Zones::default())
                .expect("a set of stubs");
            let service = DnsService::new().built_with(Settings {
                walk: Some(match recursive {
                    true => WalkBase::Root(base),
                    false => WalkBase::Stubs(base),
                }),
                stubs: Arc::new(stubs),
                ..settings()
            });
            let query = query_for(b"\x03www\x03sub\x04corp\x07example\x00", RecordType::A);
            let case = format!("{recursive} {flush:?}");
            assert_eq!(
                answer_from(&service, &query).await.rcode(),
                Rcode::NOERROR,
                "{case}"
            );
            let cut = || {
                let policy = service.inner.policy.load_full();
                let Some(RouteWalk::Stub(walk)) =
                    &policy.stubs[0].forwarder.as_ref().expect("a route").walk
                else {
                    panic!("the walk of a stub");
                };
                walk.delegations()
                    .closest(&name("www.sub.corp.example"), RecordType::A, Instant::now())
                    .is_some_and(|zone| zone.apex() == &name("sub.corp.example"))
            };
            assert!(cut(), "the cut learned: {case}");
            let flushed = service.flush(&flush);
            assert!(flushed.delegations >= 1, "{case}");
            assert!(!cut(), "the cut flushed: {case}");
        }
    }
}

/// The browse shows a cut that the walk of a stub learned, from the store of that walk, in
/// the forwarding mode and in the recursive mode: at its name, below the names above it,
/// and in the totals of the cuts. Before this the browse read the store of the walk from
/// the root alone.
#[tokio::test]
async fn a_browse_shows_the_cuts_of_a_stub() {
    let child = std::net::Ipv4Addr::new(192, 0, 2, 55);
    for recursive in [false, true] {
        let (parent, _) = answering(move |_, reply| {
            reply.flags = reply.flags.with_authoritative(false);
            reply.authorities.push(record(
                "sub.corp.example",
                RData::Ns(name("ns.sub.corp.example")),
            ));
            reply
                .additionals
                .push(record("ns.sub.corp.example", RData::A(child)));
        })
        .await;
        let (server, _) = dc1().await;
        let base = resolver::Iteration::new(
            resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
            Arc::new(resolver::Delegations::default()),
            resolver::Limits::default(),
        )
        .with_hints(Vec::new())
        .with_route(std::net::IpAddr::V4(DC1), parent)
        .with_route(std::net::IpAddr::V4(child), server);
        let stubs = zone::Stubs::new(vec![stub("corp.example")], &zone::Zones::default())
            .expect("a set of stubs");
        let service = DnsService::new().built_with(Settings {
            walk: Some(match recursive {
                true => WalkBase::Root(base),
                false => WalkBase::Stubs(base),
            }),
            stubs: Arc::new(stubs),
            ..settings()
        });
        let query = query_for(b"\x03www\x03sub\x04corp\x07example\x00", RecordType::A);
        assert_eq!(
            answer_from(&service, &query).await.rcode(),
            Rcode::NOERROR,
            "{recursive}"
        );
        let page = cached::Page::new(100, None).unwrap();
        let now = Instant::now();
        // The store of the walk the stubs are made from holds the same cut too, which the
        // totals count once.
        let policy = service.inner.policy.load_full();
        let mut stores = policy.delegation_stores();
        let (root, of_stub) = (stores.next().unwrap(), stores.next().unwrap());
        let learned = of_stub
            .closest(&name("www.sub.corp.example"), RecordType::A, now)
            .expect("the cut learned");
        assert!(
            root.insert(learned, &name("corp.example"), now),
            "{recursive}"
        );
        let at = service.survey(&name("sub.corp.example"), &page, now);
        let cut = at.delegation.expect("the cut of the stub");
        assert_eq!(cut.servers.len(), 1, "{recursive}");
        assert_eq!(cut.servers[0].name, name("ns.sub.corp.example"));
        // The apex that the walk of the stub holds, and its cut below, each once.
        assert_eq!(at.totals.delegations.cuts, 2, "{recursive} {:?}", at.totals);
        let apex = service.survey(&name("corp.example"), &page, now);
        let labels: Vec<String> = apex.below.iter().map(|b| b.label.to_string()).collect();
        assert!(
            labels.contains(&String::from("sub")),
            "{recursive} {labels:?}"
        );
    }
}

/// The policy flushes each delegation store once: in the forwarding mode the store of the
/// walk the stubs are made from and that of each stub, and in the recursive mode the store
/// of the walk from the root, which the stubs are made from, and that of each stub.
#[tokio::test]
async fn each_delegation_store_is_flushed_once() {
    let (server, _) = dc1().await;
    for recursive in [false, true] {
        let mut settings = with_stubs(server, vec![stub("corp.example")], Arc::default());
        if recursive && let Some(WalkBase::Stubs(base)) = settings.walk.take() {
            settings.walk = Some(WalkBase::Root(base));
        }
        let service = DnsService::new().built_with(settings);
        let policy = service.inner.policy.load_full();
        assert_eq!(policy.delegation_stores().count(), 2, "{recursive}");
    }
}

/// A referral that arrives after a flush writes no cut into the store of a stub, as for the
/// walk from the root, in the forwarding mode and in the recursive mode. Review found the
/// walk of a stub without the flushes of the service.
#[tokio::test]
async fn a_referral_across_a_flush_writes_no_cut_of_a_stub() {
    let child = std::net::Ipv4Addr::new(192, 0, 2, 55);
    for recursive in [false, true] {
        // The server of the stub holds its referral until the flush ran.
        let arrived = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let parent = {
            let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
            let local = socket.local_addr().unwrap();
            let (arrived, release) = (Arc::clone(&arrived), Arc::clone(&release));
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                    if crate::not_a_query(&buffer[..len]) {
                        continue;
                    }
                    let Ok(query) = Message::parse(&buffer[..len]) else {
                        continue;
                    };
                    let mut reply = Message::response_to(&query, 1232).into_owned();
                    reply.authorities.push(record(
                        "sub.corp.example",
                        RData::Ns(name("ns.sub.corp.example")),
                    ));
                    reply
                        .additionals
                        .push(record("ns.sub.corp.example", RData::A(child)));
                    arrived.notify_one();
                    release.notified().await;
                    let mut out = Vec::new();
                    reply.write(&mut out).unwrap();
                    let _ = socket.send_to(&out, from).await;
                }
            });
            local
        };
        let (server, _) = dc1().await;
        let base = resolver::Iteration::new(
            resolver::UpstreamClient::new().with_timeout(Duration::from_secs(5)),
            Arc::new(resolver::Delegations::default()),
            resolver::Limits::default(),
        )
        .with_hints(Vec::new())
        .with_route(std::net::IpAddr::V4(DC1), parent)
        .with_route(std::net::IpAddr::V4(child), server);
        let stubs = zone::Stubs::new(vec![stub("corp.example")], &zone::Zones::default())
            .expect("a set of stubs");
        let service = Arc::new(DnsService::new().built_with(Settings {
            walk: Some(match recursive {
                true => WalkBase::Root(base),
                false => WalkBase::Stubs(base),
            }),
            stubs: Arc::new(stubs),
            ..settings()
        }));
        let asking = {
            let service = Arc::clone(&service);
            tokio::spawn(async move {
                let query = query_for(b"\x03www\x03sub\x04corp\x07example\x00", RecordType::A);
                answer_from(&service, &query).await
            })
        };
        arrived.notified().await;
        service.flush(&tadoru_core::cached::Flush::All);
        release.notify_one();
        let _ = asking.await.expect("the question ended");
        let policy = service.inner.policy.load_full();
        let Some(RouteWalk::Stub(walk)) =
            &policy.stubs[0].forwarder.as_ref().expect("a route").walk
        else {
            panic!("the walk of a stub");
        };
        let cut = walk
            .delegations()
            .closest(&name("www.sub.corp.example"), RecordType::A, Instant::now())
            .is_some_and(|zone| zone.apex() == &name("sub.corp.example"));
        assert!(!cut, "the cut came back: {recursive}");
    }
}

/// A cached CNAME of the ordinary route that leads under a stub is not served with the set
/// that the stub put in the cache for its target, because the route of the stub is part of
/// the cache key. Review found the two joined under the name alone.
#[tokio::test]
async fn a_cached_public_alias_is_not_joined_with_a_set_of_a_stub() {
    let (server, _) = dc1().await;
    let (public, _) = answering(aliasing_with_data("back.corp.example")).await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([public])]),
        ..with_stubs(server, vec![stub("corp.example")], Arc::default())
    });
    // The stub puts its set for the target in the cache.
    let target = query_for(b"\x04back\x04corp\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&service, &target).await.answers.len(), 1);
    // The ordinary route puts its alias in the cache, and then answers from it.
    let public_name = query_for(b"\x03www\x06public\x04test\x00", RecordType::A);
    for _ in 0..2 {
        let message = answer_from(&service, &public_name).await;
        assert!(
            !message
                .answers
                .iter()
                .any(|record| record.rdata == RData::A(std::net::Ipv4Addr::new(203, 0, 113, 80))),
            "the ordinary route served the set of the stub"
        );
    }
}

/// A question for ANY is not chased past an alias, on the walk of a stub as in a zone of
/// this server: ANY matches the alias itself (RFC 1034 section 4.3.2).
#[tokio::test]
async fn an_alias_is_not_chased_for_any() {
    let (server, _) = aliasing("www.example.net").await;
    let (upstream, forwarded) = dc1().await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([upstream])]),
        ..with_stubs(
            server,
            vec![stub("corp.example")],
            cut_zone("alias IN CNAME www.example.net.\n"),
        )
    });
    let stub = query_for(b"\x03www\x04corp\x07example\x00", RecordType::ANY);
    let message = answer_from(&service, &stub).await;
    assert_eq!(types(&message), [RecordType::CNAME], "the stub");
    let zoned = query_for(b"\x05alias\x07example\x04test\x00", RecordType::ANY);
    let message = answer_from(&service, &zoned).await;
    assert_eq!(types(&message), [RecordType::CNAME], "the zone");
    assert_eq!(forwarded.load(Ordering::SeqCst), 0);
}

/// A bare DNAME from a server of the stub, with no CNAME made from it, that maps out of the
/// stub is chased on the route of the name it makes.
#[tokio::test]
async fn a_bare_dname_out_of_a_stub_is_chased() {
    let (server, _) = answering(|_, reply| {
        reply.answers.push(record(
            "corp.example",
            RData::Dname(name("corp.example.net")),
        ));
    })
    .await;
    let (upstream, forwarded) = dc1().await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([upstream])]),
        ..with_stubs(server, vec![stub("corp.example")], Arc::default())
    });
    let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(
        types(&message).contains(&RecordType::DNAME),
        "{:?}",
        types(&message)
    );
    assert_eq!(types(&message).last(), Some(&RecordType::A));
    assert_eq!(forwarded.load(Ordering::SeqCst), 1);
}

/// In forward mode the target of an alias that leaves a stub goes to the forwarders.
#[tokio::test]
async fn an_alias_that_leaves_a_stub_goes_to_the_forwarders() {
    let (server, asked) = answering(|query, reply| {
        let qname = query.questions[0].name.clone().into_owned();
        reply.answers.push(Record::new(
            qname,
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Cname(name("www.example.net")),
        ));
    })
    .await;
    let (upstream, forwarded) = dc1().await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([upstream])]),
        ..with_stubs(server, vec![stub("corp.example")], Arc::default())
    });
    let query = query_for(b"\x03www\x04corp\x07example\x00", RecordType::A);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    let types: Vec<RecordType> = message.answers.iter().map(Record::record_type).collect();
    assert_eq!(types, [RecordType::CNAME, RecordType::A]);
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(forwarded.load(Ordering::SeqCst), 1);
}

/// A learned stub has no servers before its first refresh, so its walk answers SERVFAIL
/// with code 22, and no other route answers for it.
#[tokio::test]
async fn a_learned_stub_without_servers_answers_servfail() {
    let (server, asked) = dc1().await;
    let learned = zone::StubZone::new(
        zone::ZoneId::new("corp-example").expect("an id"),
        name("corp.example"),
        true,
        zone::StubSource::Learned {
            primaries: vec![server],
        },
    )
    .expect("a stub zone");
    let service = DnsService::new()
        .with_upstreams(vec![Upstream::udp([server])])
        .built_with(Settings {
            forwarding: Forwarding::to(vec![Upstream::udp([server])]),
            ..with_stubs(server, vec![learned], Arc::default())
        });
    let query = query_with_edns(b"\x03www\x04corp\x07example\x00", RecordType::A, 1232);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    assert_eq!(codes(&message), [22]);
    assert_eq!(asked.load(Ordering::SeqCst), 0, "the forwarders were asked");
}

/// What `continue_chain` makes of `segment` for the stub `corp.example`, and whether the check that
/// lets `ask_stub` skip it says the chain goes on, with the answer that the check leaves.
async fn chained(qtype: RecordType, segment: Answer<'static>) -> (String, Option<String>, bool) {
    let service = DnsService::new().built_with(with_stubs(
        SocketAddr::from(([127, 0, 0, 1], 9)),
        vec![stub("corp.example")],
        Arc::default(),
    ));
    let policy = service.inner.policy.load_full();
    let request = Message::parse(&query_for(b"\x03www\x04corp\x07example\x00", qtype))
        .unwrap()
        .into_owned();
    let held = service.inner.sources.load_full();
    let group = Group::default();
    let deciding = Deciding {
        asker: Asker {
            client: tadoru_core::ClientId::FALLBACK,
            group: &group,
        },
        origin: Origin::Server,
        subnet: Subnet::Absent,
        held: &held,
        clock: &crate::stop::Clock::new(),
    };
    let from = name("www.corp.example");
    // The answer that the check returns where the chain has nothing to do, and whether it does.
    let (left_as_it_is, goes_on) =
        match crate::route::chain_ends_here(&request, segment.clone(), &from) {
            crate::route::RouteChain::Ends(plain) => (Some(format!("{plain:?}")), false),
            crate::route::RouteChain::Goes(_) => (None, true),
        };
    let chased = service
        .continue_chain(
            &request,
            None,
            segment,
            from.clone(),
            RouteKind::Stub(name("corp.example")),
            ChaseState::starting_at(&from),
            &policy,
            deciding,
        )
        .await;
    (format!("{chased:?}"), left_as_it_is, goes_on)
}

/// An answer of a stub with no alias at its name is left as it is, with no box and no chase, and
/// that is the answer that `continue_chain` makes of it. An alias, and a held answer for a client
/// with CD set, send it down the chain. Break: make `chain_ends_here` answer `Ends` for an alias, and
/// the second check fails.
#[tokio::test]
async fn a_stub_answer_with_no_alias_skips_the_chain_and_is_what_the_chain_makes() {
    let a = || {
        record(
            "www.corp.example",
            RData::A(std::net::Ipv4Addr::new(203, 0, 113, 80)),
        )
    };
    let cname = || record("www.corp.example", RData::Cname(name("www.other.test")));
    let bad = || {
        Some(Box::new(tadoru_core::BadAnswer {
            rcode: Rcode::SERVFAIL,
            answers: Vec::new(),
            authorities: Vec::new(),
            proofs: None,
        }))
    };
    // Each answer that the check leaves is the answer that the chain makes of it.
    let ends = async |qtype: RecordType, segment: Answer<'static>, what: &str| {
        let shown = format!("{segment:?}");
        let (made, left, goes_on) = chained(qtype, segment).await;
        assert!(!goes_on, "{what}: the chain has nothing to follow");
        assert_eq!(made, shown, "{what}: the chain left it as it was");
        assert_eq!(
            left,
            Some(made),
            "{what}: the check leaves it as the chain does"
        );
    };
    ends(
        RecordType::A,
        Answer::authoritative(vec![a()]),
        "a plain answer",
    )
    .await;
    ends(
        RecordType::CNAME,
        Answer {
            held: bad(),
            ..Answer::authoritative(vec![cname()])
        },
        "a question for the alias, with a held answer",
    )
    .await;
    ends(
        RecordType::A,
        Answer::authoritative(Vec::new()),
        "an empty NOERROR",
    )
    .await;
    ends(
        RecordType::A,
        Answer {
            rcode: Rcode::NXDOMAIN,
            ..Answer::authoritative(Vec::new())
        },
        "an NXDOMAIN with no alias",
    )
    .await;
    ends(
        RecordType::A,
        Answer {
            failed: true,
            ..Answer::authoritative(vec![cname()])
        },
        "a failed answer with an alias",
    )
    .await;

    // The chain goes on for an alias, a held answer, and a DNAME at a parent of the name.
    let goes = async |segment: Answer<'static>| chained(RecordType::A, segment).await.2;
    assert!(goes(Answer::authoritative(vec![cname()])).await, "an alias");
    assert!(
        goes(Answer {
            held: bad(),
            ..Answer::authoritative(vec![a()])
        })
        .await,
        "a held answer"
    );
    assert!(
        goes(Answer::authoritative(vec![record(
            "corp.example",
            RData::Dname(name("other.test"))
        )]))
        .await,
        "a DNAME at a parent of the name"
    );
}
