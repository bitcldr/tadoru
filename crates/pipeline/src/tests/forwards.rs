//! Suffix forwards, an encrypted forward, the health of a forward and the cache generation.

use super::*;

/// A fake router that answers every question with `address`, and the DO and CD bits of each
/// query it received, in order.
async fn bits_router(address: [u8; 4]) -> (std::net::SocketAddr, Arc<Mutex<Vec<(bool, bool)>>>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let bits: Arc<Mutex<Vec<(bool, bool)>>> = Arc::default();
    let log = Arc::clone(&bits);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let dnssec_ok = query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok);
            log.lock()
                .unwrap()
                .push((dnssec_ok, query.flags.checking_disabled()));
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.answers.push(Record {
                name: query.questions[0].name.clone().into_owned(),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::A(address.into()),
            });
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (local, bits)
}

/// A DS question for the apex of a `[[forward]]` goes to the ordinary route, because DS is data
/// of the parent. Every other chain question at or below the apex goes to the forward's
/// destination. Each route has a chain store of its own, and an insecure forward has none.
#[tokio::test]
async fn a_chain_question_follows_the_route_of_its_answer() {
    let (router, _) = fake_router([10, 0, 0, 1]).await;
    let upstream = fake_upstream([192, 0, 2, 1]).await;
    let settings = Settings {
        forwarding: Forwarding::to(vec![upstream]),
        forwards: tadoru_core::Forwards::of(vec![
            forward_to("corp.example", router),
            tadoru_core::Forward::new(
                Name::from_text("lab.example").unwrap(),
                tadoru_core::Forwarder::Plain(router),
                Vec::new(),
                tadoru_core::Dnssec::Insecure { note: None },
                true,
            ),
        ]),
        dnssec: Some(validating(resolver::TrustAnchors::built_in(
            std::time::SystemTime::now(),
        ))),
        ..settings()
    };
    let service = DnsService::new().built_with(settings.clone());
    let policy = service.inner.policy.load_full();
    let question = |name: &str, qtype| Question {
        name: Name::from_text(name).unwrap(),
        qtype,
        qclass: Class::IN,
    };
    let ordinary = policy.forwarder.clone().unwrap();
    let forward = Arc::clone(&policy.by_suffix[0].1);
    let route = |name: &str, qtype| match policy
        .chain_route(&question(name, qtype), &crate::stop::Clock::new())
    {
        ChainRoute::Ask(forwarder) => Arc::clone(forwarder),
        other => panic!("{other:?}"),
    };
    assert!(Arc::ptr_eq(
        &route("corp.example", RecordType::DS),
        &ordinary
    ));
    assert!(Arc::ptr_eq(
        &route("corp.example", RecordType::DNSKEY),
        &forward
    ));
    assert!(Arc::ptr_eq(
        &route("x.corp.example", RecordType::DS),
        &forward
    ));
    assert!(Arc::ptr_eq(
        &route("example", RecordType::DNSKEY),
        &ordinary
    ));
    // Each route proves its own links.
    let store = |forwarder: &Forwarder| Arc::clone(&forwarder.validator.as_ref().unwrap().chain);
    assert!(!Arc::ptr_eq(&store(&forward), &store(&ordinary)));
    // A forward the operator wrote `dnssec = "insecure"` for validates nothing, and sends
    // no DO of its own.
    let insecure = &policy.by_suffix[1].1;
    assert!(insecure.validator.is_none());

    // And one inside an insecure forward does not validate either: its chain runs through a
    // name the operator took out of validation.
    let nested = tadoru_core::Forwards::of(vec![
        tadoru_core::Forward::new(
            Name::from_text("lab.example").unwrap(),
            tadoru_core::Forwarder::Plain(router),
            Vec::new(),
            tadoru_core::Dnssec::Insecure { note: None },
            true,
        ),
        forward_to("inner.lab.example", router),
    ]);
    let service = DnsService::new().built_with(Settings {
        forwards: nested,
        ..settings.clone()
    });
    let policy = service.inner.policy.load_full();
    assert!(
        policy.by_suffix[1].1.validator.is_none(),
        "a validating forward inside an insecure one"
    );

    // The same at any depth: a validating forward between the two does not start a chain.
    // Found by review.
    let deeper = tadoru_core::Forwards::of(vec![
        tadoru_core::Forward::new(
            Name::from_text("lab.example").unwrap(),
            tadoru_core::Forwarder::Plain(router),
            Vec::new(),
            tadoru_core::Dnssec::Insecure { note: None },
            true,
        ),
        forward_to("inner.lab.example", router),
        forward_to("deep.inner.lab.example", router),
    ]);
    let service = DnsService::new().built_with(Settings {
        forwards: deeper,
        ..settings.clone()
    });
    let policy = service.inner.policy.load_full();
    let deep = policy
        .by_suffix
        .iter()
        .find(|(forward, _)| {
            *forward.suffix() == Name::from_text("deep.inner.lab.example").unwrap()
        })
        .expect("the deepest forward");
    assert!(
        deep.1.validator.is_none(),
        "a forward two levels inside an insecure one"
    );
}

/// With validation on for the server, an insecure `[[forward]]` sends the client's DO and CD
/// and sets neither of its own. A client with CD set is not cached there, because the cache
/// holds no state for an answer that route did not check.
#[tokio::test]
async fn an_insecure_forward_sends_the_clients_bits() {
    let (router, bits) = bits_router([10, 0, 0, 7]).await;
    let upstream = fake_upstream([192, 0, 2, 1]).await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![upstream]),
        forwards: tadoru_core::Forwards::of(vec![tadoru_core::Forward::new(
            Name::from_text("lab.example").unwrap(),
            tadoru_core::Forwarder::Plain(router),
            Vec::new(),
            tadoru_core::Dnssec::Insecure { note: None },
            false,
        )]),
        dnssec: Some(validating(resolver::TrustAnchors::built_in(
            std::time::SystemTime::now(),
        ))),
        ..settings()
    });
    let plain = answer_from(
        &service,
        &query_for(b"\x01a\x03lab\x07example\x00", RecordType::A),
    )
    .await;
    assert_eq!(plain.rcode(), Rcode::NOERROR);
    assert_eq!(
        bits.lock().unwrap().clone(),
        [(false, false)],
        "no bit of its own"
    );

    let mut checking_disabled = query_for(b"\x01b\x03lab\x07example\x00", RecordType::A);
    checking_disabled[3] |= 0x10;
    for _ in 0..2 {
        let answer = answer_from(&service, &checking_disabled).await;
        assert_eq!(answer.rcode(), Rcode::NOERROR);
    }
    assert_eq!(
        bits.lock().unwrap()[1..],
        [(false, true), (false, true)],
        "the client's CD, and each one asked again"
    );
}

/// A `[[forward]]` to an encrypted destination asks it over its protocol: one upstream per
/// address, each with the name that the certificate is checked against and the port of the
/// entry. The handshake and the check of
/// the certificate are those of `forwarders`, which `resolver` tests against DoT servers.
#[test]
fn a_forward_to_an_encrypted_destination_asks_it_over_its_protocol() {
    let entry = tadoru_core::EncryptedForwarder::new(
        tadoru_core::Encryption::Tls,
        tadoru_core::PeerName::parse("dns.corp.example").expect("a host name"),
        Some(8853),
        vec!["192.0.2.53".parse().unwrap(), "192.0.2.54".parse().unwrap()],
    )
    .expect("an entry this test wrote");
    let service = forwarding_suffixes(
        Arc::default(),
        vec![tadoru_core::Forward::new(
            Name::from_text("corp.example").expect("a name"),
            tadoru_core::Forwarder::Encrypted(entry),
            Vec::new(),
            tadoru_core::Dnssec::default(),
            true,
        )],
        Vec::new(),
    );
    let policy = service.inner.policy.load();
    let upstreams = &policy.by_suffix[0].1.upstreams;
    let seen: Vec<(resolver::UpstreamProtocol, SocketAddr, Option<String>)> = upstreams
        .iter()
        .map(|upstream| {
            let address = &upstream.addresses()[0];
            (
                upstream.protocol(),
                socket_at(address),
                address.server_name().map(|name| name.to_str().into_owned()),
            )
        })
        .collect();
    let name = Some(String::from("dns.corp.example"));
    assert_eq!(
        seen,
        [
            (
                resolver::UpstreamProtocol::Tls,
                "192.0.2.53:8853".parse().unwrap(),
                name.clone()
            ),
            (
                resolver::UpstreamProtocol::Tls,
                "192.0.2.54:8853".parse().unwrap(),
                name
            ),
        ]
    );
}

/// A zone turned off answers nothing. A name of it goes to the upstream, and a name of
/// `home.arpa`, where the zone of an operator is off, gets the answer of the built-in zone.
/// Turned on, each zone answers its own names.
#[tokio::test]
async fn a_zone_turned_off_sends_its_names_to_the_next_route() {
    let zone = |id: &str, apex: &str, enabled: bool| {
        let text = format!(
            "$TTL 300\n@ IN SOA ns.{apex}. admin.{apex}. ( 1 3600 600 604800 300 )\n\
             @ IN NS ns.{apex}.\nns IN A 192.0.2.53\nwww IN A 192.0.2.80\n"
        );
        zone::Zone::read(
            zone::ZoneId::new(id).expect("an id this test wrote"),
            name_of(apex),
            &text,
        )
        .expect("a zone this test wrote")
        .with_enabled(enabled)
    };
    let ask = |service: DnsService, name: &'static str| async move {
        let mut wire = Vec::new();
        name_of(name).write(&mut wire);
        let mut out = Vec::new();
        service
            .handle(
                &query_for(&wire, RecordType::A),
                context(Transport::Udp),
                &mut out,
            )
            .await;
        Message::parse(&out).expect("an answer").into_owned()
    };
    let address = |message: &Message<'_>| match message.answers.first().map(|r| &r.rdata) {
        Some(RData::A(address)) => Some(*address),
        _ => None,
    };
    for enabled in [false, true] {
        let zones = zone::Zones::new(
            vec![
                zone("corp", "corp.example", enabled),
                zone("home-arpa", "home.arpa", enabled),
            ],
            zone::Served::Upstream,
        )
        .expect("a set");
        let upstream = fake_upstream([203, 0, 113, 7]).await;
        let service = forwarding_suffixes(Arc::new(zones), Vec::new(), vec![upstream]);
        let corp = ask(service.clone(), "www.corp.example").await;
        let home = ask(service, "www.home.arpa").await;
        match enabled {
            false => {
                assert_eq!(address(&corp), Some([203, 0, 113, 7].into()), "{corp:?}");
                assert!(!corp.flags.authoritative(), "from the upstream");
                assert_eq!(home.rcode(), Rcode::NXDOMAIN, "{home:?}");
                assert!(home.flags.authoritative(), "from the built-in home.arpa");
            }
            true => {
                for message in [&corp, &home] {
                    assert_eq!(
                        address(message),
                        Some([192, 0, 2, 80].into()),
                        "{message:?}"
                    );
                    assert!(message.flags.authoritative());
                }
            }
        }
    }
}

/// A `[[forward]]` for `arpa` does not take `resolver.arpa`: every name under it answers from
/// the built-in zone, and the destination of the forward hears nothing. A name elsewhere under
/// `arpa` still goes there, so the forward is in force.
#[tokio::test]
async fn a_forward_for_arpa_leaves_resolver_arpa_here() {
    let (router, asked) = counting_upstream([198, 51, 100, 42]).await;
    let destination = socket_at(&router.addresses()[0]);
    let ordinary = fake_upstream([203, 0, 113, 7]).await;
    let service = forwarding_suffixes(
        served_zones_from(&[]),
        vec![forward_to_router("arpa", destination)],
        vec![ordinary],
    );
    for name in [
        b"\x08resolver\x04arpa\x00".as_slice(),
        b"\x04_dns\x08resolver\x04arpa\x00".as_slice(),
        b"\x03foo\x08RESOLVER\x04arpa\x00".as_slice(),
    ] {
        for qtype in [RecordType::SVCB, RecordType::A, RecordType::TXT] {
            let message = answer_from(&service, &query_for(name, qtype)).await;
            assert_eq!(message.rcode(), Rcode::NOERROR, "{name:?} {qtype}");
            assert!(message.answers.is_empty(), "{name:?} {qtype}");
        }
    }
    assert_eq!(
        asked.load(Ordering::Relaxed),
        0,
        "resolver.arpa left the machine"
    );

    let other = answer_from(
        &service,
        &query_for(b"\x05other\x04arpa\x00", RecordType::A),
    )
    .await;
    assert_eq!(other.rcode(), Rcode::NOERROR);
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the forward for arpa is in force"
    );
}

/// A zone of an operator's at `arpa` does not take `resolver.arpa` either. It holds no record
/// there, and it would answer NXDOMAIN where RFC 9462 section 6.4 asks for NODATA. A name of
/// its own still answers from it.
#[tokio::test]
async fn a_zone_at_arpa_leaves_resolver_arpa_here() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
    let service = serving(
        served_zones_from(&[(
            "arpa",
            "arpa",
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
             box IN A 192.168.1.9\n",
        )]),
        vec![upstream],
    );
    let message = answer_from(
        &service,
        &query_for(b"\x04_dns\x08resolver\x04arpa\x00", RecordType::SVCB),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(message.answers.is_empty());
    let soa = message.authorities.first().expect("the SOA of the zone");
    assert_eq!(soa.record_type(), RecordType::SOA);
    assert_eq!(soa.name, Name::from_text("resolver.arpa").unwrap());

    let own = answer_from(&service, &query_for(b"\x03box\x04arpa\x00", RecordType::A)).await;
    assert_eq!(own.answers.len(), 1, "the zone still answers its own names");
    assert_eq!(asked.load(Ordering::Relaxed), 0);
}

/// A name inside a forwarded suffix goes to that suffix's destination and nowhere else.
///
/// The ordinary upstream answers a different address, so the answer says which one was asked.
/// An empty ordinary list would prove less: the name has to reach the router rather than merely
/// fail to reach anybody else.
#[tokio::test]
async fn a_name_in_a_forwarded_suffix_goes_to_its_own_destination() {
    let (router, _keep) = fake_router([198, 51, 100, 42]).await;
    let ordinary = fake_upstream([203, 0, 113, 7]).await;
    let service = forwarding_suffixes(
        zoned(),
        vec![forward_to("home.lan", router)],
        vec![ordinary],
    );

    let query = query_for(b"\x06tablet\x04home\x03lan\x00", RecordType::A);
    let mut out = Vec::new();
    let response = service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(response, Response::Answered);
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
    assert_eq!(
        message.answers[0].rdata,
        RData::A([198, 51, 100, 42].into()),
        "the router answered, not the ordinary upstream"
    );
    assert!(
        !message.flags.authoritative(),
        "a forwarded answer is somebody else's"
    );

    // And a name outside every suffix still goes to the ordinary list.
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.answers[0].rdata, RData::A([203, 0, 113, 7].into()));
}

/// A `[[forward]]` at a cut sends a recursive query for a name below the cut to its own
/// destination rather than to the ordinary list, for the question name and for the
/// target of a local alias.
#[tokio::test]
async fn a_forward_at_a_cut_answers_below_it() {
    // A service each, so the second answer cannot come from the cache the first one filled.
    for (name, last) in [
        (&b"\x03www\x03lab\x07example\x04test\x00"[..], 0),
        (b"\x05files\x07example\x04test\x00", 1),
    ] {
        let (router, _keep) = fake_router([198, 51, 100, 42]).await;
        let ordinary = fake_upstream([203, 0, 113, 7]).await;
        let service = forwarding_suffixes(
            cut_zone("files IN CNAME www.lab.example.test.\n"),
            vec![forward_to("lab.example.test", router)],
            vec![ordinary],
        );
        let message = answer_from(&service, &query_for(name, RecordType::A)).await;
        assert_eq!(
            message.answers[last].rdata,
            RData::A([198, 51, 100, 42].into()),
            "the forward of the cut answered"
        );
    }
}

/// A destination that answers an alias into `into`, and the private address behind it.
///
/// It counts what it was asked, because a test that expects SERVFAIL passes on a destination that
/// answered nothing at all. Review found the first version of the test below able to do that.
async fn injecting_router(into: &'static str) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counter.fetch_add(1, Ordering::Relaxed);
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.answers.push(Record {
                name: query.questions[0].name.clone().into_owned(),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::Cname(name_of(into)),
            });
            reply.answers.push(Record {
                name: name_of(into),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::A([192, 168, 1, 9].into()),
            });
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (local, asked)
}

/// An unprotected parent forward exempts its own names and no nested forward's names.
///
/// The exemption is for the destination a name would be asked of. `home.lan` goes to a router with
/// `rebind_protection = false`, and a nested forward sends part of that subtree somewhere else. A
/// query inside the parent's own names is answered by the parent, and that answer carries an alias
/// into a name the nested forward covers and a private address there.
///
/// That name is the child's to answer, so the server cuts the parent's answer at it and asks the
/// child. The parent's alias stays, because the parent exempts its own name. The parent's address
/// for the child's name never reaches the client: the client gets the child's own address, a
/// public one for a protected child and a private one for an unprotected child, which answers
/// private addresses for its own names.
///
/// Each case counts the questions of both, because a child that never answered proves nothing.
/// Break: read only the ordinary route as the first route of the rule of a forward. The parent's
/// whole answer is then read, and the check of rebinding refuses it with SERVFAIL.
#[tokio::test]
async fn an_unprotected_parent_exempts_only_the_names_it_answers_for() {
    for (protected, address) in [(true, [203, 0, 113, 60]), (false, [192, 168, 7, 7])] {
        let (parent, asked) = injecting_router("vault.secure.home.lan").await;
        let (elsewhere, child_asked) = counting_router(address).await;
        let child = match protected {
            true => forward_to("secure.home.lan", elsewhere),
            false => forward_to_router("secure.home.lan", elsewhere),
        };
        let service = forwarding_suffixes(
            zoned(),
            vec![forward_to_router("home.lan", parent), child],
            Vec::new(),
        );

        let message = answer_from(
            &service,
            &query_for(&wire_of("nas.home.lan"), RecordType::A),
        )
        .await;
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "the parent was not the destination asked, so this proves nothing"
        );
        assert_eq!(
            child_asked.load(Ordering::Relaxed),
            1,
            "protected {protected}"
        );
        assert_eq!(message.rcode(), Rcode::NOERROR, "protected {protected}");
        let data: Vec<_> = message
            .answers
            .iter()
            .map(|record| record.rdata.clone())
            .collect();
        assert_eq!(
            data,
            [
                RData::Cname(name_of("vault.secure.home.lan")),
                RData::A(address.into())
            ],
            "protected {protected}"
        );
    }
}

/// The same, for a rewrite owned by the nested forward's own names.
///
/// The test above puts the CNAME's owner under the parent, so the alias rule reads it through the
/// address at the end of the chain. Here the parent also sends an alias owned by a name of the
/// child, which is the record the exemption used to skip outright. Review found the gap.
///
/// The server cuts the parent's answer at the child's name, so that alias of the parent never
/// reaches the client, and asks the child, which answers its own name with a private address. A
/// child that answers is the point: a closed one would give SERVFAIL for a reason of its own.
/// Break: read only the ordinary route as the first route of the rule of a forward. The parent's
/// whole answer is then read, and the check of rebinding refuses the record of the child's name
/// with SERVFAIL.
#[tokio::test]
async fn an_unprotected_parent_cannot_rewrite_a_nested_forwards_own_name() {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let parent = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counter.fetch_add(1, Ordering::Relaxed);
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            // The chain leaves the parent's own names at the first hop, so every record after it
            // is owned by a name the child covers.
            reply.answers.push(Record {
                name: query.questions[0].name.clone().into_owned(),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::Cname(name_of("door.secure.home.lan")),
            });
            reply.answers.push(Record {
                name: name_of("door.secure.home.lan"),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::Cname(name_of("nas.example.test")),
            });
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });

    let (elsewhere, child_asked) = counting_router([192, 168, 7, 7]).await;
    let service = forwarding_suffixes(
        zoned(),
        vec![
            forward_to_router("home.lan", parent),
            forward_to_router("secure.home.lan", elsewhere),
        ],
        Vec::new(),
    );

    let message = answer_from(
        &service,
        &query_for(&wire_of("nas.home.lan"), RecordType::A),
    )
    .await;
    assert_eq!(asked.load(Ordering::Relaxed), 1, "the parent was not asked");
    assert_eq!(
        child_asked.load(Ordering::Relaxed),
        1,
        "the child was not asked"
    );
    assert_eq!(message.rcode(), Rcode::NOERROR);
    let data: Vec<_> = message
        .answers
        .iter()
        .map(|record| record.rdata.clone())
        .collect();
    assert_eq!(
        data,
        [
            RData::Cname(name_of("door.secure.home.lan")),
            RData::A([192, 168, 7, 7].into())
        ],
        "a record owned by a nested forward's name came from the parent"
    );
}

/// A nested forward takes nothing away from the parent's own names.
///
/// The two tests above pass on a rule that exempts nothing at all, so this is the other half. The
/// parent still answers private addresses for the names it covers, which is the whole reason the
/// exemption exists.
#[tokio::test]
async fn a_nested_forward_leaves_the_parents_own_names_exempt() {
    let (router, asked) = counting_router([192, 168, 1, 42]).await;
    let elsewhere = tokio::net::UdpSocket::bind(("127.0.0.1", 0))
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let service = forwarding_suffixes(
        zoned(),
        vec![
            forward_to_router("home.lan", router),
            forward_to("secure.home.lan", elsewhere),
        ],
        Vec::new(),
    );

    let message = answer_from(
        &service,
        &query_for(&wire_of("nas.home.lan"), RecordType::A),
    )
    .await;
    assert_eq!(
        message.rcode(),
        Rcode::NOERROR,
        "the nested forward took the exemption away from the parent's own names"
    );
    assert_eq!(message.answers[0].rdata, RData::A([192, 168, 1, 42].into()));
    assert_eq!(asked.load(Ordering::Relaxed), 1);
}

/// A router's own alias between two of its names is served, and one from outside into them is not.
///
/// The exemption is a subtree and not an answer. A `[[forward]]` with `rebind_protection = false`
/// exists so a router can answer the names it handed out, and an alias between two of those is
/// that router's business. An alias from a public name into the same suffix is the rebinding
/// attack with the router doing the last step, so it is read.
#[tokio::test]
async fn a_routers_own_alias_is_served_and_one_from_outside_into_it_is_not() {
    // The router answers an alias to another of its own names, for a query inside its suffix.
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let router = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let asked = query.questions[0].name.clone().into_owned();
            let mut reply = Message::response_to(&query, 1232).into_owned();
            // An alias into the suffix, then the private address at the end of it.
            reply.answers.push(Record {
                name: asked,
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::Cname(name_of("real.home.lan")),
            });
            reply.answers.push(Record {
                name: name_of("real.home.lan"),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::A([192, 168, 1, 42].into()),
            });
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });

    let (outside, _) = answering_upstream(vec![alias("evil.example.com", "real.home.lan")]).await;
    let service = forwarding_suffixes(
        zoned(),
        vec![forward_to_router("home.lan", router)],
        vec![outside],
    );

    // Inside the suffix: the router's alias and its private address both reach the client.
    let message = answer_from(
        &service,
        &query_for(&wire_of("nas.home.lan"), RecordType::A),
    )
    .await;
    assert_eq!(
        message.rcode(),
        Rcode::NOERROR,
        "the router's own alias inside its own suffix was refused"
    );
    assert_eq!(message.answers[1].rdata, RData::A([192, 168, 1, 42].into()));

    // From outside into the same suffix: refused, because the exemption is not the whole answer.
    let message = answer_from(
        &service,
        &query_for(&wire_of("evil.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "an alias from a public name into the forwarded suffix was served"
    );
}

/// `rebind_protection = false` on a forward lets that suffix answer private addresses.
///
/// This is the case the feature exists for: the router answers `192.168.1.42` for a name it
/// handed out, and an answer pointing at a private address is what the check refuses. Three
/// assertions, because the exemption has three edges.
///
/// The answer is cached, which the request count proves rather than assumes. Review found the
/// first version of this test passing with the caching removed.
#[tokio::test]
async fn a_forward_that_turns_the_rebinding_check_off_answers_private_addresses() {
    let (router, asked) = counting_router([192, 168, 1, 42]).await;
    let service = forwarding_suffixes(
        zoned(),
        vec![forward_to_router("home.lan", router)],
        Vec::new(),
    );
    assert!(
        service.inner.policy.load().settings.rebinding.is_on(),
        "the setting itself is on, which is the default"
    );

    let query = query_for(b"\x06tablet\x04home\x03lan\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
    assert_eq!(message.answers[0].rdata, RData::A([192, 168, 1, 42].into()));
    assert_eq!(asked.load(Ordering::Relaxed), 1);

    // The second query is a cache hit, so the router is not asked again.
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.answers[0].rdata, RData::A([192, 168, 1, 42].into()));
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the exempt answer was cached, not served and dropped"
    );
}

/// The same suffix with `rebind_protection` left on is refused, which is the default.
#[tokio::test]
async fn a_forward_that_keeps_the_rebinding_check_refuses_a_private_answer() {
    let (router, _keep) = counting_router([192, 168, 1, 42]).await;
    let service = forwarding_suffixes(zoned(), vec![forward_to("home.lan", router)], Vec::new());

    let query = query_for(b"\x06tablet\x04home\x03lan\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(
        Message::parse(&out).unwrap().rcode(),
        Rcode::SERVFAIL,
        "a forward is as guarded as the ordinary list until an operator says otherwise"
    );
}

/// The exemption stops at the edge of its suffix.
///
/// The destination answers a chain that leaves the suffix and ends at a private address. The
/// name at the end is not one the operator forwarded, so it is refused, and nothing about it
/// reaches the cache. Without this edge, one reply from the router could put a private address
/// under any name at all, and a later direct query for that name would read it.
#[tokio::test]
async fn the_exemption_does_not_reach_a_name_outside_the_suffix() {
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
            let asked = query.questions[0].name.clone().into_owned();
            let target = Name::from_text("elsewhere.example.com").expect("a name");
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.answers.push(Record {
                name: asked,
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::Cname(target.clone()),
            });
            reply.answers.push(Record {
                name: target,
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::A([192, 168, 1, 1].into()),
            });
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    let service = forwarding_suffixes(
        zoned(),
        vec![forward_to_router("home.lan", local)],
        Vec::new(),
    );

    let query = query_for(b"\x06tablet\x04home\x03lan\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(
        Message::parse(&out).unwrap().rcode(),
        Rcode::SERVFAIL,
        "the private address is for a name outside the suffix"
    );
}

/// The longest matching suffix decides, whichever order the file wrote the two entries in.
#[tokio::test]
async fn the_longest_forwarded_suffix_wins() {
    let (specific, _keep) = fake_router([198, 51, 100, 42]).await;
    let (general, _keep) = fake_router([198, 51, 100, 43]).await;
    let deep = forward_to("iot.home.lan", specific);
    let shallow = forward_to("home.lan", general);

    for forwards in [
        vec![deep.clone(), shallow.clone()],
        vec![shallow, deep.clone()],
    ] {
        let service = forwarding_suffixes(zoned(), forwards, Vec::new());
        let query = query_for(b"\x04lamp\x03iot\x04home\x03lan\x00", RecordType::A);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        let message = Message::parse(&out).unwrap();
        assert_eq!(
            message.answers[0].rdata,
            RData::A([198, 51, 100, 42].into()),
            "the deeper suffix answered"
        );
    }
}

/// A `[[forward]]` for `test` reaches the destination, which is the one RFC 6761 name it can.
///
/// Section 6.2 allows it: "unless configured otherwise by an administrator". An operator running
/// a lab under `.test` on a second server had no route to it, because this build answers the
/// name whatever `local_zones` says. A forward is that route, and
/// this is the test that shows the built-in zone losing to it.
#[tokio::test]
async fn a_forward_for_the_test_name_beats_the_zone_this_build_serves() {
    let (lab, _keep) = fake_router([198, 51, 100, 42]).await;
    let mine = "$TTL 300\n\
                @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @   IN NS  ns.example.test.\n";
    let served = served_zones_from(&[("example-test", "example.test.", mine)]);
    let query = query_for(b"\x03www\x04test\x00", RecordType::A);

    // Without the forward, the zone this build serves answers that the name does not exist.
    let service = forwarding_suffixes(Arc::clone(&served), Vec::new(), Vec::new());
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::NXDOMAIN);
    // From the zone this build serves, rather than from a name nothing covers. A served zone
    // carries its own SOA in the authority section, and the flag says this server holds it.
    assert!(message.flags.authoritative(), "the served zone answered");
    assert_eq!(message.authorities.len(), 1, "with its own SOA");

    // With it, the lab answers.
    let service = forwarding_suffixes(served, vec![forward_to("test", lab)], Vec::new());
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
    assert_eq!(
        message.answers[0].rdata,
        RData::A([198, 51, 100, 42].into())
    );
}

/// An alias out of a local zone into a forwarded suffix goes to that suffix's destination.
///
/// The chase is an ordinary query, so it takes the four classes the question's own name took.
/// The zone holds `away IN CNAME outside.example.com.`, and a forward for `example.com` has to
/// answer the chase rather than the ordinary upstream list.
#[tokio::test]
async fn an_alias_into_a_forwarded_suffix_is_chased_to_its_destination() {
    let (router, _keep) = fake_router([198, 51, 100, 42]).await;
    let ordinary = fake_upstream([203, 0, 113, 7]).await;
    let service = forwarding_suffixes(
        zoned(),
        vec![forward_to("example.com", router)],
        vec![ordinary],
    );

    let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
    // The alias, then the address the forward's destination gave for the target.
    assert_eq!(message.answers.len(), 2);
    assert!(matches!(message.answers[0].rdata, RData::Cname(_)));
    assert_eq!(
        message.answers[1].rdata,
        RData::A([198, 51, 100, 42].into()),
        "the destination of the target's suffix answered"
    );
}

/// An alias to `home.arpa`, asked for DS with DO, is chased by the route the caller read. RFC
/// 8375 sends that question to the ordinary list, so a forward for `home.arpa` hears nothing.
#[tokio::test]
async fn an_alias_to_home_arpa_asks_for_its_ds_where_the_rule_says() {
    let (router, bits) = bits_router([198, 51, 100, 42]).await;
    let ordinary = fake_upstream([203, 0, 113, 7]).await;
    let mine = "$TTL 300\n\
                @    IN SOA   ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @    IN NS    ns.example.test.\n\
                home IN CNAME home.arpa.\n";
    let service = forwarding_suffixes(
        served_zones_from(&[("example-test", "example.test.", mine)]),
        vec![forward_to("home.arpa", router)],
        vec![ordinary],
    );
    let query = query_with_dnssec_ok(b"\x04home\x07example\x04test\x00", RecordType::DS);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert!(
        matches!(message.answers[0].rdata, RData::Cname(_)),
        "{message:?}"
    );
    assert!(bits.lock().unwrap().is_empty(), "the forward heard nothing");

    // Without DO, the forward answers for its suffix as before.
    let plain = query_for(b"\x04home\x07example\x04test\x00", RecordType::DS);
    let mut out = Vec::new();
    service
        .handle(&plain, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(bits.lock().unwrap().len(), 1, "the forward's own question");
}

/// The four classes hold their order, in one test, over one revision.
///
/// An operator's zone beats a forward for a name inside it. A forward beats the reverse zone
/// this build serves. And a name nothing covers goes to the ordinary list. The zone is
/// `example.test`, the forward is the reverse of `10.0.0.0/8`, and the ordinary upstream answers
/// everything else.
#[tokio::test]
async fn the_four_classes_answer_in_their_order() {
    let (router, _keep) = fake_router([198, 51, 100, 42]).await;
    let ordinary = fake_upstream([203, 0, 113, 7]).await;
    // The built-in reverse zones are in this set, because class 3 is one of them.
    let mine = "$TTL 300\n\
                @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @   IN NS  ns.example.test.\n\
                nas IN A   192.168.1.10\n";
    let service = forwarding_suffixes(
        served_zones_from(&[("example-test", "example.test.", mine)]),
        vec![
            forward_to("10.in-addr.arpa", router),
            forward_to("example.test", router),
        ],
        vec![ordinary],
    );

    // Class 1: the operator's own zone, for a name a forward does cover. The second entry
    // overlaps the zone on purpose, which `config` refuses and this settings value can hold, so
    // the assertion is about the order rather than about there being nothing to order.
    let query = query_for(b"\x03nas\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.answers[0].rdata, RData::A([192, 168, 1, 10].into()));
    assert!(message.flags.authoritative(), "the zone is this server's");

    // Class 2: the forward, for a reverse name the built-in zone also covers.
    let query = query_for(
        b"\x015\x010\x010\x0210\x07in-addr\x04arpa\x00",
        RecordType::A,
    );
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(
        message.answers[0].rdata,
        RData::A([198, 51, 100, 42].into()),
        "the forward beat the zone this build serves"
    );

    // Class 3: the built-in zone, for a reverse name no forward covers.
    let query = query_for(
        b"\x015\x011\x03168\x03192\x07in-addr\x04arpa\x00",
        RecordType::PTR,
    );
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::NXDOMAIN, "an empty served zone");
    assert!(message.answers.is_empty());

    // Class 4: the ordinary list, for a name nothing else covers.
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.answers[0].rdata, RData::A([203, 0, 113, 7].into()));
}

/// A client outside the recursion list is refused for a forwarded name.
///
/// The name is the reverse of a private address, which a zone this build serves covers. Under
/// the rule for names that a zone covers, such a name passes the gate. A forward takes the
/// query off this machine, so the gate has to close: asking a router for a stranger is work
/// done for them.
#[tokio::test]
async fn a_client_outside_the_list_is_refused_for_a_forwarded_name() {
    let (router, _keep) = fake_router([198, 51, 100, 42]).await;
    let service = service();
    let settings = Settings {
        zones: zoned(),
        forwards: tadoru_core::Forwards::of(vec![forward_to("10.in-addr.arpa", router)]),
        recursion: tadoru_core::Recursion::default(),
        ..settings_of(&service)
    };
    let service = service.built_with(settings);
    let query = query_for(
        b"\x015\x010\x010\x0210\x07in-addr\x04arpa\x00",
        RecordType::PTR,
    );

    // A stranger on the internet, for the same name.
    let outside = context(Transport::Udp).with_client(crate::tests::peer(
        "198.51.100.7:53535".parse().expect("valid address"),
    ));
    let mut out = Vec::new();
    service.handle(&query, outside, &mut out).await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(
        message.rcode(),
        Rcode::REFUSED,
        "a forward sends the query off this machine"
    );

    // The same name, for a client of the house, reaches the router.
    let inside = context(Transport::Udp).with_client(crate::tests::peer(
        "10.0.0.5:53535".parse().expect("valid address"),
    ));
    let mut out = Vec::new();
    service.handle(&query, inside, &mut out).await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
}

/// A query with RD clear is not forwarded, whatever suffix it names.
///
/// That client asked for this server's own data alone, and a forward is somebody else's.
#[tokio::test]
async fn a_query_with_no_recursion_desired_is_not_forwarded() {
    let (router, _keep) = fake_router([198, 51, 100, 42]).await;
    let service = forwarding_suffixes(zoned(), vec![forward_to("home.lan", router)], Vec::new());

    let mut query = query_for(b"\x06tablet\x04home\x03lan\x00", RecordType::A);
    query[2] = 0x00; // RD clear
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::REFUSED);
}

/// A destination that does not answer is SERVFAIL, and the log line names the suffix.
///
/// The address is one nothing listens on, so the resolution spends its deadline. The service
/// carries a short one, or the test waits the default four seconds.
#[tokio::test]
async fn a_forward_whose_destination_is_silent_is_servfail() {
    let silent: std::net::SocketAddr = "127.0.0.1:1".parse().expect("an address");
    let service = service();
    let settings = Settings {
        zones: zoned(),
        forwards: tadoru_core::Forwards::of(vec![forward_to("home.lan", silent)]),
        recursion: everybody(),
        forwarding: Forwarding {
            resolution: Resolution::new(
                resolver::UpstreamClient::new().with_timeout(Duration::from_millis(100)),
                resolver::RetryPolicy {
                    deadline: Duration::from_millis(300),
                    max_retries: 0,
                    ..resolver::RetryPolicy::default()
                },
            ),
            ..Forwarding::to(Vec::new())
        },
        ..settings_of(&service)
    };
    let service = service.built_with(settings);

    let query = query_for(b"\x06tablet\x04home\x03lan\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(
        Message::parse(&out).unwrap().rcode(),
        Rcode::SERVFAIL,
        "a router that does not answer is not NXDOMAIN"
    );
    // The field the log line names. This reads the value rather than the line, because
    // capturing a `tracing` event needs a subscriber this crate's tests do not install. A
    // forwarder with no suffix would log the ordinary upstream list going down instead.
    let policy = service.inner.policy.load();
    let name = Name::from_text("tablet.home.lan").expect("a name");
    let (_, forwarder) = policy.forward_for(&name).expect("the suffix covers it");
    assert_eq!(
        forwarder.suffix.as_ref(),
        Some(&Name::from_text("home.lan").expect("a name"))
    );
}

/// A forward keeps its own health, so a slow destination does not slow another one.
///
/// Two suffixes, and the `Arc` behind each one's health is a different allocation. A shared
/// value would average the two, and a router that is slow would make a public upstream look
/// slow.
#[tokio::test]
async fn each_forward_keeps_its_own_health() {
    let (first, _keep) = fake_router([198, 51, 100, 42]).await;
    let (second, _keep) = fake_router([198, 51, 100, 43]).await;
    let service = forwarding_suffixes(
        zoned(),
        vec![
            forward_to("home.lan", first),
            forward_to("iot.example", second),
        ],
        Vec::new(),
    );
    let policy = service.inner.policy.load();
    assert_eq!(policy.by_suffix.len(), 2);
    assert!(
        !Arc::ptr_eq(&policy.by_suffix[0].1.health, &policy.by_suffix[1].1.health),
        "two suffixes share no health"
    );
    // Each names its suffix in the log lines and the counter of a rest. Break: build each
    // forward with `forwarder_of`, and both say `ordinary`.
    let mut routes: Vec<&str> = policy
        .by_suffix
        .iter()
        .map(|(_, forward)| forward.health.route())
        .collect();
    routes.sort_unstable();
    assert_eq!(routes, ["home.lan.", "iot.example."]);
    // And neither shares with the ordinary list, where there is one.
    assert!(policy.forwarder.is_none(), "this test writes no upstreams");
}

/// A reload keeps the health of a suffix whose destinations did not change.
///
/// Matched by suffix rather than by place in the file, so an entry added above another one does
/// not throw away what was measured about it.
#[tokio::test]
async fn a_reload_keeps_the_health_of_an_unchanged_suffix() {
    let (kept, _keep) = fake_router([198, 51, 100, 42]).await;
    let (added, _keep) = fake_router([198, 51, 100, 43]).await;
    let service = forwarding_suffixes(zoned(), vec![forward_to("home.lan", kept)], Vec::new());
    let before = Arc::clone(&service.inner.policy.load().by_suffix[0].1.health);
    // The history is a real table rather than an empty one, or this test would hold two empty
    // values to each other and pass however the matching went. Review asked for that.
    assert_eq!(before.len(), 1, "one destination, one slot");

    // The new entry is a name under the kept one, and it goes first. So `home.lan` moves from
    // place 0 to place 1, and a lookup for `iot.home.lan` matches both suffixes.
    let settings = Settings {
        forwards: tadoru_core::Forwards::of(vec![
            forward_to("iot.home.lan", added),
            forward_to("home.lan", kept),
        ]),
        ..settings_of(&service)
    };
    service.reload(Revision::new(2), settings);
    let policy = service.inner.policy.load();
    assert_eq!(policy.by_suffix.len(), 2);
    assert!(
        Arc::ptr_eq(&policy.by_suffix[1].1.health, &before),
        "the unchanged suffix kept its measurements"
    );
    assert!(
        !Arc::ptr_eq(&policy.by_suffix[0].1.health, &before),
        "the child suffix is a different entry and starts with none"
    );
    // And the deeper suffix is the one a name inside both resolves to.
    let inside = Name::from_text("lamp.iot.home.lan").expect("a name");
    let (forward, _) = policy.forward_for(&inside).expect("both suffixes cover it");
    assert_eq!(
        forward.suffix(),
        &Name::from_text("iot.home.lan").expect("a name")
    );
}

/// Changing a forward moves the cache generation, so answers under the old map are not found.
///
/// Two destinations can answer one name differently, which is the whole point of a forward, so
/// an answer fetched under the old map is not an answer under the new one.
#[tokio::test]
async fn changing_a_forward_moves_the_cache_generation() {
    let (first, _keep) = fake_router([198, 51, 100, 42]).await;
    let (second, _keep) = fake_router([198, 51, 100, 43]).await;
    let service = forwarding_suffixes(zoned(), vec![forward_to("home.lan", first)], Vec::new());
    let before = service.cache_generation();

    // The same suffix, a different destination.
    let settings = Settings {
        forwards: tadoru_core::Forwards::of(vec![forward_to("home.lan", second)]),
        ..settings_of(&service)
    };
    service.reload(Revision::new(2), settings.clone());
    let moved = service.cache_generation();
    assert_ne!(moved, before, "a changed destination is a changed answer");

    // The same map again changes nothing, so an edit elsewhere keeps the cache.
    service.reload(Revision::new(3), settings);
    assert_eq!(service.cache_generation(), moved);
}

/// A forward to the TLS port of one address, written as a resolver over TLS with this name.
fn forward_over_tls(suffix: &str, name: &str) -> tadoru_core::Forward {
    let encrypted = tadoru_core::EncryptedForwarder::new(
        tadoru_core::Encryption::Tls,
        tadoru_core::PeerName::parse(name).expect("a name this test wrote"),
        None,
        vec![std::net::IpAddr::from([192, 0, 2, 53])],
    )
    .expect("a forwarder this test wrote");
    tadoru_core::Forward::new(
        Name::from_text(suffix).expect("a suffix this test wrote"),
        tadoru_core::Forwarder::Encrypted(encrypted),
        Vec::new(),
        tadoru_core::Dnssec::default(),
        true,
    )
}

/// A forward that moves from plain to TLS on the same address and port moves the cache
/// generation. So no answer that came in plain text is served as one that came encrypted. The
/// same encrypted forward, built again, keeps the cache.
#[tokio::test]
async fn a_forward_that_turns_encrypted_moves_the_cache_generation() {
    let plain = forward_to("corp.example", SocketAddr::from(([192, 0, 2, 53], 853)));
    let service = forwarding_suffixes(zoned(), vec![plain], Vec::new());
    let encrypted = |name: &str| Settings {
        forwards: tadoru_core::Forwards::of(vec![forward_over_tls("corp.example", name)]),
        ..settings_of(&service)
    };
    assert!(
        service.moves_cache_generation(&encrypted("dns.corp.example")),
        "plain to encrypted on the same socket is a different route"
    );
    service.reload(Revision::new(2), encrypted("dns.corp.example"));
    assert!(
        !service.moves_cache_generation(&encrypted("dns.corp.example")),
        "the same encrypted forward built again"
    );
    assert!(
        service.moves_cache_generation(&encrypted("other.corp.example")),
        "a certificate name of its own is a different resolver"
    );
}

/// A reload keeps the health of an encrypted forward that it builds again the same. Where only
/// the certificate name changed, the forward starts with no health.
#[tokio::test]
async fn a_reload_keeps_the_health_of_an_encrypted_forward_alone_if_its_name_holds() {
    let service = forwarding_suffixes(
        zoned(),
        vec![forward_over_tls("corp.example", "dns.corp.example")],
        Vec::new(),
    );
    let before = Arc::clone(&service.inner.policy.load().by_suffix[0].1.health);
    assert_eq!(before.len(), 1, "one address, one slot");
    let reload = |revision: u64, name: &str| {
        service.reload(
            Revision::new(revision),
            Settings {
                forwards: tadoru_core::Forwards::of(vec![forward_over_tls("corp.example", name)]),
                ..settings_of(&service)
            },
        );
    };
    reload(2, "dns.corp.example");
    assert!(
        Arc::ptr_eq(&service.inner.policy.load().by_suffix[0].1.health, &before),
        "the same forward kept its measurements"
    );
    reload(3, "other.corp.example");
    assert!(
        !Arc::ptr_eq(&service.inner.policy.load().by_suffix[0].1.health, &before),
        "another certificate name is another resolver, with no history"
    );
}

/// A change to the bits of a client's address that go out moves the cache generation, and a
/// change to whom this server trusts does not.
#[tokio::test]
async fn changing_ecs_send_moves_the_cache_generation() {
    let service = DnsService::new().built_with(zoned_settings());
    let before = service.cache_generation();
    let sending = |bits: Option<tadoru_core::SendBits>, trust: &str| Settings {
        subnets: tadoru_core::SubnetPolicy::new(
            bits,
            true,
            vec![dns_proto::IpNet::parse(trust).expect("a range")],
        ),
        ..settings_of(&service)
    };
    let bits = Some(tadoru_core::SendBits { v4: 24, v6: 56 });
    service.reload(Revision::new(2), sending(bits, "192.0.2.0/24"));
    let moved = service.cache_generation();
    assert_ne!(moved, before, "a subnet now goes out");
    service.reload(Revision::new(3), sending(bits, "198.51.100.0/24"));
    assert_eq!(
        service.cache_generation(),
        moved,
        "trust decides no stored answer"
    );
    service.reload(
        Revision::new(4),
        sending(
            Some(tadoru_core::SendBits { v4: 16, v6: 56 }),
            "192.0.2.0/24",
        ),
    );
    assert_ne!(service.cache_generation(), moved, "another number of bits");
}

/// None of the serve-stale settings moves the cache generation, because none of them changes
/// what a stored answer is.
#[tokio::test]
async fn the_stale_settings_do_not_move_the_cache_generation() {
    let service = DnsService::new().built_with(zoned_settings());
    let before = service.cache_generation();
    service.reload(
        Revision::new(2),
        Settings {
            stale_wait: Duration::ZERO,
            stale_reset_ttl: Ttl::new(300).unwrap(),
            ..settings_of(&service)
        },
    );
    assert_eq!(service.cache_generation(), before);
}

/// A change to `ecs_exclude` moves the cache generation, and the same list in another order
/// does not. Found by review.
#[tokio::test]
async fn changing_ecs_exclude_moves_the_cache_generation() {
    let delegations = Arc::new(resolver::Delegations::default());
    let walking = |excluded: &[&str]| {
        resolver::Iteration::new(
            resolver::UpstreamClient::new(),
            Arc::clone(&delegations),
            resolver::Limits::default(),
        )
        .with_subnet_exclusions(
            excluded
                .iter()
                .map(|suffix| Name::from_text(suffix).expect("a name"))
                .collect(),
        )
    };
    let service = DnsService::new().built_with(zoned_settings());
    let recursing = |excluded: &[&str]| Settings {
        walk: Some(WalkBase::Root(walking(excluded))),
        ..settings_of(&service)
    };
    service.reload(Revision::new(2), recursing(&["a.example", "b.example"]));
    let before = service.cache_generation();
    service.reload(Revision::new(3), recursing(&["b.example", "a.example"]));
    assert_eq!(service.cache_generation(), before, "the same list");
    service.reload(Revision::new(4), recursing(&["a.example"]));
    assert_ne!(service.cache_generation(), before, "a suffix left the list");
}

/// The DNSSEC policy and the note reach the policy the pipeline runs.
///
/// The validation reads them where a query is sent, through `Policy::forward_for`. This test
/// asserts the values arrive rather than what validation does with them.
#[tokio::test]
async fn the_dnssec_policy_and_the_note_reach_the_running_policy() {
    let (router, _keep) = fake_router([198, 51, 100, 42]).await;
    let insecure = tadoru_core::Dnssec::parse("insecure")
        .and_then(|policy| policy.with_note(String::from("the vendor's chain is broken")))
        .expect("insecure takes a note");
    let service = forwarding_suffixes(
        zoned(),
        vec![tadoru_core::Forward::new(
            Name::from_text("broken.example").expect("a name"),
            tadoru_core::Forwarder::Plain(router),
            Vec::new(),
            insecure,
            true,
        )],
        Vec::new(),
    );

    let policy = service.inner.policy.load();
    let name = Name::from_text("www.broken.example").expect("a name");
    let (forward, _) = policy.forward_for(&name).expect("the suffix covers it");
    assert_eq!(forward.dnssec().as_str(), "insecure");
    assert_eq!(forward.note(), Some("the vendor's chain is broken"));

    // A name no suffix covers has no forward to read a policy from.
    let outside = Name::from_text("example.com").expect("a name");
    assert!(policy.forward_for(&outside).is_none());
}
