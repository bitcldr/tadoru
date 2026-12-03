//! The names under `resolver.arpa`: the designation of this node and what blocking does to its
//! target.

use super::*;

/// A recursion list of the ranges written here.
fn listing(ranges: &[&str]) -> tadoru_core::Recursion {
    allowing(
        ranges
            .iter()
            .map(|text| {
                dns_proto::IpNet::parse(text).unwrap_or_else(|| panic!("{text} is a range"))
            })
            .collect(),
    )
}

/// SVCB at `_dns.resolver.arpa` answers the set of the address the query arrived on: the DoT
/// and the DoH records, the address record of the target in the additional section, and AA.
#[tokio::test]
async fn the_designation_answers_the_set_of_the_address_asked() {
    let service = designating(with_dead_upstream(service()).await);
    let message = answer_from(&service, &query_for(DESIGNATION, RecordType::SVCB)).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(message.flags.authoritative());
    let types: Vec<RecordType> = message.answers.iter().map(Record::record_type).collect();
    assert_eq!(types, [RecordType::SVCB, RecordType::SVCB]);
    let [additional] = message.additionals.as_slice() else {
        panic!("one additional record: {:?}", message.additionals);
    };
    assert_eq!(additional.name, Name::from_text("dns.example.net").unwrap());
    assert_eq!(additional.rdata, RData::A("192.0.2.53".parse().unwrap()));
}

/// A query that arrives on a plain address with no set, another type at the same name, and a
/// client outside `encrypted_allow_recursion` each get NODATA.
#[tokio::test]
async fn the_designation_answers_nodata_outside_its_conditions() {
    let service = designating(with_dead_upstream(service()).await);
    let elsewhere = context(Transport::Udp).with_arrived_on("192.0.2.54:53".parse().unwrap());
    let mut out = Vec::new();
    let outcome = service
        .handle(
            &query_for(DESIGNATION, RecordType::SVCB),
            elsewhere,
            &mut out,
        )
        .await;
    assert_eq!(outcome, Response::Answered);
    assert_nodata(&Message::parse(&out).unwrap(), "another plain address");

    let a = answer_from(&service, &query_for(DESIGNATION, RecordType::A)).await;
    assert_nodata(&a, "type A");

    service.reload(
        Revision::new(3),
        Settings {
            encrypted_recursion: listing(&["10.0.0.0/8"]),
            ..settings_of(&service)
        },
    );
    let outside = answer_from(&service, &query_for(DESIGNATION, RecordType::SVCB)).await;
    assert_nodata(&outside, "a client outside the encrypted list");
}

/// A NODATA under `resolver.arpa` lives 300 seconds, the lifetime of the records, so a client
/// that asked before the endpoints were named sees them within five minutes.
#[tokio::test]
async fn the_nodata_of_resolver_arpa_lives_as_long_as_the_records() {
    let service = designating(with_dead_upstream(service()).await);
    let a = answer_from(&service, &query_for(DESIGNATION, RecordType::A)).await;
    let RData::Soa(soa) = &a.authorities[0].rdata else {
        panic!("the SOA of the zone");
    };
    assert_eq!(a.authorities[0].ttl, Ttl::new(300).unwrap());
    assert_eq!(soa.minimum, 300);
}

/// While no certificate serves, the designation names no listener, and it names them again
/// once one serves, with no revision between.
#[tokio::test]
async fn the_designation_waits_for_a_certificate() {
    let service = designating(with_dead_upstream(service()).await);
    let serves = Arc::new(std::sync::atomic::AtomicBool::new(false));
    service.reload(
        Revision::new(3),
        Settings {
            certificate_serves: Some(Arc::clone(&serves)),
            ..settings_of(&service)
        },
    );
    let query = query_for(DESIGNATION, RecordType::SVCB);
    assert_nodata(
        &answer_from(&service, &query).await,
        "no certificate serves",
    );
    serves.store(true, std::sync::atomic::Ordering::Release);
    assert_eq!(answer_from(&service, &query).await.answers.len(), 2);
}

/// A client inside `encrypted_allow_recursion` and outside `allow_recursion` asks over plain
/// DNS and gets NODATA. That answer of a built-in zone counts in the table of strangers too:
/// past a limit of one, the next two are the empty answer with TC set.
#[tokio::test]
async fn a_client_outside_the_plain_list_gets_nodata_and_counts_as_a_stranger() {
    let service = designating(with_dead_upstream(service()).await);
    service.reload(
        Revision::new(3),
        Settings {
            recursion: listing(&["10.0.0.0/8"]),
            rates: tadoru_core::RateLimits::new(1, Vec::new()).with_strangers(1, 0),
            ..settings_of(&service)
        },
    );
    let message = answer_from(&service, &query_for(DESIGNATION, RecordType::SVCB)).await;
    assert_nodata(&message, "outside the plain list");
    for sent in 1..3 {
        let message = answer_from(&service, &query_for(DESIGNATION, RecordType::SVCB)).await;
        assert_eq!(message.rcode(), Rcode::NOERROR, "query {sent}");
        assert!(message.flags.truncated(), "query {sent}");
        assert!(message.answers.is_empty() && message.authorities.is_empty());
    }
}

/// A blocklist that holds `resolver.arpa` changes no answer under it: the designation still
/// answers, and so does the NODATA of the zone where no designation, no set, another type or
/// a client outside the encrypted list sends the query there.
#[tokio::test]
async fn a_blocklist_entry_for_resolver_arpa_changes_no_answer() {
    let blocked = || async {
        designating(
            with_dead_upstream(blocking(&["resolver.arpa"], &["resolver.arpa"], &[], &[])).await,
        )
    };
    let service = blocked().await;
    let records = answer_from(&service, &query_for(DESIGNATION, RecordType::SVCB)).await;
    assert_eq!(records.answers.len(), 2, "the designation still answers");

    let none = blocked().await;
    none.reload(
        Revision::new(3),
        Settings {
            designation: None,
            ..settings_of(&none)
        },
    );
    let answer = answer_from(&none, &query_for(DESIGNATION, RecordType::SVCB)).await;
    assert_nodata(&answer, "no designation");

    let other = blocked().await;
    let elsewhere = context(Transport::Udp).with_arrived_on("192.0.2.54:53".parse().unwrap());
    let mut out = Vec::new();
    other
        .handle(
            &query_for(DESIGNATION, RecordType::SVCB),
            elsewhere,
            &mut out,
        )
        .await;
    assert_nodata(&Message::parse(&out).unwrap(), "no set");

    let a = answer_from(&service, &query_for(DESIGNATION, RecordType::A)).await;
    assert_nodata(&a, "a type other than SVCB");

    service.reload(
        Revision::new(3),
        Settings {
            encrypted_recursion: listing(&["10.0.0.0/8"]),
            ..settings_of(&service)
        },
    );
    let outside = answer_from(&service, &query_for(DESIGNATION, RecordType::SVCB)).await;
    assert_nodata(&outside, "a client outside the encrypted list");
}

/// A client asks on the plain address A, follows the records, looks up the TargetName, and
/// connects to A. It keeps its group, its blocking and its DNS.
///
/// Two plain addresses, A and B, each with a DoT listener, and a local answer of A. An
/// `arrived_on` selector puts A in the group `kids`, which blocks `ads.example`, and B in the
/// default group, which blocks nothing. Every address the client meets on its way names A.
#[tokio::test]
async fn a_client_that_follows_the_records_keeps_its_group() {
    let a: std::net::IpAddr = "192.0.2.53".parse().unwrap();
    let b: std::net::IpAddr = "192.0.2.54".parse().unwrap();
    let service = grouped(&["ads.example"], &[], |key| {
        vec![Group {
            name: group("kids"),
            sources: vec![key],
            ..Group::default()
        }]
    })
    .with_upstreams(vec![fake_upstream([203, 0, 113, 7]).await]);
    let mut clients = tadoru_core::Clients::default();
    let on_a = clients
        .add(
            ClientName::new("lan-a").unwrap(),
            tadoru_core::GroupId::at(1).unwrap(),
        )
        .unwrap();
    clients.claim_arrived_on(a, on_a).unwrap();
    let zones = served_zones_from(&[(
        "home",
        "home.arpa",
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
         dns IN A 192.0.2.53\n",
    )]);
    let target = Name::from_text("dns.home.arpa").unwrap();
    let listening = |address| designation::Listening {
        address,
        dot: vec![853],
        https: Vec::new(),
        doq: Vec::new(),
        http3: Vec::new(),
    };
    let [answered] = designation::local_answer(&zones, &target)[..] else {
        panic!("one local address");
    };
    let built = designation::Designation::new(&target, &[listening(a), listening(b)], "/")
        .keeping(answered);
    service.reload(
        Revision::new(2),
        Settings {
            designation: built,
            encrypted_recursion: everybody(),
            clients: Arc::new(clients),
            zones,
            ..settings_of(&service)
        },
    );
    let ask = |arrived_on: &str, transport, name: &'static [u8], qtype| {
        let ctx = context(transport).with_arrived_on(arrived_on.parse().unwrap());
        let service = &service;
        async move {
            let mut out = Vec::new();
            service.handle(&query_for(name, qtype), ctx, &mut out).await;
            Message::parse(&out).unwrap().into_owned()
        }
    };

    // The records, asked on A: the hint and the additional record name A.
    let records = ask(
        "192.0.2.53:53",
        Transport::Udp,
        DESIGNATION,
        RecordType::SVCB,
    )
    .await;
    let RData::Svcb(read) = &records.answers[0].rdata else {
        panic!("an SVCB record");
    };
    assert_eq!(read.target(), &target);
    assert!(read.params().contains(&dns_proto::SvcParam::Ipv4Hint(vec![
        "192.0.2.53".parse().unwrap()
    ])));
    assert_eq!(
        records.additionals[0].rdata,
        RData::A("192.0.2.53".parse().unwrap())
    );

    // The TargetName, looked up again on A, answers A.
    let looked_up = ask(
        "192.0.2.53:53",
        Transport::Udp,
        b"\x03dns\x04home\x04arpa\x00",
        RecordType::A,
    )
    .await;
    assert_eq!(
        looked_up.answers[0].rdata,
        RData::A("192.0.2.53".parse().unwrap())
    );

    // Over DoT on A, the group is the same: the blocked name stays blocked, and the rest
    // resolves.
    let blocked = ask(
        "192.0.2.53:853",
        Transport::Tls,
        b"\x03ads\x07example\x00",
        RecordType::A,
    )
    .await;
    assert_eq!(
        blocked.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED)
    );
    let resolved = ask(
        "192.0.2.53:853",
        Transport::Tls,
        b"\x03www\x07example\x00",
        RecordType::A,
    )
    .await;
    assert_eq!(resolved.answers[0].rdata, RData::A([203, 0, 113, 7].into()));

    // On B, the records name nothing, and the group there blocks nothing: that move is the one
    // the local answer of one address stops.
    let none = ask(
        "192.0.2.54:53",
        Transport::Udp,
        DESIGNATION,
        RecordType::SVCB,
    )
    .await;
    assert!(none.answers.is_empty());
    let unblocked = ask(
        "192.0.2.54:853",
        Transport::Tls,
        b"\x03ads\x07example\x00",
        RecordType::A,
    )
    .await;
    assert_eq!(
        unblocked.answers[0].rdata,
        RData::A([203, 0, 113, 7].into())
    );
}

/// The transports of the records `message` answers with.
fn alpns(message: &Message<'_>) -> Vec<Vec<u8>> {
    message
        .answers
        .iter()
        .map(|record| {
            let RData::Svcb(read) = &record.rdata else {
                panic!("an SVCB record");
            };
            match &read.params()[0] {
                dns_proto::SvcParam::Alpn(ids) => ids[0].to_vec(),
                other => panic!("alpn first: {other:?}"),
            }
        })
        .collect()
}

/// A discovery query is logged with the policy the blocking test of its TargetName met: the
/// switch off reads `disabled`, a client in the bypass list reads `bypassed`, and the rest read
/// `applied`.
#[tokio::test]
async fn a_discovery_row_names_the_policy_it_met() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let switch = Arc::new(ArcSwap::from_pointee(tadoru_core::Switch::OffUntilRestart));
    let service = designating(
        blocking(&["ads.example.com"], &[], &[], &["192.0.2.9"])
            .with_switch(Arc::clone(&switch))
            .with_query_log(telemetry.log.clone()),
    );
    let query = query_for(DESIGNATION, RecordType::SVCB);
    answer_from(&service, &query).await;
    switch.store(Arc::new(tadoru_core::Switch::On));
    answer_from(&service, &query).await;
    answer_as(&service, &query, "192.0.2.9").await;
    // Newest first.
    let rows = wait_for_rows(&telemetry.store, 3);
    let policies: Vec<_> = rows.iter().map(|row| row.policy).collect();
    assert_eq!(
        policies,
        [
            query_log::PolicyState::Bypassed,
            query_log::PolicyState::Applied,
            query_log::PolicyState::Disabled,
        ]
    );
}

/// A group that blocks the TargetName gets NODATA, and another group gets the set.
#[tokio::test]
async fn a_group_that_blocks_the_target_gets_nodata() {
    let service = designating(grouped(&["dns.example.net"], &[], |key| {
        vec![Group {
            name: group("kids"),
            sources: vec![key],
            ..Group::default()
        }]
    }));
    let query = query_for(DESIGNATION, RecordType::SVCB);
    assert_nodata(&answer_as(&service, &query, "192.0.2.10").await, "kids");
    assert_eq!(
        answer_as(&service, &query, "192.0.2.1").await.answers.len(),
        2
    );
}

/// A rule that blocks the TargetName for AAAA alone gives NODATA, and so does one for A alone,
/// because the client looks up both.
#[tokio::test]
async fn a_rule_for_one_address_type_of_the_target_gives_nodata() {
    for qtype in [RecordType::AAAA, RecordType::A] {
        let kids = group("kids");
        let service = designating(grouped(&[], &[], |_| {
            let mut only = rule(r"^dns\.example\.net$", blocklist::Action::Block);
            only.qtype = Some(vec![qtype]);
            vec![Group {
                name: kids.clone(),
                patterns: patterns_of(&[only], &kids),
                ..Group::default()
            }]
        }));
        let answer = answer_as(
            &service,
            &query_for(DESIGNATION, RecordType::SVCB),
            "192.0.2.10",
        )
        .await;
        assert_nodata(&answer, &format!("a rule for {qtype}"));
    }
}

/// A blocklist refresh that adds the TargetName changes the next answer.
#[tokio::test]
async fn a_refresh_that_adds_the_target_changes_the_next_answer() {
    let id = blocklist::SourceId::new("ours").unwrap();
    let inputs = blocklist::Checksum::new([7u8; 32]);
    let compiled = |names: &[&str]| {
        let (rules, counts) = rules_of(names, &[]);
        Arc::new(
            blocklist::Sources::empty().with(Arc::new(blocklist::Compiled {
                id: id.clone(),
                rules,
                scope: blocklist::Exceptions::Source,
                counts,
                inputs,
            })),
        )
    };
    let held = Arc::new(ArcSwap::new(compiled(&["ads.example"])));
    let service = service().with_sources(Arc::clone(&held));
    service.reload(
        Revision::new(1),
        Settings {
            groups: Arc::new(Groups::new(
                Group {
                    sources: vec![blocklist::SourceKey::new(id.clone(), inputs)],
                    ..Group::default()
                },
                Vec::new(),
            )),
            ..settings()
        },
    );
    let service = designating(service);
    let query = query_for(DESIGNATION, RecordType::SVCB);
    assert_eq!(answer_from(&service, &query).await.answers.len(), 2);
    held.store(compiled(&["ads.example", "dns.example.net"]));
    assert_nodata(&answer_from(&service, &query).await, "after the refresh");
}

/// A client in `http_trust` gets the DoT record and no DoH record. A client in
/// `proxy_protocol_from` gets NODATA, because every listener wants a PROXY header from it.
#[tokio::test]
async fn a_relay_loses_the_records_it_cannot_follow() {
    let service = designating(service());
    service.reload(
        Revision::new(3),
        Settings {
            http_trust: crate::tests::access_list(&["192.0.2.1"]),
            ..settings_of(&service)
        },
    );
    let query = query_for(DESIGNATION, RecordType::SVCB);
    assert_eq!(
        alpns(&answer_from(&service, &query).await),
        [b"dot".to_vec()]
    );
    assert_eq!(
        alpns(&answer_as(&service, &query, "192.0.2.2").await),
        [b"dot".to_vec(), b"h2".to_vec()]
    );

    // A load balancer at 192.0.2.40 names a client that is itself in the list.
    service.reload(
        Revision::new(4),
        Settings {
            http_trust: tadoru_core::AccessList::default(),
            proxy_protocol_from: vec![dns_proto::IpNet::parse("192.0.2.0/24").unwrap()],
            ..settings_of(&service)
        },
    );
    let ctx = context(Transport::Udp)
        .with_client(crate::tests::peer("192.0.2.40:4000".parse().unwrap()))
        .with_relays(Relays::Ip {
            proxy_header: true,
            http: None,
        })
        .with_client_address("192.0.2.41".parse().unwrap())
        .unwrap();
    let mut out = Vec::new();
    service.handle(&query, ctx, &mut out).await;
    assert_nodata(
        &Message::parse(&out).unwrap(),
        "a client in proxy_protocol_from",
    );
}

/// The discovery reads the deny entries of `http_trust` as the listeners do. A
/// client that the list allows is a proxy, and gets no DoH record. A client that a deny entry
/// takes out of the range is a client to the DoH listener, and gets both records, as a client
/// outside the list does.
#[tokio::test]
async fn a_denied_proxy_keeps_the_records_of_doh() {
    let service = designating(service());
    service.reload(
        Revision::new(3),
        Settings {
            http_trust: crate::tests::access_list(&["192.0.2.0/24", "!192.0.2.1"]),
            ..settings_of(&service)
        },
    );
    let query = query_for(DESIGNATION, RecordType::SVCB);
    let both = [b"dot".to_vec(), b"h2".to_vec()];
    assert_eq!(alpns(&answer_from(&service, &query).await), both, "denied");
    assert_eq!(
        alpns(&answer_as(&service, &query, "192.0.2.2").await),
        [b"dot".to_vec()],
        "allowed"
    );
    assert_eq!(
        alpns(&answer_as(&service, &query, "198.51.100.2").await),
        both,
        "outside"
    );
}

/// `dns_designation_answers_total` counts the answers that name the endpoints, by transport,
/// and not the NODATA of the zone.
#[test]
fn the_counter_counts_the_answers_that_name_endpoints() {
    let tally = browsing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let service = designating(service());
            let svcb = query_for(DESIGNATION, RecordType::SVCB);
            assert_eq!(answer_from(&service, &svcb).await.answers.len(), 2);
            let a = query_for(DESIGNATION, RecordType::A);
            assert!(answer_from(&service, &a).await.answers.is_empty());
        });
    });
    assert_eq!(
        tally.of(telemetry::DESIGNATION_ANSWERS, Some(("transport", "udp"))),
        1
    );
}
