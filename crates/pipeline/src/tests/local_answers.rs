//! The answers this server makes itself: additionals, DNAME, cuts and referrals, local aliases and
//! built-in names.

use super::*;

/// A DS query for `home.arpa` with the DNSSEC OK bit set leaves this server.
///
/// RFC 8375 section 4 item B: that question must get the real answer, with the records that
/// prove no DS record exists. The proof lives in the `arpa` zone, so the served zone cannot
/// write it. Every other question for the name stays here, which
/// the second half asserts.
#[tokio::test]
async fn a_ds_query_for_home_arpa_with_dnssec_ok_goes_upstream() {
    let upstream = fake_upstream([198, 51, 100, 7]).await;
    let service = forwarding_suffixes(served_zones_from(&[]), Vec::new(), vec![upstream]);

    // With the bit, it reaches the upstream, which answers this test's address.
    let query = query_with_dnssec_ok(b"\x04home\x04arpa\x00", RecordType::DS);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
    assert!(
        !message.flags.authoritative(),
        "the answer came from the upstream"
    );

    // Without the bit, the served zone answers, and it holds no DS record.
    let query = query_for(b"\x04home\x04arpa\x00", RecordType::DS);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::NOERROR, "the apex exists");
    assert!(message.answers.is_empty(), "and holds no DS record");
    assert!(message.flags.authoritative(), "this server holds the zone");

    // And a name under it keeps its own answer, bit or no bit. The exception is the one name.
    let query = query_with_dnssec_ok(b"\x03nas\x04home\x04arpa\x00", RecordType::DS);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::NXDOMAIN);
    assert!(message.flags.authoritative());
}

/// The recursion list applies to that DS query, because it leaves the machine.
#[tokio::test]
async fn a_client_outside_the_list_is_refused_for_the_home_arpa_ds_query() {
    let upstream = fake_upstream([198, 51, 100, 7]).await;
    let service = service().with_upstreams(vec![upstream]);
    let settings = Settings {
        zones: served_zones_from(&[]),
        recursion: tadoru_core::Recursion::default(),
        ..settings_of(&service)
    };
    let service = service.built_with(settings);
    let query = query_with_dnssec_ok(b"\x04home\x04arpa\x00", RecordType::DS);

    let outside = context(Transport::Udp).with_client(crate::tests::peer(
        "198.51.100.9:53535".parse().expect("valid address"),
    ));
    let mut out = Vec::new();
    service.handle(&query, outside, &mut out).await;
    assert_eq!(
        Message::parse(&out).unwrap().rcode(),
        Rcode::REFUSED,
        "a stranger does not get this server to ask the arpa zone for them"
    );
}

/// Each name of the chain is routed with the client's DO bit, not the one that a route that
/// validates sends. A DS question for `home.arpa` with DO set goes upstream (RFC 8375 section
/// 4), and without it a zone at `home.arpa` answers. So where that zone is stopped, a client
/// without DO whose chain enters it gets SERVFAIL: a resolution, an answer from the cache with
/// RD clear, and a chase out of a local alias. A client with DO gets the chain. The zone served
/// is the control. The chain is Secure up to `home.arpa`, which a negative trust anchor for
/// `arpa` makes Insecure, so no failure of validation hides the guard.
#[tokio::test]
async fn the_guard_routes_by_the_do_bit_of_the_client() {
    let text = "$TTL 300\n\
                @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @  IN NS  ns.example.test.\n";
    let local = "$TTL 300\n\
                 @   IN SOA ns.home.test. admin.home.test. ( 1 3600 600 604800 300 )\n\
                 @   IN NS  ns.home.test.\n\
                 ns  IN A   192.0.2.54\n\
                 out IN CNAME www.example.\n";
    let zones = zones_from(&[
        ("home-arpa", "home.arpa.", text),
        ("home-test", "home.test.", local),
    ]);
    let id = zone::ZoneId::new("home-arpa").expect("an id this test wrote");
    let stopped = Arc::new(zones.with_stopped(&[(id, Arc::from("damaged"))]));
    assert!(
        stopped
            .covering_in(&name_of("home.arpa"), zone::Origin::Operator)
            .is_some_and(|zone| zone.stopped().is_some()),
        "the stop took"
    );
    let ds = query_for(&wire_of("www.example"), RecordType::DS);
    let mut quiet = ds.clone();
    quiet[2] &= !0x01;
    let chased = query_for(&wire_of("out.home.test"), RecordType::DS);
    let with_do = query_with_dnssec(&wire_of("www.example"), RecordType::DS);
    for (zones, plain, chase) in [
        (zones, (Rcode::NOERROR, 2), (Rcode::NOERROR, 3)),
        (stopped, (Rcode::SERVFAIL, 0), (Rcode::SERVFAIL, 1)),
    ] {
        let root = resolver::testing::Signed::around_now(".");
        let example = resolver::testing::Signed::around_now("example");
        let mut table = std::collections::HashMap::new();
        table.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
        let delegation = root.sign(vec![example.ds()]);
        table.insert(("example.".to_string(), RecordType::DS), delegation);
        table.insert(
            ("example.".to_string(), RecordType::DNSKEY),
            example.key_set(),
        );
        // The DS set at the end of the chain, unsigned under the negative anchor, so the
        // cache holds the whole answer.
        let mut chain = example.sign(vec![alias("www.example", "home.arpa")]);
        chain.push(Record {
            name: name_of("home.arpa"),
            ..example.ds()
        });
        table.insert(("www.example.".to_string(), RecordType::DS), chain);
        let (upstream, _) = scripted_upstream(table).await;
        let validator = validating(root.anchor());
        let until = std::time::SystemTime::now() + Duration::from_secs(3_600);
        let anchor = tadoru_core::NegativeAnchor::new(name_of("arpa"), until, None, true);
        let anchors = tadoru_core::NegativeAnchors::new(vec![anchor]);
        validator.negative.store(Arc::new(anchors));
        let service = DnsService::new().built_with(Settings {
            forwarding: Forwarding::to(vec![upstream]),
            dnssec: Some(validator),
            zones,
            rebinding: tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
            ..settings()
        });
        for (query, expected, case) in [
            (&ds, plain, "a resolution"),
            (&quiet, plain, "the cache with RD clear"),
            (&chased, chase, "a chase"),
        ] {
            let message = answer_from(&service, query).await;
            assert_eq!(sized(&message), expected, "{case}");
        }
        assert_eq!(
            answer_from(&service, &with_do).await.rcode(),
            Rcode::NOERROR,
            "DO"
        );
    }
}

/// The check of rebinding reads a name under `resolver.arpa` in the built-in zone, as the query
/// path answers it, ahead of a zone of an operator's at `arpa` and a `[[forward]]` for `arpa`.
/// So the private address that the zone at `arpa` holds there leads nowhere, and neither does
/// the forward that may answer private addresses. A name of the zone, and a name of the
/// forward, outside `resolver.arpa` are the controls, and they are refused.
#[tokio::test]
async fn the_check_of_rebinding_reads_resolver_arpa_in_the_built_in_zone() {
    let arpa = "$TTL 300\n\
                @             IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @             IN NS  ns.example.test.\n\
                _dns.resolver IN A   192.168.1.1\n\
                inside        IN A   192.168.1.1\n";
    let (router, _) = answering_upstream(Vec::new()).await;
    let router = socket_at(&router.addresses()[0]);
    let cases = [
        (
            zones_from(&[("arpa", "arpa.", arpa)]),
            None,
            "_dns.resolver.arpa",
            Rcode::NOERROR,
        ),
        (
            zones_from(&[("arpa", "arpa.", arpa)]),
            None,
            "inside.arpa",
            Rcode::SERVFAIL,
        ),
        (
            zones_from(&[]),
            Some(router),
            "foo.resolver.arpa",
            Rcode::NOERROR,
        ),
        (zones_from(&[]), Some(router), "foo.arpa", Rcode::SERVFAIL),
    ];
    for (zones, forward, target, rcode) in cases {
        let (upstream, _) = answering_upstream(vec![alias("www.example.com", target)]).await;
        let service = service();
        service.reload(
            Revision::new(1),
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                forwards: tadoru_core::Forwards::of(
                    forward
                        .map(|to| forward_to_router("arpa", to))
                        .into_iter()
                        .collect(),
                ),
                zones,
                rebinding: tadoru_core::Rebinding::new(true, Vec::new(), Vec::new(), Vec::new()),
                ..settings()
            },
        );
        let query = query_for(&wire_of("www.example.com"), RecordType::A);
        assert_eq!(
            answer_from(&service, &query).await.rcode(),
            rcode,
            "{target}"
        );
    }
}

/// An ANY answer at an apex that is its own server holds the address set already, so the
/// additional section does not repeat it. Found by review.
#[tokio::test]
async fn an_any_answer_does_not_repeat_its_own_addresses() {
    let text = "$TTL 300\n\
                @ IN SOA example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @ IN NS  example.test.\n\
                @ IN A   192.168.1.1\n";
    let service = serving(
        zones_from(&[("example-test", "example.test.", text)]),
        Vec::new(),
    );
    let query = query_for(b"\x07example\x04test\x00", RecordType::ANY);

    let message = answer_over_tcp(&service, &query).await;

    assert_eq!(message.answers.len(), 3);
    assert!(message.additionals.is_empty(), "{:?}", message.additionals);
}

/// The addresses of an MX target in the zone go in the additional section, and those of a
/// target in another zone of this server do not.
#[tokio::test]
async fn an_mx_answer_carries_the_addresses_of_its_target_in_the_same_zone() {
    let text = "$TTL 300\n\
                @    IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @    IN NS  ns.example.test.\n\
                ns   IN A   192.168.1.1\n\
                mail IN A   192.168.1.25\n\
                mail IN AAAA 2001:db8::25\n\
                @    IN MX  10 mail.example.test.\n\
                @    IN MX  10 mx.other.test.\n";
    let other = "$TTL 300\n\
                 @    IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                 @    IN NS  ns.example.test.\n\
                 mx   IN A   192.168.2.25\n";
    let zones = Arc::new(
        zone::Zones::new(
            vec![
                zone::Zone::read(
                    zone::ZoneId::new("example-test").expect("an id"),
                    Name::from_text("example.test.").expect("a name"),
                    text,
                )
                .expect("the zone"),
                zone::Zone::read(
                    zone::ZoneId::new("other-test").expect("an id"),
                    Name::from_text("other.test.").expect("a name"),
                    other,
                )
                .expect("the other zone"),
            ],
            zone::Served::Upstream,
        )
        .expect("two zones"),
    );
    let service = serving(zones, Vec::new());
    let query = query_for(b"\x07example\x04test\x00", RecordType::MX);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.answers.len(), 2);
    let additionals: Vec<String> = message
        .additionals
        .iter()
        .map(|record| format!("{} {}", record.name, record.rdata))
        .collect();
    assert_eq!(
        additionals,
        [
            "mail.example.test. 192.168.1.25",
            "mail.example.test. 2001:db8::25"
        ]
    );
}

/// An HTTPS answer carries what its target holds (RFC 9460 section 4.1): the addresses and the
/// HTTPS records of a named target, the addresses of the owner for a target of `.` in
/// ServiceMode, and nothing for a target of `.` in AliasMode. A target that is an alias adds
/// its CNAME and what the end of the chain holds.
#[tokio::test]
async fn an_https_answer_carries_what_its_target_holds() {
    let text = "$TTL 300\n\
                @     IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @     IN NS  ns.example.test.\n\
                ns    IN A   192.168.1.1\n\
                @     IN A   192.168.1.80\n\
                @     IN AAAA 2001:db8::80\n\
                @     IN HTTPS 1 . alpn=h2\n\
                www   IN HTTPS 1 svc.example.test. alpn=h2\n\
                svc   IN A   192.168.1.81\n\
                svc   IN HTTPS 1 . alpn=h3\n\
                alias IN HTTPS 0 svc.example.test.\n\
                gone  IN HTTPS 0 .\n\
                away  IN HTTPS 1 cdn.example.net. alpn=h2\n\
                via   IN HTTPS 1 svc-alias.example.test. alpn=h2\n\
                svc-alias IN CNAME svc\n\
                two   IN HTTPS 1 svc-alias.example.test. alpn=h2\n\
                two   IN HTTPS 2 svc-other.example.test. alpn=h2\n\
                svc-other IN CNAME svc\n\
                old   IN DNAME new.example.test.\n\
                host.new IN A 192.168.1.82\n\
                mapped IN HTTPS 1 host.old.example.test. alpn=h2\n\
                back  IN HTTPS 1 home.example.test. alpn=h2\n\
                home  IN CNAME back\n\
                loop  IN CNAME svc2\n\
                svc2  IN HTTPS 1 loop.example.test. alpn=h2\n";
    let service = serving(
        zones_from(&[("example-test", "example.test.", text)]),
        Vec::new(),
    );
    for (asked, expected) in [
        (
            &b"\x07example\x04test\x00"[..],
            &["example.test. 192.168.1.80", "example.test. 2001:db8::80"][..],
        ),
        (
            b"\x03www\x07example\x04test\x00",
            &[
                "svc.example.test. 192.168.1.81",
                "svc.example.test. 1 . alpn=h3",
            ],
        ),
        (
            b"\x05alias\x07example\x04test\x00",
            &[
                "svc.example.test. 192.168.1.81",
                "svc.example.test. 1 . alpn=h3",
            ],
        ),
        (b"\x04gone\x07example\x04test\x00", &[]),
        // A target that is an alias: the CNAME, then what its target holds.
        (
            b"\x03via\x07example\x04test\x00",
            &[
                "svc-alias.example.test. svc.example.test.",
                "svc.example.test. 192.168.1.81",
                "svc.example.test. 1 . alpn=h3",
            ],
        ),
        // Two aliases that end at one host add its records once.
        (
            b"\x03two\x07example\x04test\x00",
            &[
                "svc-alias.example.test. svc.example.test.",
                "svc.example.test. 192.168.1.81",
                "svc.example.test. 1 . alpn=h3",
                "svc-other.example.test. svc.example.test.",
            ],
        ),
        // A chain back to the owner adds its CNAME, and not the set the answer holds.
        (
            b"\x04back\x07example\x04test\x00",
            &["home.example.test. back.example.test."],
        ),
        // The answer holds the CNAME and the set already, so nothing repeats.
        (b"\x04loop\x07example\x04test\x00", &[]),
        // A target below a DNAME: the DNAME, the CNAME it makes, and the mapped host.
        (
            b"\x06mapped\x07example\x04test\x00",
            &[
                "old.example.test. new.example.test.",
                "host.old.example.test. host.new.example.test.",
                "host.new.example.test. 192.168.1.82",
            ],
        ),
        (b"\x04away\x07example\x04test\x00", &[]),
    ] {
        let query = query_for(asked, RecordType::HTTPS);
        let message = answer_from(&service, &query).await;
        assert!(!message.answers.is_empty(), "{message:?}");
        let additionals: Vec<String> = message
            .additionals
            .iter()
            .map(|record| format!("{} {}", record.name, record.rdata))
            .collect();
        assert_eq!(additionals, expected, "{:?}", message.answers);
    }
}

/// A name below a DNAME owner answers with the DNAME, the CNAME it makes with the lifetime of
/// the DNAME, and the data of the mapped name (RFC 6672 section 3.1), with AA set.
#[tokio::test]
async fn a_name_below_a_dname_is_answered_through_the_mapping() {
    let service = serving(dname_zone("example.test."), Vec::new());
    let query = query_for(b"\x03nas\x03old\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(message.flags.authoritative());
    let answers: Vec<String> = message
        .answers
        .iter()
        .map(|record| format!("{} {} {}", record.name, record.ttl.seconds(), record.rdata))
        .collect();
    assert_eq!(
        answers,
        [
            "old.example.test. 600 example.test.",
            "nas.old.example.test. 600 nas.example.test.",
            "nas.example.test. 300 192.168.1.10"
        ]
    );
}

/// A mapping past 255 octets is YXDOMAIN, with the DNAME in the answer (RFC 6672 section 2.2).
#[tokio::test]
async fn a_mapping_too_long_for_a_name_is_yxdomain() {
    let target = format!(
        "{}.{}.{}.{}.example.test.",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(40)
    );
    let service = serving(dname_zone(&target), Vec::new());
    let mut query_name = vec![20u8];
    query_name.extend_from_slice(&[b'x'; 20]);
    query_name.extend_from_slice(b"\x03old\x07example\x04test\x00");
    let query = query_for(&query_name, RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::YXDOMAIN);
    assert_eq!(message.answers.len(), 1);
    assert_eq!(message.answers[0].record_type(), RecordType::DNAME);
}

/// A name below a cut gets a referral (RFC 1034 section 4.3.2 step 3b): AA clear, no
/// answer, the NS set in the authority section, the glue inside the cut first, then the
/// address the zone holds as data for its other server.
#[tokio::test]
async fn a_name_below_a_cut_gets_a_referral() {
    let service = serving(cut_zone(""), Vec::new());
    let query = query_for(b"\x03www\x03lab\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(
        !message.flags.authoritative(),
        "the zone below answers for the name"
    );
    assert!(!message.flags.truncated());
    assert!(message.answers.is_empty());
    let servers: Vec<String> = message
        .authorities
        .iter()
        .map(|record| format!("{} {}", record.name, record.rdata))
        .collect();
    assert_eq!(
        servers,
        [
            "lab.example.test. ns.lab.example.test.",
            "lab.example.test. ns.example.test."
        ]
    );
    let addresses: Vec<String> = message
        .additionals
        .iter()
        .map(|record| format!("{} {}", record.name, record.rdata))
        .collect();
    assert_eq!(
        addresses,
        [
            "ns.lab.example.test. 192.168.5.2",
            "ns.example.test. 192.168.1.1"
        ]
    );
}

/// A DS question at a cut answers from the zone above it, which holds the DS set of the cut,
/// with AA set (RFC 4035 section 5). This one holds none, so the answer is NODATA with the SOA
/// of the parent. Where this server holds the child zone too, the DS question for its apex goes
/// to the parent as well.
#[tokio::test]
async fn a_ds_question_at_a_cut_is_answered_by_the_parent() {
    let child = "$TTL 300\n\
                 @ IN SOA ns.lab.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                 @ IN NS  ns.lab.example.test.\n\
                 ns IN A  192.168.5.2\n";
    let parent = cut_zone("");
    let both = Arc::new(
        zone::Zones::new(
            vec![
                parent.iter().next().expect("the parent").clone(),
                zone::Zone::read(
                    zone::ZoneId::new("lab").expect("an id"),
                    Name::from_text("lab.example.test.").expect("a name"),
                    child,
                )
                .expect("the child"),
            ],
            zone::Served::Upstream,
        )
        .expect("two zones"),
    );
    for zones in [parent, both] {
        let service = serving(zones, Vec::new());
        let query = query_for(b"\x03lab\x07example\x04test\x00", RecordType::DS);
        let message = answer_from(&service, &query).await;
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert!(message.flags.authoritative());
        assert!(message.answers.is_empty());
        assert_eq!(message.authorities.len(), 1);
        assert_eq!(
            message.authorities[0].name.to_string(),
            "example.test.",
            "the SOA of the parent"
        );
    }
}

/// A zone of this server between the child and the zone that delegates it holds no cut at the
/// child's apex. The route walks past it to the zone that does.
#[tokio::test]
async fn a_ds_question_skips_a_zone_between_the_child_and_its_cut() {
    const SOA: &str = "$TTL 300\n\
                       @ IN SOA ns.example.org. admin.example.org. ( 1 3600 600 604800 300 )\n\
                       @ IN NS ns.example.org.\n";
    let top = zone::Zone::read(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text("example.test.").expect("a name"),
        &format!("{SOA}a.b IN NS ns.example.org.\n"),
    )
    .expect("the zone with the cut");
    let read = |id: &str, apex: &str| {
        zone::Zone::read(
            zone::ZoneId::new(id).expect("an id"),
            Name::from_text(apex).expect("a name"),
            SOA,
        )
        .expect("a zone this test wrote")
    };
    let zones = Arc::new(
        zone::Zones::new(
            vec![
                top,
                read("between", "b.example.test."),
                read("child", "a.b.example.test."),
            ],
            zone::Served::Upstream,
        )
        .expect("three zones"),
    );
    let service = serving(zones, Vec::new());
    let query = query_for(b"\x01a\x01b\x07example\x04test\x00", RecordType::DS);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.authorities[0].name.to_string(), "example.test.");
}

/// Two zones with no cut between them: the child answers its own DS question with NODATA, as
/// for any child without a cut, because the parent holds no name at the child's apex.
#[tokio::test]
async fn a_ds_question_at_a_child_apex_without_a_cut_stays_with_the_child() {
    let parent = "$TTL 300\n\
                  @ IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                  @ IN NS  ns.example.test.\n\
                  ns IN A  192.168.1.1\n";
    let child = "$TTL 300\n\
                 @ IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                 @ IN NS  ns.example.test.\n";
    let zones = zones_from(&[
        ("example-test", "example.test.", parent),
        ("lab", "lab.example.test.", child),
    ]);
    let service = serving(zones, Vec::new());
    let query = query_for(b"\x03lab\x07example\x04test\x00", RecordType::DS);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.authorities[0].name.to_string(), "lab.example.test.");
}

/// A client that asks for recursion and gets it is never given a referral (RFC 1034 section
/// 4.3.1). Its query below a cut takes the route of a name no zone holds, and the answer is
/// not authoritative. The same query with RD clear gets the referral.
#[tokio::test]
async fn a_recursive_query_below_a_cut_gets_the_answer() {
    let (upstream, asked) =
        answering_upstream(vec![address_of("www.lab.example.test", [203, 0, 113, 7])]).await;
    let service = serving(cut_zone(""), vec![upstream]);
    let query = query_for(b"\x03www\x03lab\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(!message.flags.authoritative(), "the zone below answered");
    assert_eq!(message.answers.len(), 1);
    assert!(message.authorities.is_empty());

    let mut iterative = query.clone();
    iterative[2] &= !0x01;
    let message = answer_from(&service, &iterative).await;
    assert_eq!(asked.load(Ordering::SeqCst), 1, "a referral asks nobody");
    assert!(message.answers.is_empty());
    assert_eq!(message.authorities.len(), 2, "the NS set of the cut");
}

/// A local alias whose target sits below a cut: the alias stays in front, and the target is
/// chased through the route of a name no zone holds.
#[tokio::test]
async fn an_alias_into_a_cut_is_chased_for_a_recursive_client() {
    let (upstream, asked) =
        answering_upstream(vec![address_of("www.lab.example.test", [203, 0, 113, 7])]).await;
    let service = serving(
        cut_zone("files IN CNAME www.lab.example.test.\n"),
        vec![upstream],
    );
    let query = query_for(b"\x05files\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(message.answers.len(), 2);
    assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(message.answers[1].record_type(), RecordType::A);
    assert!(
        message.flags.authoritative(),
        "the alias is this server's own data"
    );
}

/// A referral after a local alias keeps the alias in the answer section with AA set, because
/// the first owner is in the zone. The authority and additional sections hold the referral.
#[tokio::test]
async fn a_referral_after_an_alias_keeps_the_alias() {
    let service = serving(
        cut_zone("files IN CNAME www.lab.example.test.\n"),
        Vec::new(),
    );
    let mut query = query_for(b"\x05files\x07example\x04test\x00", RecordType::A);
    query[2] &= !0x01;

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(
        message.flags.authoritative(),
        "the alias is this server's own data"
    );
    assert_eq!(message.answers.len(), 1);
    assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(message.authorities.len(), 2, "the NS set of the cut");
    assert_eq!(
        message.additionals[0].name.to_string(),
        "ns.lab.example.test."
    );
}

/// The glue inside the cut is required. Where it does not fit in 512 bytes, the answer says
/// so with TC rather than leave it out (RFC 9471).
#[tokio::test]
async fn a_referral_whose_glue_does_not_fit_is_truncated() {
    // From .3, because the zone holds .2 already and a set holds each record once.
    let glue: String = (3..=42)
        .map(|last| format!("ns.lab IN A 192.168.5.{last}\n"))
        .collect();
    let service = serving(cut_zone(&glue), Vec::new());
    let query = query_for(b"\x03www\x03lab\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert!(message.flags.truncated(), "required glue went");
}

/// The addresses the zone holds for a server outside the cut are extra information. Where
/// they do not fit, they go without TC (RFC 2181 section 9), and the required glue stays.
#[tokio::test]
async fn a_referral_drops_extra_addresses_without_truncation() {
    let extra: String = (2..=60)
        .map(|last| format!("ns IN A 192.168.1.{last}\n"))
        .collect();
    let service = serving(cut_zone(&extra), Vec::new());
    let query = query_for(b"\x03www\x03lab\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert!(!message.flags.truncated(), "only extra information went");
    assert_eq!(message.authorities.len(), 2);
    assert_eq!(
        message.additionals.len(),
        1,
        "the glue inside the cut, alone"
    );
    assert_eq!(
        message.additionals[0].name.to_string(),
        "ns.lab.example.test."
    );
}

/// A question for the alias itself is answered with the alias and nothing else.
///
/// Chasing it would answer a question the client did not ask: `dig files.example.test
/// CNAME` wants the alias, and the target's address belongs to the question for the target.
#[tokio::test]
async fn a_cname_question_at_a_local_alias_is_answered_with_the_alias() {
    let service = serving(zoned(), Vec::new());
    let query = query_for(b"\x05files\x07example\x04test\x00", RecordType::CNAME);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 1, "the alias, and no target record");
    assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
    assert!(matches!(
        &message.answers[0].rdata,
        RData::Cname(target) if target.to_string() == "nas.example.test."
    ));
    assert!(message.flags.authoritative());
}

/// An alias inside the zone is followed here, and both records are in one answer.
///
/// A client that got the CNAME alone would ask again for the target, which doubles the
/// queries for every alias an operator writes.
#[tokio::test]
async fn a_local_alias_is_chased_inside_the_zone() {
    let service = serving(zoned(), Vec::new());
    let query = query_for(b"\x05files\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 2, "the alias, then the address");
    assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(message.answers[0].name.to_string(), "files.example.test.");
    assert_eq!(message.answers[1].name.to_string(), "nas.example.test.");
    assert!(matches!(
        message.answers[1].rdata,
        RData::A(address) if address == std::net::Ipv4Addr::new(192, 168, 1, 10)
    ));
    assert!(message.flags.authoritative());
}

/// An alias leaving the zone is resolved, and the answer stays authoritative.
///
/// The AA bit is about the question, and the question named a name this server holds. A
/// server that cleared it would make every alias out of the zone look like a forwarded
/// answer to the client.
#[tokio::test]
async fn an_alias_that_leaves_the_zone_is_chased_with_aa_still_set() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
    let service = serving(zoned(), vec![upstream]);
    let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(asked.load(Ordering::Relaxed), 1, "the target was asked for");
    assert_eq!(message.answers.len(), 2, "the local alias, then the answer");
    assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(message.answers[1].name.to_string(), "outside.example.com.");
    assert!(
        matches!(
            message.answers[1].rdata,
            RData::A(address) if address == std::net::Ipv4Addr::new(203, 0, 113, 7)
        ),
        "the address the forwarder answered with"
    );
    assert!(message.flags.authoritative(), "the question was ours");
}

/// A client that cleared RD gets the alias and no chase.
///
/// RD clear asks for this server's own data. Following the alias off the zone would
/// recurse for a client that asked us not to, so the answer stops at the CNAME.
#[tokio::test]
async fn an_alias_that_leaves_the_zone_is_not_chased_without_rd() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
    let service = serving(zoned(), vec![upstream]);
    let mut query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);
    query[2] &= !0x01; // clear RD

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(asked.load(Ordering::Relaxed), 0, "nothing went out");
    assert_eq!(message.answers.len(), 1);
    assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
    assert!(message.flags.authoritative());
}

/// A local alias whose target the lists block sends no query at all.
///
/// The privacy half of blocking is that a blocked name never reaches an upstream.
/// This path chased first and blocked the answer on the way
/// back, so the target of a local alias told a stranger's resolver what somebody's
/// television asks for. Found by review.
#[tokio::test]
async fn a_local_alias_to_a_blocked_target_sends_nothing() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
    let service = blocking(&["outside.example.com"], &[], &[], &[]).with_upstreams(vec![upstream]);
    let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(
        asked.load(Ordering::Relaxed),
        0,
        "the query went out anyway"
    );
    assert_eq!(message.rcode(), Rcode::NOERROR);
    // The blocked shape of the target, behind the alias of the zone, which the chase builds.
    // What this test is about is the query that did not leave.
    assert!(
        message.answers.iter().any(|record| matches!(
            record.rdata,
            RData::A(address) if address == std::net::Ipv4Addr::UNSPECIFIED
        )),
        "{:?} holds no blocked address",
        message.answers
    );

    // And a target no list holds still goes out, so the gate is the lists rather than the
    // chase itself.
    let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
    let service = blocking(&["somewhere.else.test"], &[], &[], &[]).with_upstreams(vec![upstream]);
    answer_from(&service, &query).await;
    assert_eq!(asked.load(Ordering::Relaxed), 1, "the chase stopped");
}

/// A local alias to a blocked target is blocked once, by the chase, under every blocking mode.
/// The alias of the zone stays in front of the block, `dns_blocked_total` counts one, and the
/// row names the target and the chain from the question's name. Nothing reaches the upstream.
/// With `store_names` off the row keeps the kind of rule and no name. For a NOERROR mode the
/// answer-side test once blocked the same target again, counted it twice and lost the alias.
/// Found by review.
#[test]
fn a_local_alias_to_a_blocked_target_is_blocked_once() {
    let tally = browsing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);
    let four = std::net::Ipv4Addr::new(192, 0, 2, 99);
    let modes = [
        (tadoru_core::Blocked::Zero, Rcode::NOERROR, 2),
        (tadoru_core::Blocked::V4(four), Rcode::NOERROR, 2),
        (tadoru_core::Blocked::NoData, Rcode::NOERROR, 1),
        (tadoru_core::Blocked::NxDomain, Rcode::NXDOMAIN, 1),
    ];
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            for names in [true, false] {
                for (mode, rcode, held) in modes {
                    let dir = tempfile::tempdir().unwrap();
                    let telemetry = query_log(dir.path());
                    let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
                    let service = blocking(&["outside.example.com"], &[], &[], &[]);
                    let mut settings = settings_of(&service);
                    settings.privacy.store_names = names;
                    settings.groups = Arc::new(Groups::new(
                        Group {
                            blocked: mode,
                            ..settings.groups.default.clone()
                        },
                        Vec::new(),
                    ));
                    service.reload(Revision::new(2), settings);
                    let service = service
                        .with_upstreams(vec![upstream])
                        .with_query_log(telemetry.log.clone());
                    let before = tally.total(blocklist::telemetry::BLOCKED);

                    let message = answer_from(&service, &query).await;

                    let case = format!("{mode:?} {names}");
                    assert_eq!(
                        (message.rcode(), message.answers.len()),
                        (rcode, held),
                        "{case}: {:?}",
                        message.answers
                    );
                    assert!(
                        matches!(&message.answers[0].rdata, RData::Cname(target) if target.to_string() == "outside.example.com."),
                        "{case}: the alias of the zone"
                    );
                    assert_eq!(asked.load(Ordering::Relaxed), 0, "{case}");
                    assert_eq!(
                        tally.total(blocklist::telemetry::BLOCKED),
                        before + 1,
                        "{case}: counted twice, or not at all"
                    );
                    let rows = wait_for_rows(&telemetry.store, 1);
                    assert_eq!(rows[0].source, query_log::Source::Blocked, "{case}");
                    assert_eq!(
                        rows[0].block_origin,
                        Some(query_log::BlockOrigin::Source),
                        "{case}"
                    );
                    let (name, chain) = match names {
                        true => (
                            Some("outside.example.com."),
                            Some(r#"["away.example.test.","outside.example.com."]"#),
                        ),
                        false => (None, None),
                    };
                    assert_eq!(rows[0].block_name.as_deref(), name, "{case}");
                    assert_eq!(rows[0].chain.as_deref(), chain, "{case}");
                }
            }
            // The control: a cloaked chain from an upstream, which no chase judged, is still the
            // answer-side test's to block, once.
            let (upstream, _) = answering_upstream(cloaked_chain()).await;
            let service = cloaking(&["tracker.adtech.test"], &[], upstream);
            let before = tally.total(blocklist::telemetry::BLOCKED);
            let message = answer_from(&service, &cloaked_query()).await;
            assert_eq!(
                message.answers[0].rdata,
                RData::A(std::net::Ipv4Addr::UNSPECIFIED)
            );
            assert_eq!(tally.total(blocklist::telemetry::BLOCKED), before + 1);
        });
    });
}

/// The answer-side test does not run for a client this server does not resolve for.
///
/// Such a client is answered from a local zone without the question going through the lists,
/// and the row reads `applied` because no rule was skipped for them (`manual/server/query-log.md`).
/// Reading that value alone ran the answer-side test for them, so a local alias chain came
/// back blocked, with the disable switch off as well. Found by review.
#[tokio::test]
async fn the_answer_side_test_does_not_run_outside_the_recursion_list() {
    let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);
    // A stranger, for a name a zone of this server holds.
    let outside = context(Transport::Udp).with_client(crate::tests::peer(
        "198.51.100.7:53535".parse().expect("valid address"),
    ));

    // With the switch on and with it off, because the row value carried both cases.
    for switch in [
        tadoru_core::Switch::On,
        tadoru_core::Switch::OffUntilRestart,
    ] {
        let service = blocking(&["outside.example.com"], &[], &[], &[]);
        let settings = Settings {
            recursion: tadoru_core::Recursion::default(),
            ..settings_of(&service)
        };
        let service = service
            .built_with(settings)
            .with_switch(Arc::new(ArcSwap::from_pointee(switch)));

        let mut out = Vec::new();
        service.handle(&query, outside.clone(), &mut out).await;
        let message = Message::parse(&out).unwrap();

        assert_eq!(message.rcode(), Rcode::NOERROR, "{switch:?}");
        assert_eq!(
            message.answers.len(),
            1,
            "{switch:?}: the alias alone, because no forwarder holds the target"
        );
        assert_eq!(
            message.answers[0].record_type(),
            RecordType::CNAME,
            "{switch:?}"
        );
    }
}

/// The disable switch reaches the test that runs before a chase leaves.
///
/// `blocked` does not read the switch: `decide` reads it above the path that calls it. So the
/// first version of the early test blocked a local alias to a listed target while an operator
/// had blocking turned off. Found by review.
#[tokio::test]
async fn the_switch_reaches_the_test_before_a_chase() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
    let service = blocking(&["outside.example.com"], &[], &[], &[])
        .with_upstreams(vec![upstream])
        .with_switch(Arc::new(ArcSwap::from_pointee(
            tadoru_core::Switch::OffUntilRestart,
        )));
    let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(asked.load(Ordering::Relaxed), 1, "the chase was blocked");
    assert_eq!(message.answers.len(), 2, "the alias, then the target");
    assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
}

/// With no forwarder, an alias out of the zone answers the alias alone.
///
/// The alternative is SERVFAIL, which throws away a record this server does hold. A client
/// that wants the target can ask another server for it.
#[tokio::test]
async fn with_no_forwarder_an_alias_that_leaves_the_zone_answers_the_alias() {
    let service = serving(zoned(), Vec::new());
    let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 1);
    assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
    assert!(matches!(
        &message.answers[0].rdata,
        RData::Cname(target) if target.to_string() == "outside.example.com."
    ));
}

/// A chase does not let a query outlive the deadline of the query that caused it.
///
/// The chase runs inside the caller's timeout, so a target that never answers costs the
/// deadline and not more. A chase that took a timeout of its own would double the wait a
/// client sees, and a client that gave up already is a client this server answers into
/// nowhere.
///
/// The silent upstream counts what it is asked. Without that count, a chase that never
/// started would pass this test by being fast. What is measured is the wait the client
/// sees. The forward task behind it is detached and outlives the answer by design, which
/// is how a late reply still reaches the cache.
#[tokio::test]
async fn a_chase_inherits_the_deadline() {
    // A bound socket that reads and never replies, so the chase spends the whole deadline.
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let dead = Upstream::udp([socket.local_addr().unwrap()]);
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, _)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counter.fetch_add(1, Ordering::Relaxed);
        }
    });
    let deadline = Duration::from_millis(200);
    let service = serving(zoned(), vec![dead]).with_deadline(deadline);
    // Every other timer far above the window below, so the window proves which one fired.
    // Review pointed out that a SERVFAIL from any timer between one deadline and three passes
    // the assertions, and the resolver carries two of its own: the attempt timeout and the
    // resolution deadline. Both are five seconds here.
    let mut settings = service.settings();
    settings.forwarding.resolution = Resolution::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_secs(5)),
        resolver::RetryPolicy {
            deadline: Duration::from_secs(5),
            ..resolver::RetryPolicy::default()
        },
    );
    let service = service.built_with(settings);
    let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);

    let started = std::time::Instant::now();
    let message = answer_from(&service, &query).await;
    let spent = started.elapsed();

    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "nobody answered the target"
    );
    assert!(asked.load(Ordering::Relaxed) > 0, "the chase did go out");
    assert!(
        spent >= deadline,
        "the chase spent {spent:?}, so it did not wait for the target at all"
    );
    assert!(
        spent < deadline * 3,
        "the chase spent {spent:?} against a {deadline:?} deadline"
    );
}

/// A transfer is refused, inside a local zone, outside every one of them, and at a name this
/// server answers from a table.
///
/// This build serves no transfer, and [RFC 5936](https://datatracker.ietf.org/doc/html/rfc5936)
/// section 6.1 tells a server in that position to say REFUSED. All three names are here
/// because each had its own wrong answer while the test moved up the pipeline. Inside a zone,
/// `AXFR` found no record of that type and answered NOERROR with the zone's SOA, which reads
/// as an empty zone. Outside every zone it went to the forwarder, which is a transfer request
/// sent to a server that did not ask for one. The canary answered NXDOMAIN, because the
/// built-in answers sit inside the blocking test and ran first. The upstream counts what it is
/// asked, so a forwarded transfer fails this test.
#[tokio::test]
async fn a_transfer_is_refused_wherever_the_name_is() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
    let service = serving(zoned(), vec![upstream]);

    for name in [
        b"\x07example\x04test\x00".as_slice(),
        b"\x07example\x03com\x00".as_slice(),
        // Mozilla's canary domain, which the blocking test answers from a table.
        b"\x13use-application-dns\x03net\x00".as_slice(),
    ] {
        for qtype in [RecordType::AXFR, RecordType::IXFR] {
            let query = query_for(name, qtype);

            let message = answer_from(&service, &query).await;

            assert_eq!(message.rcode(), Rcode::REFUSED, "{qtype:?}");
            assert!(message.answers.is_empty(), "{qtype:?} answers nothing");
            assert!(
                message.authorities.is_empty(),
                "{qtype:?} carries no SOA either, because it is not a denial"
            );
        }
    }
    assert_eq!(asked.load(Ordering::Relaxed), 0, "nothing went upstream");
}

/// A chain that ends in a second local zone carries that zone's SOA, not the first one's.
///
/// The walk started in `example.test` and the name that does not exist is in
/// `iot.example.test`. A resolver caches the denial against the SOA it is given, so the
/// wrong SOA makes it remember the denial under the wrong zone. The two minimums differ
/// here, so the lifetime alone says which zone answered.
#[tokio::test]
async fn a_chain_into_a_second_zone_carries_that_zones_soa() {
    let zones = zones_from(&[
        (
            "example-test",
            "example.test.",
            "$TTL 300\n\
             @    IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
             @    IN NS  ns.example.test.\n\
             lamp IN CNAME bulb.iot.example.test.\n",
        ),
        (
            "iot-example-test",
            "iot.example.test.",
            "$TTL 300\n\
             @   IN SOA ns.iot.example.test. admin.example.test. ( 1 3600 600 604800 45 )\n\
             @   IN NS  ns.example.test.\n\
             hub IN A   10.0.0.3\n",
        ),
    ]);
    let service = serving(zones, Vec::new());
    let query = query_for(b"\x04lamp\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NXDOMAIN);
    assert_eq!(message.answers.len(), 1, "the alias the walk collected");
    assert_eq!(message.authorities.len(), 1);
    let soa = &message.authorities[0];
    assert_eq!(soa.name.to_string(), "iot.example.test.", "the inner zone");
    assert_eq!(soa.ttl.seconds(), 45, "and its own negative lifetime");
}

/// A chain that ends at a name the zone does not hold is NXDOMAIN, with the aliases kept.
///
/// [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 4.3.2 keeps what the
/// walk collected: the client learns the alias, and the code says the target is not there.
#[tokio::test]
async fn a_chain_that_ends_at_a_missing_name_is_nxdomain_with_the_aliases() {
    let zones = zones_from(&[(
        "example-test",
        "example.test.",
        "$TTL 300\n\
         @    IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @    IN NS  ns.example.test.\n\
         gone IN CNAME nowhere\n",
    )]);
    let service = serving(zones, Vec::new());
    let query = query_for(b"\x04gone\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NXDOMAIN);
    assert_eq!(message.answers.len(), 1, "the alias the walk collected");
    assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(message.authorities.len(), 1, "and the SOA that denied it");
}

/// Two zones, one under the other, and the longer apex answers.
///
/// An operator who carves `iot.example.test` out of `example.test` means the carved zone to
/// own its names. The shorter apex answering would make the inner zone unreachable.
///
/// Both orders of the list are asked, because a lookup that took the first covering zone it
/// met would pass one order and fail the other. Nothing promises which order a directory
/// walk gives a revision.
#[tokio::test]
async fn the_longest_apex_answers() {
    const OUTER: (&str, &str, &str) = (
        "example-test",
        "example.test.",
        "$TTL 300\n\
         @      IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @      IN NS  ns.example.test.\n\
         lamp.iot IN A 10.0.0.1\n",
    );
    const INNER: (&str, &str, &str) = (
        "iot-example-test",
        "iot.example.test.",
        "$TTL 300\n\
         @    IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @    IN NS  ns.example.test.\n\
         lamp IN A 10.0.0.2\n",
    );

    for (label, each) in [
        ("outer first", [OUTER, INNER]),
        ("inner first", [INNER, OUTER]),
    ] {
        let service = serving(zones_from(&each), Vec::new());
        let query = query_for(b"\x04lamp\x03iot\x07example\x04test\x00", RecordType::A);

        let message = answer_from(&service, &query).await;

        assert_eq!(message.answers.len(), 1, "{label}");
        assert!(
            matches!(
                message.answers[0].rdata,
                RData::A(address) if address == std::net::Ipv4Addr::new(10, 0, 0, 2)
            ),
            "{label}: the inner zone answered, not the outer one"
        );
    }
}

/// The apex of the four names that resolve nowhere answers NXDOMAIN, and nothing goes upstream.
///
/// `test`, `invalid`, `local` and `onion` all answer that the name is not there, and that includes
/// the name itself. [RFC 6761](https://datatracker.ietf.org/doc/html/rfc6761) asks for an immediate
/// negative answer for the first two, [RFC 6762](https://datatracker.ietf.org/doc/html/rfc6762)
/// section 22.1 item 4 asks a unicast server for NXDOMAIN under `local`, and
/// [RFC 7686](https://datatracker.ietf.org/doc/html/rfc7686) section 2 item 4 requires it for
/// `onion`.
///
/// The answer still carries the zone's SOA, so a resolver knows how long the absence holds (RFC
/// 2308 section 2.1). A counting upstream proves the built-in zone answered rather than a
/// forwarder: a query that left the machine for one of these names is the failure this prevents.
#[tokio::test]
async fn the_apex_of_a_name_that_resolves_nowhere_answers_nxdomain() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 9]).await;
    let service = serving(served_zones_from(&[]), vec![upstream]);

    for (wire, text) in [
        (b"\x04test\x00".as_slice(), "test."),
        (b"\x07invalid\x00".as_slice(), "invalid."),
        (b"\x05local\x00".as_slice(), "local."),
        (b"\x05onion\x00".as_slice(), "onion."),
    ] {
        // Every type, the SOA included. The zone holds one for the authority section, and a
        // question for it is still a question about a name that is not there.
        for qtype in [
            RecordType::A,
            RecordType::AAAA,
            RecordType::SOA,
            RecordType::NS,
            RecordType::MX,
            RecordType::ANY,
        ] {
            let message = answer_from(&service, &query_for(wire, qtype)).await;
            assert_eq!(message.rcode(), Rcode::NXDOMAIN, "{text} {qtype:?}");
            assert!(message.answers.is_empty(), "{text} {qtype:?} holds nothing");
            assert!(message.flags.authoritative(), "{text} is our own answer");
            assert_eq!(
                message.authorities.len(),
                1,
                "{text} {qtype:?} carries one record"
            );
            assert_eq!(
                message.authorities[0].record_type(),
                RecordType::SOA,
                "{text} {qtype:?} carries a SOA"
            );
        }

        // A DS question with the DNSSEC OK bit set is answered here as well. That pair leaves
        // the machine for `home.arpa` alone, where the proof of no DS record lives in `arpa`,
        // and none of these four names is in that list.
        let message = answer_from(&service, &query_with_dnssec_ok(wire, RecordType::DS)).await;
        assert_eq!(message.rcode(), Rcode::NXDOMAIN, "{text} DS with DO");
        assert!(message.flags.authoritative(), "{text} DS is our own answer");

        // And a name under the apex answers the same way, which it did before this rule.
        let mut under = b"\x04deep".to_vec();
        under.extend_from_slice(wire);
        let message = answer_from(&service, &query_for(&under, RecordType::A)).await;
        assert_eq!(message.rcode(), Rcode::NXDOMAIN, "deep.{text}");
    }

    assert_eq!(
        asked.load(Ordering::Relaxed),
        0,
        "a query for a name that resolves nowhere left the machine"
    );
}

/// The apex of `home.arpa` answers its own records, because an operator takes that name over.
///
/// It is the one name of the seven a home network writes a zone for. The built-in zone is a
/// placeholder until then, and a placeholder that says the name is absent is the wrong
/// placeholder. RFC 8375 reserves the name for this and asks for no negative answer.
#[tokio::test]
async fn the_apex_of_home_arpa_answers_its_own_records() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 9]).await;
    let service = serving(served_zones_from(&[]), vec![upstream]);
    let wire = b"\x04home\x04arpa\x00".as_slice();

    let message = answer_from(&service, &query_for(wire, RecordType::SOA)).await;
    assert_eq!(message.rcode(), Rcode::NOERROR, "home.arpa SOA");
    assert_eq!(message.answers.len(), 1, "home.arpa answers its own SOA");
    assert_eq!(message.answers[0].record_type(), RecordType::SOA);

    let message = answer_from(&service, &query_for(wire, RecordType::A)).await;
    assert_eq!(message.rcode(), Rcode::NOERROR, "home.arpa A is NODATA");
    assert!(message.answers.is_empty(), "home.arpa holds no address");

    let message = answer_from(
        &service,
        &query_for(b"\x03nas\x04home\x04arpa\x00", RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NXDOMAIN, "nas.home.arpa");

    assert_eq!(asked.load(Ordering::Relaxed), 0, "a query left the machine");
}

/// `localhost` and every name under it answer loopback, and nothing goes upstream.
///
/// [RFC 6761](https://datatracker.ietf.org/doc/html/rfc6761) section 6.3 gives the whole
/// subtree the same answer, so `db.localhost` is a loopback name as much as `localhost` is.
/// The owner of the answer is the name that was asked for, because a client that got
/// `localhost. A 127.0.0.1` back from a query for `db.localhost` has an answer for another
/// name. A counting upstream proves the built-in zone answered rather than a forwarder.
#[tokio::test]
async fn localhost_and_a_name_under_it_answer_loopback() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 9]).await;
    let service = serving(served_zones_from(&[]), vec![upstream]);

    for (name, text) in [
        (b"\x09localhost\x00".as_slice(), "localhost."),
        (b"\x02db\x09localhost\x00".as_slice(), "db.localhost."),
    ] {
        for (qtype, expected) in [
            (RecordType::A, std::net::IpAddr::from([127, 0, 0, 1])),
            (
                RecordType::AAAA,
                std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
            ),
        ] {
            let message = answer_from(&service, &query_for(name, qtype)).await;

            assert_eq!(message.rcode(), Rcode::NOERROR, "{text} {qtype:?}");
            assert!(message.flags.authoritative(), "{text} is our own answer");
            assert_eq!(message.answers.len(), 1, "{text} {qtype:?}");
            let record = &message.answers[0];
            assert_eq!(record.name.to_string(), text, "the name that was asked for");
            assert_eq!(record.record_type(), qtype, "{text}");
            let held = match record.rdata {
                RData::A(address) => std::net::IpAddr::from(address),
                RData::Aaaa(address) => std::net::IpAddr::from(address),
                ref other => panic!("{text} {qtype:?} answered {other:?}"),
            };
            assert_eq!(held, expected, "{text} {qtype:?}");
        }

        // NODATA is a positive answer with no records, and it carries the zone's SOA so a
        // resolver knows how long the absence holds (RFC 2308 section 2.2).
        let message = answer_from(&service, &query_for(name, RecordType::MX)).await;
        assert_eq!(message.rcode(), Rcode::NOERROR, "{text} MX is NODATA");
        assert!(message.answers.is_empty(), "{text} holds no MX");
        assert!(message.flags.authoritative(), "{text} MX is our own answer");
        assert_eq!(message.authorities.len(), 1, "{text} MX carries one record");
        let soa = &message.authorities[0];
        assert_eq!(soa.record_type(), RecordType::SOA, "{text} MX");
        assert_eq!(soa.name.to_string(), "localhost.", "the zone's own apex");
    }
    assert_eq!(asked.load(Ordering::Relaxed), 0, "nothing went upstream");
}

/// `test` is NXDOMAIN from the built-in zone, the apex included, and never goes out.
///
/// [RFC 6761](https://datatracker.ietf.org/doc/html/rfc6761) section 6.2 reserves `test` for
/// exactly this, so a query for it is a mistake or a test rather than a name to resolve. The apex
/// answered NODATA until the shape of these zones was settled against the server this project
/// follows, which answers NXDOMAIN for the name itself as well.
#[tokio::test]
async fn a_name_under_test_is_nxdomain_without_going_upstream() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 9]).await;
    let service = serving(served_zones_from(&[]), vec![upstream]);

    for (name, label) in [
        (b"\x09something\x04test\x00".as_slice(), "a name under test"),
        (b"\x04test\x00".as_slice(), "the apex itself"),
    ] {
        let message = answer_from(&service, &query_for(name, RecordType::A)).await;

        assert_eq!(message.rcode(), Rcode::NXDOMAIN, "{label}");
        assert!(message.answers.is_empty(), "{label} answers with nothing");
        assert_eq!(message.authorities.len(), 1, "{label} carries the SOA");
        assert_eq!(message.authorities[0].name.to_string(), "test.", "{label}");
    }
    assert_eq!(asked.load(Ordering::Relaxed), 0, "nothing went upstream");
}

/// `local_zones = false` sends a private reverse query to the forwarder.
///
/// The setting decides whether the reverse zones are in the set at all, so the pipeline sees
/// the difference as a set that covers `168.192.in-addr.arpa` or a set that does not. Both
/// directions are asked here, because a test of one alone passes on a pipeline that ignores
/// the setting. `localhost`, `test` and `invalid` are in the set either way, and
/// `localhost_and_a_name_under_it_answer_loopback` covers them.
#[tokio::test]
async fn the_setting_decides_whether_a_private_reverse_query_goes_out() {
    let name = b"\x0210\x011\x03168\x03192\x07in-addr\x04arpa\x00".as_slice();

    for (label, zones, rcode, out) in [
        ("on", served_zones_from(&[]), Rcode::NXDOMAIN, 0),
        ("off", zones_from(&[]), Rcode::NOERROR, 1),
    ] {
        let (upstream, asked) = counting_upstream([203, 0, 113, 9]).await;
        let service = serving(zones, vec![upstream]);

        let message = answer_from(&service, &query_for(name, RecordType::PTR)).await;

        assert_eq!(message.rcode(), rcode, "local_zones {label}");
        assert_eq!(asked.load(Ordering::Relaxed), out, "local_zones {label}");
    }
}
