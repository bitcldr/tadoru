//! The address sets of ANAME owners, and the lookups of the flattening task.

use super::*;
use crate::tests::expired::{Stop, stopped_as};

/// The zone of the ANAME tests: an owner at the apex beside the SOA, the NS set and an MX, a
/// wildcard owner beside a TXT record, and an alias that leads to the apex.
fn aname_zone() -> Arc<zone::Zones> {
    zones_from(&[(
        "example-test",
        "example.test.",
        "$TTL 300\n\
         @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 60 )\n\
         @   IN NS  ns.example.test.\n\
         @   IN ANAME lb.example.net.\n\
         @   IN MX  10 mail.example.net.\n\
         *.w IN ANAME lb.example.net.\n\
         *.w IN TXT \"any\"\n\
         www IN CNAME @\n",
    )])
}

/// An A or AAAA question at an owner answers the addresses of that family from the set, owned
/// by the owner, with the AA bit and the time left on the set as the lifetime. ANY carries the
/// records of the name and both families, and never an ANAME. An alias to the owner leads to
/// the same addresses.
#[tokio::test]
async fn an_aname_owner_answers_the_addresses_of_its_set() {
    let service = serving(aname_zone(), Vec::new());
    flatten(
        &service,
        "example.test",
        &["192.0.2.2", "192.0.2.1"],
        &["2001:db8::1"],
        Duration::from_secs(120),
    );
    let apex = b"\x07example\x04test\x00".as_slice();

    let message = answer_from(&service, &query_for(apex, RecordType::A)).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(message.flags.authoritative());
    let answered = lines(&message);
    assert!(
        answered
            == [
                "example.test. 119 A 192.0.2.1",
                "example.test. 119 A 192.0.2.2"
            ]
            || answered
                == [
                    "example.test. 120 A 192.0.2.1",
                    "example.test. 120 A 192.0.2.2"
                ],
        "{answered:?}"
    );

    let message = answer_from(&service, &query_for(apex, RecordType::AAAA)).await;
    assert_eq!(message.answers.len(), 1);
    assert!(matches!(message.answers[0].rdata, RData::Aaaa(_)));

    let message = answer_over_tcp(&service, &query_for(apex, RecordType::ANY)).await;
    let mut types: Vec<RecordType> = message
        .answers
        .iter()
        .map(|record| record.record_type())
        .collect();
    types.sort_by_key(|rtype| rtype.value());
    assert_eq!(
        types,
        [
            RecordType::A,
            RecordType::A,
            RecordType::NS,
            RecordType::SOA,
            RecordType::MX,
            RecordType::AAAA
        ]
    );

    let www = b"\x03www\x07example\x04test\x00".as_slice();
    let message = answer_from(&service, &query_for(www, RecordType::A)).await;
    assert!(matches!(message.answers[0].rdata, RData::Cname(_)));
    assert_eq!(message.answers.len(), 3);
    assert_eq!(message.answers[1].name.to_string(), "example.test.");
}

/// A family that the set does not hold answers NODATA with the SOA, as a name with no record
/// of that type does, after any alias that led there. The SOA holds no longer than the set.
#[tokio::test]
async fn a_family_with_no_address_answers_nodata() {
    let service = serving(aname_zone(), Vec::new());
    flatten(
        &service,
        "example.test",
        &["192.0.2.1"],
        &[],
        Duration::from_secs(120),
    );
    let apex = b"\x07example\x04test\x00".as_slice();
    let message = answer_from(&service, &query_for(apex, RecordType::AAAA)).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(message.answers.is_empty());
    assert!(message.flags.authoritative());
    assert!(matches!(message.authorities[0].rdata, RData::Soa(_)));
    // The zone denies for 60 seconds, and the set holds for 120.
    assert_eq!(message.authorities[0].ttl.seconds(), 60);

    // An alias that leads to the owner keeps itself in the answer, beside the SOA.
    let www = b"\x03www\x07example\x04test\x00".as_slice();
    let message = answer_from(&service, &query_for(www, RecordType::AAAA)).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 1);
    assert!(matches!(message.answers[0].rdata, RData::Cname(_)));
    assert!(matches!(message.authorities[0].rdata, RData::Soa(_)));

    // A set with less time left than the denial of the zone shortens the denial.
    flatten(
        &service,
        "example.test",
        &["192.0.2.1"],
        &[],
        Duration::from_millis(20_500),
    );
    let message = answer_from(&service, &query_for(apex, RecordType::AAAA)).await;
    let left = message.authorities[0].ttl.seconds();
    assert!((19..=20).contains(&left), "{left}");
}

/// A name under a wildcard owner answers the set of the wildcard owner, owned by the name that
/// was asked for.
#[tokio::test]
async fn a_wildcard_aname_answers_a_name_under_it() {
    let service = serving(aname_zone(), Vec::new());
    flatten(
        &service,
        "*.w.example.test",
        &["192.0.2.7"],
        &[],
        Duration::from_secs(120),
    );
    let under = b"\x01a\x01w\x07example\x04test\x00".as_slice();
    let message = answer_from(&service, &query_for(under, RecordType::A)).await;
    assert_eq!(message.answers.len(), 1);
    assert_eq!(message.answers[0].name.to_string(), "a.w.example.test.");
    assert!(matches!(message.answers[0].rdata, RData::A(_)));
    let message = answer_over_tcp(&service, &query_for(under, RecordType::ANY)).await;
    let mut types: Vec<RecordType> = message
        .answers
        .iter()
        .map(|record| record.record_type())
        .collect();
    types.sort_by_key(|rtype| rtype.value());
    assert_eq!(types, [RecordType::A, RecordType::TXT]);
    assert!(
        message
            .answers
            .iter()
            .all(|record| record.name.to_string() == "a.w.example.test.")
    );
}

/// The lifetime of an answer follows the set: zero for a set whose lifetime ran out within the
/// wait for its next lookup, 30 seconds for a set whose lookup failed, and the seconds left for
/// a stale set near its stale limit.
#[tokio::test]
async fn an_answer_from_a_set_carries_the_lifetime_of_the_set() {
    let service = serving(aname_zone(), Vec::new());
    let key = flattened::OwnerKey::new(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text("example.test").expect("a name"),
    );
    service.flattened().add(key.clone());
    let apex = b"\x07example\x04test\x00".as_slice();
    let address = || vec![std::net::Ipv4Addr::new(192, 0, 2, 1)];
    // Each set from its own reading of the clock, right before its query, so a slow run of an
    // earlier case cannot move the lifetime of a later one.
    let lifetime_zero =
        |now: Instant| flattened::FlatSet::read(address(), Vec::new(), now, Ttl::ZERO);
    let stale_for_an_hour = |now: Instant| {
        flattened::FlatSet::new(address(), Vec::new(), now, now + Duration::from_secs(3_600))
            .with_failed(true)
    };
    // Below the 30 seconds of a stale answer, and far enough from the limit for a slow runner.
    let stale_near_the_limit = |now: Instant| {
        flattened::FlatSet::new(address(), Vec::new(), now, now + Duration::from_secs(25))
            .with_failed(true)
    };
    // The highest lifetime of each case, and whether it counts down while the test runs.
    type Make<'a> = &'a dyn Fn(Instant) -> flattened::FlatSet;
    let cases: [(Make<'_>, u32, bool); 3] = [
        (&lifetime_zero, 0, false),
        (&stale_for_an_hour, 30, false),
        (&stale_near_the_limit, 25, true),
    ];
    for (make, highest, counts_down) in cases {
        let made = Instant::now();
        assert!(
            service
                .flattened()
                .insert(&key, service.revision(), make(made))
        );
        let message = answer_from(&service, &query_for(apex, RecordType::A)).await;
        assert_eq!(message.rcode(), Rcode::NOERROR);
        let ttl = message.answers[0].ttl.seconds();
        // A slow run moves a lifetime that counts down by the seconds it took, and no more.
        let taken = u32::try_from(made.elapsed().as_secs()).unwrap_or(u32::MAX);
        let lowest = match counts_down {
            true => highest.saturating_sub(taken + 1),
            false => highest,
        };
        assert!(
            (lowest..=highest).contains(&ttl),
            "{ttl} for {lowest}..={highest}"
        );
    }
}

/// The service with the zone of the ANAME tests, the default rebinding check, and `upstream`.
fn flattening(upstream: Upstream) -> DnsService {
    let service = service();
    service.reload(
        Revision::new(1),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            rebinding: tadoru_core::Rebinding::default(),
            zones: aname_zone(),
            ..settings()
        },
    );
    service
}

/// A lookup of the flattening task takes the path of a query with recursion: a target outside
/// the zones goes to the upstream, and an answer from there that points into this network is
/// refused by the rebinding check of its route, as it is for a client.
#[tokio::test]
async fn a_lookup_of_the_flattening_task_takes_the_path_of_a_query() {
    let (upstream, asked) =
        answering_upstream(vec![address_of("lb.example.net", [203, 0, 113, 9])]).await;
    let service = flattening(upstream);
    assert_eq!(
        looked_up(&service, "lb.example.net", RecordType::A).await,
        (Rcode::NOERROR, 1)
    );
    assert_eq!(asked.load(Ordering::Relaxed), 1);

    let (upstream, _) =
        answering_upstream(vec![address_of("lb.example.net", [192, 168, 1, 10])]).await;
    let service = flattening(upstream);
    assert_eq!(
        looked_up(&service, "lb.example.net", RecordType::A).await,
        (Rcode::SERVFAIL, 0)
    );
}

/// A lookup of the flattening task never reads a flattened set. A local alias to an owner fails
/// it, where a client gets the set, and so does an alias from outside that leads to an owner.
/// An alias to an owner off the chain of the target is no step of it, and fails nothing.
#[tokio::test]
async fn a_lookup_of_the_flattening_task_never_reads_a_set() {
    let (upstream, _) = answering_upstream(vec![alias("lb.example.net", "example.test")]).await;
    let service = flattening(upstream);
    flatten(
        &service,
        "example.test",
        &["192.0.2.1"],
        &[],
        Duration::from_secs(120),
    );
    let www = b"\x03www\x07example\x04test\x00".as_slice();
    let client = answer_from(&service, &query_for(www, RecordType::A)).await;
    assert_eq!(
        client.answers.len(),
        2,
        "a client gets the alias and the set"
    );
    assert_eq!(
        looked_up(&service, "www.example.test", RecordType::A).await,
        (Rcode::SERVFAIL, 0)
    );
    assert_eq!(
        looked_up(&service, "lb.example.net", RecordType::A).await,
        (Rcode::SERVFAIL, 0)
    );

    // An alias to an owner off the chain of the target is no step of it. The forward path
    // leaves such a record out of the answer, and the lookup stands.
    let (upstream, _) = answering_upstream(vec![
        address_of("lb.example.net", [203, 0, 113, 9]),
        alias("other.example.net", "example.test"),
    ])
    .await;
    let service = flattening(upstream);
    assert_eq!(
        looked_up(&service, "lb.example.net", RecordType::A).await,
        (Rcode::NOERROR, 1)
    );
}

/// A lookup of the flattening task whose chain from outside enters a stopped zone fails, at a
/// name that is no ANAME owner too. A stopped zone holds no record to tell an owner by. The
/// rebinding check is off, because its own reading of a stopped zone fails the lookup as well.
#[tokio::test]
async fn a_lookup_into_a_stopped_zone_fails() {
    for how in Stop::BOTH {
        let (upstream, _) = answering_upstream(vec![
            alias("lb.example.net", "x.example.test"),
            address_of("x.example.test", [203, 0, 113, 9]),
        ])
        .await;
        let service = flattening(upstream);
        let id = zone::ZoneId::new("example-test").expect("an id");
        let (zones, _) = stopped_as(
            &service.settings().zones,
            &[(id, Arc::from("damaged"))],
            how,
        );
        service.reload(
            Revision::new(2),
            Settings {
                zones: Arc::new(zones),
                rebinding: tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
                ..service.settings()
            },
        );
        assert_eq!(
            looked_up(&service, "lb.example.net", RecordType::A).await,
            (Rcode::SERVFAIL, 0)
        );
    }
}

/// A lookup of the flattening task reads each name of its chain in the zone that answers it on
/// the query path. So a stopped zone at `arpa` does not fail a chain into `resolver.arpa`,
/// which the built-in zone answers, and a chain into the stopped zone itself still fails.
#[tokio::test]
async fn a_lookup_reads_resolver_arpa_beside_a_stopped_arpa() {
    for how in Stop::BOTH {
        let (upstream, asked) = answering_upstream(Vec::new()).await;
        let service = flattening(upstream);
        let zones = zones_from(&[
            (
                "arpa",
                "arpa.",
                "$TTL 300\n\
                 @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 60 )\n\
                 @   IN NS  ns.example.test.\n\
                 foo IN A   192.0.2.9\n",
            ),
            (
                "example-test",
                "example.test.",
                "$TTL 300\n\
                 @          IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 60 )\n\
                 @          IN NS  ns.example.test.\n\
                 ns         IN A   192.0.2.53\n\
                 discovery  IN CNAME foo.resolver.arpa.\n\
                 reverse    IN CNAME foo.arpa.\n",
            ),
        ]);
        let id = zone::ZoneId::new("arpa").expect("an id");
        let (stopped, _) = stopped_as(&zones, &[(id, Arc::from("damaged"))], how);
        let arpa = name_of("arpa");
        assert!(
            stopped
                .covering_in(&arpa, zone::Origin::Operator)
                .is_some_and(|zone| crate::stop::stopped(zone, &crate::stop::Clock::new())),
            "the stop took"
        );
        // The served zone at `arpa` is the control: the chain into it reads its address.
        for (zones, reverse) in [
            (Arc::clone(&zones), (Rcode::NOERROR, 2)),
            (Arc::new(stopped), (Rcode::SERVFAIL, 0)),
        ] {
            service.reload(
                Revision::new(2),
                Settings {
                    zones,
                    ..service.settings()
                },
            );
            // The CNAME, and the NODATA of the built-in zone behind it (RFC 9462 section 6.4).
            assert_eq!(
                looked_up(&service, "discovery.example.test", RecordType::A).await,
                (Rcode::NOERROR, 1)
            );
            assert_eq!(
                looked_up(&service, "reverse.example.test", RecordType::A).await,
                reverse
            );
        }
        assert_eq!(asked.load(Ordering::Relaxed), 0, "every name is local");
    }
}

/// The flattening task is background work. Where fewer than half the places are free, a lookup
/// that has to ask outside does not run, also behind a local alias. A local answer needs no
/// place.
#[tokio::test]
async fn a_lookup_of_the_flattening_task_needs_a_place() {
    let (upstream, asked) =
        answering_upstream(vec![address_of("lb.example.net", [203, 0, 113, 9])]).await;
    let service = flattening(upstream);
    service.reload(
        Revision::new(2),
        Settings {
            zones: zones_from(&[(
                "example-test",
                "example.test.",
                "$TTL 300\n\
                 @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 60 )\n\
                 @   IN NS  ns.example.test.\n\
                 @   IN MX  10 mail.example.net.\n\
                 out IN CNAME lb.example.net.\n",
            )]),
            ..service.settings()
        },
    );
    let half = background_places(&service.settings());
    let _held: Vec<_> = (0..half)
        .map(|_| service.inner.capacity.start(usize::MAX).unwrap())
        .collect();
    for target in ["lb.example.net", "out.example.test"] {
        assert_eq!(
            service
                .flatten_lookup(&name_of(target), RecordType::A)
                .await,
            Lookup::Skipped,
            "{target}"
        );
    }
    assert_eq!(asked.load(Ordering::Relaxed), 0);
    // A target in a local zone needs no place, so it answers while the budget is full.
    assert_eq!(
        looked_up(&service, "example.test", RecordType::MX).await,
        (Rcode::NOERROR, 1)
    );
}

/// The lookups of the flattening task are no client's, so they charge no rate budget: with one
/// resolution a minute allowed, three lookups of three names that miss the cache all go out. A
/// cap of two leaves one place for them, and a cap of one leaves none.
#[tokio::test]
async fn the_lookups_of_the_flattening_task_charge_no_client() {
    let (upstream, asked) =
        answering_upstream(vec![address_of("lb.example.net", [203, 0, 113, 9])]).await;
    let service = service();
    service.reload(
        Revision::new(1),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            zones: aname_zone(),
            rates: tadoru_core::RateLimits::new(1_000, Vec::new()).with_resolutions(1, 1),
            max_resolutions: 2,
            ..settings()
        },
    );
    for target in ["a.example.net", "b.example.net", "c.example.net"] {
        let looked = service
            .flatten_lookup(&name_of(target), RecordType::A)
            .await;
        assert!(
            matches!(
                looked,
                Lookup::Answered {
                    rcode: Rcode::NOERROR,
                    ..
                }
            ),
            "{target}: {looked:?}"
        );
    }
    assert_eq!(asked.load(Ordering::Relaxed), 3);
    service.reload(
        Revision::new(2),
        Settings {
            max_resolutions: 1,
            ..service.settings()
        },
    );
    assert_eq!(
        service
            .flatten_lookup(&name_of("d.example.net"), RecordType::A)
            .await,
        Lookup::Skipped
    );
}

/// An owner with no set, with a set past its stale limit, or with the set of another zone
/// answers SERVFAIL with Extended DNS Error 14, Not Ready, and so does a name under a wildcard
/// owner. An alias that led there stays in the answer. Every other type answers from the
/// records of the owner, with the AA bit.
#[tokio::test]
async fn an_aname_owner_with_no_set_answers_not_ready() {
    let service = serving(aname_zone(), Vec::new());
    let apex_key = flattened::OwnerKey::new(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text("example.test").expect("a name"),
    );
    service.flattened().add(apex_key.clone());
    let now = Instant::now();
    let dropped = flattened::FlatSet::new(
        vec![std::net::Ipv4Addr::new(192, 0, 2, 1)],
        Vec::new(),
        now,
        now,
    );
    assert!(
        service
            .flattened()
            .insert(&apex_key, service.revision(), dropped)
    );
    let other = flattened::OwnerKey::new(
        zone::ZoneId::new("other").expect("an id"),
        Name::from_text("*.w.example.test").expect("a name"),
    );
    service.flattened().add(other.clone());
    let written = service.flattened().insert(
        &other,
        service.revision(),
        flattened::FlatSet::new(
            vec![std::net::Ipv4Addr::new(192, 0, 2, 9)],
            Vec::new(),
            Instant::now() + Duration::from_secs(120),
            Instant::now() + Duration::from_secs(86_400),
        ),
    );
    assert!(written);
    let apex = b"\x07example\x04test\x00".as_slice();
    let under = b"\x01a\x01w\x07example\x04test\x00".as_slice();
    for (name, qtype) in [
        (apex, RecordType::A),
        (apex, RecordType::AAAA),
        (apex, RecordType::ANY),
        (under, RecordType::A),
        (under, RecordType::ANY),
    ] {
        let message = answer_from(&service, &query_with_edns(name, qtype, 1232)).await;
        assert_eq!(message.rcode(), Rcode::SERVFAIL, "{qtype}");
        assert!(message.answers.is_empty(), "{qtype}");
        let codes: Vec<u16> = message.edns.as_ref().map_or_else(Vec::new, |edns| {
            edns.extended_errors()
                .map(|error| error.expect("an option this server wrote").code().value())
                .collect()
        });
        assert_eq!(codes, [14], "{qtype}");
    }

    let message = answer_from(&service, &query_for(apex, RecordType::MX)).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(message.flags.authoritative());
    assert!(matches!(message.answers[0].rdata, RData::Mx { .. }));
    let message = answer_from(&service, &query_for(under, RecordType::TXT)).await;
    assert_eq!(message.answers[0].name.to_string(), "a.w.example.test.");

    // An alias that led to the owner stays in the answer.
    let www = b"\x03www\x07example\x04test\x00".as_slice();
    let message = answer_from(&service, &query_with_edns(www, RecordType::A, 1232)).await;
    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    assert_eq!(message.answers.len(), 1);
    assert!(matches!(message.answers[0].rdata, RData::Cname(_)));
}

/// A type that this build does not know goes in a zone in the generic form, and is served with
/// the bytes it was written with (RFC 3597 section 5).
#[tokio::test]
async fn an_unknown_type_is_served_as_it_was_written() {
    let zones = zones_from(&[(
        "example-test",
        "example.test.",
        "$TTL 300\n\
         @     IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 60 )\n\
         @     IN NS  ns.example.test.\n\
         thing IN TYPE65000 \\# 4 0A000001\n",
    )]);
    let service = serving(zones, Vec::new());
    let query = query_for(b"\x05thing\x07example\x04test\x00", RecordType::new(65000));
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(message.flags.authoritative());
    assert_eq!(message.answers.len(), 1);
    assert_eq!(message.answers[0].record_type(), RecordType::new(65000));
    let mut wire = Vec::new();
    message.answers[0].rdata.write(&mut wire);
    assert_eq!(wire, [0x0a, 0, 0, 1]);
}

/// A reload where a rebinding setting changed with the check on drops every set before a query
/// reads the new policy, and the owner answers Not Ready until its next lookup: the check
/// turned on, another list of what it refuses, a name no longer allowed, and a forward that
/// turns its `rebind_protection` on. A reload that changes anything else, or that turns the
/// check off, keeps the sets. A set that a lookup of the revision before read is refused from
/// then on.
#[tokio::test]
async fn a_reload_that_changes_a_rebinding_setting_drops_the_sets() {
    let service = serving(aname_zone(), Vec::new());
    let apex = flattened::OwnerKey::new(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text("example.test").expect("a name"),
    );
    let forward = |destination: [u8; 4], protection: bool| {
        tadoru_core::Forwards::of(vec![tadoru_core::Forward::new(
            Name::from_text("example.net").expect("a name"),
            tadoru_core::Forwarder::Plain(SocketAddr::from((destination, 53))),
            Vec::new(),
            tadoru_core::Dnssec::Insecure { note: None },
            protection,
        )])
    };
    let check = |on: bool, inside: &[&str]| {
        tadoru_core::Rebinding::new(
            on,
            vec![
                Name::from_text("lb.example.net").expect("a name"),
                Name::from_text("other.example.net").expect("a name"),
            ],
            inside
                .iter()
                .map(|prefix| dns_proto::IpNet::parse(prefix).expect("a prefix"))
                .collect(),
            Vec::new(),
        )
    };
    // The forward is there from the start, because a suffix that comes drops every set
    // whatever the check says (`dropped_after`).
    service.reload(
        Revision::new(1),
        Settings {
            forwards: forward([192, 0, 2, 53], false),
            ..service.settings()
        },
    );
    let steps: [(&str, Settings, bool); 10] = [
        (
            "the check off",
            Settings {
                forwards: forward([192, 0, 2, 53], false),
                rebinding: check(false, &[]),
                ..service.settings()
            },
            true,
        ),
        (
            "another deadline",
            Settings {
                forwards: forward([192, 0, 2, 53], false),
                rebinding: check(false, &[]),
                deadline: Duration::from_secs(3),
                ..service.settings()
            },
            true,
        ),
        (
            "the check on",
            Settings {
                forwards: forward([192, 0, 2, 53], false),
                rebinding: check(true, &[]),
                ..service.settings()
            },
            false,
        ),
        (
            "a prefix inside",
            Settings {
                forwards: forward([192, 0, 2, 53], false),
                rebinding: check(true, &["198.51.100.0/24"]),
                ..service.settings()
            },
            false,
        ),
        (
            "the same entries in another order",
            Settings {
                forwards: forward([192, 0, 2, 53], false),
                rebinding: tadoru_core::Rebinding::new(
                    true,
                    vec![
                        Name::from_text("OTHER.example.net").expect("a name"),
                        Name::from_text("lb.example.net").expect("a name"),
                    ],
                    vec![dns_proto::IpNet::parse("198.51.100.0/24").expect("a prefix")],
                    Vec::new(),
                ),
                ..service.settings()
            },
            true,
        ),
        (
            "a forward that comes",
            Settings {
                forwards: tadoru_core::Forwards::of(vec![
                    tadoru_core::Forward::new(
                        Name::from_text("example.net").expect("a name"),
                        tadoru_core::Forwarder::Plain(SocketAddr::from(([192, 0, 2, 53], 53))),
                        Vec::new(),
                        tadoru_core::Dnssec::Insecure { note: None },
                        false,
                    ),
                    tadoru_core::Forward::new(
                        Name::from_text("example.org").expect("a name"),
                        tadoru_core::Forwarder::Plain(SocketAddr::from(([192, 0, 2, 55], 53))),
                        Vec::new(),
                        tadoru_core::Dnssec::Insecure { note: None },
                        true,
                    ),
                ]),
                rebinding: check(true, &["198.51.100.0/24"]),
                ..service.settings()
            },
            false,
        ),
        (
            "a forward that protects",
            Settings {
                forwards: forward([192, 0, 2, 53], true),
                rebinding: check(true, &["198.51.100.0/24"]),
                ..service.settings()
            },
            false,
        ),
        (
            "another destination of the forward",
            Settings {
                forwards: forward([192, 0, 2, 54], true),
                rebinding: check(true, &["198.51.100.0/24"]),
                ..service.settings()
            },
            true,
        ),
        (
            "a name no longer allowed",
            Settings {
                forwards: forward([192, 0, 2, 54], true),
                rebinding: tadoru_core::Rebinding::new(
                    true,
                    Vec::new(),
                    vec![dns_proto::IpNet::parse("198.51.100.0/24").expect("a prefix")],
                    Vec::new(),
                ),
                ..service.settings()
            },
            false,
        ),
        (
            "the check off again",
            Settings {
                forwards: forward([192, 0, 2, 54], true),
                rebinding: check(false, &[]),
                ..service.settings()
            },
            true,
        ),
    ];
    let query = query_with_edns(b"\x07example\x04test\x00", RecordType::A, 1232);
    for (revision, (step, settings, kept)) in (2..).zip(steps) {
        flatten(
            &service,
            "example.test",
            &["192.0.2.10"],
            &[],
            Duration::from_secs(300),
        );
        let before = service.flattened().get(&apex).expect("a set");
        service.reload(Revision::new(revision), settings);
        assert_eq!(service.flattened().get(&apex).is_some(), kept, "{step}");
        let message = answer_from(&service, &query).await;
        let rcode = if kept {
            Rcode::NOERROR
        } else {
            Rcode::SERVFAIL
        };
        assert_eq!(message.rcode(), rcode, "{step}");
        assert!(
            !service
                .flattened()
                .insert(&apex, Revision::new(revision - 1), (*before).clone()),
            "{step}: a set of the revision before"
        );
    }
}

/// The zone of [`aname_zone`], with a cut at `lab` where `cut` says so, and its own
/// `query_from` where `list` names one. Its ANAME records stay the same either way.
fn owner_zone(cut: bool, list: Option<&[&str]>) -> Arc<zone::Zones> {
    let mut text = String::from(
        "$TTL 300\n\
         @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 60 )\n\
         @   IN NS  ns.example.test.\n\
         ns  IN A   192.0.2.1\n\
         @   IN ANAME lb.example.net.\n\
         www.lab IN A 192.0.2.7\n",
    );
    if cut {
        text = text.replace(
            "www.lab IN A 192.0.2.7\n",
            "lab IN NS ns.lab.example.test.\nns.lab IN A 192.0.2.8\n",
        );
    }
    let ranges = list.map(|list| {
        list.iter()
            .map(|text| dns_proto::IpNet::parse(text).expect("a range"))
            .collect()
    });
    let zone = zone::Zone::read(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text("example.test.").expect("a name"),
        &text,
    )
    .expect("a zone this test wrote")
    .with_overrides(zone::Overrides::new(None, None, ranges));
    Arc::new(zone::Zones::new(vec![zone], zone::Served::Upstream).expect("one zone"))
}

/// A reload judges the chain of each flattened set again under the policy that comes, and drops
/// a set that it refuses before a query reads the new policy: `allow_recursion`
/// narrowed, an encrypted listener that comes, `encrypted_allow_recursion` narrowed while one
/// answers, a forward or a stub that comes, a `query_from` of `[zones]` or of the zone widened,
/// and a cut that makes a forward answer a name of the chain, the forward unchanged. A reload
/// that leaves the chain allowed keeps the set: nothing changed, the encrypted list narrowed with
/// no listener, and a cut with no forward behind it. Review found a list of inputs that missed
/// the cut.
#[tokio::test]
async fn a_reload_judges_each_set_again() {
    let apex = flattened::OwnerKey::new(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text("example.test").expect("a name"),
    );
    let nets = |texts: &[&str]| -> Vec<dns_proto::IpNet> {
        texts
            .iter()
            .map(|text| dns_proto::IpNet::parse(text).expect("a range"))
            .collect()
    };
    let open = || allowing(nets(&["0.0.0.0/0", "::/0"]));
    let ten = || allowing(nets(&["10.0.0.0/8"]));
    let narrow = &["192.168.1.0/24"][..];
    let forward = |suffix: &str| {
        tadoru_core::Forwards::of(vec![tadoru_core::Forward::new(
            Name::from_text(suffix).expect("a name"),
            tadoru_core::Forwarder::Plain(SocketAddr::from(([192, 0, 2, 53], 53))),
            Vec::new(),
            tadoru_core::Dnssec::Insecure { note: None },
            false,
        )])
    };
    let stub = || {
        let text =
            "example.net. 300 IN NS dc1.example.net.\ndc1.example.net. 300 IN A 192.0.2.53\n";
        let apex = Name::from_text("example.net").expect("a name");
        let servers = zone::StubServers::read(&apex, text).expect("a stub");
        let stub = zone::StubZone::new(
            zone::ZoneId::new("example-net").expect("an id"),
            apex,
            true,
            zone::StubSource::Static(servers),
        )
        .expect("a stub zone");
        Arc::new(zone::Stubs::new(vec![stub], &owner_zone(false, None)).expect("stubs"))
    };
    // The rebinding check is off, so only the judge of the chain drops a set.
    let base = |service: &DnsService| Settings {
        zones: owner_zone(false, None),
        recursion: tadoru_core::Recursion::default(),
        encrypted_recursion: tadoru_core::Recursion::default(),
        rebinding: tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
        ..service.settings()
    };
    type Change<'c> = Box<dyn Fn(Settings) -> Settings + 'c>;
    let cases: Vec<(&str, &str, Change<'_>, Change<'_>, bool)> = vec![
        (
            "nothing",
            "lb.example.net",
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                zone_query_from: nets(narrow),
                ..settings
            }),
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                zone_query_from: nets(narrow),
                ..settings
            }),
            true,
        ),
        (
            "allow_recursion narrowed",
            "lb.example.net",
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                recursion: open(),
                ..settings
            }),
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                ..settings
            }),
            false,
        ),
        (
            "an encrypted listener comes",
            "lb.example.net",
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                zone_query_from: nets(narrow),
                encrypted_recursion: ten(),
                ..settings
            }),
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                zone_query_from: nets(narrow),
                encrypted_recursion: ten(),
                encrypted_listener: true,
                ..settings
            }),
            false,
        ),
        (
            "the encrypted list narrowed with a listener",
            "lb.example.net",
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                zone_query_from: nets(narrow),
                encrypted_listener: true,
                ..settings
            }),
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                zone_query_from: nets(narrow),
                encrypted_recursion: ten(),
                encrypted_listener: true,
                ..settings
            }),
            false,
        ),
        (
            "the encrypted list narrowed with no listener",
            "lb.example.net",
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                zone_query_from: nets(narrow),
                ..settings
            }),
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                zone_query_from: nets(narrow),
                encrypted_recursion: ten(),
                ..settings
            }),
            true,
        ),
        (
            "a forward comes",
            "lb.example.net",
            Box::new(|settings| settings),
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                ..settings
            }),
            false,
        ),
        (
            "a stub comes",
            "lb.example.net",
            Box::new(|settings| settings),
            Box::new(|settings| Settings {
                stubs: stub(),
                ..settings
            }),
            false,
        ),
        (
            "the query_from of [zones] widened",
            "lb.example.net",
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                zone_query_from: nets(narrow),
                ..settings
            }),
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                ..settings
            }),
            false,
        ),
        (
            "the query_from of the zone widened",
            "lb.example.net",
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                zones: owner_zone(false, Some(narrow)),
                ..settings
            }),
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                ..settings
            }),
            false,
        ),
        (
            "a cut that makes the forward answer",
            "www.lab.example.test",
            Box::new(|settings| Settings {
                forwards: forward("lab.example.test"),
                ..settings
            }),
            Box::new(|settings| Settings {
                forwards: forward("lab.example.test"),
                zones: owner_zone(true, None),
                ..settings
            }),
            false,
        ),
        (
            "a cut with no forward behind it",
            "www.lab.example.test",
            Box::new(|settings| settings),
            Box::new(|settings| Settings {
                zones: owner_zone(true, None),
                ..settings
            }),
            true,
        ),
    ];
    let query = query_with_edns(b"\x07example\x04test\x00", RecordType::A, 1232);
    for (step, target, before, after, kept) in cases {
        let service = serving(owner_zone(false, None), Vec::new());
        // Both revisions start from the same settings, so `after` sets every field it reads.
        let initial = base(&service);
        service.reload(Revision::new(1), before(initial.clone()));
        service.flattened().add(apex.clone());
        let now = Instant::now();
        let set = flattened::FlatSet::new(
            vec!["192.0.2.10".parse().expect("an address")],
            Vec::new(),
            now + Duration::from_secs(300),
            now + Duration::from_secs(86_400),
        )
        .with_chains(vec![(
            RecordType::A,
            vec![Name::from_text(target).expect("a name")],
        )]);
        assert!(
            service.flattened().insert(&apex, Revision::new(1), set),
            "{step}"
        );
        service.reload(Revision::new(2), after(initial));
        assert_eq!(service.flattened().get(&apex).is_some(), kept, "{step}");
        // The owner answers Not Ready rather than the old addresses, where its zone lets the
        // client of the test ask.
        if service.settings().zone_query_from == nets(&["0.0.0.0/0", "::/0"]) {
            let message = answer_from(&service, &query).await;
            let codes: Vec<u16> = message.edns.as_ref().map_or_else(Vec::new, |edns| {
                edns.extended_errors()
                    .map(|error| error.expect("an option this server wrote").code().value())
                    .collect()
            });
            let want = match kept {
                true => (Rcode::NOERROR, vec![]),
                false => (Rcode::SERVFAIL, vec![14]),
            };
            assert_eq!((message.rcode(), codes), want, "{step}");
        }
    }
}

/// A publish of new zones under the same revision judges each set again, so a cut that an
/// update adds, and that makes a forward answer a name of the chain, drops the set.
#[test]
fn a_publish_of_new_zones_judges_each_set_again() {
    let apex = flattened::OwnerKey::new(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text("example.test").expect("a name"),
    );
    let service = serving(owner_zone(false, None), Vec::new());
    service.reload(
        Revision::new(1),
        Settings {
            recursion: tadoru_core::Recursion::default(),
            forwards: tadoru_core::Forwards::of(vec![tadoru_core::Forward::new(
                Name::from_text("lab.example.test").expect("a name"),
                tadoru_core::Forwarder::Plain(SocketAddr::from(([192, 0, 2, 53], 53))),
                Vec::new(),
                tadoru_core::Dnssec::Insecure { note: None },
                false,
            )]),
            ..service.settings()
        },
    );
    service.flattened().add(apex.clone());
    let now = Instant::now();
    let set = flattened::FlatSet::new(
        vec!["192.0.2.10".parse().expect("an address")],
        Vec::new(),
        now + Duration::from_secs(300),
        now + Duration::from_secs(86_400),
    )
    .with_chains(vec![(
        RecordType::A,
        vec![Name::from_text("www.lab.example.test").expect("a name")],
    )]);
    assert!(
        service
            .flattened()
            .insert(&apex, Revision::new(1), set.clone())
    );
    service.reload_zones(owner_zone(false, None), None);
    assert!(service.flattened().get(&apex).is_some(), "the same zones");
    service.reload_zones(owner_zone(true, None), None);
    assert!(service.flattened().get(&apex).is_none(), "a cut added");
}

/// A reload that changes the ANAME records of an owner drops its set before a query reads the
/// new zones, because the set answers for the old targets, and so does a reload where the owner
/// goes or comes. An owner whose records stay keeps its set.
#[tokio::test]
async fn a_reload_drops_the_set_of_an_owner_whose_records_changed() {
    let service = serving(aname_zone(), Vec::new());
    flatten(
        &service,
        "example.test",
        &["192.0.2.10"],
        &[],
        Duration::from_secs(300),
    );
    flatten(
        &service,
        "*.w.example.test",
        &["192.0.2.11"],
        &[],
        Duration::from_secs(300),
    );
    let changed = zones_from(&[(
        "example-test",
        "example.test.",
        "$TTL 300\n\
         @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 60 )\n\
         @   IN NS  ns.example.test.\n\
         @   IN ANAME other.example.net.\n\
         *.w IN ANAME lb.example.net.\n",
    )]);
    service.reload(
        Revision::new(1),
        Settings {
            zones: changed,
            ..service.settings()
        },
    );
    let key = |owner: &str| {
        flattened::OwnerKey::new(
            zone::ZoneId::new("example-test").expect("an id"),
            Name::from_text(owner).expect("a name"),
        )
    };
    assert_eq!(service.flattened().get(&key("example.test")), None);
    assert!(service.flattened().get(&key("*.w.example.test")).is_some());
    let message = answer_from(
        &service,
        &query_for(b"\x07example\x04test\x00", RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::SERVFAIL);

    // An owner that goes loses its set at once, and so does one that comes back with other
    // targets before the task removed its slot.
    let zone_with = |apex: &str| {
        zones_from(&[(
            "example-test",
            "example.test.",
            &format!(
                "$TTL 300\n\
                 @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 60 )\n\
                 @   IN NS  ns.example.test.\n\
                 {apex}\
                 *.w IN ANAME lb.example.net.\n"
            ),
        )])
    };
    for (revision, apex) in [(2, ""), (3, "@ IN ANAME lb.example.net.\n")] {
        flatten(
            &service,
            "example.test",
            &["192.0.2.10"],
            &[],
            Duration::from_secs(300),
        );
        service.reload(
            Revision::new(revision),
            Settings {
                zones: zone_with(apex),
                ..service.settings()
            },
        );
        assert_eq!(
            service.flattened().get(&key("example.test")),
            None,
            "{revision}"
        );
        assert!(service.flattened().get(&key("*.w.example.test")).is_some());
    }
}

/// A service built with new settings has a map of sets of its own, as it has a policy of its
/// own, so a set read under the zones of the service it came from does not answer under its
/// zones.
#[test]
fn a_built_service_has_its_own_sets() {
    let first = serving(aname_zone(), Vec::new());
    flatten(
        &first,
        "example.test",
        &["192.0.2.10"],
        &[],
        Duration::from_secs(300),
    );
    let second = first.clone().with_zones(aname_zone());
    let apex = flattened::OwnerKey::new(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text("example.test").expect("a name"),
    );
    assert_eq!(second.flattened().get(&apex), None);
    assert!(first.flattened().get(&apex).is_some());
}

/// The owners of a stopped zone are not flattened: the zone answers no query. A copy of a
/// secondary holds no owner, because a transfer carries no ANAME: a copy made from the transfer of
/// a zone with an owner holds none, before its deadline or past it. So the read of the owners at a
/// build meets no copy, and the form of a copy past its deadline has no case here.
#[test]
fn a_stopped_zone_has_no_owners_to_flatten() {
    let text = "$TTL 300\n\
                @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @  IN NS  ns.example.test.\n\
                ns IN A   192.0.2.53\n\
                lb IN ANAME router.example.org.\n";
    let zones = zones_from(&[("example-test", "example.test.", text)]);
    assert_eq!(aname_owners_of(&zones).len(), 1);
    let id = zone::ZoneId::new("example-test").expect("an id this test wrote");
    let stopped = zones.with_stopped(&[(id.clone(), Arc::from("damaged"))]);
    assert!(aname_owners_of(&stopped).is_empty());
    let zone = zones
        .iter()
        .find(|zone| *zone.id() == id)
        .expect("the zone");
    let mut records: Vec<_> = zone.transfer_order().cloned().collect();
    // The closing SOA is the opening one again.
    records.pop();
    let cell = zone::copy::CopyDeadline::new(
        std::time::SystemTime::now() + std::time::Duration::from_secs(1_000),
    );
    let copy = zone::copy::Copy::whole(id, zone.apex().clone(), records)
        .expect("the transfer of a zone makes a copy")
        .with_deadline(&cell)
        .into_zone();
    let copied = zones
        .with_zones(vec![copy])
        .expect("the copy takes its place");
    assert!(aname_owners_of(&copied).is_empty(), "a copy holds no owner");
}

/// The owners of a zone turned off are not flattened, though the built-in zone that answers in
/// its place holds its apex.
#[test]
fn a_zone_turned_off_has_no_owners_to_flatten() {
    let text = "$TTL 300\n\
                @  IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )\n\
                @  IN NS  ns.home.arpa.\n\
                ns IN A   192.168.1.2\n\
                @  IN ANAME router.example.org.\n";
    let zone = |enabled: bool| {
        zone::Zone::read(
            zone::ZoneId::new("home-arpa").expect("an id this test wrote"),
            name_of("home.arpa"),
            text,
        )
        .expect("a zone this test wrote")
        .with_enabled(enabled)
    };
    let set = |enabled: bool| {
        zone::Zones::new(vec![zone(enabled)], zone::Served::Upstream).expect("a set")
    };
    assert_eq!(aname_owners_of(&set(true)).len(), 1);
    assert!(aname_owners_of(&set(false)).is_empty());
}

/// The flattening task reads its owners as the query path answers them. An owner at
/// `resolver.arpa` and one under it, in a zone at `arpa`, are left out, because the built-in
/// zone answers them. An owner elsewhere in that zone is kept. The sets that a revision drops
/// read the owners the same way.
#[test]
fn an_owner_under_resolver_arpa_is_not_flattened() {
    let text = "$TTL 300\n\
                @          IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @          IN NS  ns.example.test.\n\
                resolver   IN ANAME router.example.org.\n\
                x.resolver IN ANAME router.example.org.\n\
                www.other  IN ANAME router.example.org.\n";
    let zones = zones_from(&[("arpa", "arpa.", text)]);
    let owners: Vec<String> = aname_owners_of(&zones)
        .iter()
        .map(|(_, owner)| owner.name().to_string())
        .collect();
    assert_eq!(owners, ["www.other.arpa."]);

    // A revision that adds owners under `resolver.arpa` alone drops no set, because the
    // flattening task reads none of them.
    let bare = "$TTL 300\n\
                @          IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @          IN NS  ns.example.test.\n\
                www.other  IN ANAME router.example.org.\n";
    let before = Settings {
        zones: zones_from(&[("arpa", "arpa.", bare)]),
        ..settings()
    };
    let after = Settings {
        zones,
        ..settings()
    };
    assert_eq!(
        dropped_after(&before, &after),
        flattened::Dropped::These(Vec::new())
    );
}

/// A service of the tests that forwards to `upstream`, with a resolution deadline of
/// `resolution`, one attempt of `attempt` at most, and a query deadline of `query`.
fn forwarding_within(
    upstream: Upstream,
    (attempt, resolution, query): (Duration, Duration, Duration),
) -> DnsService {
    let resolution = resolver::Resolution::new(
        resolver::UpstreamClient::new().with_timeout(attempt),
        resolver::RetryPolicy {
            deadline: resolution,
            max_retries: 0,
            backoff: Duration::from_millis(1),
        },
    );
    DnsService::new().built_with(Settings {
        forwarding: Forwarding {
            resolution,
            ..Forwarding::to(vec![upstream])
        },
        deadline: query,
        ..settings()
    })
}

/// The SERVFAIL of a lookup of the server says that nothing answered in time where the
/// resolution ran out of its deadline, where the deadline of the query cut it first, and where
/// its one attempt timed out before either. A SERVFAIL and an NXDOMAIN that an upstream sent
/// say no such thing, and nor does the failure that the failure cache gives back after a
/// timeout. Breaks: leave `timed_out` false in
/// the failure of a forward, take `TimedOut` out of its `matches!`, or leave it false in the
/// cut of `lookup_as_server`.
#[tokio::test]
async fn a_lookup_says_when_nothing_answered_in_time() {
    let silent = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let to_silent = || Upstream::udp([silent.local_addr().unwrap()]);
    let short = Duration::from_millis(300);
    let long = Duration::from_secs(10);
    let target = name_of("silent.example");
    let attempt = forwarding_within(to_silent(), (short, long, long));
    for (what, service) in [
        (
            "the resolution",
            forwarding_within(to_silent(), (long, short, long)),
        ),
        (
            "the query",
            forwarding_within(to_silent(), (long, long, short)),
        ),
        ("the attempt", attempt.clone()),
    ] {
        let looked = tokio::time::timeout(
            Duration::from_secs(5),
            service.flatten_lookup(&target, RecordType::A),
        )
        .await
        .expect("the lookup ends by its deadline");
        assert!(
            matches!(
                looked,
                Lookup::Answered {
                    rcode: Rcode::SERVFAIL,
                    timed_out: true,
                    ..
                }
            ),
            "{what}: {looked:?}"
        );
    }
    // The timeout of the attempt left a failure in the failure cache, which says nothing of
    // time when it is read back.
    let cached = tokio::time::timeout(
        Duration::from_secs(5),
        attempt.flatten_lookup(&target, RecordType::A),
    )
    .await
    .expect("the failure cache answers at once");
    assert!(
        matches!(
            cached,
            Lookup::Answered {
                rcode: Rcode::SERVFAIL,
                timed_out: false,
                ..
            }
        ),
        "the cached failure: {cached:?}"
    );
    for rcode in [Rcode::SERVFAIL, Rcode::NXDOMAIN] {
        let service = forwarding_within(
            Upstream::udp([coded_upstream(rcode).await]),
            (long, long, long),
        );
        let looked = tokio::time::timeout(
            Duration::from_secs(5),
            service.flatten_lookup(&target, RecordType::A),
        )
        .await
        .expect("the upstream answers at once");
        match looked {
            Lookup::Answered {
                rcode: got,
                timed_out,
                ..
            } => {
                assert_eq!(got, rcode, "{rcode}");
                assert!(!timed_out, "{rcode} came from the upstream");
            }
            Lookup::Skipped => panic!("{rcode}: the lookup found no place"),
        }
    }
    drop(silent);
}
