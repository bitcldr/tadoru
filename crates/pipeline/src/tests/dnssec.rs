//! Spans, the probe of a route, the root keys, wildcard proofs and the clock gate.

use super::*;

/// A Secure NXDOMAIN keeps the spans of its proof, on the route that brought it. The ordinary
/// route fills `Via::Upstream`, and a `[[forward]]` fills its own suffix. A span proven on one
/// route answers nothing on another.
#[tokio::test]
async fn a_forwarded_denial_keeps_its_spans_on_its_route() {
    let (local, _, anchor) = signed_denying().await;
    let spanned = |service: &DnsService, via: &tadoru_core::Via<'_>| {
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let wall = u32::try_from(wall.as_secs()).unwrap();
        service.inner.cache.read_spans(
            &name_of("example"),
            via,
            service.cache_generation(),
            Instant::now(),
            wall,
            |spans| spans.nsec_at_or_before(&name_of("nx.example")).is_some(),
        )
    };
    let asked = query_for(b"\x02nx\x07example\x00", RecordType::A);

    let ordinary = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([local])]),
        dnssec: Some(validating(anchor.clone())),
        ..settings()
    });
    let message = answer_from(&ordinary, &asked).await;
    assert_eq!(message.rcode(), Rcode::NXDOMAIN);
    assert_eq!(spanned(&ordinary, &tadoru_core::Via::Upstream), Some(true));
    let forward = tadoru_core::Via::Forward(name_of("example"), 0);
    assert_eq!(spanned(&ordinary, &forward), None, "another route");

    // The keys of the root and the DS set of `example` sit above the suffix, so the chain
    // questions go by the ordinary route.
    let forwarded = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([local])]),
        forwards: tadoru_core::Forwards::of(vec![forward_to("example", local)]),
        dnssec: Some(validating(anchor.clone())),
        ..settings()
    });
    let message = answer_from(&forwarded, &asked).await;
    assert_eq!(message.rcode(), Rcode::NXDOMAIN);
    assert_eq!(spanned(&forwarded, &forward), Some(true));
    assert_eq!(
        spanned(&forwarded, &tadoru_core::Via::Upstream),
        None,
        "the ordinary route"
    );
}
/// A second name in the gap of a Secure NXDOMAIN is answered from its span, with no question
/// upstream. A client that set DO gets the NSEC and the signatures with AD set, and a client
/// without DO gets the SOA alone (RFC 8198 section 5.1).
#[tokio::test]
async fn a_second_name_in_a_proven_gap_is_answered_from_the_span() {
    let (local, asked, anchor) = signed_denying().await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([local])]),
        dnssec: Some(validating(anchor)),
        ..settings()
    });
    let first = answer_from(
        &service,
        &query_for(b"\x02nx\x07example\x00", RecordType::A),
    )
    .await;
    assert_eq!(first.rcode(), Rcode::NXDOMAIN);
    let before = asked.lock().unwrap().len();

    let other = b"\x05other\x07example\x00";
    let plain = answer_from(&service, &query_for(other, RecordType::A)).await;
    assert_eq!(plain.rcode(), Rcode::NXDOMAIN);
    let types: Vec<RecordType> = plain.authorities.iter().map(Record::record_type).collect();
    assert_eq!(types, [RecordType::SOA]);
    let signed = answer_from(&service, &query_with_dnssec(other, RecordType::MX)).await;
    assert_eq!(signed.rcode(), Rcode::NXDOMAIN);
    assert!(signed.flags.authentic_data());
    let types: Vec<RecordType> = signed.authorities.iter().map(Record::record_type).collect();
    assert!(types.contains(&RecordType::NSEC), "{types:?}");
    assert!(types.contains(&RecordType::RRSIG), "{types:?}");
    // A query with CD set reads the span too, because the span is the data the zone published.
    let mut unchecked = query_with_dnssec(other, RecordType::TXT);
    unchecked[3] |= 0x10;
    let unchecked = answer_from(&service, &unchecked).await;
    assert_eq!(unchecked.rcode(), Rcode::NXDOMAIN);
    assert_eq!(
        asked.lock().unwrap().len(),
        before,
        "no question went upstream"
    );
}

/// An answer the spans made is not a hit of the answer cache. Its row in the query log reads
/// `synthesized`, and a later hit of the stored denial still reads `cache`.
#[test]
fn a_span_answer_is_logged_as_synthesized_and_is_no_hit() {
    let tally = browsing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let rows = metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let (local, _, anchor) = signed_denying().await;
            let service = DnsService::new()
                .built_with(Settings {
                    forwarding: Forwarding::to(vec![Upstream::udp([local])]),
                    dnssec: Some(validating(anchor)),
                    ..settings()
                })
                .with_query_log(telemetry.log.clone());
            let nx = query_for(b"\x02nx\x07example\x00", RecordType::A);
            let other = query_for(b"\x05other\x07example\x00", RecordType::A);
            for query in [&nx, &other, &nx] {
                assert_eq!(answer_from(&service, query).await.rcode(), Rcode::NXDOMAIN);
            }
            wait_for_rows(&telemetry.store, 3)
        })
    });
    // Newest first.
    let sources: Vec<_> = rows.iter().map(|row| row.source).collect();
    assert_eq!(
        sources,
        [
            query_log::Source::Cache,
            query_log::Source::Synthesized,
            query_log::Source::Forwarded,
        ]
    );
    assert_eq!(
        tally.of(cache::telemetry::HITS, None),
        1,
        "only the stored denial was a hit"
    );
    let kind = |kind| tally.of(cache::telemetry::SYNTHESIZED, Some(("kind", kind)));
    assert_eq!(kind("nxdomain"), 1, "the span answer counts by its kind");
    assert_eq!(kind("nodata") + kind("wildcard"), 0);
}

/// A read the spans made counts by its kind, and no hit. An answer with records is a wildcard,
/// a NOERROR with an SOA a NODATA, and an NXDOMAIN its own kind. A read of a stored entry counts
/// as a hit and not here.
#[test]
fn a_span_read_counts_by_its_kind() {
    let soa = || {
        vec![Record::new(
            name_of("example"),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Soa(dns_proto::Soa {
                mname: name_of("ns.example"),
                rname: name_of("admin.example"),
                serial: dns_proto::Serial::new(1),
                refresh: 1,
                retry: 1,
                expire: 1,
                minimum: 300,
            }),
        )]
    };
    let read = |rcode, records, authorities, synthesized| resolver::CachedAnswer {
        rcode,
        records,
        authorities,
        hops: None,
        freshness: cache::Freshness::Fresh,
        held: None,
        claimed: false,
        synthesized,
        validation: tadoru_core::Validation::Secure,
    };
    let tally = browsing::Tally::default();
    let meters = crate::meters::Meters::new();
    metrics::with_local_recorder(&tally, || {
        read_answer(
            read(Rcode::NOERROR, vec![a_record("www.example")], vec![], true),
            &meters,
        );
        read_answer(read(Rcode::NOERROR, vec![], soa(), true), &meters);
        read_answer(read(Rcode::NXDOMAIN, vec![], soa(), true), &meters);
        read_answer(read(Rcode::NXDOMAIN, vec![], soa(), false), &meters);
    });
    let kind = |kind| tally.of(cache::telemetry::SYNTHESIZED, Some(("kind", kind)));
    assert_eq!(
        [kind("wildcard"), kind("nodata"), kind("nxdomain")],
        [1, 1, 1]
    );
    assert_eq!(tally.of(cache::telemetry::HITS, None), 1);
}

/// A reload that turns `aggressive_nsec` off empties the span store and keeps the cache
/// generation, because no answer in the cache depends on it. The denial it holds still
/// answers its own name. A second name in the gap then goes upstream, and its proof fills no
/// span.
#[tokio::test]
async fn aggressive_nsec_off_asks_upstream_and_keeps_the_cache() {
    let (local, asked, anchor) = signed_denying().await;
    let with = |aggressive: bool| Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([local])]),
        dnssec: Some(Arc::new(resolver::Validator {
            aggressive,
            ..resolver::Validator::clone(&validating(anchor.clone()))
        })),
        ..settings()
    };
    let service = DnsService::new().built_with(with(true));
    let nx = query_for(b"\x02nx\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&service, &nx).await.rcode(), Rcode::NXDOMAIN);
    assert_eq!(service.inner.cache.span_zones(), 1);
    let generation = service.cache_generation();

    let off = with(false);
    assert!(!service.moves_cache_generation(&off));
    service.reload(Revision::new(2), off);
    assert_eq!(service.cache_generation(), generation);
    assert_eq!(service.inner.cache.span_zones(), 0, "the store is empty");
    let before = asked.lock().unwrap().len();
    assert_eq!(answer_from(&service, &nx).await.rcode(), Rcode::NXDOMAIN);
    assert_eq!(
        asked.lock().unwrap().len(),
        before,
        "the cache kept the denial"
    );

    let other = query_for(b"\x05other\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&service, &other).await.rcode(), Rcode::NXDOMAIN);
    assert!(
        asked.lock().unwrap().len() > before,
        "the name went upstream"
    );
    assert_eq!(service.inner.cache.span_zones(), 0, "no span was written");
}

/// With `aggressive_nsec` off, a span in the store answers nothing. A proof in flight across
/// the reload that turned it off writes such a span. Here a second service fills it in the
/// cache the two share, and it answers again once the setting is on.
#[tokio::test]
async fn aggressive_nsec_off_reads_no_span() {
    let (local, asked, anchor) = signed_denying().await;
    let cache = Arc::new(Cache::new(
        TtlLimits::default(),
        cache::StaleLimits::OFF,
        Cache::DEFAULT_BYTES,
    ));
    let validator = |aggressive: bool| {
        Some(Arc::new(resolver::Validator {
            aggressive,
            ..resolver::Validator::clone(&validating(anchor.clone()))
        }))
    };
    let on = DnsService::new()
        .with_cache(Arc::clone(&cache))
        .built_with(Settings {
            forwarding: Forwarding::to(vec![Upstream::udp([local])]),
            dnssec: validator(true),
            ..settings()
        });
    // Built from the first, as each generation of one cache is given once: the setting moves
    // no generation, so the two read one part of the cache.
    let off = on.clone().built_with(Settings {
        dnssec: validator(false),
        ..on.settings()
    });
    assert_eq!(on.cache_generation(), off.cache_generation());
    let nx = query_for(b"\x02nx\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&on, &nx).await.rcode(), Rcode::NXDOMAIN);
    assert_eq!(cache.span_zones(), 1);

    let before = asked.lock().unwrap().len();
    let other = query_for(b"\x05other\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&off, &other).await.rcode(), Rcode::NXDOMAIN);
    assert!(
        asked.lock().unwrap().len() > before,
        "the name went upstream"
    );

    // With the setting on again, the same span answers a third name from the cache.
    let before = asked.lock().unwrap().len();
    let third = query_for(b"\x05third\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&on, &third).await.rcode(), Rcode::NXDOMAIN);
    assert_eq!(asked.lock().unwrap().len(), before, "the span answered");
}

/// The probe names the route whose `. DNSKEY` answer carries no signature, and reports nothing
/// at all where no route validates.
#[tokio::test]
async fn the_probe_names_a_route_that_strips_the_signatures() {
    let root = resolver::testing::Signed::around_now(".");
    let found = tadoru_core::Signatures::default();

    let service = probed_route(Some(root.key_set()), Some(validating(root.anchor()))).await;
    service.probe_signatures(&found).await;
    assert_eq!(
        found.report(),
        Some(tadoru_core::Report::default()),
        "the keys came back with their signature"
    );

    // The same answer with the signatures taken out, which is what a home router does.
    let service = probed_route(Some(bare(&root)), Some(validating(root.anchor()))).await;
    service.probe_signatures(&found).await;
    assert_eq!(
        found.report(),
        Some(tadoru_core::Report {
            stripping: vec![String::from("upstreams")],
            no_answer: Vec::new(),
        }),
        "the ordinary route strips them"
    );

    // Validation off, so nothing probes and there is nothing to report.
    let service = probed_route(Some(bare(&root)), None).await;
    service.probe_signatures(&found).await;
    assert_eq!(found.report(), None, "no route validates");
}

/// The fetch of the anchor task gives the root's keys with their signature, as the route gave
/// them. It fails where the route brings no key back, and it asks nothing while validation is
/// off or while background work has no place.
#[tokio::test]
async fn the_root_keys_come_back_with_their_signature() {
    let root = resolver::testing::Signed::around_now(".");
    let service = probed_route(Some(root.key_set()), Some(validating(root.anchor()))).await;
    let RootKeys::Fetched(set) = service.root_keys().await else {
        panic!("the keys")
    };
    assert!(set.name().is_root());
    assert_eq!(set.rtype(), RecordType::DNSKEY);
    assert_eq!(set.signatures().len(), 1);

    // Unsigned is still a set: the tracker, not the fetch, decides what it proves.
    let service = probed_route(Some(bare(&root)), Some(validating(root.anchor()))).await;
    let RootKeys::Fetched(set) = service.root_keys().await else {
        panic!("the keys")
    };
    assert!(set.signatures().is_empty());

    let service = probed_route(None, Some(validating(root.anchor()))).await;
    assert_eq!(service.root_keys().await, RootKeys::Failed);

    let service = probed_route(Some(root.key_set()), None).await;
    assert_eq!(
        service.root_keys().await,
        RootKeys::Skipped,
        "validation is off"
    );

    let service = probed_route(Some(root.key_set()), Some(validating(root.anchor()))).await;
    let half = background_places(&service.inner.policy.load().settings);
    let _held: Vec<_> = (0..half)
        .map(|_| service.inner.capacity.start(usize::MAX).unwrap())
        .collect();
    assert_eq!(
        service.root_keys().await,
        RootKeys::Skipped,
        "half is in use"
    );
}

/// A route that brings no key back is named apart, and it is not a route that passed. A router
/// that drops the probe would otherwise read as a route that keeps the signatures.
#[tokio::test]
async fn a_route_that_brings_no_key_back_is_named_apart() {
    let root = resolver::testing::Signed::around_now(".");
    let found = tadoru_core::Signatures::default();
    let silent = tadoru_core::Report {
        stripping: Vec::new(),
        no_answer: vec![String::from("upstreams")],
    };

    // The upstream holds no keys, so it answers NXDOMAIN.
    let service = probed_route(None, Some(validating(root.anchor()))).await;
    service.probe_signatures(&found).await;
    assert_eq!(found.report(), Some(silent.clone()));
    assert!(!silent.ok(), "silence is not a pass");
}

/// A signature over something else does not count. An upstream that strips the keys' signature
/// and leaves another one in the answer is still an upstream that strips it.
#[tokio::test]
async fn a_signature_over_another_type_does_not_count() {
    let root = resolver::testing::Signed::around_now(".");
    // The keys with their own signature taken out, and a signed SOA of the root put in.
    let mut answer = bare(&root);
    answer.extend(root.sign(vec![Record {
        name: Name::root(),
        class: Class::IN,
        ttl: Ttl::new(300).expect("a time to live"),
        rdata: RData::A([192, 0, 2, 1].into()),
    }]));
    let service = probed_route(Some(answer), Some(validating(root.anchor()))).await;
    let found = tadoru_core::Signatures::default();
    service.probe_signatures(&found).await;
    assert_eq!(
        found.report(),
        Some(tadoru_core::Report {
            stripping: vec![String::from("upstreams")],
            no_answer: Vec::new(),
        }),
        "the RRSIG covers A rather than DNSKEY"
    );
}

/// A `[[forward]]` that strips the signatures is named by its suffix, which is the name the
/// operator wrote in the file.
#[tokio::test]
async fn a_forward_that_strips_them_is_named_by_its_suffix() {
    let root = resolver::testing::Signed::around_now(".");
    // The router answers the root's keys with the signatures taken out.
    let mut table = std::collections::HashMap::new();
    table.insert((".".to_string(), RecordType::DNSKEY), bare(&root));
    let (stripping_router, _asked) = scripted_upstream(table).await;
    let router = socket_at(&stripping_router.addresses()[0]);
    let service = forwarding_suffixes(
        zoned(),
        vec![tadoru_core::Forward::new(
            Name::from_text("corp.example").expect("a name"),
            tadoru_core::Forwarder::Plain(router),
            Vec::new(),
            tadoru_core::Dnssec::Validate,
            true,
        )],
        Vec::new(),
    );
    service.reload(
        Revision::new(2),
        Settings {
            dnssec: Some(validating(root.anchor())),
            ..service.inner.policy.load().settings.clone()
        },
    );
    let found = tadoru_core::Signatures::default();
    service.probe_signatures(&found).await;
    assert_eq!(
        found.report(),
        Some(tadoru_core::Report {
            stripping: vec![String::from("corp.example.")],
            no_answer: Vec::new(),
        }),
        "the suffix names the route"
    );
}

/// The recursive route is not asked at all, and it still counts as a route that validates. It
/// talks to the authoritative servers themselves, so there is no middle box to strip anything.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_recursive_route_is_not_probed() {
    let root = resolver::testing::Signed::around_now(".");
    let (upstream, asked) = scripted_upstream(std::collections::HashMap::new()).await;
    let hint = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
    let walk = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(200)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(vec![hint])
    .with_route(hint, socket_at(&upstream.addresses()[0]));
    let service = DnsService::new().built_with(Settings {
        walk: Some(WalkBase::Root(walk)),
        dnssec: Some(validating(root.anchor())),
        ..settings()
    });

    let found = tadoru_core::Signatures::default();
    service.probe_signatures(&found).await;
    assert_eq!(
        found.report(),
        Some(tadoru_core::Report::default()),
        "validation is on, and no route strips the signatures"
    );
    assert!(
        asked.lock().unwrap().is_empty(),
        "the walk was asked nothing"
    );
}

/// A Secure answer that the wildcard `*.example` made is also stored at `*.example`, with its
/// signature. The spans then prove the next name under the wildcard, and that set answers it.
/// An answer that no wildcard made is stored under its own name alone.
#[tokio::test]
async fn a_secure_wildcard_answer_is_also_stored_at_its_source() {
    let at = |service: &DnsService, owner: &str| {
        let key = tadoru_core::CacheKey::new(name_of(owner), Class::IN, service.cache_generation());
        service.inner.cache.get(&key, RecordType::A, Instant::now())
    };
    let query = query_for(b"\x03www\x07example\x00", RecordType::A);

    let (service, _) = signed_forwarding(|example| {
        // The zone signs `*.example`, and the expansion keeps that signature under the name
        // asked. The NSEC at the wildcard covers `www.example`, so no closer name exists.
        let mut expanded = example.sign(vec![a_record("*.example")]);
        for record in &mut expanded {
            record.name = name_of("www.example");
        }
        let nsec = Record::new(
            name_of("*.example"),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Nsec(dns_proto::Nsec {
                next_domain_name: name_of("zzz.example"),
                type_bit_maps: dns_proto::TypeBitmap::from_types(&[RecordType::A]),
            }),
        );
        expanded.extend(example.sign(vec![nsec]));
        expanded
    })
    .await;
    answer_from(&service, &query).await;
    let asked = at(&service, "www.example").expect("the answer is stored");
    assert_eq!(asked.validation, tadoru_core::Validation::Secure);
    let source = at(&service, "*.example").expect("the answer is stored at its source");
    assert_eq!(source.validation, tadoru_core::Validation::Secure);
    let tadoru_core::Value::Positive(set) = source.value else {
        panic!("a set")
    };
    assert_eq!(set.name(), &name_of("*.example"));
    assert_eq!(set.signatures().len(), 1, "with its signature");
    assert_eq!(set.proof(), None, "the spans are its proof");

    let (service, _) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    answer_from(&service, &query).await;
    assert!(at(&service, "www.example").is_some());
    assert!(at(&service, "*.example").is_none(), "no wildcard made it");
}

/// A forwarded answer goes to the cache with its state and its signatures, and a Bogus one
/// goes to its failure entry whole.
#[tokio::test]
async fn a_judged_answer_is_stored_with_its_state() {
    let key = |service: &DnsService| {
        tadoru_core::CacheKey::new(
            Name::from_text("www.example").unwrap(),
            Class::IN,
            service.cache_generation(),
        )
    };
    let query = query_for(b"\x03www\x07example\x00", RecordType::A);

    let (service, _) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    answer_from(&service, &query).await;
    let hit = service
        .inner
        .cache
        .get(&key(&service), RecordType::A, Instant::now())
        .expect("the answer is stored");
    assert_eq!(hit.validation, tadoru_core::Validation::Secure);
    let tadoru_core::Value::Positive(set) = hit.value else {
        panic!("a set")
    };
    assert_eq!(set.signatures().len(), 1, "with its signature");

    let (service, _) = signed_forwarding(|example| {
        let mut signed = example.sign(vec![a_record("www.example")]);
        signed[0] = Record {
            rdata: RData::A([192, 0, 2, 99].into()),
            ..signed[0].clone()
        };
        signed
    })
    .await;
    answer_from(&service, &query).await;
    // Held whole as the failure of its question, which a client with CD set reads.
    let held = service
        .inner
        .cache
        .get(&key(&service), RecordType::A, Instant::now())
        .expect("the failure entry");
    assert_eq!(
        held.validation,
        tadoru_core::Validation::Bogus(tadoru_core::Fault::Signature)
    );
    let tadoru_core::Value::Bogus(bad) = held.value else {
        panic!("the answer, held")
    };
    // The scrub keeps the signatures whoever led, so a CD client with DO set gets them.
    assert_eq!(bad.answers.len(), 2, "the record and its signature");
}

/// With validation on, a query with DO or CD reads and writes the cache, and every
/// combination of the two shares one resolution. The upstream is asked once.
#[tokio::test]
async fn a_dnssec_query_shares_the_cache_and_the_flight() {
    let wire = b"\x03www\x07example\x00";
    let (service, asked) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    let with_flag = |bit: u8| {
        let mut query = query_for(wire, RecordType::A);
        query[3] |= bit;
        query
    };
    let plain = answer_from(&service, &query_with_dnssec_ok(wire, RecordType::A)).await;
    assert_eq!(plain.rcode(), Rcode::NOERROR);
    let after = asked.lock().unwrap().len();
    for query in [
        query_for(wire, RecordType::A),
        with_flag(0x10),
        query_with_dnssec_ok(wire, RecordType::A),
    ] {
        let message = answer_from(&service, &query).await;
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert!(!message.answers.is_empty());
    }
    assert_eq!(
        asked.lock().unwrap().len(),
        after,
        "every combination read the cache"
    );
}

/// A wildcard answer keeps its proof for a client with DO, fresh and from the cache: the NSEC
/// set in the authority section with its signature, and AD set. A client with DO clear gets
/// no authority record, and AD for the AD it asked with (RFC 4035 section 3.1.3.3).
#[tokio::test]
async fn a_wildcard_answer_keeps_its_proof() {
    let wire = b"\x03www\x07example\x00";
    let (service, asked) = signed_forwarding(|example| {
        let mut records: Vec<Record<'static>> = example
            .sign(vec![a_record("*.example")])
            .into_iter()
            .map(|record| Record {
                name: Name::from_text("www.example").unwrap(),
                ..record
            })
            .collect();
        records.extend(example.sign(vec![wildcard_proof()]));
        records
    })
    .await;
    let proof = |message: &Message<'_>| -> Vec<(String, RecordType)> {
        message
            .authorities
            .iter()
            .map(|record| (record.name.to_string(), record.record_type()))
            .collect()
    };
    let expected = [
        ("w.example.".to_owned(), RecordType::NSEC),
        ("w.example.".to_owned(), RecordType::RRSIG),
    ];
    let fresh = answer_from(&service, &query_with_dnssec_ok(wire, RecordType::A)).await;
    assert_eq!(fresh.rcode(), Rcode::NOERROR);
    assert!(
        fresh.flags.authentic_data(),
        "a fresh Secure wildcard answer"
    );
    assert_eq!(proof(&fresh), expected, "fresh");
    let after = asked.lock().unwrap().len();

    let cached = answer_from(&service, &query_with_dnssec_ok(wire, RecordType::A)).await;
    assert_eq!(
        asked.lock().unwrap().len(),
        after,
        "the second read is the cache"
    );
    assert!(cached.flags.authentic_data(), "from the cache");
    assert_eq!(proof(&cached), expected, "from the cache");

    let mut plain = query_for(wire, RecordType::A);
    plain[3] |= 0x20;
    let plain = answer_from(&service, &plain).await;
    assert!(plain.flags.authentic_data(), "AD asked, DO clear");
    assert!(plain.authorities.is_empty(), "no proof without DO");
}

/// The query log's `dnssec` column holds the state in one word, and an answer this server
/// wrote itself leaves it empty.
#[tokio::test]
async fn the_query_log_records_the_state() {
    use tadoru_core::{Fault, Undecided, Unsigned, Validation};
    for (state, word) in [
        (Validation::Secure, "secure"),
        (Validation::Insecure(Unsigned::Proved), "insecure"),
        (Validation::Bogus(Fault::Signature), "bogus"),
        (Validation::Indeterminate(Undecided::Clock), "indeterminate"),
        (Validation::Unchecked, "unchecked"),
    ] {
        assert_eq!(state.word(), word);
    }
    let wire = b"\x03www\x07example\x00";
    let (service, _) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = service.with_query_log(telemetry.log.clone());
    answer_from(&service, &query_for(wire, RecordType::A)).await;
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].dnssec.as_deref(), Some("secure"));

    // An answer this server wrote itself was judged by nobody.
    let zone = serving(zoned(), Vec::new()).with_query_log(telemetry.log.clone());
    answer_from(
        &zone,
        &query_for(b"\x03nas\x07example\x04test\x00", RecordType::A),
    )
    .await;
    let rows = wait_for_rows(&telemetry.store, 2);
    assert_eq!(rows[0].dnssec, None, "the newest row first");

    // An answer from elsewhere with the switch off reads `unchecked`: nobody looked, and that
    // is not the same as an answer this server wrote.
    let upstream = fake_upstream([192, 0, 2, 9]).await;
    let off = serving(zoned(), vec![upstream]).with_query_log(telemetry.log.clone());
    answer_from(&off, &query_for(b"\x03www\x07example\x00", RecordType::A)).await;
    let rows = wait_for_rows(&telemetry.store, 3);
    assert_eq!(rows[0].dnssec.as_deref(), Some("unchecked"));
}

/// A clock this server does not trust answers a grace name with the data, and any other name
/// with SERVFAIL. A client with CD set asked
/// for the data, so it gets it either way.
#[tokio::test]
async fn the_clock_gate_answers_a_grace_name_and_refuses_the_rest() {
    let (service, validator) = unconfirmed_clock().await;
    let wire = b"\x03www\x07example\x00";
    let refused = answer_from(&service, &query_for(wire, RecordType::A)).await;
    assert_eq!(refused.rcode(), Rcode::SERVFAIL, "not a grace name");
    let mut cd = query_for(wire, RecordType::A);
    cd[3] |= 0x10;
    let with_cd = answer_from(&service, &cd).await;
    assert_eq!(with_cd.rcode(), Rcode::NOERROR, "CD asked for the data");
    assert!(!with_cd.flags.authentic_data());

    // A grace name gets the data, and it is the one answer the gate counts as graced. A CD
    // query is not validated, so the gate counts nothing for it.
    let grace = b"\x04time\x07example\x00";
    answer_from(&service, &query_for(grace, RecordType::A)).await;
    let report = validator
        .clock
        .report(std::time::SystemTime::now(), Instant::now());
    assert_eq!((report.graced, report.refused), (1, 1));
}

/// Under `assumed` the gate judges nothing, so a signature that ended is a Bogus answer and a
/// SERVFAIL, grace name or not. Each counts as refused, because a wrong clock makes that
/// failure. A client with CD set gets the data, and the gate counts nothing for it.
#[tokio::test]
async fn an_assumed_clock_counts_a_failure_on_the_times_as_refused() {
    let (service, validator) = clock_with_window(Duration::ZERO).await;
    let at = || (std::time::SystemTime::now(), Instant::now());
    let (wall, now) = at();
    assert_eq!(
        validator.clock.clock(wall, now),
        tadoru_core::Clock::Assumed
    );
    let wire = b"\x03www\x07example\x00";
    let refused = answer_from(&service, &query_for(wire, RecordType::A)).await;
    assert_eq!(refused.rcode(), Rcode::SERVFAIL);
    let grace = b"\x04time\x07example\x00";
    let grace = answer_from(&service, &query_for(grace, RecordType::A)).await;
    assert_eq!(grace.rcode(), Rcode::SERVFAIL, "no grace under assumed");
    let mut cd = query_for(wire, RecordType::A);
    cd[3] |= 0x10;
    assert_eq!(answer_from(&service, &cd).await.rcode(), Rcode::NOERROR);
    let (wall, now) = at();
    let report = validator.clock.report(wall, now);
    assert_eq!((report.graced, report.refused), (0, 2));

    // A clock a time client set is trusted, so a failure on the times says nothing of it.
    validator.clock.witness();
    answer_from(&service, &query_for(wire, RecordType::A)).await;
    let (wall, now) = at();
    assert_eq!(validator.clock.report(wall, now).refused, 2);
}

/// An entry the clock gate made is a hit while the gate holds the clock, and a miss once it
/// trusts it. So the first query after a time client sets the clock validates again.
#[test]
fn an_entry_the_clock_gate_made_is_a_miss_once_it_trusts_the_clock() {
    use tadoru_core::{Undecided, Validation};
    let clock = tadoru_core::ClockGate::new(
        std::time::UNIX_EPOCH,
        Instant::now(),
        Duration::from_secs(600),
    );
    let validator = Arc::new(resolver::Validator {
        clock: Arc::new(clock),
        ..resolver::Validator::clone(&validating(resolver::TrustAnchors::built_in(
            std::time::SystemTime::now(),
        )))
    });
    // The outbound direction on, as an entry of the store needs.
    let service = DnsService::new().built_with(Settings {
        dnssec: Some(Arc::clone(&validator)),
        subnets: tadoru_core::SubnetPolicy::new(
            Some(tadoru_core::SendBits { v4: 24, v6: 56 }),
            false,
            Vec::new(),
        ),
        ..settings()
    });
    let policy = service.inner.policy.load_full();
    let undecided = Validation::Indeterminate(Undecided::Clock);
    // The same entry in the store of tailored answers, which reads the same rule.
    let name = Name::from_text("www.example").unwrap();
    let addresses = RecordSet::new(vec![Record::new(
        name.clone(),
        Class::IN,
        Ttl::new(30).unwrap(),
        RData::A([192, 0, 2, 1].into()),
    )])
    .unwrap();
    service.inner.scoped.insert(
        &name,
        RecordType::A,
        Class::IN,
        policy.cache_generation,
        dns_proto::IpNet::parse("198.51.100.0/24").unwrap(),
        scoped::Match::Inside,
        vec![addresses],
        undecided,
        Instant::now(),
    );
    let request = Request::new(Question {
        name: name.clone(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let asker = || {
        Some(scoped::Asker {
            address: std::net::IpAddr::from([198, 51, 100, 7]),
            source: None,
        })
    };
    assert!(service.decided(undecided, &policy), "inside the window");
    assert!(service.decided(Validation::Secure, &policy));
    assert!(
        service
            .tailored(
                &forwarder_of(
                    &policy.settings.forwarding,
                    crate::forward::Running::default()
                ),
                &request,
                &policy,
                asker(),
                None
            )
            .is_some(),
        "a tailored hit inside the window"
    );
    // A time client set the clock, so every entry the gate made is a miss.
    validator.clock.witness();
    assert!(!service.decided(undecided, &policy));
    assert!(
        service.decided(Validation::Secure, &policy),
        "and nothing else is"
    );
    assert!(
        service
            .tailored(
                &forwarder_of(
                    &policy.settings.forwarding,
                    crate::forward::Running::default()
                ),
                &request,
                &policy,
                asker(),
                None
            )
            .is_none(),
        "and a tailored miss after it"
    );

    // With validation off, nothing made such an entry, and a stored one still answers.
    let plain = DnsService::new().built_with(settings());
    assert!(plain.decided(undecided, &plain.inner.policy.load_full()));
}

/// The writer's table: a Secure answer sets AD for a client that set DO or AD, and for no
/// other. A Bogus answer is SERVFAIL with CD clear, and the data with AD clear with CD set.
#[tokio::test]
async fn the_writer_reads_the_state_and_the_clients_bits() {
    let wire = b"\x03www\x07example\x00";
    let with_flag = |bit: u8| {
        let mut query = query_for(wire, RecordType::A);
        query[3] |= bit;
        query
    };
    let (service, _) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    let plain = answer_from(&service, &query_for(wire, RecordType::A)).await;
    assert_eq!(plain.rcode(), Rcode::NOERROR);
    assert!(!plain.flags.authentic_data(), "no DO and no AD");
    let dnssec = answer_from(&service, &query_with_dnssec_ok(wire, RecordType::A)).await;
    assert!(dnssec.flags.authentic_data(), "DO");
    let signatures = |message: &Message<'_>| {
        message
            .answers
            .iter()
            .filter(|record| record.record_type() == RecordType::RRSIG)
            .count()
    };
    assert_eq!(signatures(&dnssec), 1, "DO gets the signature");
    assert_eq!(signatures(&plain), 0, "no DO gets none");
    let ad = answer_from(&service, &with_flag(0x20)).await;
    assert!(ad.flags.authentic_data(), "AD in the query, from the cache");

    let (service, _) = signed_forwarding(|example| {
        let mut signed = example.sign(vec![a_record("www.example")]);
        signed[0] = Record {
            rdata: RData::A([192, 0, 2, 99].into()),
            ..signed[0].clone()
        };
        signed
    })
    .await;
    let refused = answer_from(&service, &query_for(wire, RecordType::A)).await;
    assert_eq!(refused.rcode(), Rcode::SERVFAIL);
    assert!(refused.answers.is_empty());
    let checking_disabled = answer_from(&service, &with_flag(0x10)).await;
    assert_eq!(checking_disabled.rcode(), Rcode::NOERROR);
    assert!(
        !checking_disabled.answers.is_empty(),
        "the data, with CD set"
    );
    assert!(!checking_disabled.flags.authentic_data());
    // From the cache, which holds the answer as the failure of its question.
    let from_cache = answer_from(&service, &with_flag(0x10)).await;
    assert_eq!(from_cache.rcode(), Rcode::NOERROR);
    assert!(!from_cache.answers.is_empty(), "the held answer");
    let refused_again = answer_from(&service, &query_for(wire, RecordType::A)).await;
    assert_eq!(
        refused_again.rcode(),
        Rcode::SERVFAIL,
        "and SERVFAIL beside it"
    );
}
