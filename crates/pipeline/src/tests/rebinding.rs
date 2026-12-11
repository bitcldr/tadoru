//! Rebinding protection.

use super::*;

/// One IPv6 address record of an answer a test writes.
fn address6_of(owner: &str, text: &str) -> Record<'static> {
    Record {
        name: name_of(owner),
        class: Class::IN,
        ttl: Ttl::new(300).expect("a lifetime this test wrote"),
        rdata: RData::Aaaa(text.parse().expect("an address this test wrote")),
    }
}

/// An answer for a public name that points at a private address is refused.
#[tokio::test]
async fn a_private_address_for_a_public_name_is_refused() {
    let (upstream, asked) =
        answering_upstream(vec![address_of("tracker.example.com", [192, 168, 1, 1])]).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("tracker.example.com"), RecordType::A),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    assert!(
        message.answers.is_empty(),
        "a refused answer carries none of the records that got it refused"
    );
    assert_eq!(asked.load(Ordering::Relaxed), 1);
}

/// The refusal line of a client query whose upstream holds its private answer while a reload
/// moves `store_names` from `before` to `after`.
async fn refusal_line_across_a_reload(before: bool, after: bool) -> String {
    let key = ("tracker.example.com.".to_string(), RecordType::A);
    let table: Table = Arc::new(Mutex::new(std::collections::HashMap::from([(
        key.clone(),
        vec![address_of("tracker.example.com", [192, 168, 1, 1])],
    )])));
    let (upstream, _, came, release) = held_upstream(table, key, 1).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);
    service.reload(
        Revision::new(2),
        Settings {
            privacy: query_log::Privacy {
                store_names: before,
                ..query_log::Privacy::STORE_ALL
            },
            ..service.settings()
        },
    );
    let (kept, guard) = crate::capture::logging(tracing::Level::WARN);
    let asking = {
        let service = service.clone();
        tokio::spawn(async move {
            answer_from(
                &service,
                &query_for(&wire_of("tracker.example.com"), RecordType::A),
            )
            .await
        })
    };
    tokio::time::timeout(Duration::from_secs(5), came.notified())
        .await
        .expect("the query reaches the upstream");
    service.reload(
        Revision::new(3),
        Settings {
            privacy: query_log::Privacy {
                store_names: after,
                ..query_log::Privacy::STORE_ALL
            },
            ..service.settings()
        },
    );
    release.notify_one();
    let message = tokio::time::timeout(Duration::from_secs(5), asking)
        .await
        .expect("the query ends")
        .unwrap();
    drop(guard);
    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    kept.text()
}

/// A refusal line names its question only where names were on as the resolution started and
/// are on as the line is written. On, then off:
/// no name. Off, then on: no name, because the question was asked while names were off. On
/// throughout, the control: the name. Each line holds the address. A client query here, so
/// this holds for every caller, the lookup of the DNS client included. Break: read the start
/// setting alone, or the setting in force alone.
#[tokio::test]
async fn a_refusal_line_names_its_question_only_where_names_stay_on() {
    for (before, after, named) in [
        (true, false, false),
        (false, true, false),
        (true, true, true),
    ] {
        let log = refusal_line_across_a_reload(before, after).await;
        assert!(log.contains("points at a private address"), "{log}");
        assert!(log.contains("192.168.1.1"), "{log}");
        assert_eq!(
            log.contains("tracker"),
            named,
            "{before} then {after}: {log}"
        );
    }
}

/// A lookup of the server itself (`flatten_lookup`) names no question in a line of the
/// resolver, with names on: the warning of a reply in another case holds no name. The resolver
/// reads its setting once, as a resolution starts, so a lookup of the DNS client keeps its host
/// name out of such a line however the setting moves. The control, a client query that writes
/// the name, is `a_reply_in_another_case_names_the_question_when_the_policy_stores_names`.
/// Break: pass the setting alone to `Request::from_query`.
#[tokio::test]
async fn a_lookup_of_the_server_names_no_question_in_a_line_of_the_resolver() {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let at = socket.local_addr().unwrap();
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
            reply.answers.push(Record {
                name: query.questions[0].name.clone().into_owned(),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::A([192, 0, 2, 1].into()),
            });
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            // The question goes back in lower case, whatever case it came in.
            let span =
                dns_proto::Header::LEN..dns_proto::Header::LEN + query.questions[0].name.wire_len();
            out[span].make_ascii_lowercase();
            let _ = socket.send_to(&out, from).await;
        }
    });
    let resolution = resolver::Resolution::new(
        resolver::UpstreamClient::new()
            .with_case_marks(Arc::default())
            .with_timeout(Duration::from_millis(300)),
        resolver::RetryPolicy {
            deadline: Duration::from_millis(400),
            max_retries: 0,
            backoff: Duration::from_millis(1),
        },
    );
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding {
            resolution,
            ..Forwarding::to(vec![Upstream::udp([at])])
        },
        privacy: query_log::Privacy {
            store_names: true,
            ..query_log::Privacy::STORE_ALL
        },
        ..settings()
    });
    let (kept, guard) = crate::capture::logging(tracing::Level::WARN);
    let target = name_of("abcdefghijklmnopqrstuvwxyz.example");
    let _ = service.flatten_lookup(&target, RecordType::A).await;
    drop(guard);
    let log = kept.text();
    assert!(log.contains("changed the case of the question"), "{log}");
    assert!(
        !log.to_ascii_lowercase()
            .contains("abcdefghijklmnopqrstuvwxyz"),
        "{log}"
    );
}

/// A chain that ends inside the network is refused over its last hop.
#[tokio::test]
async fn a_chain_that_ends_inside_is_refused() {
    let (upstream, _) = answering_upstream(vec![
        alias("metrics.example.com", "cdn.example.net"),
        address_of("cdn.example.net", [10, 0, 0, 5]),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("metrics.example.com"), RecordType::A),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    assert!(
        message.answers.is_empty(),
        "the alias that led inside went with the refusal"
    );
}

/// A refused answer is remembered nowhere, so the next query asks again.
///
/// This is what makes the rule recoverable. An operator who corrects the upstream or names
/// the name in `rebind_allow` gets the answer on the next query rather than after a TTL.
#[tokio::test]
async fn a_refused_answer_never_reaches_the_cache() {
    let (upstream, asked) =
        answering_upstream(vec![address_of("tracker.example.com", [192, 168, 1, 1])]).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);
    let query = query_for(&wire_of("tracker.example.com"), RecordType::A);

    for _ in 0..2 {
        assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::SERVFAIL);
    }

    assert_eq!(
        asked.load(Ordering::Relaxed),
        2,
        "the second query was answered from something the first one left behind"
    );
}

/// A private record about a name the chain never reaches does not refuse the answer.
///
/// It does not reach the client either. The rebinding check reads the answer as it arrived, so
/// this proves the two rules together: the record earns no refusal, and it is taken out of the
/// answer section with every other record nobody asked for. Review found the client getting
/// what the cache refused.
#[tokio::test]
async fn an_unrelated_private_record_is_served() {
    let (upstream, _) = answering_upstream(vec![
        address_of("www.example.com", [203, 0, 113, 5]),
        address_of("other.example.com", [10, 0, 0, 5]),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("www.example.com"), RecordType::A),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers.len(),
        1,
        "the record nobody asked for travelled to the client"
    );
    assert_eq!(
        message.answers[0].name.to_string(),
        "www.example.com.",
        "the name the question reaches answered"
    );
    assert_eq!(
        message.answers[0].rdata,
        RData::A([203, 0, 113, 5].into()),
        "the name the question reaches answered"
    );
}

/// An ANY answer keeps every record it holds, because they are at the queried name.
///
/// Nothing of an ANY answer is cached, so the scrub cannot take its shape
/// from what the cache kept. It takes it from the names the chain reached, and the queried
/// name is the first of those.
#[tokio::test]
async fn an_any_answer_keeps_what_it_holds() {
    let (upstream, _) = answering_upstream(vec![
        address_of("www.example.com", [203, 0, 113, 5]),
        address_of("www.example.com", [203, 0, 113, 6]),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("www.example.com"), RecordType::ANY),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 2, "an ANY answer lost a record");
}

/// An alias chain keeps every hop and the answer at the end of it.
#[tokio::test]
async fn a_chain_keeps_every_hop_it_reached() {
    let (upstream, _) = answering_upstream(vec![
        alias("www.example.com", "cdn.example.net"),
        address_of("cdn.example.net", [203, 0, 113, 9]),
        // And one nobody asked about, beside them.
        address_of("bank.example.com", [203, 0, 113, 10]),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("www.example.com"), RecordType::A),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 2, "the chain lost a record");
    assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(message.answers[1].name.to_string(), "cdn.example.net.");
}

/// A question for an alias keeps the alias alone, and does not follow it.
///
/// RFC 1034 section 4.3.2 says such a query is answered with the alias, and the chain it
/// starts is not followed. So the cache keeps the alias alone, and following the chain here
/// carried a record for the target to the client. Found by review.
#[tokio::test]
async fn a_cname_question_keeps_the_alias_alone() {
    let (upstream, _) = answering_upstream(vec![
        alias("www.example.com", "bank.example.com"),
        address_of("bank.example.com", [203, 0, 113, 11]),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("www.example.com"), RecordType::CNAME),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 1, "the target travelled as well");
    assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
}

/// A DNAME beside a chain that answers without it does not travel to the client.
///
/// The chain here ends cleanly, at a name the DNAME owner does not cover, so nothing refuses
/// the answer. The DNAME rewrites every name under its owner for a client that reads it, and it
/// explains no step of this chain, so the scrub takes it out. A DNAME above the name asked for
/// that disagrees with the alias there is the other shape: a reply that says two things about
/// one name, which the forwarder takes from no upstream, so the client gets SERVFAIL. The first
/// version scrubbed that one too and sent the alias. Found by review.
#[tokio::test]
async fn a_dname_beside_an_answer_does_not_travel() {
    let chain = || {
        vec![
            alias("metrics.example.com", "elsewhere.test"),
            address_of("elsewhere.test", [203, 0, 113, 12]),
        ]
    };
    let mut beside = chain();
    beside.push(dname_record("other.example.com", "attacker.test"));
    let (upstream, _) = answering_upstream(beside).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);
    let query = query_for(&wire_of("metrics.example.com"), RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers.len(),
        2,
        "a DNAME nobody can read travelled to the client"
    );
    assert!(
        !message
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::DNAME),
        "a DNAME nobody can read travelled to the client"
    );

    let mut above = chain();
    above.push(dname_record("example.com", "attacker.test"));
    let (upstream, _) = answering_upstream(above).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);
    let message = answer_from(&service, &query).await;
    assert_eq!(
        (message.rcode(), message.answers.len()),
        (Rcode::SERVFAIL, 0),
        "an alias that its DNAME contradicts was sent"
    );
}

/// The signature of a record that stays travels with it, and the scrub still runs.
///
/// A client with the DO bit asked for the signatures, and an answer without them is one it
/// cannot read. The DO bit is not a way past the scrub either, because it says the client
/// accepts DNSSEC records rather than that it validates them. Found by review.
#[tokio::test]
async fn a_signature_travels_and_the_scrub_still_runs() {
    let (upstream, _) = answering_upstream(vec![
        address_of("www.example.com", [203, 0, 113, 5]),
        signature_over("www.example.com", RecordType::A),
        address_of("other.example.com", [203, 0, 113, 6]),
        signature_over("other.example.com", RecordType::A),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_with_dnssec_ok(&wire_of("www.example.com"), RecordType::A),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers.len(),
        2,
        "the address and its signature did not both travel"
    );
    assert!(
        message
            .answers
            .iter()
            .all(|record| record.name.to_string() == "www.example.com."),
        "a record nobody asked about travelled with the DO bit set"
    );
}

/// An upstream that answers every query with `rcode` and these authority records.
async fn denying_with(rcode: Rcode, authorities: Vec<Record<'static>>) -> Upstream {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]).map(Message::into_owned) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 4096).into_owned();
            reply.set_rcode(rcode);
            reply.authorities = authorities.clone();
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    Upstream::udp([local])
}

/// The proof of a denial reaches a client that set DO, and no other. RFC 4035 section 3.2.1
/// sends DNSSEC records to a request with the DO bit alone, and an upstream can send them
/// unasked in the authority section.
#[tokio::test]
async fn the_proof_of_a_denial_reaches_only_a_client_that_set_do() {
    let soa = Record::new(
        name_of("example.com"),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Soa(dns_proto::Soa {
            mname: name_of("ns.example.com"),
            rname: name_of("admin.example.com"),
            serial: dns_proto::Serial::new(1),
            refresh: 1,
            retry: 1,
            expire: 1,
            minimum: 300,
        }),
    );
    let nsec = Record::new(
        name_of("a.example.com"),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Nsec(dns_proto::Nsec {
            next_domain_name: name_of("z.example.com"),
            type_bit_maps: dns_proto::TypeBitmap::from_types(&[RecordType::A]),
        }),
    );
    let authorities = vec![
        soa,
        signature_over("example.com", RecordType::SOA),
        nsec,
        signature_over("a.example.com", RecordType::NSEC),
    ];
    let types = |message: &Message<'_>| -> Vec<RecordType> {
        message
            .authorities
            .iter()
            .map(Record::record_type)
            .collect()
    };

    let plain = housed(
        tadoru_core::Rebinding::default(),
        denying_with(Rcode::NXDOMAIN, authorities.clone()).await,
    );
    let message = answer_from(
        &plain,
        &query_for(&wire_of("www.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NXDOMAIN);
    assert_eq!(
        types(&message),
        [RecordType::SOA],
        "no DNSSEC record without DO"
    );

    let signed = housed(
        tadoru_core::Rebinding::default(),
        denying_with(Rcode::NXDOMAIN, authorities).await,
    );
    let message = answer_from(
        &signed,
        &query_with_dnssec_ok(&wire_of("www.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(
        types(&message),
        [
            RecordType::SOA,
            RecordType::RRSIG,
            RecordType::NSEC,
            RecordType::RRSIG
        ]
    );
}

/// A signature travels to nobody who did not ask for one.
///
/// RFC 4035 section 3.2.1 sends the signatures to a request with the DO bit and to no other. An
/// upstream that sends them anyway is answering a question nobody asked. Found by review.
#[tokio::test]
async fn a_signature_travels_to_nobody_who_did_not_ask() {
    let (upstream, _) = answering_upstream(vec![
        address_of("www.example.com", [203, 0, 113, 5]),
        signature_over("www.example.com", RecordType::A),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("www.example.com"), RecordType::A),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers.len(),
        1,
        "a signature travelled to a request that asked for none"
    );
    assert_eq!(message.answers[0].record_type(), RecordType::A);
}

/// A signature over a record set this took out does not travel with what is left.
///
/// The first field of the payload is the type it covers (RFC 4034 section 3.1), so a signature
/// of the TXT record beside the address goes with that record. Review found the signature
/// staying because nothing read that field.
#[tokio::test]
async fn a_signature_of_a_record_taken_out_does_not_travel() {
    let (upstream, _) = answering_upstream(vec![
        address_of("www.example.com", [203, 0, 113, 5]),
        signature_over("www.example.com", RecordType::A),
        text_at("www.example.com", "v=spf1 -all"),
        signature_over("www.example.com", RecordType::TXT),
        // A signature of a set the answer does not hold at all. It covers nothing here, so it
        // travels to nobody. Also found by review.
        signature_over("www.example.com", RecordType::AAAA),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_with_dnssec_ok(&wire_of("www.example.com"), RecordType::A),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers.len(),
        2,
        "the answer holds something other than the address and its signature"
    );
    assert!(
        message
            .answers
            .iter()
            .all(|record| record.record_type() != RecordType::TXT),
        "the TXT record travelled"
    );
}

/// Only the DNAME the answer explains travels, and two DNAME records at one owner are refused.
///
/// Each DNAME is read on its own payload. Reading the owner instead let the DNAME that explains
/// the answer carry the one beside it, which is the rewrite of a subtree this cannot check.
/// Found by review. A second DNAME of another subtree is taken out by the scrub. A second one at
/// the same owner says two things about every name under it (RFC 6672 section 2.4), so the
/// forwarder takes that answer from no upstream, and the client gets SERVFAIL.
#[tokio::test]
async fn only_the_dname_the_answer_explains_travels() {
    let answer = |second: Record<'static>| {
        vec![
            dname_record("example.com", "adtech.test"),
            second,
            alias("metrics.example.com", "metrics.adtech.test"),
            address_of("metrics.adtech.test", [203, 0, 113, 5]),
        ]
    };
    let query = query_for(&wire_of("metrics.example.com"), RecordType::A);
    let (upstream, _) =
        answering_upstream(answer(dname_record("other.example.com", "attacker.test"))).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers.len(),
        3,
        "the second DNAME travelled, or the first one did not"
    );
    let dnames: Vec<&Record<'_>> = message
        .answers
        .iter()
        .filter(|record| record.record_type() == RecordType::DNAME)
        .collect();
    assert_eq!(dnames.len(), 1, "both DNAME records travelled");
    assert_eq!(
        dnames[0].rdata,
        dname_record("example.com", "adtech.test").rdata,
        "the DNAME that explains nothing travelled"
    );

    let (upstream, _) =
        answering_upstream(answer(dname_record("example.com", "attacker.test"))).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);
    let message = answer_from(&service, &query).await;
    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "two DNAMEs of one owner were read"
    );
}

/// A question for a DNAME is answered with the DNAME.
///
/// The scrub keeps a DNAME beside the alias it implies, and a query for the record itself has no
/// alias beside it. Testing the type asked for first is what keeps such an answer whole. Found by
/// review, which read the rule in the wrong order and lost the answer.
#[tokio::test]
async fn a_dname_question_is_answered_with_the_dname() {
    let (upstream, _) = answering_upstream(vec![dname_record("example.com", "adtech.test")]).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("example.com"), RecordType::DNAME),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers.len(),
        1,
        "the record the question asked for did not travel"
    );
    assert_eq!(message.answers[0].record_type(), RecordType::DNAME);
}

/// A record of another type at the queried name does not travel either.
///
/// `resolver::cacheable` keeps the type that was asked for and no other, so a TXT record beside
/// the address is a record the cache drops and the client used to get. Found by review.
#[tokio::test]
async fn another_type_at_the_queried_name_does_not_travel() {
    let (upstream, _) = answering_upstream(vec![
        address_of("www.example.com", [203, 0, 113, 5]),
        text_at("www.example.com", "v=spf1 -all"),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("www.example.com"), RecordType::A),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers.len(),
        1,
        "a record of another type travelled to the client"
    );
    assert_eq!(message.answers[0].record_type(), RecordType::A);
}

/// An upstream answering `0.0.0.0` is serving a blocked name rather than pointing inside.
#[tokio::test]
async fn an_upstream_answering_zero_is_served() {
    let (upstream, _) = answering_upstream(vec![address_of("ads.example.com", [0, 0, 0, 0])]).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("ads.example.com"), RecordType::A),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers[0].rdata,
        RData::A([0, 0, 0, 0].into()),
        "the record a filtering upstream sent reached the client"
    );
}

/// The rest of `0.0.0.0/8` is not the exception, and neither is a carrier range.
///
/// The exception is the one address an upstream filter answers with. Review found the code let
/// the whole range through while only one address is the exception.
#[tokio::test]
async fn a_range_beside_the_zero_exception_is_refused() {
    for inside in [
        [0, 0, 0, 1],
        [100, 64, 0, 1],
        [198, 18, 0, 1],
        [192, 0, 0, 1],
    ] {
        let (upstream, _) =
            answering_upstream(vec![address_of("tracker.example.com", inside)]).await;
        let service = housed(tadoru_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("tracker.example.com"), RecordType::A),
        )
        .await;

        assert_eq!(message.rcode(), Rcode::SERVFAIL, "{inside:?} was served");
    }
}

/// An IPv4 address inside an IPv6 answer is caught, in both forms.
#[tokio::test]
async fn a_mapped_private_address_is_refused() {
    for text in ["::ffff:192.168.1.5", "::192.168.1.5"] {
        let (upstream, _) =
            answering_upstream(vec![address6_of("tracker.example.com", text)]).await;
        let service = housed(tadoru_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("tracker.example.com"), RecordType::AAAA),
        )
        .await;

        assert_eq!(message.rcode(), Rcode::SERVFAIL, "{text} was served");
    }
}

/// An alias from outside into a zone this server holds is refused.
///
/// The attack this closes. `evil.example.com CNAME nas.example.test` carries no address, so the
/// check that reads addresses finds nothing. Without this rule the client takes the alias, asks
/// this server for `nas.example.test`, and gets 192.168.1.10 from the zone with nothing reading
/// that answer. The page it loaded is still `evil.example.com`, so its script has same-origin
/// access to the machine at that address.
#[tokio::test]
async fn an_alias_from_outside_into_a_local_zone_is_refused() {
    let (upstream, asked) =
        answering_upstream(vec![alias("evil.example.com", "nas.example.test")]).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("evil.example.com"), RecordType::A),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    assert!(
        message.answers.is_empty(),
        "the alias that led inside went with the refusal"
    );
    assert_eq!(asked.load(Ordering::Relaxed), 1);

    // And the refusal is remembered nowhere, so a corrected upstream is asked again. The
    // address case is held to this too, and an alias refused into the cache would answer every
    // later client from one bad answer.
    let message = answer_from(
        &service,
        &query_for(&wire_of("evil.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    assert_eq!(
        asked.load(Ordering::Relaxed),
        2,
        "a refused answer was cached, so the next client never reaches a fixed upstream"
    );
}

/// A prefix an operator calls inside reaches both halves of the rule from one setting.
///
/// `rebind_inside` exists for the IPv6 prefix a provider delegates to one house. Those are
/// global addresses, so the built-in ranges cannot name them, and both halves of the rule have
/// to read the setting. The address half refuses an answer that carries such an address. The
/// alias half refuses an alias into a zone that answers with one. A setting that reached one
/// half and missed the other is the drift `Rebinding::points_inside` exists to stop.
///
/// One prefix for both halves, and it is the size a provider delegates. The zone here answers
/// inside that prefix, so the same `/56` decides both cases, and each case is asked again on a
/// server that wrote no prefix. Review found the first version using two prefixes of different
/// sizes, which proved less than it looked.
#[tokio::test]
async fn a_prefix_this_house_wrote_is_refused_as_an_address_and_as_an_alias() {
    const DELEGATED: &str = "2001:db8:1234::/56";
    let zones = zones_from(&[(
        "house-test",
        "house.test.",
        "$TTL 300\n\
         @   IN SOA ns.house.test. admin.house.test. ( 1 3600 600 604800 300 )\n\
         @   IN NS  ns.house.test.\n\
         nas IN AAAA 2001:db8:1234:5::10\n",
    )]);
    let housed_here = |check: tadoru_core::Rebinding, upstream: Upstream| {
        let service = service();
        service.reload(
            Revision::new(1),
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                rebinding: check,
                zones: Arc::clone(&zones),
                ..settings()
            },
        );
        service
    };
    let house = tadoru_core::Rebinding::new(
        true,
        Vec::new(),
        vec![dns_proto::IpNet::parse(DELEGATED).expect("a prefix this test wrote")],
        Vec::new(),
    );

    // The address half. A global address inside the delegated prefix is refused.
    let answer = || vec![address6_of("tracker.example.com", "2001:db8:1234:5::10")];
    let query = query_for(&wire_of("tracker.example.com"), RecordType::AAAA);
    let (upstream, _) = answering_upstream(answer()).await;
    let service = housed_here(house.clone(), upstream);
    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::SERVFAIL);

    // The same answer with no setting is served, so the prefix is what refused it.
    let (upstream, _) = answering_upstream(answer()).await;
    let service = housed_here(tadoru_core::Rebinding::default(), upstream);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 1);

    // The alias half. The zone answers `2001:db8:1234:5::10` for this name, so an alias into it
    // leads inside once the same prefix says that address is this house's.
    let alias_query = query_for(&wire_of("evil.example.com"), RecordType::AAAA);
    let aliased = || vec![alias("evil.example.com", "nas.house.test")];
    let (upstream, _) = answering_upstream(aliased()).await;
    let service = housed_here(house, upstream);
    assert_eq!(
        answer_from(&service, &alias_query).await.rcode(),
        Rcode::SERVFAIL,
        "the alias led to an address this house calls its own"
    );

    // And the same alias with no setting is served, because the zone's AAAA is a public address.
    let (upstream, _) = answering_upstream(aliased()).await;
    let service = housed_here(tadoru_core::Rebinding::default(), upstream);
    assert_eq!(
        answer_from(&service, &alias_query).await.rcode(),
        Rcode::NOERROR,
        "no setting, and the target's own address is public"
    );
}

/// A NAT64 answer is refused by what it carries, and served by what it carries.
///
/// The pair that says the rule is right. Both answers come from the same prefix, and only the
/// embedded address differs. `64:ff9b::192.168.1.5` carries a private address, and
/// `64:ff9b::203.0.113.5` carries a global one the translator reaches for a client with no IPv4
/// address of its own. A rule
/// that called the whole prefix inside would refuse the second one, which is most of the reason
/// a network runs NAT64 at all.
#[tokio::test]
async fn a_nat64_answer_is_refused_by_the_address_it_carries() {
    let translated = || {
        tadoru_core::Rebinding::new(
            true,
            Vec::new(),
            Vec::new(),
            vec![dns_proto::IpNet::parse("64:ff9b::/96").expect("a prefix")],
        )
    };
    let query = query_for(&wire_of("tracker.example.com"), RecordType::AAAA);

    for (text, rcode, why) in [
        (
            "64:ff9b::192.168.1.5",
            Rcode::SERVFAIL,
            "the translator reaches a machine on this network through this one",
        ),
        (
            "64:ff9b::203.0.113.5",
            Rcode::NOERROR,
            "the translator reaches a global address through this one",
        ),
    ] {
        let (upstream, _) =
            answering_upstream(vec![address6_of("tracker.example.com", text)]).await;
        let service = housed(translated(), upstream);
        assert_eq!(answer_from(&service, &query).await.rcode(), rcode, "{why}");
    }

    // And with no setting the answers are the same, because the well-known prefix is read
    // whether or not `rebind_nat64` names it. An address inside it carries an IPv4 address by
    // definition, and leaving it to the setting let the private one through on a network with
    // 464XLAT, where the client's own stack translates it. Found by review.
    for (text, rcode) in [
        ("64:ff9b::192.168.1.5", Rcode::SERVFAIL),
        ("64:ff9b::203.0.113.5", Rcode::NOERROR),
    ] {
        let (upstream, _) =
            answering_upstream(vec![address6_of("tracker.example.com", text)]).await;
        let service = housed(
            tadoru_core::Rebinding::new(true, Vec::new(), Vec::new(), Vec::new()),
            upstream,
        );
        assert_eq!(
            answer_from(&service, &query).await.rcode(),
            rcode,
            "{text} with no setting"
        );
    }
}

/// A prefix that arrives leaves the answers cached before it behind.
///
/// The cache is read without reading the rule, so an answer stored while the setting was empty
/// keeps answering past a setting that now refuses it. `cache_generation_after` moves the
/// generation for the same reason it moves it when the check goes from off to on. Review found
/// the first version keeping the cache, and an answer that outlived the fix by its whole time to
/// live.
#[tokio::test]
async fn a_prefix_that_arrives_leaves_the_cache_behind() {
    let (upstream, asked) = answering_upstream(vec![address6_of(
        "tracker.example.com",
        "2001:db8:1234:5::10",
    )])
    .await;
    let service = service();
    let empty = Settings {
        forwarding: Forwarding::to(vec![upstream]),
        ..settings()
    };
    service.reload(Revision::new(1), empty.clone());
    let query = query_for(&wire_of("tracker.example.com"), RecordType::AAAA);

    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);
    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the second answer came from the cache"
    );

    service.reload(
        Revision::new(2),
        Settings {
            rebinding: tadoru_core::Rebinding::new(
                true,
                Vec::new(),
                vec![
                    dns_proto::IpNet::parse("2001:db8:1234::/56")
                        .expect("a prefix this test wrote"),
                ],
                Vec::new(),
            ),
            ..empty
        },
    );
    assert_eq!(
        answer_from(&service, &query).await.rcode(),
        Rcode::SERVFAIL,
        "the cache answered past the prefix that arrived"
    );
}

/// A NAT64 prefix that arrives leaves the answers cached before it behind, the same way.
///
/// The setting moves answers in both directions, so the cache cannot keep either kind. A
/// translated private address starts being refused, and a translated public one stops being
/// refused where the prefix sits inside a range `rebind_inside` holds. Review found the first
/// version comparing `rebind_inside` alone.
#[tokio::test]
async fn a_nat64_prefix_that_arrives_leaves_the_cache_behind() {
    // A prefix an operator writes rather than the well-known one, which is read whatever the
    // setting says: the answer has to be served under the first revision for this to be about
    // the cache. The address carries `10.0.0.1` under `2001:db8:122::/48`.
    let (upstream, asked) = answering_upstream(vec![address6_of(
        "tracker.example.com",
        "2001:db8:122:a00:0:100::",
    )])
    .await;
    let service = service();
    let empty = Settings {
        forwarding: Forwarding::to(vec![upstream]),
        ..settings()
    };
    service.reload(Revision::new(1), empty.clone());
    let query = query_for(&wire_of("tracker.example.com"), RecordType::AAAA);

    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);
    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the second answer came from the cache"
    );

    service.reload(
        Revision::new(2),
        Settings {
            rebinding: tadoru_core::Rebinding::new(
                true,
                Vec::new(),
                Vec::new(),
                vec![
                    dns_proto::IpNet::parse("2001:db8:122::/48").expect("a prefix this test wrote"),
                ],
            ),
            ..empty
        },
    );
    assert_eq!(
        answer_from(&service, &query).await.rcode(),
        Rcode::SERVFAIL,
        "the cache answered past the NAT64 prefix that arrived"
    );
}

/// An alias into a local name whose HTTPS record carries a private hint is refused for an
/// HTTPS question, as an alias to a private address is for an A question. One into a local name
/// with a public hint is served.
#[tokio::test]
async fn an_alias_into_a_local_hint_is_refused() {
    let text = "$TTL 300\n\
                @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @   IN NS  ns.example.test.\n\
                ns  IN A   192.0.2.53\n\
                svc IN HTTPS 1 . alpn=h2 ipv4hint=192.168.1.20\n\
                pub IN HTTPS 1 . alpn=h2 ipv4hint=192.0.2.20\n\
                via IN HTTPS 0 svc.example.test.\n\
                out IN HTTPS 0 pub.example.test.\n\
                gone IN HTTPS 0 .\n";
    // An HTTPS record in AliasMode sends a client on to its target, as a CNAME does.
    for (target, rcode) in [
        ("svc.example.test", Rcode::SERVFAIL),
        ("pub.example.test", Rcode::NOERROR),
        ("via.example.test", Rcode::SERVFAIL),
        ("out.example.test", Rcode::NOERROR),
        ("gone.example.test", Rcode::NOERROR),
    ] {
        let (upstream, _) = answering_upstream(vec![alias("www.example.com", target)]).await;
        let service = service();
        service.reload(
            Revision::new(1),
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                zones: zones_from(&[("example-test", "example.test.", text)]),
                ..settings()
            },
        );
        let message = answer_from(
            &service,
            &query_for(&wire_of("www.example.com"), RecordType::HTTPS),
        )
        .await;
        assert_eq!(message.rcode(), rcode, "{target}");
    }
}

/// An HTTPS record from upstream whose target is a host of this network sends a browser there
/// for the origin it asked about, as an alias does (RFC 9460 sections 2.4.2 and 2.5.2). So does
/// an alias to a local HTTPS record whose target is such a host. Each is refused, and a target
/// with public addresses is served.
#[tokio::test]
async fn a_service_target_into_this_network_is_refused() {
    let text = "$TTL 300\n\
                @    IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @    IN NS  ns.example.test.\n\
                ns   IN A   192.0.2.53\n\
                nas  IN A   192.168.1.10\n\
                open IN A   192.0.2.10\n\
                home IN HTTPS 1 . alpn=h2\n\
                home IN A   192.168.1.30\n\
                far  IN HTTPS 1 nas.example.test. alpn=h2\n";
    let https = |priority: u16, target: &str| Record {
        name: name_of("www.example.com"),
        class: Class::IN,
        ttl: Ttl::new(300).expect("a lifetime"),
        rdata: RData::Https(
            dns_proto::ServiceBinding::new(priority, name_of(target), Vec::new())
                .expect("a binding"),
        ),
    };
    for (record, rcode) in [
        (https(1, "nas.example.test"), Rcode::SERVFAIL),
        (https(1, "open.example.test"), Rcode::NOERROR),
        (https(0, "home.example.test"), Rcode::SERVFAIL),
        (
            alias("www.example.com", "far.example.test"),
            Rcode::SERVFAIL,
        ),
    ] {
        let shown = format!("{} {}", record.name, record.rdata);
        let (upstream, _) = answering_upstream(vec![record]).await;
        let service = service();
        service.reload(
            Revision::new(1),
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                zones: zones_from(&[("example-test", "example.test.", text)]),
                ..settings()
            },
        );
        let message = answer_from(
            &service,
            &query_for(&wire_of("www.example.com"), RecordType::HTTPS),
        )
        .await;
        assert_eq!(message.rcode(), rcode, "{shown}");
    }
}

/// An alias from upstream to an ANAME owner leads where the set of the owner leads, for the
/// family asked for. A set that holds an address of this network makes the alias the attack,
/// so the answer is refused. A set of public addresses, a set with no address of the family
/// asked for, and no set at all let the alias through, because the target is outside.
#[tokio::test]
async fn an_alias_to_an_aname_owner_reads_its_set() {
    let text = "$TTL 300\n\
                @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @   IN NS  ns.example.test.\n\
                ns  IN A   192.0.2.53\n\
                lb  IN ANAME www.example.org.\n";
    let inside: &[&str] = &["192.168.1.10"];
    let public: &[&str] = &["192.0.2.10"];
    let inside_six: &[&str] = &["fd00::10"];
    for (set, qtype, rcode) in [
        (Some((inside, &[][..])), RecordType::A, Rcode::SERVFAIL),
        (Some((inside, &[][..])), RecordType::ANY, Rcode::SERVFAIL),
        (Some((public, &[][..])), RecordType::A, Rcode::NOERROR),
        (Some((inside, &[][..])), RecordType::AAAA, Rcode::NOERROR),
        (
            Some((&[][..], inside_six)),
            RecordType::AAAA,
            Rcode::SERVFAIL,
        ),
        (None, RecordType::A, Rcode::NOERROR),
    ] {
        let (upstream, _) =
            answering_upstream(vec![alias("www.example.com", "lb.example.test")]).await;
        let service = service();
        service.reload(
            Revision::new(1),
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                zones: zones_from(&[("example-test", "example.test.", text)]),
                ..settings()
            },
        );
        if let Some((a, aaaa)) = set {
            let key = flattened::OwnerKey::new(
                zone::ZoneId::new("example-test").expect("an id"),
                name_of("lb.example.test"),
            );
            service.flattened().add(key.clone());
            let now = Instant::now();
            let written = service.flattened().insert(
                &key,
                service.revision(),
                flattened::FlatSet::new(
                    a.iter()
                        .map(|text| text.parse().expect("an address"))
                        .collect(),
                    aaaa.iter()
                        .map(|text| text.parse().expect("an address"))
                        .collect(),
                    now + Duration::from_secs(120),
                    now + Duration::from_secs(86_400),
                ),
            );
            assert!(written);
        }
        let message = answer_from(&service, &query_for(&wire_of("www.example.com"), qtype)).await;
        assert_eq!(message.rcode(), rcode, "{set:?} {qtype}");
    }
}

/// An ANAME owner leads where its targets lead, set or no set, for the family asked for. A
/// target in a local zone with an address of this network makes an alias to the owner the
/// attack before any lookup has run, so no such alias waits in the cache for the set. A target
/// behind an alias of the zone counts the same.
#[tokio::test]
async fn an_alias_to_an_aname_owner_reads_its_targets() {
    let text = "$TTL 300\n\
                @    IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @    IN NS  ns.example.test.\n\
                ns   IN A   192.0.2.53\n\
                nas  IN A   192.168.1.10\n\
                open IN A   192.0.2.10\n\
                via  IN CNAME nas\n\
                lb   IN ANAME nas.example.test.\n\
                lb2  IN ANAME via.example.test.\n\
                lb3  IN ANAME open.example.test.\n";
    for (owner, qtype, rcode) in [
        ("lb.example.test", RecordType::A, Rcode::SERVFAIL),
        ("lb.example.test", RecordType::AAAA, Rcode::NOERROR),
        ("lb2.example.test", RecordType::A, Rcode::SERVFAIL),
        ("lb3.example.test", RecordType::A, Rcode::NOERROR),
    ] {
        let (upstream, _) = answering_upstream(vec![alias("www.example.com", owner)]).await;
        let service = service();
        service.reload(
            Revision::new(1),
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                zones: zones_from(&[("example-test", "example.test.", text)]),
                ..settings()
            },
        );
        let message = answer_from(&service, &query_for(&wire_of("www.example.com"), qtype)).await;
        assert_eq!(message.rcode(), rcode, "{owner} {qtype}");
    }
}

/// A target in the allow list can answer an address of this network to the flattening task, so
/// an alias to its owner is refused before any set exists, and so is one to an owner whose
/// target is a local alias to such a name. An HTTPS record in AliasMode at a
/// target that leads back to the owner ends the reading at the owner, so an ANY question
/// through it is answered rather than walked forever.
#[tokio::test]
async fn an_owner_whose_target_can_answer_inside_is_read_as_inside() {
    let text = "$TTL 300\n\
                @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @   IN NS  ns.example.test.\n\
                ns  IN A   192.0.2.53\n\
                lb  IN ANAME router.example.org.\n\
                lb2 IN ANAME svc.example.test.\n\
                svc IN HTTPS 0 lb2.example.test.\n\
                svc IN A   192.0.2.20\n\
                lb3 IN ANAME src.example.test.\n\
                src IN CNAME router.example.org.\n";
    let allowed = tadoru_core::Rebinding::new(
        true,
        vec![name_of("router.example.org")],
        Vec::new(),
        Vec::new(),
    );
    for (owner, qtype, rcode) in [
        ("lb.example.test", RecordType::A, Rcode::SERVFAIL),
        ("lb3.example.test", RecordType::A, Rcode::SERVFAIL),
        ("lb2.example.test", RecordType::A, Rcode::NOERROR),
        ("lb2.example.test", RecordType::ANY, Rcode::NOERROR),
    ] {
        let (upstream, _) = answering_upstream(vec![alias("www.example.com", owner)]).await;
        let service = service();
        service.reload(
            Revision::new(1),
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                zones: zones_from(&[("example-test", "example.test.", text)]),
                rebinding: allowed.clone(),
                ..settings()
            },
        );
        let message = answer_from(&service, &query_for(&wire_of("www.example.com"), qtype)).await;
        assert_eq!(message.rcode(), rcode, "{owner} {qtype}");
    }
}

/// The same alias, one hop further along a chain.
///
/// A chain is where the address check reads every record rather than the question alone, and the
/// alias check has the same reason: the alias into this network can be the last hop.
#[tokio::test]
async fn an_alias_into_a_local_zone_deeper_in_a_chain_is_refused() {
    let (upstream, _) = answering_upstream(vec![
        alias("ads.example.com", "cdn.example.net"),
        alias("cdn.example.net", "nas.example.test"),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("ads.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::SERVFAIL);
}

/// An alias between two names nobody here holds is an ordinary answer.
///
/// The rule is about a target this server answers itself. A public name aliased at another
/// public name is how most of the internet is arranged, and refusing it would break the web
/// rather than protect anything.
#[tokio::test]
async fn an_alias_between_two_outside_names_is_served() {
    let (upstream, _) = answering_upstream(vec![
        alias("www.example.com", "cdn.example.net"),
        address_of("cdn.example.net", [203, 0, 113, 9]),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("www.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 2, "the whole chain was served");
}

/// `rebind_allow` covers an alias as well as an address.
///
/// Somebody who aliased a public name at their own machine on purpose writes that name here, and
/// the same setting that excuses an address excuses the alias that leads to one.
#[tokio::test]
async fn rebind_allow_covers_an_alias_into_a_local_zone() {
    let allowed = tadoru_core::Rebinding::new(
        true,
        vec![name_of("mine.example.com")],
        Vec::new(),
        Vec::new(),
    );
    let (upstream, _) =
        answering_upstream(vec![alias("mine.example.com", "nas.example.test")]).await;
    let service = housed(allowed, upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("mine.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers[0].rdata,
        RData::Cname(name_of("nas.example.test")),
        "the exception is worth nothing without the alias in the answer"
    );
}

/// The check off serves the alias, the same as it serves a private address.
#[tokio::test]
async fn the_check_off_serves_an_alias_into_a_local_zone() {
    let (upstream, _) =
        answering_upstream(vec![alias("evil.example.com", "nas.example.test")]).await;
    let service = housed(
        tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
        upstream,
    );

    let message = answer_from(
        &service,
        &query_for(&wire_of("evil.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
}

/// A query for the alias record itself is answered, because nothing connects to it.
///
/// The address check returns early on a CNAME question for this reason (RFC 1034 section 4.3.2
/// says the chain is not followed), and the alias check sits behind the same return. A client
/// asking what the alias is gets told.
#[tokio::test]
async fn asking_for_the_alias_itself_is_answered() {
    let (upstream, _) =
        answering_upstream(vec![alias("evil.example.com", "nas.example.test")]).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("evil.example.com"), RecordType::CNAME),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers[0].rdata,
        RData::Cname(name_of("nas.example.test"))
    );
}

/// An alias into an unprotected forward is refused, even where a served zone holds the name.
///
/// The order is the whole of this test. `Policy::route` asks an operator's zone, then a forward,
/// then a zone this build serves, and this rule asks in the same order for the same reason. A
/// first version asked the zones first, so an operator who sent `home.arpa` to their router had
/// the empty built-in zone at that name answer the question, and the alias walked past the check.
#[tokio::test]
async fn an_alias_into_an_unprotected_forward_is_refused_behind_a_served_zone() {
    let (router, asked) = counting_router([192, 168, 1, 42]).await;
    let (outside, _) = answering_upstream(vec![alias("evil.example.com", "nas.home.arpa")]).await;
    let service = forwarding_suffixes(
        served_zones_from(&[]),
        vec![forward_to_router("home.arpa", router)],
        vec![outside],
    );

    let message = answer_from(
        &service,
        &query_for(&wire_of("evil.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "the empty built-in zone answered for a name the operator forwards to a router"
    );
    // The alias is refused before the chase of its target, so a router that never answered
    // proves nothing here.
    assert_eq!(asked.load(Ordering::Relaxed), 0, "the router was asked");
}

/// The answer to an `A` question for `evil.example.com` from an upstream that aliases it at
/// `target`, on a service with these zones and these forwards.
async fn alias_answer(
    zones: Arc<zone::Zones>,
    forwards: Vec<tadoru_core::Forward>,
    records: Vec<Record<'static>>,
) -> Message<'static> {
    let (outside, _) = answering_upstream(records).await;
    let service = forwarding_suffixes(zones, forwards, vec![outside]);
    answer_from(
        &service,
        &query_for(&wire_of("evil.example.com"), RecordType::A),
    )
    .await
}

/// An outside alias below a cut that no forward covers passes the name check, and the check of
/// addresses still reads what the alias leads to.
///
/// The name below the cut is not data of the zone. A recursive client that asks for it gets the
/// answer of the ordinary route, which the check of addresses reads. So a public delegation such
/// as a CDN works, and a private address below it is still refused.
#[tokio::test]
async fn an_alias_below_a_cut_with_no_route_is_read_by_its_addresses() {
    for (address, rcode) in [
        ([203, 0, 113, 9], Rcode::NOERROR),
        ([192, 168, 5, 9], Rcode::SERVFAIL),
    ] {
        let message = alias_answer(
            cut_zone(""),
            Vec::new(),
            vec![
                alias("evil.example.com", "edge.lab.example.test"),
                address_of("edge.lab.example.test", address),
            ],
        )
        .await;
        assert_eq!(message.rcode(), rcode, "{address:?}");
    }
}

/// An outside alias below a cut takes the rebinding setting of the forward that covers it, at
/// the cut or above it.
///
/// A forward with the check off answers private addresses for its names, so an alias into one
/// is the attack, refused before the forward is asked. A forward that keeps the check reads its
/// own answers, so the alias passes, and the forward answers its target.
#[tokio::test]
async fn an_alias_below_a_cut_takes_the_setting_of_its_forward() {
    for (suffix, protected, rcode, why) in [
        (
            "lab.example.test",
            false,
            Rcode::SERVFAIL,
            "a forward at the cut with the check off",
        ),
        (
            "test",
            false,
            Rcode::SERVFAIL,
            "a forward above the zone with the check off",
        ),
        (
            "lab.example.test",
            true,
            Rcode::NOERROR,
            "a forward at the cut that keeps the check",
        ),
    ] {
        let (router, asked) = counting_router([203, 0, 113, 44]).await;
        let forward = match protected {
            true => forward_to(suffix, router),
            false => forward_to_router(suffix, router),
        };
        let message = alias_answer(
            cut_zone(""),
            vec![forward],
            vec![alias("evil.example.com", "dc1.lab.example.test")],
        )
        .await;
        assert_eq!(message.rcode(), rcode, "{why}");
        match protected {
            true => {
                assert_eq!(
                    message.answers.last().map(|record| record.rdata.clone()),
                    Some(RData::A([203, 0, 113, 44].into())),
                    "{why}"
                );
                assert_eq!(asked.load(Ordering::Relaxed), 1, "{why}");
            }
            false => assert_eq!(asked.load(Ordering::Relaxed), 0, "{why}"),
        }
    }
}

/// An outside alias below a local DNAME is followed to the name it maps to.
///
/// `old` maps into `example.test`, which holds `nas` at a private address. So an alias to
/// `nas.old.example.test` leads into this network, and one to a name the mapping does not hold
/// leads nowhere.
#[tokio::test]
async fn an_alias_below_a_local_dname_is_followed() {
    for (target, rcode) in [
        ("nas.old.example.test", Rcode::SERVFAIL),
        ("pub.old.example.test", Rcode::NOERROR),
    ] {
        let message = alias_answer(
            dname_zone("example.test."),
            Vec::new(),
            vec![alias("evil.example.com", target)],
        )
        .await;
        assert_eq!(message.rcode(), rcode, "{target}");
    }
}

/// An outside alias whose local DNAME mapping is longer than a name can be leads nowhere.
///
/// This server answers such a name with YXDOMAIN and no name to ask for next
/// (RFC 6672 section 2.2), so nothing on this network is behind it.
#[tokio::test]
async fn an_alias_whose_dname_mapping_is_too_long_is_served() {
    let long = [
        "a".repeat(60),
        "b".repeat(60),
        "c".repeat(60),
        "d".repeat(50),
    ]
    .join(".");
    let target = format!("{}.old.example.test", "e".repeat(60));
    let message = alias_answer(
        dname_zone(&format!("{long}.example.")),
        Vec::new(),
        vec![alias("evil.example.com", &target)],
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
}

/// A bare DNAME that rewrites into a local zone is refused.
///
/// A DNAME rewrites a subtree and a client synthesizes the alias itself (RFC 6672 section 5.3.1),
/// so an answer carrying one and nothing else still leads a client inside. The only other rule
/// that reads a DNAME is a blocking rule, which does nothing on a server that blocks nothing.
#[tokio::test]
async fn a_bare_dname_that_rewrites_into_a_local_zone_is_refused() {
    let (upstream, _) =
        answering_upstream(vec![dname_record("evil.example.com", "example.test")]).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("nas.evil.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "a bare DNAME rewrote a question into the local zone and was served"
    );
}

/// A DNAME that rewrites into an empty served zone is answered.
///
/// The name a client ends up asking for is what decides it, rather than the subtree. A rewrite
/// into `test` gives NXDOMAIN, so nothing leads inside and the answer is ordinary.
#[tokio::test]
async fn a_dname_that_rewrites_into_an_empty_zone_is_answered() {
    let (upstream, _) = answering_upstream(vec![
        dname_record("evil.example.com", "adtech.test"),
        address_of("nas.adtech.test", [203, 0, 113, 4]),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("nas.evil.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
}

/// An alias at a local name that leads back out is answered.
///
/// `away IN CNAME outside.example.com.` in the zone these tests share. An alias from outside at
/// `away.example.test` leads through this server and out again, so nothing private is at the end
/// of it. A first version of the rule called every local alias a way in, which refuses this.
#[tokio::test]
async fn an_alias_at_a_local_name_that_leads_out_is_answered() {
    let (upstream, _) =
        answering_upstream(vec![alias("evil.example.com", "away.example.test")]).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("evil.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(
        message.rcode(),
        Rcode::NOERROR,
        "an alias at a local name whose own alias leads out was refused"
    );
}

/// An alias into a local zone is read for an address question and not for another type.
///
/// The attack needs a client to connect to something. A question for TXT that gets an alias into
/// a local zone leads to a TXT record there, and nothing connects to one.
///
/// `AAAA` is here as a served case rather than a refused one, and the reason is the address the
/// zone holds. `nas.example.test` answers `2001:db8::10`, which is the documentation prefix of
/// RFC 3849 and not one of the ranges this rule calls inside. The rule reads the question's own
/// type, so it refuses the A and serves the AAAA, which is what the addresses say. An earlier
/// version of this test expected both to be refused and was wrong about the fixture.
#[tokio::test]
async fn the_alias_rule_reads_an_address_question_only() {
    for (qtype, refused) in [
        (RecordType::A, true),
        (RecordType::AAAA, false),
        (RecordType::TXT, false),
        (RecordType::MX, false),
    ] {
        let (upstream, _) =
            answering_upstream(vec![alias("evil.example.com", "nas.example.test")]).await;
        let service = housed(tadoru_core::Rebinding::default(), upstream);

        let message = answer_from(&service, &query_for(&wire_of("evil.example.com"), qtype)).await;
        match refused {
            true => assert_eq!(
                message.rcode(),
                Rcode::SERVFAIL,
                "a {qtype} question was served an alias into the local zone"
            ),
            false => assert_eq!(
                message.rcode(),
                Rcode::NOERROR,
                "a {qtype} question was refused, and nothing there points inside"
            ),
        }
    }
}

/// An alias into `localhost` is refused, and an alias into an empty served zone is not.
///
/// `localhost` is the sharpest case of the rule. It answers 127.0.0.1 because RFC 6761 section
/// 6.3 requires it, so `evil.example.com CNAME localhost` gives a page's script same-origin
/// access to whatever the victim runs on their own machine.
///
/// The other served zones are the opposite case, and they are why this rule reads what a zone
/// holds rather than which zone covers a name. A name under `test` or under a private reverse
/// zone answers NXDOMAIN, so an alias there leads nowhere and the answer is served.
#[tokio::test]
async fn an_alias_into_localhost_is_refused_and_one_into_an_empty_served_zone_is_not() {
    let zones = served_zones_from(&[]);

    for (target, refused) in [
        ("localhost", true),
        ("nothing.test", false),
        ("5.1.168.192.in-addr.arpa", false),
    ] {
        let (upstream, _) = answering_upstream(vec![alias("evil.example.com", target)]).await;
        let service = service();
        service.reload(
            Revision::new(1),
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                rebinding: tadoru_core::Rebinding::default(),
                zones: Arc::clone(&zones),
                ..settings()
            },
        );

        let message = answer_from(
            &service,
            &query_for(&wire_of("evil.example.com"), RecordType::A),
        )
        .await;
        match refused {
            true => assert_eq!(
                message.rcode(),
                Rcode::SERVFAIL,
                "an alias into {target} was served"
            ),
            false => assert_eq!(
                message.rcode(),
                Rcode::NOERROR,
                "an alias into {target} was refused, and that zone holds nothing"
            ),
        }
    }
}

/// `rebind_allow` lets a named exception through, and only that name.
#[tokio::test]
async fn rebind_allow_covers_one_name() {
    let allowed = tadoru_core::Rebinding::new(
        true,
        vec![name_of("nas.example.com")],
        Vec::new(),
        Vec::new(),
    );

    let (upstream, _) =
        answering_upstream(vec![address_of("nas.example.com", [192, 168, 1, 5])]).await;
    let service = housed(allowed.clone(), upstream);
    let message = answer_from(
        &service,
        &query_for(&wire_of("nas.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers[0].rdata,
        RData::A([192, 168, 1, 5].into()),
        "the exception is worth nothing without the address in the answer"
    );

    let (upstream, _) =
        answering_upstream(vec![address_of("other.nas.example.com", [192, 168, 1, 5])]).await;
    let service = housed(allowed, upstream);
    let message = answer_from(
        &service,
        &query_for(&wire_of("other.nas.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "a name under an exception is a different name"
    );
}

/// An allowed answer reaches the client that asked and reaches the cache for nobody.
///
/// The cache is keyed by name and shared by every client, and the set at the end of a chain is
/// stored under its own name. So a cached exception would hand the private address to a client
/// asking the chain's target directly, which no exception names. Review found this open.
#[tokio::test]
async fn an_allowed_answer_is_cached_for_nobody() {
    let allowed = tadoru_core::Rebinding::new(
        true,
        vec![name_of("nas.example.com")],
        Vec::new(),
        Vec::new(),
    );
    let (upstream, asked) = answering_upstream(vec![
        alias("nas.example.com", "box.example.net"),
        address_of("box.example.net", [192, 168, 1, 5]),
    ])
    .await;
    let service = housed(allowed, upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("nas.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NOERROR, "the exception was ignored");

    let message = answer_from(
        &service,
        &query_for(&wire_of("box.example.net"), RecordType::A),
    )
    .await;
    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "the chain's target answered from the cache, for a client with no exception"
    );
    assert_eq!(
        asked.load(Ordering::Relaxed),
        2,
        "the second question was answered out of what the first one stored"
    );
}

/// A local zone answers its own private addresses, whatever the check says.
///
/// The zone answers before the resolver, so this answer never passes the check at all. The
/// test is here because a private address is the whole point of a name like `nas.home.arpa`,
/// and a refactor that moved the check would take it away without failing anything else.
#[tokio::test]
async fn a_local_zone_answers_a_private_address() {
    let (upstream, asked) = answering_upstream(Vec::new()).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("nas.example.test"), RecordType::A),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers[0].rdata, RData::A([192, 168, 1, 10].into()));
    assert_eq!(asked.load(Ordering::Relaxed), 0, "nobody was asked");
}

/// A chain this server cannot walk is refused, on a server that blocks nothing, with the check
/// of rebinding off and on.
///
/// Two aliases of one name leave the walk with no chain to follow, so the address can sit on a
/// name no walk reached. The check of rebinding refused such an answer for itself, and the
/// cloaking test only where a rule tests the question. The forwarder now takes such an answer
/// from no upstream, so both checks read it nowhere. Review found the
/// first hole, and then the second.
#[tokio::test]
async fn a_chain_this_server_cannot_walk_is_refused() {
    let answer = vec![
        alias("evil.example.com", "one.example.net"),
        alias("evil.example.com", "two.example.net"),
        address_of("two.example.net", [10, 0, 0, 5]),
    ];

    let (upstream, _) = answering_upstream(answer.clone()).await;
    let service = housed(
        tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
        upstream,
    );
    let message = answer_from(
        &service,
        &query_for(&wire_of("evil.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "with the check off this answer was served"
    );

    let (upstream, _) = answering_upstream(answer).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);
    let message = answer_from(
        &service,
        &query_for(&wire_of("evil.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::SERVFAIL);
}

/// The rebinding check reads every record of an answer it cannot walk, called on the answer
/// itself. No route brings it one now, because the forwarder takes such an answer from no
/// upstream, so the route test above holds the forwarder and this holds the check. For each
/// shape that stops the walk, an address inside the network on a name the walk never reached is
/// refused. The readable twin holds the same address off its chain, a record no client follows
/// a link to, and passes. Found by review.
#[tokio::test]
async fn the_rebinding_check_reads_every_record_of_a_chain_it_cannot_walk() {
    let (upstream, _) = answering_upstream(Vec::new()).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.as_ref().expect("the ordinary route");
    let private = address_of("off.example.net", [192, 168, 1, 5]);
    let mut long = long_chain(17);
    long.push(private.clone());
    let shapes = [
        ("past the bound", long, true),
        (
            "forked",
            vec![
                alias("h0.example.com", "a.example.net"),
                alias("h0.example.com", "b.example.net"),
                address_of("a.example.net", [203, 0, 113, 5]),
                private.clone(),
            ],
            true,
        ),
        (
            "crowded",
            vec![
                alias("h0.example.com", "a.example.net"),
                alias("a.example.net", "b.example.net"),
                address_of("a.example.net", [203, 0, 113, 5]),
                private.clone(),
            ],
            true,
        ),
        (
            "readable",
            vec![
                alias("h0.example.com", "a.example.net"),
                address_of("a.example.net", [203, 0, 113, 5]),
                private,
            ],
            false,
        ),
    ];
    let request = Request::new(Question {
        name: name_of("h0.example.com"),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    for (shape, records, refused) in shapes {
        let answer = Answer {
            arrived: None,
            records,
            ..Answer::code(Rcode::NOERROR)
        };
        let rebound = service.rebound(
            &request,
            &answer,
            &policy,
            (forwarder, &crate::stop::Clock::new()),
        );
        assert_eq!(
            matches!(rebound, Rebound::Refused(_)),
            refused,
            "{shape}: {rebound:?}"
        );
    }
}

/// A failure that carries a private record stays the failure it was.
///
/// The records of a SERVFAIL are whatever the upstream sent beside it. Refusing one of those
/// would write a second failure that the failure cache never sees, so every client would ask
/// again. Review found it.
#[tokio::test]
async fn a_failure_that_carries_a_private_record_stays_a_failure() {
    let (upstream, asked) = failing_upstream(
        Rcode::SERVFAIL,
        vec![address_of("tracker.example.com", [192, 168, 1, 1])],
    )
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);
    let query = query_for(&wire_of("tracker.example.com"), RecordType::A);

    for _ in 0..2 {
        assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::SERVFAIL);
    }

    // Three attempts for the first query, which is the retry policy, and none for the second.
    // A refusal instead would be remembered nowhere, and the second query would spend three
    // more.
    assert!(
        asked.load(Ordering::Relaxed) <= 3,
        "the failure was refused instead of remembered: {} attempts",
        asked.load(Ordering::Relaxed)
    );
}

/// A question of another type is served, private address record and all.
///
/// A name that publishes a private address for something else still answers a TXT question,
/// and a query for the alias itself is answered with the alias. Neither answer carries an
/// address a client connects to, and neither is stored under this question. Review found the
/// first refused.
#[tokio::test]
async fn a_question_of_another_type_is_served() {
    for qtype in [RecordType::TXT, RecordType::CNAME] {
        let (upstream, _) = answering_upstream(vec![
            alias("nas.example.com", "box.example.net"),
            address_of("box.example.net", [192, 168, 1, 5]),
        ])
        .await;
        let service = housed(tadoru_core::Rebinding::default(), upstream);

        let message = answer_from(&service, &query_for(&wire_of("nas.example.com"), qtype)).await;

        assert_eq!(message.rcode(), Rcode::NOERROR, "{qtype} was refused");
    }
}

/// Turning the check on leaves behind what the cache took while it was off.
///
/// A lookup reads the cache without reading the rule, so an entry the cache already holds
/// would answer past the check forever. The cache generation is what moves.
#[tokio::test]
async fn turning_the_check_on_leaves_the_cache_behind() {
    let (upstream, asked) =
        answering_upstream(vec![address_of("tracker.example.com", [192, 168, 1, 1])]).await;
    let off = Settings {
        forwarding: Forwarding::to(vec![upstream]),
        rebinding: tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
        ..settings()
    };
    let service = service();
    service.reload(Revision::new(1), off.clone());
    let query = query_for(&wire_of("tracker.example.com"), RecordType::A);

    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);
    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the second query did not come from the cache, so this proves nothing yet"
    );

    service.reload(
        Revision::new(2),
        Settings {
            rebinding: tadoru_core::Rebinding::default(),
            ..off
        },
    );

    assert_eq!(
        answer_from(&service, &query).await.rcode(),
        Rcode::SERVFAIL,
        "an entry the cache took while the check was off answered past it"
    );
}

/// An edit that reorders the allow list keeps the cache.
///
/// While the check is on, nothing that points inside is stored, so a list that gains, loses or
/// reorders a name has nothing in the cache to hide. Throwing the cache away for such an edit
/// costs every client a slow answer for nothing. Review found the earlier rule did.
#[tokio::test]
async fn reordering_the_allow_list_keeps_the_cache() {
    let (upstream, asked) =
        answering_upstream(vec![address_of("www.example.com", [203, 0, 113, 5])]).await;
    let first = Settings {
        forwarding: Forwarding::to(vec![upstream]),
        rebinding: tadoru_core::Rebinding::new(
            true,
            vec![name_of("nas.example.com"), name_of("printer.example.com")],
            Vec::new(),
            Vec::new(),
        ),
        ..settings()
    };
    let service = service();
    service.reload(Revision::new(1), first.clone());
    let query = query_for(&wire_of("www.example.com"), RecordType::A);

    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);

    service.reload(
        Revision::new(2),
        Settings {
            rebinding: tadoru_core::Rebinding::new(
                true,
                vec![name_of("printer.example.com"), name_of("nas.example.com")],
                Vec::new(),
                Vec::new(),
            ),
            ..first
        },
    );

    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the reordered list threw the cache away"
    );
}

/// A rebinding refusal moves `dns_refused_total{reason="rebinding"}`.
///
/// A plain test rather than `#[tokio::test]`, because the recorder is installed for this
/// thread and the runtime has to run inside it.
#[test]
fn a_rebinding_refusal_moves_the_counter() {
    let recorder = CountOf::new(telemetry::REFUSED, telemetry::REFUSED_REBINDING);
    let count = recorder.count();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");

    metrics::with_local_recorder(&recorder, || {
        runtime.block_on(async {
            let (upstream, _) =
                answering_upstream(vec![address_of("tracker.example.com", [192, 168, 1, 1])]).await;
            let service = housed(tadoru_core::Rebinding::default(), upstream);
            let refused = answer_from(
                &service,
                &query_for(&wire_of("tracker.example.com"), RecordType::A),
            )
            .await;
            assert_eq!(refused.rcode(), Rcode::SERVFAIL);
        });
    });

    assert_eq!(count.load(Ordering::Relaxed), 1, "the counter did not move");
}
