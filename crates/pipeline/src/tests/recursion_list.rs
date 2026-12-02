//! The recursion access list and the answers to a client outside it.

use super::*;

/// A client in the list is resolved for, and a client outside it is refused.
///
/// The refusal carries RA clear, because recursion is the thing this client is not offered.
/// The upstream count is the other half: a refused query never becomes somebody else's
/// traffic, which is what stops this server being used to amplify (RFC 5358).
#[tokio::test]
async fn a_client_in_the_list_is_resolved_for_and_one_outside_is_refused() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 4]).await;
    let service = housebound(vec![upstream]);
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let inside = answer_as(&service, &query, "10.0.0.5").await;
    assert_eq!(inside.rcode(), Rcode::NOERROR);
    assert_eq!(
        inside.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(203, 0, 113, 4))
    );
    assert!(
        inside.flags.recursion_available(),
        "a client we resolve for was told we do not"
    );
    assert_eq!(asked.load(Ordering::Relaxed), 1);

    let outside = answer_as(&service, &query, "198.51.100.7").await;
    assert_eq!(outside.rcode(), Rcode::REFUSED);
    assert!(
        !outside.flags.recursion_available(),
        "a refusal claimed recursion it then declined"
    );
    assert!(outside.answers.is_empty(), "a refusal carried an answer");
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "a refused query reached the upstream"
    );
}

/// A cached answer needs the list as much as an upstream one does.
///
/// The cache is work this server did for somebody else, with the cost already paid.
/// Answering a stranger from it answers a question they had no right to ask, and it is the
/// half of the rule a gate at the forwarder alone would miss.
#[tokio::test]
async fn a_cached_answer_needs_the_list_too() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 4]).await;
    let service = housebound(vec![upstream]);
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let first = answer_as(&service, &query, "10.0.0.5").await;
    assert_eq!(first.rcode(), Rcode::NOERROR);
    // The same client twice, and one upstream query. That is what proves the cache holds
    // the name, so the refusal below is a refusal of a cached answer rather than of a name
    // this server never had. Without it the test passes on a cold cache. Found by review.
    let again = answer_as(&service, &query, "10.0.0.5").await;
    assert_eq!(
        again.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(203, 0, 113, 4))
    );
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the second query went out, so the cache did not answer it"
    );

    let stranger = answer_as(&service, &query, "198.51.100.7").await;

    assert_eq!(stranger.rcode(), Rcode::REFUSED);
    assert!(stranger.answers.is_empty(), "a stranger read the cache");
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "a refused query reached the upstream"
    );
}

/// A blocked name is refused for a client outside the list, rather than blocked.
///
/// The blocking test answers from local data, ahead of any lookup, so the first draft's gate
/// at the forwarder never saw it. A stranger got a blocked answer, and `block_report` makes
/// that answer a TXT record larger than the query that asked for it. Review found it, and the
/// gate moved above the blocking test.
#[tokio::test]
async fn a_stranger_asking_a_blocked_name_is_refused() {
    let service = blocking(&["ads.example.com"], &[], &[], &[]);
    let settings = Settings {
        recursion: tadoru_core::Recursion::default(),
        ..settings_of(&service)
    };
    let service = service.built_with(settings);
    let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);

    let stranger = answer_as(&service, &query, "198.51.100.7").await;
    assert_eq!(stranger.rcode(), Rcode::REFUSED);
    assert!(stranger.answers.is_empty(), "a refusal carried an answer");

    // The same name for a client of the house, which is the blocked answer. So the refusal
    // above is the list talking and not blocking having stopped working.
    let inside = answer_as(&service, &query, "10.0.0.5").await;
    assert_eq!(inside.rcode(), Rcode::NOERROR);
    assert_eq!(
        inside.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED)
    );
}

/// A name a local zone holds is answered from the zone for a stranger, with no blocking.
///
/// The zone exception let the query past the gate, and the blocking test then sat between the
/// gate and the zone lookup. So an operator whose zone covers a blocked name handed a stranger
/// a `block_report` TXT answer, which is larger than the query. The second review found it, and
/// a client outside the list now reaches the zone alone.
#[tokio::test]
async fn a_stranger_reads_the_zone_and_meets_no_blocking() {
    let service = blocking(&["nas.example.test"], &[], &[], &[]);
    let settings = Settings {
        recursion: tadoru_core::Recursion::default(),
        zones: zoned(),
        ..settings_of(&service)
    };
    let service = service.built_with(settings);
    let query = query_for(b"\x03nas\x07example\x04test\x00", RecordType::A);

    let stranger = answer_as(&service, &query, "198.51.100.7").await;
    assert_eq!(stranger.rcode(), Rcode::NOERROR);
    assert_eq!(
        stranger.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 10)),
        "the zone answered, and not the blocklist"
    );
    assert!(stranger.flags.authoritative(), "the zone holds the name");

    // The same name for a client of the house, which is blocked. A blocked name is blocked
    // whoever holds it, so this half proves the list is what changed the answer above.
    let inside = answer_as(&service, &query, "10.0.0.5").await;
    assert_eq!(
        inside.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the house met the blocking test"
    );
}

/// A client outside the list gets the aliases of a local zone and no chase.
///
/// `away.example.test` is an alias whose target no zone holds. The aliases are this server's
/// own data, so they are answered. Following the target is work on somebody's behalf, so it
/// does not happen. The upstream count is how the test tells the two apart.
#[tokio::test]
async fn a_chase_out_of_a_zone_needs_the_list() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 4]).await;
    let service = housebound(vec![upstream]);
    let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);

    let stranger = answer_as(&service, &query, "198.51.100.7").await;
    assert_eq!(stranger.rcode(), Rcode::NOERROR);
    assert_eq!(stranger.answers.len(), 1, "the alias, and nothing chased");
    assert!(
        matches!(stranger.answers[0].rdata, RData::Cname(_)),
        "the alias itself is the answer"
    );
    assert!(stranger.flags.authoritative(), "the zone holds the name");
    assert_eq!(
        asked.load(Ordering::Relaxed),
        0,
        "a stranger's chase went out"
    );

    // The same query from the house, which does chase.
    let inside = answer_as(&service, &query, "10.0.0.5").await;
    assert_eq!(inside.answers.len(), 2, "the alias and the address");
    assert_eq!(asked.load(Ordering::Relaxed), 1);
}

/// A local zone answers a client outside the list.
///
/// This server holds the data, so answering costs it nothing and hides nothing. The answer
/// is the real, authoritative one, which a gate in front of the whole pipeline would have
/// turned into a refusal.
#[tokio::test]
async fn a_local_zone_answers_a_client_outside_the_list() {
    let service = housebound(Vec::new());
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);

    let message = answer_as(&service, &query, "198.51.100.7").await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1))
    );
    assert!(message.flags.authoritative(), "the zone's own answer");
}

/// A refusal carries the question back and no records, so it cannot amplify.
///
/// That is the property that makes REFUSED safe to send to an address that did not ask. An
/// answer larger than its query is an amplifier, whoever the source address belongs to.
///
/// This server holds no upstream here, and the answer is REFUSED rather than SERVFAIL. The
/// gate reads the list before it reads the forwarder, so a stranger learns nothing about
/// whether this server resolves at all.
#[tokio::test]
async fn a_refusal_is_not_larger_than_the_query() {
    let service = housebound(Vec::new());
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    let mut out = Vec::new();
    let ctx = context(Transport::Udp).with_client(crate::tests::peer(
        "198.51.100.7:53535".parse().expect("a valid address"),
    ));

    service.handle(&query, ctx, &mut out).await;

    assert_eq!(
        Message::parse(&out).expect("a response").rcode(),
        Rcode::REFUSED
    );
    assert!(
        out.len() <= query.len(),
        "a refusal of {} octets answered a query of {}",
        out.len(),
        query.len()
    );
}

/// A question that arrived compressed grows when the refusal writes the name out.
///
/// A query has nothing before its question to compress against except the header, so no client
/// sends one. These two do, and they measure how far it goes. The first points at offset 0,
/// where the two octets of the ID read as the one-label name `a.`: 18 octets in, 19 out. The
/// second gives offset 0 a length of 15, so one label runs from the ID across the rest of the
/// header and into the question's own bytes: 18 octets in, 33 out. Review built the second one
/// after the first version of this test read the header as the limit of the reach, which it is
/// not. A label starts inside the header and keeps going.
///
/// So a refusal is not always smaller than its query, and both reviews were right to press the
/// claim. What bounds it is the refusal carrying no records: the header, one question and
/// nothing else. A name is 255 octets at the outside, so a refusal is 271 octets at the
/// outside, whatever the query was. That is below the 512 octets every DNS client accepts, so
/// the cap holds without a budget, and `write_within` could not enforce one here anyway: it
/// writes the question before it counts, and a refusal without its question tells the client
/// nothing.
#[tokio::test]
async fn a_compressed_question_expands_when_the_refusal_writes_it_out() {
    let service = housebound(Vec::new());
    let ctx = || {
        context(Transport::Udp).with_client(crate::tests::peer(
            "198.51.100.7:53535".parse().expect("a valid address"),
        ))
    };

    // Header: the ID reads as the name, no flags, one question. Then the question: a pointer
    // to offset 0, type A, class IN. RD is clear, which does not matter here, because the
    // list is read before RD is.
    let short: Vec<u8> = vec![
        0x01, 0x61, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00,
        0x01, 0x00, 0x01,
    ];
    let mut out = Vec::new();
    service.handle(&short, ctx(), &mut out).await;
    let refusal = Message::parse(&out).expect("a response");
    assert_eq!(refusal.rcode(), Rcode::REFUSED);
    assert_eq!(refusal.questions[0].name.to_string(), "a.");
    assert!(refusal.answers.is_empty(), "a refusal carried an answer");
    assert!(refusal.authorities.is_empty(), "and none in the authority");
    assert_eq!(short.len(), 18);
    assert_eq!(
        out.len(),
        19,
        "the header, the name written out, and the type and class"
    );

    // The same 18 octets, arranged for the longest name a query this size can point at. The
    // label is 15 octets, so it ends at offset 16, which is also the first octet of the class.
    let long: Vec<u8> = vec![
        0x0f, 0x61, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00,
        0x01, 0x00, 0x01,
    ];
    let mut out = Vec::new();
    service.handle(&long, ctx(), &mut out).await;
    let refusal = Message::parse(&out).expect("a response");
    assert_eq!(refusal.rcode(), Rcode::REFUSED);
    assert!(refusal.answers.is_empty(), "a refusal carried an answer");
    assert_eq!(long.len(), 18);
    assert_eq!(
        out.len(),
        33,
        "the header, one label of 15 octets written out, and the type and class"
    );
    assert!(
        out.len() <= 271,
        "a refusal is the header, one name and the type and class, and nothing more"
    );
}

/// A padded answer moves `dns_padded_responses_total{transport="tls"}`, and a plain answer
/// over TCP does not.
#[test]
fn a_padded_answer_moves_the_counter() {
    let tls = CountOf::labelled(telemetry::PADDED, "transport", "tls");
    let tcp = CountOf::labelled(telemetry::PADDED, "transport", "tcp");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let query = query_with_edns(b"\x07example\x04test\x00", RecordType::A, 1232);
    for (recorder, transport) in [(&tls, Transport::Tls), (&tcp, Transport::Tcp)] {
        metrics::with_local_recorder(recorder, || {
            runtime.block_on(async {
                let (response, _) = answer(&query, transport).await;
                assert_eq!(response, Response::Answered);
            });
        });
    }
    assert_eq!(tls.count().load(Ordering::Relaxed), 1, "the padded answer");
    assert_eq!(tcp.count().load(Ordering::Relaxed), 0, "the plain answer");
}

/// A refusal moves `dns_refused_total{reason="recursion"}`.
///
/// The counter is how an operator sees a scan. A resolver on a public address gets found,
/// and without this the server looks busy for no reason a graph can name.
///
/// A plain test rather than `#[tokio::test]`, because the recorder is installed for this
/// thread and the runtime has to run inside it.
#[test]
fn a_refusal_moves_the_counter() {
    let recorder = CountOf::new(telemetry::REFUSED, telemetry::REFUSED_RECURSION);
    let count = recorder.count();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");

    metrics::with_local_recorder(&recorder, || {
        runtime.block_on(async {
            let service = housebound(Vec::new());
            let query = query_for(b"\x07example\x03com\x00", RecordType::A);
            let refused = answer_as(&service, &query, "198.51.100.7").await;
            assert_eq!(refused.rcode(), Rcode::REFUSED);
        });
    });

    assert_eq!(count.load(Ordering::Relaxed), 1, "the counter did not move");
}

/// A listener at an address that the internet routes, for the tests of a forged source of the
/// house.
const GLOBAL_LISTENER: &str = "1.2.3.4:53";

/// The answer of `service` to `query` over `transport`, from `client` to the listener at
/// `listener`.
async fn answer_at(
    service: &DnsService,
    query: &[u8],
    client: &str,
    listener: &str,
    transport: Transport,
) -> Message<'static> {
    let ip: std::net::IpAddr = client.parse().expect("a valid address");
    let ctx = context(transport)
        .with_client(crate::tests::peer(SocketAddr::new(ip, 53535)))
        .with_arrived_on(listener.parse().expect("a listener"));
    let mut out = Vec::new();
    let outcome = service.handle(query, ctx, &mut out).await;
    assert_eq!(outcome, Response::Answered, "it answered nothing");
    Message::parse(&out)
        .expect("a response this server wrote")
        .into_owned()
}

/// Over plain UDP, a datagram from `10.0.0.5` to a global address gets REFUSED with RA clear for a
/// name of no zone, though the default list holds `10.0.0.0/8`, and no query goes upstream. So do
/// loopback, link-local and another private source, and `fd00::5` at a global IPv6 listener. A
/// machine of the internet can forge each of them. Break: `Settings::resolves_for` reads the list
/// alone.
#[tokio::test]
async fn a_private_source_over_udp_at_a_global_listener_is_refused() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 4]).await;
    let service = housebound(vec![upstream]);
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    for (client, listener) in [
        ("10.0.0.5", GLOBAL_LISTENER),
        ("127.0.0.1", GLOBAL_LISTENER),
        ("169.254.1.1", GLOBAL_LISTENER),
        ("192.168.1.20", GLOBAL_LISTENER),
        ("fd00::5", "[2606:4700::1]:53"),
    ] {
        let refused = answer_at(&service, &query, client, listener, Transport::Udp).await;
        assert_eq!(refused.rcode(), Rcode::REFUSED, "{client}");
        assert!(!refused.flags.recursion_available(), "{client}");
        assert!(refused.answers.is_empty(), "{client}");
    }
    assert_eq!(
        asked.load(Ordering::Relaxed),
        0,
        "a refused query reached the upstream"
    );
}

/// The same query from `10.0.0.5` to the same global address resolves over TCP, and over TLS from
/// the cache. A handshake proves the source, so the list alone decides. Break: the rule for every
/// transport.
#[tokio::test]
async fn the_same_query_over_a_connection_resolves() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 4]).await;
    let service = housebound(vec![upstream]);
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    for transport in [Transport::Tcp, Transport::Tls] {
        let answer = answer_at(&service, &query, "10.0.0.5", GLOBAL_LISTENER, transport).await;
        assert_eq!(answer.rcode(), Rcode::NOERROR, "{transport:?}");
        assert!(answer.flags.recursion_available(), "{transport:?}");
        assert_eq!(
            answer.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::new(203, 0, 113, 4)),
            "{transport:?}"
        );
    }
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the second came from the cache"
    );
}

/// With `recursion_private_on_global` true, the datagram of the first test resolves. Break: a
/// setting that the rule does not read.
#[tokio::test]
async fn the_setting_resolves_for_a_private_source_at_a_global_listener() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 4]).await;
    let service = housebound(vec![upstream]);
    let settings = Settings {
        recursion_private_on_global: true,
        ..settings_of(&service)
    };
    let service = service.built_with(settings);
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    let answer = answer_at(
        &service,
        &query,
        "10.0.0.5",
        GLOBAL_LISTENER,
        Transport::Udp,
    )
    .await;
    assert_eq!(answer.rcode(), Rcode::NOERROR);
    assert!(answer.flags.recursion_available());
    assert_eq!(asked.load(Ordering::Relaxed), 1);
}

/// A datagram from `10.0.0.5` to `10.0.0.1:53` resolves, and so does one from `fd00::5` to
/// `[fd00::1]:53`: a listener that is not global answers the house. A global client that the list
/// holds resolves at a global listener. Breaks: the rule reads the client alone, or refuses every
/// client at a global listener.
#[tokio::test]
async fn a_listener_of_the_house_and_a_global_client_of_the_list_resolve() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 4]).await;
    let service = housebound(vec![upstream]);
    let settings = Settings {
        recursion: allowing(
            ["10.0.0.0/8", "fd00::/8", "1.1.1.0/24"]
                .iter()
                .map(|text| dns_proto::IpNet::parse(text).expect("a range"))
                .collect(),
        ),
        ..settings_of(&service)
    };
    let service = service.built_with(settings);
    let names: [&[u8]; 3] = [
        b"\x03one\x07example\x03com\x00",
        b"\x03two\x07example\x03com\x00",
        b"\x05three\x07example\x03com\x00",
    ];
    for (name, (client, listener)) in names.iter().zip([
        ("10.0.0.5", "10.0.0.1:53"),
        ("fd00::5", "[fd00::1]:53"),
        ("1.1.1.1", GLOBAL_LISTENER),
    ]) {
        let query = query_for(name, RecordType::A);
        let answer = answer_at(&service, &query, client, listener, Transport::Udp).await;
        assert_eq!(answer.rcode(), Rcode::NOERROR, "{client} at {listener}");
        assert!(answer.flags.recursion_available(), "{client} at {listener}");
    }
    assert_eq!(asked.load(Ordering::Relaxed), 3, "each name went upstream");
}

/// A client that a load balancer at a global address names as `::ffff:10.0.0.5` gets what
/// `10.0.0.5` gets: REFUSED at a global listener over UDP, and an answer at `10.0.0.1:53`. The rule
/// reads the client that the list reads, not the load balancer. Break: the rule reads the source of
/// the datagram in place of the client that it names. The class of a mapped address alone is held
/// by the tests of `forgeable`.
#[tokio::test]
async fn a_mapped_client_gets_what_its_ipv4_address_gets() {
    let (upstream, _) = counting_upstream([203, 0, 113, 4]).await;
    let service = housebound(vec![upstream]);
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    let balancer = crate::tests::peer("8.8.4.4:40000".parse().expect("an address"));
    for (listener, rcode) in [
        (GLOBAL_LISTENER, Rcode::REFUSED),
        ("10.0.0.1:53", Rcode::NOERROR),
    ] {
        for client in ["::ffff:10.0.0.5", "10.0.0.5"] {
            let ctx = context(Transport::Udp)
                .with_client(balancer)
                .with_arrived_on(listener.parse().expect("a listener"))
                .with_client_address(client.parse().expect("an address"))
                .expect("a client address");
            let mut out = Vec::new();
            assert_eq!(
                service.handle(&query, ctx, &mut out).await,
                Response::Answered
            );
            let answer = Message::parse(&out).expect("an answer");
            assert_eq!(answer.rcode(), rcode, "{client} at {listener}");
        }
    }
}
