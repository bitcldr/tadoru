use super::*;
use crate::stop::Clock;

/// The info codes of a response, in the order they arrived.
pub(super) fn codes(response: &Message<'_>) -> Vec<u16> {
    response.edns.as_ref().map_or_else(Vec::new, |edns| {
        edns.extended_errors()
            .map(|error| error.expect("an option this server wrote").code().value())
            .collect()
    })
}

/// Asks `name` twice from `client`, with and without an OPT record, and returns both.
///
/// Both answers must carry the same response code and the same flags, because a code
/// explains an answer and changes nothing in it. The one without OPT carries no option.
async fn asked_both_ways(
    service: &DnsService,
    name: &[u8],
    rd: bool,
    client: &str,
) -> (Message<'static>, Message<'static>) {
    asked_both_ways_for(service, name, RecordType::A, rd, client).await
}

/// [`asked_both_ways`] for a type other than A.
async fn asked_both_ways_for(
    service: &DnsService,
    name: &[u8],
    qtype: RecordType,
    rd: bool,
    client: &str,
) -> (Message<'static>, Message<'static>) {
    let mut plain = query_for(name, qtype);
    let mut opt = query_with_edns(name, qtype, 1232);
    if !rd {
        plain[2] = 0x00;
        opt[2] = 0x00;
    }
    let without = answer_as(service, &plain, client).await;
    let with = answer_as(service, &opt, client).await;
    assert!(without.edns.is_none(), "a query with no OPT record got one");
    assert_eq!(
        with.rcode(),
        without.rcode(),
        "a code changed the response code"
    );
    assert_eq!(with.flags, without.flags, "a code changed a flag");
    (with, without)
}

/// A client outside `allow_recursion` gets REFUSED with code 18, Prohibited, over a
/// connection. Over UDP the refusal carries no code, and it is no larger than the query.
#[tokio::test]
async fn a_stranger_is_refused_with_code_18_over_a_connection() {
    let service = service();
    let settings = Settings {
        recursion: tadoru_core::Recursion::default(),
        ..settings_of(&service)
    };
    let service = service.built_with(settings);
    let query = query_with_edns(b"\x07example\x03com\x00", RecordType::A, 1232);
    let stranger = |transport| {
        context(transport).with_client(crate::tests::peer(
            "198.51.100.7:53535".parse().expect("a valid address"),
        ))
    };

    let mut out = Vec::new();
    service
        .handle(&query, stranger(Transport::Tcp), &mut out)
        .await;
    let over_tcp = Message::parse(&out).expect("a response").into_owned();
    assert_eq!(over_tcp.rcode(), Rcode::REFUSED);
    assert_eq!(codes(&over_tcp), [18]);

    out.clear();
    service
        .handle(&query, stranger(Transport::Udp), &mut out)
        .await;
    assert!(
        out.len() <= query.len(),
        "a refusal of {} octets answered a query of {}",
        out.len(),
        query.len()
    );
    let over_udp = Message::parse(&out).expect("a response");
    assert_eq!(over_udp.rcode(), Rcode::REFUSED);
    assert!(codes(&over_udp).is_empty(), "a UDP refusal carried a code");
    assert_eq!(over_udp.flags, over_tcp.flags, "the code changed a flag");
}

/// A query with RD clear, for a name that no zone and no cache entry holds, gets REFUSED
/// with code 20, Not Authoritative.
///
/// The suffix names a destination nothing listens on. RD clear sends nothing there, so
/// the test waits for no timeout.
#[tokio::test]
async fn a_query_with_rd_clear_is_refused_with_code_20() {
    let silent: std::net::SocketAddr = "127.0.0.1:1".parse().expect("an address");
    let service = forwarding_suffixes(zoned(), vec![forward_to("home.lan", silent)], Vec::new());
    let (with, _) = asked_both_ways(
        &service,
        b"\x06tablet\x04home\x03lan\x00",
        false,
        "192.0.2.1",
    )
    .await;
    assert_eq!(with.rcode(), Rcode::REFUSED);
    assert_eq!(codes(&with), [20]);
}

/// A server with no upstream answers a name no zone holds NXDOMAIN, with code 20.
#[tokio::test]
async fn a_server_with_nobody_to_ask_says_so_with_code_20() {
    let (with, _) = asked_both_ways(&service(), b"\x07example\x03com\x00", true, "192.0.2.1").await;
    assert_eq!(with.rcode(), Rcode::NXDOMAIN);
    assert_eq!(codes(&with), [20]);
}

/// An answer that no fact explains carries no code, and its OPT record no option.
#[tokio::test]
async fn a_zone_answer_carries_no_code() {
    let service = forwarding_suffixes(zoned(), Vec::new(), Vec::new());
    let (with, _) = asked_both_ways(
        &service,
        b"\x02ns\x07example\x04test\x00",
        true,
        "192.0.2.1",
    )
    .await;
    assert_eq!(with.rcode(), Rcode::NOERROR);
    assert!(codes(&with).is_empty(), "a zone answer carried a code");
    assert_eq!(
        with.edns.as_ref().map(|edns| edns.options().count()),
        Some(0)
    );
}

/// The info codes of a response with their extra text.
fn explained(response: &Message<'_>) -> Vec<(u16, String)> {
    response.edns.as_ref().map_or_else(Vec::new, |edns| {
        edns.extended_errors()
            .map(|error| error.expect("an option this server wrote"))
            .map(|error| (error.code().value(), error.text().to_string()))
            .collect()
    })
}

/// A service that blocks `ads.example.com` with this mode, and with `block_report` set.
fn blocking_in(mode: tadoru_core::Blocked, report: bool) -> DnsService {
    blocking_with(&["ads.example.com"], report, |group| Group {
        blocked: mode,
        ..group
    })
}

/// A service that blocks these names, with `block_report` set and the default group
/// changed by `group`.
fn blocking_with(names: &[&str], report: bool, group: impl FnOnce(Group) -> Group) -> DnsService {
    let service = blocking(names, &[], &[], &[]);
    let mut settings = settings_of(&service);
    settings.blocking.report = report;
    settings.groups = Arc::new(Groups::new(
        group(settings.groups.default.clone()),
        Vec::new(),
    ));
    service.reload(Revision::new(2), settings);
    service
}

const ADS: &[u8] = b"\x03ads\x07example\x03com\x00";
const REPORT: &str = "blocked by tadoru: list ours, rule *.ads.example.com";

/// A blocked answer that holds records carries code 4, Forged Answer, with the report as
/// its text. That is `zero` and `address` for a type they answer, and the TXT report.
#[tokio::test]
async fn a_blocked_answer_with_records_carries_code_4() {
    let four = std::net::Ipv4Addr::new(192, 0, 2, 99);
    let cases = [
        (tadoru_core::Blocked::Zero, RecordType::A),
        (tadoru_core::Blocked::Zero, RecordType::AAAA),
        (tadoru_core::Blocked::V4(four), RecordType::A),
        (tadoru_core::Blocked::NxDomain, RecordType::TXT),
    ];
    for (mode, qtype) in cases {
        let service = blocking_in(mode, true);
        let (with, _) = asked_both_ways_for(&service, ADS, qtype, true, "192.0.2.1").await;
        assert!(!with.answers.is_empty(), "{mode:?} {qtype}: no record");
        assert_eq!(
            explained(&with),
            [(4, REPORT.to_string())],
            "{mode:?} {qtype}"
        );
    }
}

/// A blocked answer that holds no record carries code 15, Blocked, with the report as
/// its text. That is `nxdomain`, `nodata`, and a type that `zero` or `address` has no
/// record for.
#[tokio::test]
async fn a_blocked_answer_with_no_record_carries_code_15() {
    let four = std::net::Ipv4Addr::new(192, 0, 2, 99);
    let cases = [
        (
            tadoru_core::Blocked::NxDomain,
            RecordType::A,
            Rcode::NXDOMAIN,
        ),
        (tadoru_core::Blocked::NoData, RecordType::A, Rcode::NOERROR),
        (tadoru_core::Blocked::Zero, RecordType::MX, Rcode::NOERROR),
        (
            tadoru_core::Blocked::V4(four),
            RecordType::AAAA,
            Rcode::NOERROR,
        ),
    ];
    for (mode, qtype, rcode) in cases {
        let service = blocking_in(mode, true);
        let (with, _) = asked_both_ways_for(&service, ADS, qtype, true, "192.0.2.1").await;
        assert_eq!(with.rcode(), rcode, "{mode:?} {qtype}");
        assert!(with.answers.is_empty(), "{mode:?} {qtype}: a record");
        assert_eq!(
            explained(&with),
            [(15, REPORT.to_string())],
            "{mode:?} {qtype}"
        );
    }
}

/// With `block_report` off, the code still goes out, and it carries no text. The TXT
/// question then reads the mode like any other type.
#[tokio::test]
async fn with_the_report_off_a_blocked_code_carries_no_text() {
    let four = std::net::Ipv4Addr::new(192, 0, 2, 99);
    let cases = [
        (tadoru_core::Blocked::Zero, 4),
        (tadoru_core::Blocked::V4(four), 4),
        (tadoru_core::Blocked::NoData, 15),
        (tadoru_core::Blocked::NxDomain, 15),
    ];
    for (mode, code) in cases {
        let service = blocking_in(mode, false);
        let (with, _) = asked_both_ways(&service, ADS, true, "192.0.2.1").await;
        assert_eq!(explained(&with), [(code, String::new())], "{mode:?}");
    }
    let service = blocking_in(tadoru_core::Blocked::Zero, false);
    let (with, _) = asked_both_ways_for(&service, ADS, RecordType::TXT, true, "192.0.2.1").await;
    assert!(with.answers.is_empty(), "the report went out while off");
    assert_eq!(explained(&with), [(15, String::new())]);
}

/// The two built-in answers carry code 15, with the origin as their text.
#[tokio::test]
async fn a_built_in_answer_carries_code_15() {
    let service = blocking_with(&["ads.example.com"], true, |group| Group {
        private_relay_blocked: true,
        ..group
    });
    let cases: [(&[u8], &str); 2] = [
        (
            b"\x13use-application-dns\x03net\x00",
            "blocked by tadoru: canary",
        ),
        (
            b"\x04mask\x06icloud\x03com\x00",
            "blocked by tadoru: private-relay",
        ),
    ];
    for (name, text) in cases {
        let (with, _) = asked_both_ways(&service, name, true, "192.0.2.1").await;
        assert_eq!(with.rcode(), Rcode::NXDOMAIN, "{text}");
        assert_eq!(explained(&with), [(15, text.to_string())]);
    }
}

/// A name that an alias chain from an upstream leads to a blocked target carries the code
/// of the blocked answer that replaces the chain.
#[tokio::test]
async fn a_cloaked_name_carries_the_code_of_its_block() {
    let (upstream, _) = answering_upstream(cloaked_chain()).await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);
    let (with, _) =
        asked_both_ways(&service, &wire_of("metrics.example.com"), true, "192.0.2.1").await;
    assert_eq!(codes(&with), [4]);
}

/// A local alias to a blocked target carries the code of the block. Under `nxdomain` the
/// alias of the zone stays in front, and the code is still 15: the alias is data of the
/// zone, and the block made no record up.
///
/// Each service has an upstream, because the chase blocks the target only where it has
/// somewhere to send it. Nothing reaches the upstream.
#[tokio::test]
async fn a_local_alias_to_a_blocked_target_carries_the_code_of_the_block() {
    let away = b"\x04away\x07example\x04test\x00";
    let (upstream, _) = counting_upstream([203, 0, 113, 7]).await;
    let service = blocking(&["outside.example.com"], &[], &[], &[]).with_upstreams(vec![upstream]);
    let (with, _) = asked_both_ways(&service, away, true, "192.0.2.1").await;
    assert_eq!(codes(&with), [4]);

    let (upstream, _) = counting_upstream([203, 0, 113, 7]).await;
    let service = blocking_with(&["outside.example.com"], true, |group| Group {
        blocked: tadoru_core::Blocked::NxDomain,
        ..group
    })
    .with_upstreams(vec![upstream]);
    let (with, _) = asked_both_ways(&service, away, true, "192.0.2.1").await;
    assert_eq!(with.rcode(), Rcode::NXDOMAIN);
    assert!(
        with.answers
            .iter()
            .all(|record| matches!(record.rdata, RData::Cname(_)))
            && !with.answers.is_empty(),
        "{:?} is not the alias of the zone",
        with.answers
    );
    assert_eq!(codes(&with), [15]);
}

/// An upstream that answers `gone.example.com` NXDOMAIN, `empty.example.com` with no
/// record, and any other name with an address, each with a lifetime of one second. It
/// stays silent once `silent` is set.
async fn denying_upstream() -> (Upstream, Arc<std::sync::atomic::AtomicBool>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0))
        .await
        .expect("a socket");
    let local = socket.local_addr().expect("an address");
    let silent = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reading = Arc::clone(&silent);
    tokio::spawn(async move {
        let one = Ttl::new(1).expect("a lifetime");
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            if reading.load(Ordering::SeqCst) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            let asked = query.questions[0].name.clone().into_owned();
            let first = asked.labels().next().map(<[u8]>::to_vec);
            let soa = Record::new(
                Name::from_text("example.com").expect("a name"),
                Class::IN,
                one,
                RData::Soa(dns_proto::Soa {
                    mname: Name::from_text("ns.example.com").expect("a name"),
                    rname: Name::from_text("admin.example.com").expect("a name"),
                    serial: dns_proto::Serial::new(1),
                    refresh: 1800,
                    retry: 900,
                    expire: 604_800,
                    minimum: 1,
                }),
            );
            match first.as_deref() {
                Some(b"gone") => {
                    reply.set_rcode(Rcode::NXDOMAIN);
                    reply.authorities.push(soa);
                }
                Some(b"empty") => reply.authorities.push(soa),
                _ => reply.answers.push(Record::new(
                    asked,
                    Class::IN,
                    one,
                    RData::A([192, 0, 2, 7].into()),
                )),
            }
            let mut out = Vec::new();
            reply.write(&mut out).expect("a reply");
            let _ = socket.send_to(&out, from).await;
        }
    });
    (Upstream::udp([local]), silent)
}

/// A stale answer carries code 3, a stale NODATA code 3, and a stale NXDOMAIN code 19
/// alone. The same answers fresh carry no code.
#[tokio::test]
async fn a_stale_answer_carries_code_3_and_a_stale_nxdomain_code_19() {
    let (upstream, silent) = denying_upstream().await;
    let service = super::stale::serving_stale(upstream, true);
    let asked: [(&str, Rcode, u16); 3] = [
        ("www.example.com", Rcode::NOERROR, 3),
        ("empty.example.com", Rcode::NOERROR, 3),
        ("gone.example.com", Rcode::NXDOMAIN, 19),
    ];
    for (name, rcode, _) in asked {
        let fresh = answer_from(
            &service,
            &query_with_edns(&wire_of(name), RecordType::A, 1232),
        )
        .await;
        assert_eq!(fresh.rcode(), rcode, "{name} fresh");
        assert!(codes(&fresh).is_empty(), "{name} fresh carried a code");
    }
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    silent.store(true, Ordering::SeqCst);
    for (name, rcode, code) in asked {
        let (stale, _) = asked_both_ways(&service, &wire_of(name), true, "192.0.2.1").await;
        assert_eq!(stale.rcode(), rcode, "{name} stale");
        assert_eq!(codes(&stale), [code], "{name} stale");
    }
}

/// A signed answer whose record the signature does not cover.
fn tampered(example: &resolver::testing::Signed) -> Vec<Record<'static>> {
    let mut signed = example.sign(vec![a_record("www.example")]);
    signed[0] = Record {
        rdata: RData::A([192, 0, 2, 99].into()),
        ..signed[0].clone()
    };
    signed
}

/// A forwarded answer that failed validation is SERVFAIL with the code of its fault, fresh
/// and again from the cache. A client with CD set reads the data, with the same code. A
/// Secure answer carries none.
#[tokio::test]
async fn a_bogus_answer_carries_the_code_of_its_fault() {
    let wire = b"\x03www\x07example\x00";
    let (service, asked) = signed_forwarding(tampered).await;
    let reply = answer_from(&service, &query_with_edns(wire, RecordType::A, 1232)).await;
    assert_eq!(reply.rcode(), Rcode::SERVFAIL, "fresh");
    assert_eq!(codes(&reply), [6], "fresh");
    let before = asked.lock().unwrap().len();
    let reply = answer_from(&service, &query_with_edns(wire, RecordType::A, 1232)).await;
    assert_eq!(asked.lock().unwrap().len(), before, "the cache answered");
    assert_eq!(reply.rcode(), Rcode::SERVFAIL, "from the cache");
    assert_eq!(codes(&reply), [6], "from the cache");
    let mut cd = query_with_edns(wire, RecordType::A, 1232);
    cd[3] |= 0x10;
    let reply = answer_from(&service, &cd).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR, "CD asked for the data");
    assert_eq!(codes(&reply), [6]);

    let (service, _) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    let reply = answer_from(&service, &query_with_edns(wire, RecordType::A, 1232)).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert!(codes(&reply).is_empty(), "a Secure answer carried a code");
}

/// A denial carries the code of its proof, fresh and again from the cache.
/// An NSEC3 chain past the iteration
/// limit is Insecure with code 27: the NXDOMAIN goes out, and AD stays clear for a client
/// that set DO. A denial with no proof at all is SERVFAIL with code 12. A proven denial
/// carries none, and nor does an answer from its range.
#[tokio::test]
async fn a_denial_carries_the_code_of_its_proof() {
    let wire = b"\x02nx\x07example\x00";
    // The check stops at the iteration count before it computes a hash. So the two hashes
    // and the bitmap are arbitrary, and they match no name under these parameters.
    let costly = Record::new(
        name_of("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example"),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Nsec3(
            dns_proto::Nsec3::new(
                dns_proto::Nsec3Hash::SHA1,
                0,
                200,
                Vec::new(),
                dns_proto::Nsec3::hash_from_base32hex(b"35mthgpgcu1qg68fab165klnsnk3dpvl").unwrap(),
                dns_proto::TypeBitmap::from_types(&[RecordType::A]),
            )
            .unwrap(),
        ),
    );
    for (proof, rcode, code) in [
        (vec![costly], Rcode::NXDOMAIN, vec![27]),
        (Vec::new(), Rcode::SERVFAIL, vec![12]),
    ] {
        let (local, asked, anchor) = signed_denying_with(proof).await;
        let service = DnsService::new().built_with(Settings {
            forwarding: Forwarding::to(vec![Upstream::udp([local])]),
            dnssec: Some(validating(anchor)),
            ..settings()
        });
        let mut before = None;
        for read in ["fresh", "from the cache"] {
            let reply = answer_from(&service, &query_with_dnssec(wire, RecordType::A)).await;
            let now = asked.lock().unwrap().len();
            if let Some(before) = before {
                assert_eq!(now, before, "{code:?}: the cache answered");
            }
            before = Some(now);
            assert_eq!(reply.rcode(), rcode, "{code:?} {read}");
            assert!(!reply.flags.authentic_data(), "{code:?} {read}");
            assert_eq!(codes(&reply), code, "{read}");
        }
    }

    let (local, asked, anchor) = signed_denying().await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([local])]),
        dnssec: Some(validating(anchor)),
        ..settings()
    });
    let reply = answer_from(&service, &query_with_dnssec(wire, RecordType::A)).await;
    assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
    assert!(reply.flags.authentic_data(), "a proven denial is Secure");
    assert!(codes(&reply).is_empty(), "a proven denial carried a code");

    // The NSEC covers `other` too, so its range answers without the upstream, and with no
    // code 29 either. `a_span_answer_is_logged_as_synthesized_and_is_no_hit` holds that
    // such an answer comes from the range and not from another entry.
    let before = asked.lock().unwrap().len();
    let other = query_with_dnssec(b"\x05other\x07example\x00", RecordType::A);
    let reply = answer_from(&service, &other).await;
    assert_eq!(asked.lock().unwrap().len(), before, "the range answered");
    assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
    assert!(reply.flags.authentic_data(), "a range answer is Secure");
    assert!(codes(&reply).is_empty(), "a range answer carried a code");
}

/// The validator reads the list the NTA task publishes, with no reload. Under an active
/// entry, a broken answer is data. After the entry ends and its tree is flushed, the same
/// name is SERVFAIL again.
#[tokio::test]
async fn a_published_negative_anchor_acts_without_a_reload() {
    let wire = b"\x03www\x07example\x00";
    let (service, _) = signed_forwarding(tampered).await;
    let validator = service.settings().dnssec.expect("the route validates");
    validator
        .negative
        .store(Arc::new(tadoru_core::NegativeAnchors::new(vec![
            tadoru_core::NegativeAnchor::new(
                Name::from_text("example").unwrap(),
                std::time::SystemTime::now() + Duration::from_secs(3_600),
                None,
                true,
            ),
        ])));
    // A query with DO set, which is the one that gets AD where the data is Secure.
    let reply = answer_from(&service, &query_with_dnssec(wire, RecordType::A)).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR, "under the entry");
    assert!(!reply.answers.is_empty(), "the data");
    assert!(
        !reply.flags.authentic_data(),
        "and no AD, because nothing proved it"
    );
    // Code 33 names the entry, from the resolution and again from the cache.
    let until = validator.negative.load().iter().next().unwrap().until();
    let text = format!("example. until {}", moment_text(until));
    assert_eq!(explained(&reply), [(33, text.clone())], "fresh");
    let reply = answer_from(&service, &query_with_edns(wire, RecordType::A, 1232)).await;
    assert_eq!(explained(&reply), [(33, text)], "from the cache");

    let example = Name::from_text("example").unwrap();
    service.flush(&cached::Flush::Below(example.clone()));
    validator
        .negative
        .store(Arc::new(tadoru_core::NegativeAnchors::default()));
    service.flush(&cached::Flush::Below(example));
    let reply = answer_from(&service, &query_with_edns(wire, RecordType::A, 1232)).await;
    assert_eq!(reply.rcode(), Rcode::SERVFAIL, "after the end");
}

/// One count per answer that carries code 33. The fresh answer to a query with no OPT
/// record counts too, although the client gets no code. A Secure answer counts nothing.
///
/// A plain test rather than `#[tokio::test]`, because the recorder is installed for this
/// thread and the runtime has to run inside it.
#[test]
fn each_answer_under_a_negative_anchor_is_counted() {
    let tally = super::browsing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let wire = b"\x03www\x07example\x00";
            let (service, _) = signed_forwarding(tampered).await;
            let validator = service.settings().dnssec.expect("the route validates");
            validator
                .negative
                .store(Arc::new(tadoru_core::NegativeAnchors::new(vec![
                    tadoru_core::NegativeAnchor::new(
                        Name::from_text("example").unwrap(),
                        std::time::SystemTime::now() + Duration::from_secs(3_600),
                        None,
                        true,
                    ),
                ])));
            // The query with no OPT record goes first, so its answer is a fresh one.
            let reply = answer_from(&service, &query_for(wire, RecordType::A)).await;
            assert_eq!(reply.rcode(), Rcode::NOERROR, "under the entry");
            assert!(
                codes(&reply).is_empty(),
                "a query with no OPT record got a code"
            );
            let reply = answer_from(&service, &query_with_edns(wire, RecordType::A, 1232)).await;
            assert_eq!(codes(&reply), [33], "from the cache");

            let (secure, _) =
                signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
            let reply = answer_from(&secure, &query_with_edns(wire, RecordType::A, 1232)).await;
            assert!(codes(&reply).is_empty(), "a Secure answer carried a code");
        });
    });
    assert_eq!(
        tally.of(telemetry::NTA_ANSWERS, None),
        2,
        "the two answers under the entry"
    );
    assert_eq!(
        tally.of(telemetry::EXTENDED_ERRORS, Some(("code", "33"))),
        1,
        "the one code 33 that went out"
    );
}

/// A signature that ended is code 7, fresh and from the cache.
#[tokio::test]
async fn an_expired_signature_carries_code_7() {
    let (service, _) = signed_forwarding(|example| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs() as u32;
        example.sign_within(vec![a_record("www.example")], (now - 7_200, now - 3_600))
    })
    .await;
    for read in ["fresh", "from the cache"] {
        let reply = answer_from(
            &service,
            &query_with_edns(b"\x03www\x07example\x00", RecordType::A, 1232),
        )
        .await;
        assert_eq!(reply.rcode(), Rcode::SERVFAIL, "{read}");
        assert_eq!(codes(&reply), [7], "{read}");
    }
}

/// Under a clock no time client set, a name outside the grace names is SERVFAIL with code
/// 14 and the refusal text. A grace name gets the data with code 5 and the grace text. A
/// client with CD set gets the data and no code, because the gate did not act for it.
#[tokio::test]
async fn the_clock_gate_explains_what_it_did() {
    let (service, _) = unconfirmed_clock().await;
    let unconfirmed = tadoru_core::Clock::Unconfirmed;
    let www = b"\x03www\x07example\x00";
    let refused = answer_from(&service, &query_with_edns(www, RecordType::A, 1232)).await;
    assert_eq!(refused.rcode(), Rcode::SERVFAIL);
    assert_eq!(
        explained(&refused),
        [(14, unconfirmed.refusal_text().to_string())]
    );

    let grace = b"\x04time\x07example\x00";
    let graced = answer_from(&service, &query_with_edns(grace, RecordType::A, 1232)).await;
    assert_eq!(graced.rcode(), Rcode::NOERROR);
    assert_eq!(
        explained(&graced),
        [(5, unconfirmed.grace_text().to_string())]
    );

    let mut cd = query_with_edns(www, RecordType::A, 1232);
    cd[3] |= 0x10;
    let with_cd = answer_from(&service, &cd).await;
    assert_eq!(with_cd.rcode(), Rcode::NOERROR);
    assert!(codes(&with_cd).is_empty(), "the gate did not act for CD");
}

/// A stale read of `www.example` in `state`, as `from_cache` builds it.
fn stale_read(state: tadoru_core::Validation) -> Answer<'static> {
    from_cache(
        resolver::CachedAnswer {
            rcode: Rcode::NOERROR,
            records: vec![a_record("www.example")],
            authorities: Vec::new(),
            hops: None,
            freshness: cache::Freshness::Stale,
            held: None,
            claimed: false,
            synthesized: false,
            validation: state,
        },
        Source::Stale,
    )
}

fn question_of(answer: &Answer<'static>) -> Question<'static> {
    Question {
        name: answer.records[0].name.clone(),
        qtype: RecordType::A,
        qclass: Class::IN,
    }
}

const PLAIN: Asked = Asked {
    dnssec_ok: false,
    checking_disabled: false,
    authentic_data: false,
};

/// A stale answer carries the code of its state first, then code 3. Found by review, which
/// asked for the order with validation on.
#[test]
fn a_stale_answer_carries_its_validation_code_first() {
    let service = service();
    let policy = service.inner.policy.load_full();
    let answer = stale_read(tadoru_core::Validation::Insecure(
        tadoru_core::Unsigned::Algorithm,
    ));
    let question = question_of(&answer);
    let (answer, _) = written(answer, Some(&question), PLAIN, &policy, &Clock::new());
    let codes: Vec<u16> = answer.extended.iter().map(|e| e.code().value()).collect();
    assert_eq!(codes, [1, 3]);
}

/// A stale Secure answer sets AD for a client that asked, as a fresh one does. The stale
/// window of a Secure set ends at its signatures, so the set is inside them. Found by
/// review: a rule from before that window still cleared AD.
#[test]
fn a_stale_secure_answer_sets_ad() {
    let service = service();
    let policy = service.inner.policy.load_full();
    let answer = stale_read(tadoru_core::Validation::Secure);
    let question = question_of(&answer);
    let asked = Asked {
        authentic_data: true,
        ..PLAIN
    };
    let (answer, authentic) = written(answer, Some(&question), asked, &policy, &Clock::new());
    assert!(authentic, "a stale Secure answer cleared AD");
    let codes: Vec<u16> = answer.extended.iter().map(|e| e.code().value()).collect();
    assert_eq!(codes, [3]);
}

/// A Secure YXDOMAIN keeps AD: its DNAME was proved, and its rewrite is past the length
/// of a name (RFC 6672 section 2.2). A Secure SERVFAIL, which the guard of a stopped zone
/// gives, has none.
#[test]
fn a_secure_yxdomain_sets_ad_and_a_servfail_does_not() {
    let service = service();
    let policy = service.inner.policy.load_full();
    let dname = Record::new(
        Name::from_text("example").expect("a name"),
        Class::IN,
        Ttl::new(300).expect("a lifetime"),
        RData::Dname(Name::from_text("long.example").expect("a name")),
    );
    let dnssec = Asked {
        dnssec_ok: true,
        ..PLAIN
    };
    let question = Question {
        name: Name::from_text("www.example").expect("a name"),
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    for (rcode, records, set) in [
        (Rcode::YXDOMAIN, vec![dname], true),
        (Rcode::SERVFAIL, Vec::new(), false),
    ] {
        let answer = Answer {
            rcode,
            ..judged_answer(records, tadoru_core::Validation::Secure, Vec::new())
        };
        let (_, authentic) = written(answer, Some(&question), dnssec, &policy, &Clock::new());
        assert_eq!(authentic, set, "{rcode}");
    }
}

/// A judged set whose proof holds the NSEC set at `w.example`.
fn proved_set(state: tadoru_core::Validation) -> resolver::Judged {
    let nsec = RecordSet::new(vec![wildcard_proof()]).expect("a set");
    resolver::Judged {
        by: None,
        owner: Name::from_text("www.example").expect("a name"),
        class: Class::IN,
        rtype: Some(RecordType::A),
        validation: state,
        ttl: None,
        proof: tadoru_core::Evidence::new(vec![nsec], Vec::new()).expect("a proof"),
        spans: None,
        negative: None,
    }
}

/// A fresh wildcard answer keeps the proof the chase used, with its signature, and no
/// other authority record: not an NS record, and not an NSEC record the chase did not
/// use. An answer from the cache holds its stored proof alone, so it keeps each NSEC
/// record, and nothing else.
#[test]
fn a_judged_answer_keeps_the_proof_the_chase_used() {
    let service = service();
    let policy = service.inner.policy.load_full();
    let secure = tadoru_core::Validation::Secure;
    let unused = Record {
        name: Name::from_text("a.example").unwrap(),
        ..wildcard_proof()
    };
    let authorities = vec![
        Record {
            name: Name::from_text("example").unwrap(),
            class: Class::IN,
            ttl: Ttl::new(300).unwrap(),
            rdata: RData::Ns(Name::from_text("ns.example").unwrap()),
        },
        wildcard_proof(),
        signature_over("w.example", RecordType::NSEC),
        unused,
        signature_over("a.example", RecordType::NSEC),
    ];
    let dnssec = Asked {
        dnssec_ok: true,
        ..PLAIN
    };
    let mut fresh = judged_answer(
        vec![a_record("www.example")],
        secure,
        vec![proved_set(secure)],
    );
    fresh.authorities = authorities.clone();
    let question = question_of(&fresh);
    let names = |answer: &Answer<'_>| -> Vec<(String, RecordType)> {
        answer
            .authorities
            .iter()
            .map(|record| (record.name.to_string(), record.record_type()))
            .collect()
    };
    let (answer, authentic) = written(
        fresh.clone(),
        Some(&question),
        dnssec,
        &policy,
        &Clock::new(),
    );
    assert!(authentic, "the proof is judged");
    assert_eq!(
        names(&answer),
        [
            ("w.example.".to_owned(), RecordType::NSEC),
            ("w.example.".to_owned(), RecordType::RRSIG),
        ]
    );

    let mut stale = stale_read(secure);
    stale.authorities = authorities;
    let (answer, authentic) = written(stale, Some(&question), dnssec, &policy, &Clock::new());
    assert!(authentic, "a stale Secure wildcard answer");
    assert_eq!(
        names(&answer).len(),
        4,
        "the stored proofs, and no NS record"
    );

    // An opt-out answer keeps its proof too, and AD stays clear.
    let opt_out = tadoru_core::Validation::Insecure(tadoru_core::Unsigned::OptOut);
    let mut insecure = judged_answer(
        vec![a_record("www.example")],
        opt_out,
        vec![proved_set(opt_out)],
    );
    insecure.authorities = fresh.authorities;
    let (answer, authentic) = written(insecure, Some(&question), dnssec, &policy, &Clock::new());
    assert!(!authentic);
    assert_eq!(names(&answer).len(), 2, "the proof of the opt-out");
}

/// A verdict with a set of another `Indeterminate` reason beside the clock is not the
/// gate's. It keeps the data and code 5, with no text about the clock, for every client.
/// Found by review.
#[tokio::test]
async fn a_verdict_the_gate_did_not_act_on_says_nothing_of_the_clock() {
    use tadoru_core::{Undecided, Validation};
    let (service, _) = unconfirmed_clock().await;
    let policy = service.inner.policy.load_full();
    let mut answer = Answer::authoritative(vec![a_record("www.example")]);
    answer.source = Source::Forwarded;
    answer.authoritative = false;
    let judged = |state| resolver::Judged {
        by: None,
        owner: Name::from_text("www.example").expect("a name"),
        class: Class::IN,
        rtype: Some(RecordType::A),
        validation: state,
        ttl: None,
        proof: tadoru_core::Evidence::default(),
        spans: None,
        negative: None,
    };
    answer.verdict = Some(resolver::Verdict {
        validation: Validation::Indeterminate(Undecided::Clock),
        sets: vec![
            judged(Validation::Indeterminate(Undecided::Clock)),
            judged(Validation::Indeterminate(Undecided::Anchor)),
        ],
    });
    let question = question_of(&answer);
    for asked in [
        PLAIN,
        Asked {
            checking_disabled: true,
            ..PLAIN
        },
    ] {
        let (answer, _) = written(
            answer.clone(),
            Some(&question),
            asked,
            &policy,
            &Clock::new(),
        );
        assert_eq!(answer.rcode, Rcode::NOERROR, "{asked:?}");
        let codes: Vec<(u16, &str)> = answer
            .extended
            .iter()
            .map(|e| (e.code().value(), e.text()))
            .collect();
        assert_eq!(codes, [(5, "")], "{asked:?}");
    }
}

/// An entry that ends on 2100-01-01T00:00:00Z.
fn standing(suffix: &str, note: Option<&str>) -> tadoru_core::NegativeAnchor {
    tadoru_core::NegativeAnchor::new(
        Name::from_text(suffix).expect("a name"),
        std::time::UNIX_EPOCH + Duration::from_secs(4_102_444_800),
        note.map(str::to_owned),
        true,
    )
}

/// The policy of a route that validates under these entries, with the zone of `zoned`.
fn under_anchors(entries: Vec<tadoru_core::NegativeAnchor>) -> Arc<Policy> {
    let validator = validating(resolver::TrustAnchors::built_in(
        std::time::SystemTime::now(),
    ));
    validator
        .negative
        .store(Arc::new(tadoru_core::NegativeAnchors::new(entries)));
    let service = DnsService::new().built_with(Settings {
        dnssec: Some(validator),
        zones: zoned(),
        ..settings()
    });
    service.inner.policy.load_full()
}

/// A forwarded answer in the state `validation`, with these sets judged, as a cache read
/// or a resolution gives it.
fn judged_answer(
    records: Vec<Record<'static>>,
    validation: tadoru_core::Validation,
    sets: Vec<resolver::Judged>,
) -> Answer<'static> {
    let mut answer = Answer::authoritative(records);
    answer.source = Source::Forwarded;
    answer.authoritative = false;
    answer.verdict = Some(resolver::Verdict { validation, sets });
    answer
}

fn anchor_codes(answer: &Answer<'_>) -> Vec<(String, String)> {
    answer
        .extended
        .iter()
        .filter(|e| e.code() == InfoCode::NEGATIVE_TRUST_ANCHOR)
        .map(|e| (e.text().to_owned(), e.kept().to_owned()))
        .collect()
}

/// A cached answer has no resolution, so each name of its alias chain is matched against
/// the entries that stand. The local alias is never matched, because nothing validated it,
/// although the entry for `test` covers it. The code goes on NXDOMAIN, and to a client with
/// CD set. A Secure answer gets none.
#[test]
fn a_cached_answer_names_the_anchor_over_its_chain_and_not_a_local_name() {
    let policy = under_anchors(vec![
        standing("test", None),
        standing("example.com", Some("DS at the parent matches no key")),
    ]);
    let records = vec![
        Record {
            name: Name::from_text("away.example.test").unwrap(),
            class: Class::IN,
            ttl: Ttl::new(300).unwrap(),
            rdata: RData::Cname(Name::from_text("outside.example.com").unwrap()),
        },
        a_record("outside.example.com"),
    ];
    let question = Question {
        name: Name::from_text("away.example.test").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    let operator = tadoru_core::Validation::Insecure(tadoru_core::Unsigned::Operator);
    let expected = vec![(
        "example.com. until 2100-01-01T00:00:00Z: DS at the parent matches no key".to_owned(),
        "example.com.".to_owned(),
    )];
    for rcode in [Rcode::NOERROR, Rcode::NXDOMAIN] {
        for asked in [
            PLAIN,
            Asked {
                checking_disabled: true,
                ..PLAIN
            },
        ] {
            let mut answer = judged_answer(records.clone(), operator, Vec::new());
            answer.rcode = rcode;
            let (answer, _) = written(answer, Some(&question), asked, &policy, &Clock::new());
            assert_eq!(anchor_codes(&answer), expected, "{rcode:?} {asked:?}");
        }
    }
    let secure = judged_answer(records, tadoru_core::Validation::Secure, Vec::new());
    let (answer, _) = written(secure, Some(&question), PLAIN, &policy, &Clock::new());
    assert!(anchor_codes(&answer).is_empty(), "a Secure answer");
}

/// The verdict names the entry the resolution passed, as it stood then. The list that
/// stands now holds the same suffix with a new note and one more entry, and a fresh answer
/// reads neither. Two sets under one entry name it once. An answer the writer turns into
/// SERVFAIL names none, nor does one that was not validated.
#[test]
fn a_resolution_names_the_anchor_it_passed_once() {
    use tadoru_core::{Fault, Unsigned, Validation};
    let policy = under_anchors(vec![
        standing("example", Some("a note written after the resolution")),
        standing("www.example", None),
    ]);
    let entry = standing("example", None);
    let set = |validation, negative: Option<tadoru_core::NegativeAnchor>| resolver::Judged {
        by: None,
        owner: Name::from_text("www.example").unwrap(),
        class: Class::IN,
        rtype: Some(RecordType::A),
        validation,
        ttl: None,
        proof: tadoru_core::Evidence::default(),
        spans: None,
        negative,
    };
    let operator = Validation::Insecure(Unsigned::Operator);
    let passed = judged_answer(
        vec![a_record("www.example")],
        operator,
        vec![
            set(operator, Some(entry.clone())),
            set(operator, Some(entry.clone())),
        ],
    );
    let question = question_of(&passed);
    let (answer, _) = written(
        passed.clone(),
        Some(&question),
        PLAIN,
        &policy,
        &Clock::new(),
    );
    assert_eq!(
        anchor_codes(&answer),
        [(
            "example. until 2100-01-01T00:00:00Z".to_owned(),
            "example.".to_owned()
        )]
    );

    // A later link failed. The client with CD clear gets SERVFAIL and code 6 alone. The
    // client with CD set gets the data, so it learns both.
    let bogus = Validation::Bogus(Fault::Signature);
    let failed = judged_answer(
        vec![a_record("www.example")],
        bogus,
        vec![set(operator, Some(entry.clone())), set(bogus, None)],
    );
    let (answer, _) = written(
        failed.clone(),
        Some(&question),
        PLAIN,
        &policy,
        &Clock::new(),
    );
    assert_eq!(answer.rcode, Rcode::SERVFAIL);
    assert!(anchor_codes(&answer).is_empty());
    let cd = Asked {
        checking_disabled: true,
        ..PLAIN
    };
    let (answer, _) = written(failed, Some(&question), cd, &policy, &Clock::new());
    assert_eq!(anchor_codes(&answer).len(), 1);

    let mut refused = passed.clone();
    refused.rcode = Rcode::REFUSED;
    let (answer, _) = written(refused, Some(&question), PLAIN, &policy, &Clock::new());
    assert!(anchor_codes(&answer).is_empty(), "a refusal");
    let mut plain = passed;
    plain.verdict = None;
    let (answer, _) = written(plain, Some(&question), PLAIN, &policy, &Clock::new());
    assert!(anchor_codes(&answer).is_empty(), "no validation");
}

/// The end time is RFC 3339 in UTC, to the second.
#[test]
fn the_end_time_reads_as_rfc_3339() {
    let at = |seconds| std::time::UNIX_EPOCH + Duration::from_secs(seconds);
    assert_eq!(moment_text(at(0)), "1970-01-01T00:00:00Z");
    assert_eq!(moment_text(at(951_782_400)), "2000-02-29T00:00:00Z");
    assert_eq!(
        moment_text(at(1_790_877_600) + Duration::from_millis(900)),
        "2026-10-01T18:00:00Z"
    );
    assert_eq!(moment_text(at(253_402_300_799)), "9999-12-31T23:59:59Z");
}

/// The counter counts each code a client received, by its number, and nothing for a
/// query with no OPT record.
#[test]
fn each_code_sent_is_counted() {
    let tally = super::browsing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let service = blocking_in(tadoru_core::Blocked::NxDomain, true);
            let (with, _) = asked_both_ways(&service, ADS, true, "192.0.2.1").await;
            assert_eq!(codes(&with), [15]);
            // A refusal holds its code whether or not the query carried OPT.
            let silent: SocketAddr = "127.0.0.1:1".parse().expect("an address");
            let service =
                forwarding_suffixes(zoned(), vec![forward_to("home.lan", silent)], Vec::new());
            let tablet = b"\x06tablet\x04home\x03lan\x00";
            let (with, _) = asked_both_ways(&service, tablet, false, "192.0.2.1").await;
            assert_eq!(codes(&with), [20]);
        });
    });
    let of = |code| tally.of(telemetry::EXTENDED_ERRORS, Some(("code", code)));
    assert_eq!(of("15"), 1, "the query with no OPT record counted a code");
    assert_eq!(
        of("20"),
        1,
        "the refusal with no OPT record counted its code"
    );
    assert_eq!(of("4"), 0);
}

/// The query log row holds the codes the client received, and none for the same answer
/// to a query with no OPT record.
#[tokio::test]
async fn the_row_holds_the_codes_the_client_received() {
    let dir = tempfile::tempdir().expect("a directory");
    let telemetry = query_log(dir.path());
    let service =
        blocking_in(tadoru_core::Blocked::NxDomain, true).with_query_log(telemetry.log.clone());
    let (with, _) = asked_both_ways(&service, ADS, true, "192.0.2.1").await;
    assert_eq!(codes(&with), [15]);
    let rows = wait_for_rows(&telemetry.store, 2);
    // Newest first: the query with OPT went second.
    assert_eq!(rows[0].extended_errors, Some(vec![15]));
    assert_eq!(
        rows[1].extended_errors,
        Some(Vec::new()),
        "the query with no OPT record logged a code it never received"
    );
}

/// The codes received are the codes of the answer, unless the response has no OPT record
/// or the writer dropped every code. A test through `handle` would need an answer sized to
/// the byte, so the rule is held here, where `handle` reads it.
#[test]
fn the_codes_received_follow_the_writer() {
    let extended = [
        ExtendedError::new(InfoCode::STALE_ANSWER),
        ExtendedError::new(InfoCode::BLOCKED).with_text("ours"),
    ];
    assert_eq!(
        codes_received(&extended, true, dns_proto::Kept::Whole),
        [3, 15]
    );
    assert_eq!(
        codes_received(&extended, true, dns_proto::Kept::Codes),
        [3, 15]
    );
    assert!(codes_received(&extended, true, dns_proto::Kept::Nothing).is_empty());
    assert!(codes_received(&extended, false, dns_proto::Kept::Whole).is_empty());
    assert!(codes_received(&[], true, dns_proto::Kept::Whole).is_empty());
}

/// An upstream that answers every name with an address and code 6, where the query
/// carries an OPT record. It counts the replies that carried the code.
#[cfg(debug_assertions)]
async fn coding_upstream() -> (Upstream, Arc<AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0))
        .await
        .expect("a socket");
    let local = socket.local_addr().expect("an address");
    let coded = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&coded);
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
            reply.answers.push(Record::new(
                query.questions[0].name.clone().into_owned(),
                Class::IN,
                Ttl::new(300).expect("a lifetime"),
                RData::A([192, 0, 2, 7].into()),
            ));
            if let Some(edns) = reply.edns.take() {
                counted.fetch_add(1, Ordering::SeqCst);
                reply.edns = Some(edns.with_extended_errors(&[
                    ExtendedError::new(InfoCode::DNSSEC_BOGUS).with_text("from the upstream"),
                ]));
            }
            let mut out = Vec::new();
            reply.write(&mut out).expect("a reply");
            let _ = socket.send_to(&out, from).await;
        }
    });
    (Upstream::udp([local]), coded)
}

/// An upstream's Extended DNS Error never reaches the client, in the forwarding mode and
/// in the recursive mode. The answer is built from records alone, and the option comes
/// from this server. A code passed on would say something of an answer this server did
/// not judge.
#[cfg(debug_assertions)]
#[tokio::test]
async fn an_upstream_code_never_reaches_the_client() {
    // The query with OPT goes first, so that it reaches the upstream and not the cache.
    let (upstream, coded) = coding_upstream().await;
    let service = service().with_upstreams(vec![upstream]);
    let www = b"\x03www\x07example\x03com\x00";
    let with = answer_as(
        &service,
        &query_with_edns(www, RecordType::A, 1232),
        "192.0.2.1",
    )
    .await;
    assert_eq!(with.rcode(), Rcode::NOERROR);
    assert!(!with.answers.is_empty());
    assert_eq!(
        coded.load(Ordering::SeqCst),
        1,
        "the upstream sent no code, so the test proves nothing"
    );
    assert!(
        codes(&with).is_empty(),
        "the upstream's code reached the client"
    );

    let (root, _, coded) = super::recursing::coding_root().await;
    let service = super::recursing::recursing(root);
    let www = b"\x03www\x07example\x04test\x00";
    let with = answer_as(
        &service,
        &query_with_edns(www, RecordType::A, 1232),
        "192.0.2.10",
    )
    .await;
    assert_eq!(with.rcode(), Rcode::NOERROR);
    assert!(!with.answers.is_empty());
    assert!(
        coded.load(Ordering::SeqCst) >= 1,
        "the root sent no code, so the test proves nothing"
    );
    assert!(
        codes(&with).is_empty(),
        "the root's code reached the client"
    );
}

/// The codes of a negative trust anchor read the routes at the clock of the query. A cached
/// answer to a DS question holds an alias into `kid.copy.test`, a zone of this server below the
/// copy `copy.test`, and an entry covers the child. The route of the DS question at the apex of the
/// child reads the stop of the copy above it. The clock of the query reads the wall once for it,
/// and no other clock reads the wall. Break: a clock of its own for each name of the chain, and
/// the wall is read on the thread, and the clock of the query is not.
#[test]
fn the_codes_of_an_anchor_read_the_routes_at_the_clock_of_the_query() {
    use crate::tests::expired::{Stop, expired, stopped_as};
    let zone = |apex: &str| {
        format!(
            "$TTL 300\n@ IN SOA ns.{apex}. admin.{apex}. ( 1 3600 600 604800 300 )\n\
             @ IN NS ns.{apex}.\nns IN A 192.0.2.9\n"
        )
    };
    let set = zones_from(&[
        ("copy-test", "copy.test.", &zone("copy.test")),
        ("kid-copy-test", "kid.copy.test.", &zone("kid.copy.test")),
    ]);
    let (set, cells) = stopped_as(&set, &[expired("copy.test")], Stop::Expired);
    cells[0].set(std::time::SystemTime::now() + Duration::from_secs(1_000));
    let validator = validating(resolver::TrustAnchors::built_in(
        std::time::SystemTime::now(),
    ));
    validator
        .negative
        .store(Arc::new(tadoru_core::NegativeAnchors::new(vec![standing(
            "kid.copy.test",
            None,
        )])));
    let service = DnsService::new().built_with(Settings {
        dnssec: Some(validator),
        zones: Arc::new(set),
        ..settings()
    });
    let policy = service.inner.policy.load_full();
    let question = Question {
        name: Name::from_text("away.example.com").unwrap(),
        qtype: RecordType::DS,
        qclass: Class::IN,
    };
    let records = vec![Record {
        name: Name::from_text("away.example.com").unwrap(),
        class: Class::IN,
        ttl: Ttl::new(300).unwrap(),
        rdata: RData::Cname(Name::from_text("kid.copy.test").unwrap()),
    }];
    let operator = tadoru_core::Validation::Insecure(tadoru_core::Unsigned::Operator);
    let answer = judged_answer(records, operator, Vec::new());
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let clock = Clock::of_wall(crate::stop::Wall::Counted {
        reads: Arc::clone(&reads),
        ahead: Duration::ZERO,
    });
    let before = crate::stop::tests::wall_reads();
    let (answer, _) = written(answer, Some(&question), PLAIN, &policy, &clock);
    assert!(anchor_codes(&answer).is_empty(), "a zone of this server");
    assert_eq!(
        crate::stop::tests::wall_reads(),
        before,
        "no clock of its own"
    );
    assert_eq!(
        reads.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the clock of the query read the copy"
    );
    assert!(clock.touched(), "the read of the copy marks the query");
}
