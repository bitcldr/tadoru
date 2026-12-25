//! An answer to QTYPE ANY over plain UDP keeps one set of the name, and every other transport keeps
//! every set (RFC 8482 section 4.1).

use super::*;

/// `open.test`: a name of four sets, a name of one long TXT set, and an empty non-terminal.
fn any_zones() -> Arc<zone::Zones> {
    zones_from(&[(
        "open-test",
        "open.test.",
        "$TTL 300\n\
         @ IN SOA ns admin ( 1 3600 600 604800 300 )\n\
         @ IN NS ns\n\
         ns IN A 192.0.2.1\n\
         host IN A 192.0.2.10\n\
         host IN AAAA 2001:db8::10\n\
         host IN MX 10 mail.open.test.\n\
         host IN TXT \"one\"\n\
         one IN TXT \"a single set\"\n\
         leaf.branch IN A 192.0.2.11\n",
    )])
}

fn any_service() -> DnsService {
    DnsService::new().built_with(Settings {
        zones: any_zones(),
        encrypted_recursion: everybody(),
        zone_query_from: vec![
            dns_proto::IpNet::parse("0.0.0.0/0").expect("a range"),
            dns_proto::IpNet::parse("::/0").expect("a range"),
        ],
        ..settings()
    })
}

async fn over(service: &DnsService, query: &[u8], transport: Transport) -> Vec<u8> {
    let mut out = Vec::new();
    let response = service.handle(query, context(transport), &mut out).await;
    assert_eq!(response, Response::Answered, "{transport:?}");
    out
}

/// The types at `name` in the answer section, in order, each once.
fn types_at(message: &Message<'_>, name: &str) -> Vec<RecordType> {
    let owner = Name::from_text(name).expect("a name");
    let mut types = Vec::new();
    for record in message.answers.iter().filter(|record| record.name == owner) {
        if !types.contains(&record.record_type()) {
            types.push(record.record_type());
        }
    }
    types
}

/// Over UDP, ANY at a name of A, AAAA, MX and TXT keeps the A set: A and TXT are the smallest, at
/// 30 octets each, and the lower code breaks the tie. TCP, DoT, DoH, DoQ and DoH3 keep all four.
/// Breaks: no trim (UDP has four), and a trim on every transport that is not encrypted, or on
/// every datagram of QUIC (DoQ has one).
#[tokio::test]
async fn any_over_udp_keeps_the_smallest_set_and_the_rest_keep_all() {
    let service = any_service();
    let query = query_with_edns(&wire_of("host.open.test"), RecordType::ANY, 1232);
    let udp = Message::parse(&over(&service, &query, Transport::Udp).await)
        .expect("a reply")
        .into_owned();
    assert_eq!(types_at(&udp, "host.open.test."), [RecordType::A]);
    assert_eq!(udp.answers.len(), 1);
    assert!(udp.authorities.is_empty() && udp.additionals.is_empty());
    assert!(!udp.flags.truncated());
    for transport in [
        Transport::Tcp,
        Transport::Tls,
        Transport::Https,
        Transport::Quic,
        Transport::Http3,
    ] {
        let out = over(&service, &query, transport).await;
        let whole = Message::parse(&out).expect("a reply");
        assert_eq!(
            types_at(&whole, "host.open.test.").len(),
            4,
            "{transport:?}"
        );
    }
}

/// The octets of the answer over UDP at a name of four sets, written by hand: the header with QR,
/// AA and RD, one question, one answer and one OPT record, the question, the A record with its
/// name compressed, and the OPT record. Break: any other set, or an authority record.
#[tokio::test]
async fn the_udp_answer_of_any_is_these_octets() {
    let service = any_service();
    let query = query_with_edns(&wire_of("host.open.test"), RecordType::ANY, 1232);
    let out = over(&service, &query, Transport::Udp).await;
    let mut want: Vec<u8> = vec![
        0x12, 0x34, // the identifier of `query_for`
        0x85, 0x00, // QR, opcode 0, AA, RD; RA clear, because no forwarder is set
        0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    ];
    want.extend_from_slice(&wire_of("host.open.test"));
    want.extend_from_slice(&[0x00, 0xff, 0x00, 0x01]);
    // The A record: a pointer to the name of the question at offset 12, A, IN, a lifetime of 300,
    // four octets.
    want.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c]);
    want.extend_from_slice(&[0x00, 0x04, 192, 0, 2, 10]);
    // The OPT record: the root, OPT, a size of 1232, no extended code, version 0, no flags, and
    // no option.
    want.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xd0, 0, 0, 0, 0, 0x00, 0x00]);
    assert_eq!(out, want);
}

/// A name of one set answers the same octets over UDP and TCP. At the apex the smallest set is NS,
/// with no authority and no glue in the additional section over UDP. An empty non-terminal and a
/// missing name answer as before, the same over UDP as over TCP. Breaks: a trim that drops the
/// SOA of a denial, or one that keeps the glue.
#[tokio::test]
async fn one_set_the_apex_and_a_denial() {
    let service = any_service();
    let one = query_with_edns(&wire_of("one.open.test"), RecordType::ANY, 1232);
    assert_eq!(
        over(&service, &one, Transport::Udp).await,
        over(&service, &one, Transport::Tcp).await
    );
    let apex = query_with_edns(&wire_of("open.test"), RecordType::ANY, 1232);
    let udp = Message::parse(&over(&service, &apex, Transport::Udp).await)
        .expect("a reply")
        .into_owned();
    assert_eq!(types_at(&udp, "open.test."), [RecordType::NS]);
    assert!(udp.authorities.is_empty() && udp.additionals.is_empty());
    for name in ["branch.open.test", "missing.open.test"] {
        let query = query_with_edns(&wire_of(name), RecordType::ANY, 1232);
        let udp = over(&service, &query, Transport::Udp).await;
        let tcp = over(&service, &query, Transport::Tcp).await;
        assert_eq!(udp, tcp, "{name}");
        let message = Message::parse(&udp).expect("a reply");
        assert!(message.answers.is_empty(), "{name}");
        assert_eq!(
            message.authorities.first().map(Record::record_type),
            Some(RecordType::SOA),
            "{name}"
        );
    }
}

/// A blocked name answers ANY over UDP with its A record alone, and over TCP with both of its
/// addresses. Break: a trim of zone answers alone.
#[tokio::test]
async fn a_blocked_name_answers_one_set_over_udp() {
    let service = blocking(&["ads.example"], &[], &[], &[]);
    let query = query_for(&wire_of("ads.example"), RecordType::ANY);
    let udp = Message::parse(&over(&service, &query, Transport::Udp).await)
        .expect("a reply")
        .into_owned();
    assert_eq!(types_at(&udp, "ads.example."), [RecordType::A]);
    let tcp = Message::parse(&over(&service, &query, Transport::Tcp).await)
        .expect("a reply")
        .into_owned();
    assert_eq!(
        types_at(&tcp, "ads.example."),
        [RecordType::A, RecordType::AAAA]
    );
}

/// A forwarded ANY with three sets and their signatures, and a record of another name: with DO
/// set the answer over UDP is the A set with its signature, and with DO clear the A set alone. The
/// record of the other name goes in both. Breaks: keep every signature, keep the other name, or
/// skip forwarded answers.
#[tokio::test]
async fn a_forwarded_any_keeps_one_set_and_its_signature() {
    let records = || {
        vec![
            a_record("www.example.com"),
            text_at("www.example.com", "a text of some length"),
            signature_over("www.example.com", RecordType::A),
            signature_over("www.example.com", RecordType::TXT),
            a_record("other.example.com"),
        ]
    };
    for dnssec_ok in [true, false] {
        let service = service().with_upstreams(vec![answering_once(records()).await]);
        let name = wire_of("www.example.com");
        let query = match dnssec_ok {
            true => query_with_dnssec_ok(&name, RecordType::ANY),
            false => query_with_edns(&name, RecordType::ANY, 1232),
        };
        let message = Message::parse(&over(&service, &query, Transport::Udp).await)
            .expect("a reply")
            .into_owned();
        let kept: Vec<(String, RecordType, Option<RecordType>)> = message
            .answers
            .iter()
            .map(|record| {
                let covered = match &record.rdata {
                    RData::Rrsig(signature) => Some(signature.type_covered()),
                    _ => None,
                };
                (record.name.to_string(), record.record_type(), covered)
            })
            .collect();
        let mut want = vec![(String::from("www.example.com."), RecordType::A, None)];
        if dnssec_ok {
            want.push((
                String::from("www.example.com."),
                RecordType::RRSIG,
                Some(RecordType::A),
            ));
        }
        assert_eq!(kept, want, "DO {dnssec_ok}");
    }
}

fn nsec_at(owner: &str) -> Record<'static> {
    Record {
        name: name_of(owner),
        class: Class::IN,
        ttl: Ttl::new(300).expect("a lifetime"),
        rdata: RData::Nsec(dns_proto::Nsec {
            next_domain_name: name_of("z.example.com"),
            type_bit_maps: dns_proto::TypeBitmap::from_types(&[
                RecordType::NSEC,
                RecordType::RRSIG,
            ]),
        }),
    }
}

fn cname_at(owner: &str, target: &str) -> Record<'static> {
    Record {
        name: name_of(owner),
        class: Class::IN,
        ttl: Ttl::new(300).expect("a lifetime"),
        rdata: RData::Cname(name_of(target)),
    }
}

fn question_of(name: &str) -> Question<'static> {
    Question {
        name: name_of(name),
        qtype: RecordType::ANY,
        qclass: Class::IN,
    }
}

fn trimmed(records: Vec<Record<'static>>, name: &str, dnssec_ok: bool) -> Vec<Record<'static>> {
    let mut answer = Answer::authoritative(records);
    one_set_of_any(&mut answer, &question_of(name), dnssec_ok);
    answer.records
}

/// Under a DNAME, the DNAME at the parent and the CNAME at the name stay, with the signature of
/// the DNAME where DO is set, and a record of an unrelated name goes. Break: keep every other
/// owner, or drop the DNAME.
#[test]
fn a_dname_above_stays_and_nothing_else_of_another_name() {
    let records = vec![
        dname_record("example.com", "example.net"),
        signature_over("example.com", RecordType::DNAME),
        cname_at("www.example.com", "www.example.net"),
        a_record("unrelated.example.org"),
        signature_over("unrelated.example.org", RecordType::A),
    ];
    for (dnssec_ok, want) in [
        (
            true,
            vec![RecordType::DNAME, RecordType::RRSIG, RecordType::CNAME],
        ),
        (false, vec![RecordType::DNAME, RecordType::CNAME]),
    ] {
        let kept: Vec<RecordType> = trimmed(records.clone(), "www.example.com", dnssec_ok)
            .iter()
            .map(Record::record_type)
            .collect();
        assert_eq!(kept, want, "DO {dnssec_ok}");
    }
}

/// A name that holds only an NSEC set and its signature keeps them, with DO set or clear, so a
/// name with data never answers an empty NOERROR. One that holds only signatures keeps the
/// smallest group of one covered type. Break: no fallback (an empty answer).
#[test]
fn a_name_of_dnssec_records_alone_keeps_a_set() {
    let only = vec![
        nsec_at("www.example.com"),
        signature_over("www.example.com", RecordType::NSEC),
    ];
    for dnssec_ok in [true, false] {
        let kept = trimmed(only.clone(), "www.example.com", dnssec_ok);
        assert_eq!(kept.len(), 2, "DO {dnssec_ok}");
    }
    let signatures = vec![
        signature_over("www.example.com", RecordType::TXT),
        signature_over("www.example.com", RecordType::A),
        signature_over("www.example.com", RecordType::A),
    ];
    let kept = trimmed(signatures, "www.example.com", false);
    assert_eq!(kept.len(), 1, "the group of TXT is the smaller");
}

/// With DO set, the size of a set counts its signatures: a small A set with two signatures loses
/// to a TXT set of one signature that is smaller in sum. With DO clear, the A set wins. Break: the
/// size of the records alone.
#[test]
fn with_do_set_a_set_is_measured_with_its_signatures() {
    let records = vec![
        a_record("www.example.com"),
        signature_over("www.example.com", RecordType::A),
        signature_over("www.example.com", RecordType::A),
        text_at("www.example.com", "a text"),
        signature_over("www.example.com", RecordType::TXT),
    ];
    let first = |dnssec_ok| trimmed(records.clone(), "www.example.com", dnssec_ok)[0].record_type();
    assert_eq!(first(true), RecordType::TXT);
    assert_eq!(first(false), RecordType::A);
}

/// The proof of a wildcard in the authority section stays where DO is set: the NSEC set and the
/// signature that covers it, and not a signature of another type. The authority section is empty
/// where DO is clear. The additional section goes. Breaks: clear the authority section whatever DO
/// says, or keep every RRSIG there.
#[test]
fn the_proof_of_a_wildcard_stays_with_do_set() {
    for dnssec_ok in [true, false] {
        let mut answer = Answer::authoritative(vec![
            a_record("www.example.com"),
            text_at("www.example.com", "x"),
        ]);
        answer.authorities = vec![
            nsec_at("v.example.com"),
            signature_over("v.example.com", RecordType::NSEC),
            // A signature of another type is no part of the proof.
            signature_over("example.com", RecordType::SOA),
        ];
        answer.additionals = vec![a_record("ns.example.com")];
        answer.required = 1;
        one_set_of_any(&mut answer, &question_of("www.example.com"), dnssec_ok);
        assert_eq!(answer.authorities.len(), if dnssec_ok { 2 } else { 0 });
        assert!(answer.additionals.is_empty());
        assert_eq!(answer.required, 0);
    }
}

/// An answer that holds a CNAME alone at the name is trimmed as each other one: the CNAME stays,
/// the authority section keeps the proof with DO set, and the additional section goes.
#[test]
fn a_cname_alone_is_trimmed_as_each_other_answer() {
    for dnssec_ok in [true, false] {
        let alias = cname_at("www.example.com", "www.example.net");
        let mut answer = Answer::authoritative(vec![alias.clone()]);
        answer.authorities = vec![
            nsec_at("v.example.com"),
            signature_over("v.example.com", RecordType::NSEC),
        ];
        answer.additionals = vec![a_record("ns.example.com")];
        answer.required = 1;
        one_set_of_any(&mut answer, &question_of("www.example.com"), dnssec_ok);
        assert_eq!(answer.records, [alias]);
        assert_eq!(answer.authorities.len(), if dnssec_ok { 2 } else { 0 });
        assert!(answer.additionals.is_empty());
        assert_eq!(answer.required, 0);
    }
}

/// A DNAME that rewrites no name of the chain leaves the trim of the other sections as it is.
#[test]
fn a_dname_that_rewrites_nothing_does_not_keep_the_other_sections() {
    for dnssec_ok in [true, false] {
        let mut answer =
            Answer::authoritative(vec![dname_record("other.example.org", "example.net")]);
        answer.authorities = vec![a_record("ns.example.com")];
        answer.additionals = vec![a_record("ns.example.com")];
        answer.required = 1;
        one_set_of_any(&mut answer, &question_of("www.example.com"), dnssec_ok);
        assert!(answer.records.is_empty(), "{:?}", answer.records);
        assert!(answer.authorities.is_empty() && answer.additionals.is_empty());
        assert_eq!(answer.required, 0);
    }
}

/// The invariants over many answers of random owners and types, from a fixed seed: the result is
/// a subset of the answer in its order, holds the records of one key at the name (one type, or the
/// signatures of one type), keeps of another name only a DNAME above the name and, with DO set,
/// its signatures, holds no DNSSEC record with DO clear unless the name holds nothing else, and a
/// second trim changes nothing.
#[test]
fn the_trim_keeps_its_invariants() {
    let mut seed: u64 = 0x5eed_8482;
    let mut next = |bound: u64| {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) % bound
    };
    let covered = |record: &Record<'_>| match &record.rdata {
        RData::Rrsig(signature) => Some(signature.type_covered()),
        _ => None,
    };
    let meta = |rtype: RecordType| {
        matches!(
            rtype,
            RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3
        )
    };
    let owners = ["www.example.com", "example.com", "other.example.org"];
    let types = [
        RecordType::A,
        RecordType::TXT,
        RecordType::DNAME,
        RecordType::NSEC,
    ];
    for _ in 0..2_000 {
        let count = 1 + next(8);
        let mut records = Vec::new();
        for _ in 0..count {
            let owner = owners[next(3) as usize];
            let record = match next(5) {
                0 => a_record(owner),
                1 => text_at(owner, &"t".repeat(1 + next(40) as usize)),
                2 => dname_record(owner, "example.net"),
                3 => nsec_at(owner),
                _ => signature_over(owner, types[next(4) as usize]),
            };
            records.push(record);
        }
        let dnssec_ok = next(2) == 0;
        let kept = trimmed(records.clone(), "www.example.com", dnssec_ok);
        // A subset, in order.
        let mut from = records.iter();
        for record in &kept {
            assert!(from.any(|held| held == record), "{records:?} gave {kept:?}");
        }
        let qname = name_of("www.example.com");
        let at: Vec<&Record<'_>> = kept.iter().filter(|r| r.name == qname).collect();
        let keys: std::collections::BTreeSet<(u16, bool)> = at
            .iter()
            .map(|record| match covered(record) {
                Some(rtype) => (rtype.value(), true),
                None => (record.record_type().value(), false),
            })
            .collect();
        let held_at = records.iter().any(|r| r.name == qname);
        assert_eq!(!at.is_empty(), held_at, "{records:?} gave {kept:?}");
        let set_types: std::collections::BTreeSet<u16> = keys
            .iter()
            .filter(|(_, signature)| !signature)
            .map(|(code, _)| *code)
            .collect();
        assert!(set_types.len() <= 1, "{records:?} gave {kept:?}");
        // One type at the name: the set, its signatures, or the signatures of one type alone.
        let codes: std::collections::BTreeSet<u16> = keys.iter().map(|(code, _)| *code).collect();
        assert!(codes.len() <= 1, "{records:?} gave {kept:?}");
        for record in kept.iter().filter(|r| r.name != qname) {
            assert!(
                record.record_type() == RecordType::DNAME
                    || (dnssec_ok && covered(record) == Some(RecordType::DNAME)),
                "{records:?} gave {kept:?}"
            );
            assert!(qname.is_subdomain_of(&record.name));
        }
        let data_at = records
            .iter()
            .any(|r| r.name == qname && !meta(r.record_type()));
        if !dnssec_ok && data_at {
            assert!(
                kept.iter().all(|r| !meta(r.record_type())),
                "{records:?} gave {kept:?}"
            );
        }
        assert_eq!(trimmed(kept.clone(), "www.example.com", dnssec_ok), kept);
    }
}
