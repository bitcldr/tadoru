//! The answers of a zone: the SOA of a denial, empty non-terminals, the addresses of an NS, a
//! stopped zone.

use super::*;
use crate::tests::expired::{Stop, stopped_as};

#[tokio::test]
async fn answers_the_test_zone() {
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let (response, out) = answer(&query, Transport::Udp).await;

    assert_eq!(response, Response::Answered);
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.id, 0x1234, "the identifier is echoed");
    assert_eq!(message.flags.kind(), MessageKind::Response);
    assert!(message.flags.authoritative());
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 1);
    assert!(
        matches!(
            message.answers[0].rdata,
            RData::A(address) if address == std::net::Ipv4Addr::new(192, 168, 1, 1)
        ),
        "the apex address the master file states"
    );
    assert_eq!(message.questions, Message::parse(&query).unwrap().questions);
}

/// The SOA of the zone that said no, with the negative lifetime rather than its own TTL.
///
/// [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) section 3 puts it in the
/// authority section of both negative answers, which is what a resolver caches the denial
/// against. This zone states a TTL of 300 and a minimum of 60, so 60 is the number that
/// proves the pipeline sends the smaller of the two.
#[tokio::test]
async fn a_negative_answer_carries_the_soa_of_the_zone_that_denied_it() {
    let zones = zones_from(&[(
        "example-test",
        "example.test.",
        "$TTL 300\n\
         @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 60 )\n\
         @   IN NS  ns.example.test.\n\
         nas IN A   192.168.1.10\n",
    )]);
    let service = serving(zones, Vec::new());

    for (name, qtype, rcode) in [
        (
            b"\x07nothing\x07example\x04test\x00".as_slice(),
            RecordType::A,
            Rcode::NXDOMAIN,
        ),
        (
            b"\x03nas\x07example\x04test\x00".as_slice(),
            RecordType::MX,
            Rcode::NOERROR,
        ),
    ] {
        let message = answer_from(&service, &query_for(name, qtype)).await;

        assert_eq!(message.rcode(), rcode);
        assert!(message.answers.is_empty(), "{rcode:?} answers with nothing");
        assert!(message.flags.authoritative(), "{rcode:?} is our own answer");
        assert_eq!(message.authorities.len(), 1, "{rcode:?} carries one record");
        let soa = &message.authorities[0];
        assert_eq!(soa.name.to_string(), "example.test.", "{rcode:?}");
        assert!(matches!(soa.rdata, RData::Soa(_)), "{rcode:?}");
        assert_eq!(soa.ttl.seconds(), 60, "{rcode:?} takes the smaller number");
    }
}

/// A name that exists because something is under it is NODATA, not NXDOMAIN.
///
/// `a.b.example.test` makes `b.example.test` a name with no records on it, which [RFC
/// 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 4.3.2 answers NOERROR. A
/// resolver told NXDOMAIN caches the denial for the whole subtree and stops asking for
/// `a.b.example.test` as well.
#[tokio::test]
async fn an_empty_non_terminal_is_nodata_rather_than_nxdomain() {
    let service = serving(zoned(), Vec::new());
    let query = query_for(b"\x01b\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(message.answers.is_empty());
    assert_eq!(message.authorities.len(), 1, "the SOA is still there");
    assert_eq!(message.authorities[0].name.to_string(), "example.test.");
    assert!(matches!(message.authorities[0].rdata, RData::Soa(_)));
}

/// The addresses of an NS target go in the additional section (RFC 1034 section 4.3.2 step 6),
/// where the same zone holds them.
#[tokio::test]
async fn an_ns_answer_carries_the_addresses_of_its_server() {
    let service = serving(zoned(), Vec::new());
    let query = query_for(b"\x07example\x04test\x00", RecordType::NS);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.answers.len(), 1);
    let additionals: Vec<String> = message
        .additionals
        .iter()
        .map(|record| format!("{} {}", record.name, record.rdata))
        .collect();
    assert_eq!(additionals, ["ns.example.test. 192.168.1.1"]);
}

/// A zone that the start stopped answers SERVFAIL for every name in it, and so does an alias
/// from another zone into it. The zone beside it still answers. The same holds for the zone as a
/// copy past its deadline, with no stop published. Break: the read of `zone.stopped()` alone in the
/// answer of a zone answers the copy past its deadline.
#[tokio::test]
async fn a_stopped_zone_answers_servfail() {
    for how in Stop::BOTH {
        stopped_answers_servfail(how).await;
    }
}

async fn stopped_answers_servfail(how: Stop) {
    let example = "$TTL 300\n\
                   @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                   @   IN NS  ns.example.test.\n\
                   ns  IN A   192.168.1.1\n\
                   www IN CNAME host.other.test.\n";
    let other = "$TTL 300\n\
                 @      IN SOA ns.other.test. admin.other.test. ( 1 3600 600 604800 300 )\n\
                 @      IN NS  ns.other.test.\n\
                 ns     IN A   192.168.1.2\n\
                 host   IN A   192.168.1.3\n\
                 sub    IN NS  ns.sub.other.test.\n\
                 ns.sub IN A   192.168.1.4\n";
    let zones = zones_from(&[
        ("example-test", "example.test.", example),
        ("other-test", "other.test.", other),
    ]);
    let other_id = zone::ZoneId::new("other-test").expect("an id this test wrote");
    let (stopped, _cells) = stopped_as(&zones, &[(other_id, Arc::from("damaged"))], how);
    let service = serving(Arc::new(stopped), Vec::new());

    // Data, no data, no name and a referral alike.
    for (name, qtype) in [
        ("host.other.test", RecordType::A),
        ("host.other.test", RecordType::AAAA),
        ("missing.other.test", RecordType::A),
        ("deep.sub.other.test", RecordType::A),
    ] {
        let query = query_for(&wire_of(name), qtype);
        let message = answer_from(&service, &query).await;
        assert_eq!(message.rcode(), Rcode::SERVFAIL, "{name} {qtype} {how:?}");
        assert!(message.answers.is_empty(), "{name} {qtype}");
    }
    // The alias that led into the zone stays in the answer.
    let alias = query_for(b"\x03www\x07example\x04test\x00", RecordType::A);
    let message = answer_from(&service, &alias).await;
    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    assert_eq!(message.answers.len(), 1);
    let beside = query_for(b"\x02ns\x07example\x04test\x00", RecordType::A);
    let answered = answer_from(&service, &beside).await;
    assert_eq!(answered.rcode(), Rcode::NOERROR);
    assert_eq!(answered.answers.len(), 1);
}
