#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use dns_proto::{Class, Opcode, RData, Ttl};
use std::net::Ipv4Addr;

fn name(wire: &[u8]) -> Name<'static> {
    Name::parse(wire, 0).unwrap().0.into_owned()
}

fn question(wire: &[u8], qtype: RecordType) -> Question<'static> {
    Question {
        name: name(wire),
        qtype,
        qclass: Class::IN,
    }
}

/// A reply to `question`, with whatever records the test puts in it.
fn reply(question: &Question<'static>, answers: Vec<Record<'static>>) -> Message<'static> {
    let query = Message::query(0x1234, Opcode::QUERY, question.clone());
    let mut reply = Message::response_to(&query, 1232).into_owned();
    reply.set_rcode(Rcode::NOERROR);
    reply.answers = answers;
    reply
}

fn address(wire: &[u8], last: u8) -> Record<'static> {
    Record::new(
        name(wire),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A(Ipv4Addr::new(192, 0, 2, last)),
    )
}

fn alias(from: &[u8], to: &[u8]) -> Record<'static> {
    Record::new(
        name(from),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Cname(name(to)),
    )
}

/// An RRSIG over `covered` at `owner`, with `tag` to tell two apart.
fn signature(owner: &[u8], covered: RecordType, tag: u16) -> Record<'static> {
    Record::new(
        name(owner),
        Class::IN,
        Ttl::new(200).unwrap(),
        RData::Rrsig(dns_proto::Rrsig::new(
            covered,
            dns_proto::Algorithm::ECDSAP256SHA256,
            3,
            300,
            2,
            1,
            tag,
            name(b"\x07example\x03com\x00"),
            vec![0x5A; 64],
        )),
    )
}

const WWW: &[u8] = b"\x03www\x07example\x03com\x00";

/// A forwarded denial keeps its proof: the NSEC sets inside the zone of its SOA, with their
/// signatures, and the signatures over that SOA. An NSEC of another zone stays out.
#[test]
fn a_denial_keeps_its_proof() {
    let question = question(WWW, RecordType::A);
    let mut reply = reply(&question, vec![]);
    reply.set_rcode(Rcode::NXDOMAIN);
    let zone = b"\x07example\x03com\x00";
    let soa = Record::new(
        name(zone),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Soa(dns_proto::Soa {
            mname: name(zone),
            rname: name(zone),
            serial: dns_proto::Serial::new(1),
            refresh: 1,
            retry: 1,
            expire: 1,
            minimum: 300,
        }),
    );
    reply.authorities.push(soa);
    reply.authorities.push(signature(zone, RecordType::SOA, 1));
    let nsec = |owner: &[u8]| {
        Record::new(
            name(owner),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Nsec(dns_proto::Nsec {
                next_domain_name: name(zone),
                type_bit_maps: dns_proto::TypeBitmap::from_types(&[RecordType::A]),
            }),
        )
    };
    reply
        .authorities
        .push(nsec(b"\x03abc\x07example\x03com\x00"));
    reply.authorities.push(signature(
        b"\x03abc\x07example\x03com\x00",
        RecordType::NSEC,
        2,
    ));
    reply
        .authorities
        .push(nsec(b"\x03abc\x07example\x03org\x00"));

    let denial = cacheable(&reply, &question).denial.expect("a denial");
    let evidence = denial.denial.evidence();
    assert_eq!(evidence.sets().len(), 1);
    assert_eq!(evidence.sets()[0].signatures().len(), 1);
    assert_eq!(evidence.soa_signatures().len(), 1);
}
const CDN: &[u8] = b"\x03cdn\x05other\x03com\x00";
const BANK: &[u8] = b"\x04bank\x07example\x03com\x00";

#[test]
fn a_plain_answer_is_kept() {
    let question = question(WWW, RecordType::A);
    let reply = reply(&question, vec![address(WWW, 1), address(WWW, 2)]);

    let kept = cacheable(&reply, &question);
    assert_eq!(kept.sets.len(), 1);
    assert_eq!(kept.sets[0].count(), 2);
    assert_eq!(kept.sets[0].rtype(), RecordType::A);
}

/// The test the first version of the rule would have failed. The address
/// that answers the question is at the alias target, outside the queried
/// name, and throwing it away throws away the answer.
#[test]
fn an_alias_chain_is_kept_whole() {
    let question = question(WWW, RecordType::A);
    let reply = reply(&question, vec![alias(WWW, CDN), address(CDN, 1)]);

    let kept = cacheable(&reply, &question);
    assert_eq!(kept.sets.len(), 2, "the chain lost a link");
    assert_eq!(kept.sets[0].rtype(), RecordType::CNAME);
    assert_eq!(*kept.sets[0].name(), name(WWW));
    assert_eq!(kept.sets[1].rtype(), RecordType::A);
    assert_eq!(*kept.sets[1].name(), name(CDN));
}

/// Each set of a chain keeps the signatures over it and nothing else: the CNAME its RRSIG over
/// CNAME, the address its RRSIG over A. A signature over a type nobody kept, and one at a name
/// the chain never reached, are left behind.
#[test]
fn each_set_keeps_the_signatures_over_it() {
    let question = question(WWW, RecordType::A);
    let reply = reply(
        &question,
        vec![
            alias(WWW, CDN),
            signature(WWW, RecordType::CNAME, 1),
            address(CDN, 1),
            signature(CDN, RecordType::A, 2),
            signature(CDN, RecordType::MX, 3),
            signature(BANK, RecordType::A, 4),
        ],
    );

    let kept = cacheable(&reply, &question);
    assert_eq!(kept.sets.len(), 2);
    let tags = |set: &RecordSet| -> Vec<u16> {
        set.signatures()
            .iter()
            .map(dns_proto::Rrsig::key_tag)
            .collect()
    };
    assert_eq!(tags(&kept.sets[0]), [1], "the alias");
    assert_eq!(tags(&kept.sets[1]), [2], "the address");
    assert_eq!(
        kept.sets[1].ttl().seconds(),
        200,
        "the signature TTL is the smaller"
    );
}

/// A question for the RRSIG type keeps nothing. Its answer can hold the signatures over some
/// types at the name and not others, and each set already holds its own.
#[test]
fn a_question_for_signatures_keeps_nothing() {
    let question = question(WWW, RecordType::RRSIG);
    let reply = reply(
        &question,
        vec![
            signature(WWW, RecordType::A, 1),
            signature(WWW, RecordType::AAAA, 2),
        ],
    );
    let kept = cacheable(&reply, &question);
    assert!(kept.sets.is_empty() && kept.denial.is_none(), "{kept:?}");
}

/// The poisoning attempt: an answer to one question that also offers a
/// record for a name nobody asked about.
#[test]
fn a_volunteered_record_is_refused() {
    let question = question(WWW, RecordType::A);
    let reply = reply(&question, vec![address(WWW, 1), address(BANK, 66)]);

    let kept = cacheable(&reply, &question);
    assert_eq!(kept.sets.len(), 1);
    assert_eq!(*kept.sets[0].name(), name(WWW), "a name nobody asked about");
}

/// A name the chain reached is not an invitation to store everything there.
/// The mail record below was volunteered by the upstream, at a name that is
/// part of the answer, and nothing asked for it.
#[test]
fn another_type_at_a_name_the_chain_reached_is_refused() {
    let question = question(WWW, RecordType::A);
    let mail = Record::new(
        name(CDN),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Mx {
            preference: 10,
            exchange: name(BANK),
        },
    );
    let reply = reply(&question, vec![alias(WWW, CDN), address(CDN, 1), mail]);

    let kept = cacheable(&reply, &question);
    assert_eq!(kept.sets.len(), 2);
    assert!(
        kept.sets.iter().all(|set| set.rtype() != RecordType::MX),
        "a type nobody asked for was kept"
    );
}

/// A chain the upstream did not finish leaves what it did return. The alias
/// is true whatever else is missing, and a later query can follow it.
#[test]
fn an_unfinished_chain_keeps_what_it_reached() {
    let question = question(WWW, RecordType::A);
    let reply = reply(&question, vec![alias(WWW, CDN)]);

    let kept = cacheable(&reply, &question);
    assert_eq!(kept.sets.len(), 1);
    assert_eq!(kept.sets[0].rtype(), RecordType::CNAME);
}

/// A question for a DNAME below a DNAME keeps the alias the DNAME implies and no DNAME as the
/// answer: the DNAME above the name is a link of the chain (RFC 6672 section 3.2), and the
/// answer is a DNAME at the end of the chain where there is one.
#[test]
fn a_dname_question_below_a_dname_keeps_no_ancestor_dname() {
    const OLD: &[u8] = b"\x03old\x07example\x03com\x00";
    const BELOW: &[u8] = b"\x03www\x03old\x07example\x03com\x00";
    const SUB: &[u8] = b"\x03sub\x07example\x03net\x00";
    const TARGET: &[u8] = b"\x03www\x03sub\x07example\x03net\x00";
    let dname = |from: &[u8], to: &[u8]| {
        Record::new(
            name(from),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Dname(name(to)),
        )
    };
    let held = |kept: &Cacheable| -> Vec<(Name<'static>, RecordType)> {
        kept.sets
            .iter()
            .map(|set| (set.name().clone(), set.rtype()))
            .collect()
    };
    let question = question(BELOW, RecordType::DNAME);

    let unanswered = reply(&question, vec![dname(OLD, SUB), alias(BELOW, TARGET)]);
    let kept = cacheable(&unanswered, &question);
    assert_eq!(held(&kept), [(name(BELOW), RecordType::CNAME)]);

    let answered = reply(
        &question,
        vec![dname(OLD, SUB), alias(BELOW, TARGET), dname(TARGET, CDN)],
    );
    let kept = cacheable(&answered, &question);
    assert_eq!(
        held(&kept),
        [
            (name(BELOW), RecordType::CNAME),
            (name(TARGET), RecordType::DNAME)
        ]
    );
}

#[test]
fn a_name_that_points_at_itself_is_not_followed() {
    let question = question(WWW, RecordType::A);
    let reply = reply(&question, vec![alias(WWW, WWW)]);

    // The loop is refused rather than stored: an alias to itself answers
    // nothing and following it is what the hop limit exists to stop.
    let kept = cacheable(&reply, &question);
    assert!(kept.sets.is_empty(), "a loop was stored as an answer");
}

#[test]
fn a_chain_that_returns_to_a_name_it_visited_stops() {
    let question = question(WWW, RecordType::A);
    let reply = reply(&question, vec![alias(WWW, CDN), alias(CDN, WWW)]);

    let kept = cacheable(&reply, &question);
    assert!(
        kept.sets.len() <= 2,
        "a loop of two names was followed round and round"
    );
}

/// The class travels with the question. An alias in one class must not
/// carry a query in another to a name it could not otherwise reach.
#[test]
fn an_alias_in_another_class_does_not_carry_the_chain() {
    let question = question(WWW, RecordType::A);
    let mut chaos = alias(WWW, BANK);
    chaos.class = Class::CH;
    let reply = reply(&question, vec![chaos, address(BANK, 66)]);

    let kept = cacheable(&reply, &question);
    assert!(
        kept.sets.is_empty(),
        "a chain in one class reached a name in another"
    );
}

/// And the answer at the end of the chain is read in the question's class.
#[test]
fn a_record_in_another_class_is_not_the_answer() {
    let question = question(WWW, RecordType::A);
    let mut chaos = address(WWW, 1);
    chaos.class = Class::CH;
    let reply = reply(&question, vec![chaos]);

    assert!(cacheable(&reply, &question).sets.is_empty());
}

/// Two aliases at one name is a reply the DNS does not allow (RFC 1034
/// section 3.6.2). Which one the chain follows would be a guess, and a
/// cache that guessed would serve both to whoever asked next.
#[test]
fn two_aliases_at_one_name_are_refused() {
    let question = question(WWW, RecordType::A);
    let reply = reply(
        &question,
        vec![alias(WWW, CDN), alias(WWW, BANK), address(CDN, 1)],
    );

    assert!(
        cacheable(&reply, &question).sets.is_empty(),
        "a reply with two aliases at one name was stored anyway"
    );
}

/// A name that owns an alias and the type asked for at once keeps nothing.
///
/// The shape is malformed, and keeping the direct records would drop the
/// alias. The upstream answer carries the chain, so blocking sees the target
/// and can refuse it; a cached answer with no chain in it has nothing for
/// blocking to read, and the same name then passes on the second query.
/// Review found the
/// bypass. The second reply puts the shape one hop along the chain, where the
/// walk arrives at a name rather than starting there.
#[test]
fn an_alias_beside_the_answer_keeps_nothing() {
    let question = question(WWW, RecordType::A);
    let at_the_question = reply(
        &question,
        vec![address(WWW, 1), alias(WWW, CDN), address(CDN, 2)],
    );
    assert!(
        cacheable(&at_the_question, &question).sets.is_empty(),
        "an alias beside the answer was stored without the alias"
    );

    let along_the_chain = reply(
        &question,
        vec![alias(WWW, CDN), address(CDN, 1), alias(CDN, BANK)],
    );
    assert!(
        cacheable(&along_the_chain, &question).sets.is_empty(),
        "the first link was kept from a malformed reply"
    );
}

/// A query for the alias itself meets the same rule. An address beside the alias is data the
/// name cannot own, whatever the type asked for, so the reply keeps nothing. The first version
/// kept the alias and dropped the address, which stored half of a reply that says two things.
/// Found by review.
#[test]
fn an_alias_query_beside_an_address_keeps_nothing() {
    let asked = question(WWW, RecordType::CNAME);
    let answered = reply(&asked, vec![address(WWW, 1), alias(WWW, CDN)]);
    assert!(cacheable(&answered, &asked).sets.is_empty());

    let alone = reply(&asked, vec![alias(WWW, CDN)]);
    let kept = cacheable(&alone, &asked);
    assert_eq!(kept.sets.len(), 1);
    assert_eq!(kept.sets[0].rtype(), RecordType::CNAME);
}

/// The same for a query that asks for the alias itself, which is the one
/// way a set of aliases can be stored at all. A name with two of them is a
/// reply the DNS does not allow, and whoever read the set later would have
/// to guess between them.
#[test]
fn two_aliases_are_refused_when_the_alias_was_the_question() {
    let asked = question(WWW, RecordType::CNAME);
    let answered = reply(&asked, vec![alias(WWW, CDN), alias(WWW, BANK)]);

    assert!(
        cacheable(&answered, &asked).sets.is_empty(),
        "a name with two aliases was stored"
    );
}

/// A query for the alias itself gets the alias, and a loop is still a loop.
#[test]
fn an_alias_query_is_answered_but_a_loop_is_not() {
    let asked = question(WWW, RecordType::CNAME);
    let answered = reply(&asked, vec![alias(WWW, CDN)]);
    let kept = cacheable(&answered, &asked);
    assert_eq!(kept.sets.len(), 1);
    assert_eq!(kept.sets[0].rtype(), RecordType::CNAME);

    let looping = reply(&asked, vec![alias(WWW, WWW)]);
    assert!(
        cacheable(&looping, &asked).sets.is_empty(),
        "a name pointing at itself was stored as an answer"
    );
}

/// An SOA for a negative answer, whose MINIMUM field is the lifetime
/// RFC 2308 section 4 redefined it to be.
fn soa(ttl: u32, minimum: u32) -> Record<'static> {
    Record::new(
        name(b"\x07example\x03com\x00"),
        Class::IN,
        Ttl::new(ttl).unwrap(),
        RData::Soa(dns_proto::Soa {
            mname: name(b"\x03ns1\x07example\x03com\x00"),
            rname: name(b"\x04root\x07example\x03com\x00"),
            serial: dns_proto::Serial::new(1),
            refresh: 7_200,
            retry: 3_600,
            expire: 604_800,
            minimum,
        }),
    )
}

/// A DNAME above the name with no CNAME for it is a link the reply did not spell out (RFC 6672
/// section 5.3.1), so the name is somewhere else and not denied. The reply keeps the links before
/// it and no denial. With the CNAME beside it, the link is the CNAME and it is kept. Read as a
/// denial, the first stored a NODATA for a name that has an answer. Found by review.
#[test]
fn a_dname_without_its_cname_is_no_denial() {
    let asked = question(WWW, RecordType::A);
    let dname = Record::new(
        name(b"\x07example\x03com\x00"),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Dname(name(CDN)),
    );
    let mut bare = reply(&asked, vec![dname.clone()]);
    bare.authorities.push(soa(300, 300));
    let kept = cacheable(&bare, &asked);
    assert!(kept.sets.is_empty() && kept.denial.is_none(), "{kept:?}");

    let rewritten = Name::from_text("www.cdn.other.com").unwrap();
    let spelt = reply(
        &asked,
        vec![
            dname,
            Record::new(
                name(WWW),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Cname(rewritten.clone()),
            ),
            Record::new(
                rewritten,
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            ),
        ],
    );
    let kept = cacheable(&spelt, &asked);
    assert_eq!(kept.sets.len(), 2, "the link and the address");
}

/// A DNAME that rewrites the name asked for past 255 octets leaves the name below it, where it
/// owns nothing. An address beside it keeps nothing, and the DNAME alone with an SOA keeps no
/// denial, because the answer is YXDOMAIN and not NODATA (RFC 6672 section 2.2). The first
/// version stored the address as the direct answer, and the DNAME alone as a NODATA. Found by
/// review.
#[test]
fn a_dname_that_rewrites_past_255_octets_keeps_nothing() {
    let label = "a".repeat(63);
    let long = Name::from_text(&format!("{label}.{label}.{label}.example.com")).unwrap();
    let asked = Question {
        name: long.clone(),
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    let dname = Record::new(
        name(b"\x07example\x03com\x00"),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Dname(Name::from_text(&format!("{label}.example.net")).unwrap()),
    );
    let beside = Record::new(
        long,
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A(Ipv4Addr::new(192, 0, 2, 1)),
    );
    let answered = reply(&asked, vec![dname.clone(), beside]);
    let kept = cacheable(&answered, &asked);
    assert!(kept.sets.is_empty() && kept.denial.is_none(), "{kept:?}");

    let mut alone = reply(&asked, vec![dname]);
    alone.authorities.push(soa(300, 300));
    let kept = cacheable(&alone, &asked);
    assert!(kept.sets.is_empty() && kept.denial.is_none(), "{kept:?}");
}

/// A question for the NSEC type at a name below a DNAME keeps nothing of an NSEC there, below a
/// DNAME that rewrites the name and below one whose rewrite is too long. No zone holds such an
/// NSEC, because the name is in no zone. The first version stored it as the answer. Found by
/// review.
#[test]
fn an_nsec_below_a_dname_is_not_kept() {
    let label = "a".repeat(63);
    let long = Name::from_text(&format!("{label}.{label}.{label}.example.com")).unwrap();
    let rewrites = Name::from_text("other.test").unwrap();
    let overflows = Name::from_text(&format!("{label}.example.net")).unwrap();
    for (asked_name, target) in [(name(WWW), rewrites), (long, overflows)] {
        let asked = Question {
            name: asked_name.clone(),
            qtype: RecordType::NSEC,
            qclass: Class::IN,
        };
        let dname = Record::new(
            name(b"\x07example\x03com\x00"),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Dname(target),
        );
        let nsec = Record::new(
            asked_name,
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Nsec(dns_proto::Nsec {
                next_domain_name: name(b"\x01z\x07example\x03com\x00"),
                type_bit_maps: dns_proto::TypeBitmap::from_types(&[RecordType::A]),
            }),
        );
        let kept = cacheable(&reply(&asked, vec![dname, nsec]), &asked);
        assert!(kept.sets.is_empty() && kept.denial.is_none(), "{kept:?}");
    }
}

/// An alias beside data of another type than the one asked for is the same broken name, and the
/// reply keeps nothing. The first guard read the type asked for alone. Found by review.
#[test]
fn an_alias_beside_any_other_data_keeps_nothing() {
    let asked = question(WWW, RecordType::A);
    let mx = Record::new(
        name(WWW),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Mx {
            preference: 10,
            exchange: name(CDN),
        },
    );
    let answered = reply(&asked, vec![alias(WWW, CDN), mx, address(CDN, 1)]);
    assert!(cacheable(&answered, &asked).sets.is_empty());
}

/// A name that does not exist is an answer worth keeping.
#[test]
fn an_nxdomain_is_kept() {
    let asked = question(WWW, RecordType::A);
    let mut answered = reply(&asked, Vec::new());
    answered.set_rcode(Rcode::NXDOMAIN);
    answered.authorities.push(soa(3_600, 300));

    let kept = cacheable(&answered, &asked);
    let denial = kept.denial.expect("a denial");
    assert_eq!(denial.name, name(WWW));
    assert_eq!(denial.rtype, None, "an NXDOMAIN denies every type");
    assert_eq!(denial.ttl.seconds(), 300, "the smaller of the two");
}

/// NODATA has no response code of its own and is recognized by shape:
/// NOERROR, nothing of the type asked for, and an SOA in the authority
/// section.
#[test]
fn a_nodata_is_kept_under_the_type_it_denies() {
    let asked = question(WWW, RecordType::AAAA);
    let mut answered = reply(&asked, Vec::new());
    answered.authorities.push(soa(3_600, 300));

    let kept = cacheable(&answered, &asked);
    let denial = kept.denial.expect("a denial");
    assert_eq!(
        denial.rtype,
        Some(RecordType::AAAA),
        "a NODATA says nothing about the other types"
    );
}

/// RFC 2308 section 5: the lifetime is the smaller of the SOA's own time to
/// live and its MINIMUM field. They are two statements of the same thing,
/// so the smaller is the one to believe.
#[test]
fn the_lifetime_is_the_smaller_of_the_two() {
    let asked = question(WWW, RecordType::A);
    for (ttl, minimum, expected) in [(3_600u32, 300u32, 300u32), (60, 900, 60)] {
        let mut answered = reply(&asked, Vec::new());
        answered.set_rcode(Rcode::NXDOMAIN);
        answered.authorities.push(soa(ttl, minimum));

        let denial = cacheable(&answered, &asked).denial.expect("a denial");
        assert_eq!(denial.ttl.seconds(), expected, "{ttl} and {minimum}");
    }
}

/// A negative answer with no SOA, no record in its answer section and no referral is a bare
/// denial: an NXDOMAIN denies every type, a NODATA the type asked. It carries no SOA and no
/// lifetime, because nothing in the reply gives one. Break: keep no denial without an SOA.
#[test]
fn a_bare_nxdomain_and_a_bare_nodata_are_bare_denials() {
    let asked = question(WWW, RecordType::A);
    let mut answered = reply(&asked, Vec::new());
    answered.set_rcode(Rcode::NXDOMAIN);
    let denial = cacheable(&answered, &asked).denial.expect("a bare denial");
    assert_eq!(denial.name, name(WWW));
    assert_eq!(denial.rtype, None);
    assert!(denial.denial.soa.is_none());
    assert_eq!(denial.ttl, Ttl::ZERO);

    let six = question(WWW, RecordType::AAAA);
    let kept = cacheable(&reply(&six, Vec::new()), &six);
    let denial = kept.denial.expect("a bare NODATA");
    assert_eq!(denial.rtype, Some(RecordType::AAAA));
    assert!(denial.denial.soa.is_none());
    assert!(kept.sets.is_empty());
}

fn ns(owner: &[u8], server: &[u8]) -> Record<'static> {
    Record::new(
        name(owner),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Ns(name(server)),
    )
}

/// An NXDOMAIN with the NS set of the zone above the name and no SOA is the answer of type 4
/// of RFC 2308 section 2.1, and a bare denial. Breaks: refuse every NS record (this fails), or
/// accept an NS record for NOERROR (a row of the next test fails).
#[test]
fn an_nxdomain_with_the_servers_of_its_zone_is_bare() {
    let asked = question(WWW, RecordType::A);
    let mut answered = reply(&asked, Vec::new());
    answered.set_rcode(Rcode::NXDOMAIN);
    answered.authorities.push(ns(
        b"\x07example\x03com\x00",
        b"\x03ns1\x07example\x03com\x00",
    ));
    let denial = cacheable(&answered, &asked)
        .denial
        .expect("a type 4 answer");
    assert!(denial.denial.soa.is_none());
    assert_eq!(denial.rtype, None);
}

/// An NXDOMAIN for a name that spells the hash of an NSEC3 carries that NSEC3, and a signature
/// over it, at the name. The owner of an NSEC3 is a hash, which says nothing of a name that
/// exists (RFC 5155 section 7.2.8), so the denial is bare. An NSEC at the name says the name
/// exists, and that reply keeps nothing. Breaks: drop the exception of NSEC3 (this fails), or
/// of its signature (this fails too).
#[test]
fn an_nsec3_at_the_name_denied_does_not_say_it_exists() {
    let hashed = b"\x203msev9usmd4br9s97v51r2tdvmr9iqo1\x07example\x03com\x00";
    let asked = question(hashed, RecordType::A);
    let mut answered = reply(&asked, Vec::new());
    answered.set_rcode(Rcode::NXDOMAIN);
    let hash = dns_proto::Nsec3::hash_from_base32hex(b"3msev9usmd4br9s97v51r2tdvmr9iqo1").unwrap();
    answered.authorities.push(Record::new(
        name(hashed),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Nsec3(
            dns_proto::Nsec3::new(
                dns_proto::Nsec3Hash::SHA1,
                0,
                0,
                Vec::new(),
                hash,
                dns_proto::TypeBitmap::from_types(&[RecordType::SOA, RecordType::NS]),
            )
            .unwrap(),
        ),
    ));
    answered
        .authorities
        .push(signature(hashed, RecordType::NSEC3, 5));
    let denial = cacheable(&answered, &asked).denial.expect("a bare denial");
    assert!(denial.denial.soa.is_none());

    let mut at_an_nsec = reply(&asked, Vec::new());
    at_an_nsec.set_rcode(Rcode::NXDOMAIN);
    at_an_nsec.authorities.push(Record::new(
        name(hashed),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Nsec(dns_proto::Nsec {
            next_domain_name: name(b"\x01z\x07example\x03com\x00"),
            type_bit_maps: dns_proto::TypeBitmap::from_types(&[RecordType::A]),
        }),
    ));
    assert!(cacheable(&at_an_nsec, &asked).denial.is_none());
}

/// The replies that are not bare denials keep no denial, each for its own reason. Breaks: drop
/// the check of the answer section (the alias rows fail), of NS records (the referral rows
/// fail), of an SOA of any kind (the SOA rows fail), or of records at or below an NXDOMAIN name.
#[test]
fn what_is_not_a_bare_denial() {
    let asked = question(WWW, RecordType::A);
    let with = |rcode: Rcode, answers: Vec<Record<'static>>, authorities: Vec<Record<'static>>| {
        let mut message = reply(&asked, answers);
        message.set_rcode(rcode);
        message.authorities = authorities;
        message
    };
    let mut chaos = soa(3_600, 300);
    chaos.class = Class::CH;
    let mut stranger = soa(3_600, 300);
    stranger.name = name(BANK);
    let mut own = soa(3_600, 300);
    own.name = name(WWW);
    let mut truncated = with(Rcode::NXDOMAIN, Vec::new(), Vec::new());
    truncated.flags = truncated.flags.with_truncated(true);
    let rows: Vec<(&str, Message<'static>, Question<'static>)> = vec![
        (
            "an alias alone",
            with(Rcode::NOERROR, vec![alias(WWW, CDN)], Vec::new()),
            asked.clone(),
        ),
        (
            "an alias and NXDOMAIN",
            with(Rcode::NXDOMAIN, vec![alias(WWW, CDN)], Vec::new()),
            asked.clone(),
        ),
        (
            "a referral",
            with(
                Rcode::NOERROR,
                Vec::new(),
                vec![ns(b"\x07example\x03com\x00", CDN)],
            ),
            asked.clone(),
        ),
        (
            "a referral to the name",
            with(Rcode::NOERROR, Vec::new(), vec![ns(WWW, CDN)]),
            asked.clone(),
        ),
        (
            "an NXDOMAIN with a cut at the name",
            with(Rcode::NXDOMAIN, Vec::new(), vec![ns(WWW, CDN)]),
            asked.clone(),
        ),
        (
            "an NXDOMAIN with a name below",
            with(
                Rcode::NXDOMAIN,
                Vec::new(),
                vec![ns(b"\x01a\x03www\x07example\x03com\x00", CDN)],
            ),
            asked.clone(),
        ),
        (
            "an NXDOMAIN with the servers of another zone",
            with(
                Rcode::NXDOMAIN,
                Vec::new(),
                vec![ns(b"\x05other\x03com\x00", CDN)],
            ),
            asked.clone(),
        ),
        (
            "an NXDOMAIN with an address at the name",
            with(Rcode::NXDOMAIN, Vec::new(), vec![address(WWW, 1)]),
            asked.clone(),
        ),
        (
            "an SOA of another zone",
            with(Rcode::NXDOMAIN, Vec::new(), vec![stranger]),
            asked.clone(),
        ),
        (
            "an SOA of another class",
            with(Rcode::NXDOMAIN, Vec::new(), vec![chaos]),
            asked.clone(),
        ),
        (
            "the SOA of the name for NXDOMAIN",
            with(Rcode::NXDOMAIN, Vec::new(), vec![own]),
            asked.clone(),
        ),
        ("a truncated reply", truncated, asked.clone()),
        (
            "SERVFAIL",
            with(Rcode::SERVFAIL, Vec::new(), Vec::new()),
            asked.clone(),
        ),
        (
            "REFUSED",
            with(Rcode::REFUSED, Vec::new(), Vec::new()),
            asked.clone(),
        ),
        (
            "a record at another name",
            with(Rcode::NXDOMAIN, vec![address(BANK, 1)], Vec::new()),
            asked.clone(),
        ),
        (
            "an ANY question",
            with(Rcode::NXDOMAIN, Vec::new(), Vec::new()),
            question(WWW, RecordType::ANY),
        ),
        (
            "an RRSIG question",
            with(Rcode::NXDOMAIN, Vec::new(), Vec::new()),
            question(WWW, RecordType::RRSIG),
        ),
    ];
    for (row, message, asked) in rows {
        let kept = cacheable(&message, &asked);
        assert!(
            kept.denial
                .as_ref()
                .is_none_or(|denial| denial.denial.soa.is_some()),
            "{row}: {kept:?}"
        );
    }
}

/// A bare denial keeps the NSEC sets of the authority section with their signatures, the
/// proof the chase judges for a denial with no SOA. Break: a bare denial with no evidence.
#[test]
fn a_bare_denial_keeps_the_proof_of_the_authority_section() {
    let asked = question(WWW, RecordType::A);
    let mut answered = reply(&asked, Vec::new());
    answered.set_rcode(Rcode::NXDOMAIN);
    let abc = b"\x03abc\x07example\x03com\x00";
    answered.authorities.push(Record::new(
        name(abc),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Nsec(dns_proto::Nsec {
            next_domain_name: name(b"\x01z\x07example\x03com\x00"),
            type_bit_maps: dns_proto::TypeBitmap::from_types(&[RecordType::A]),
        }),
    ));
    answered
        .authorities
        .push(signature(abc, RecordType::NSEC, 2));
    let denial = cacheable(&answered, &asked).denial.expect("a bare denial");
    assert!(denial.denial.soa.is_none());
    let evidence = denial.denial.evidence();
    assert_eq!(evidence.sets().len(), 1);
    assert_eq!(evidence.sets()[0].signatures().len(), 1);
}

/// The question of the reply is not read here: the caller checked it. So a reply to another
/// question gives a denial of the question passed in, which is why a forward reads the reply
/// through `case::read_reply` first. This holds the boundary, so a change of it is a choice.
#[test]
fn the_question_of_the_reply_is_the_callers_to_check() {
    let other = question(BANK, RecordType::A);
    let mut answered = reply(&other, Vec::new());
    answered.set_rcode(Rcode::NXDOMAIN);
    let asked = question(WWW, RecordType::A);
    let denial = cacheable(&answered, &asked).denial.expect("read as asked");
    assert_eq!(denial.name, name(WWW));
}

/// The class travels with the question here too. An SOA in another class
/// says nothing about a name in this one, and a lifetime taken from it
/// would be a lifetime for the wrong zone.
#[test]
fn an_soa_in_another_class_is_not_a_denial() {
    let asked = question(WWW, RecordType::A);
    let mut answered = reply(&asked, Vec::new());
    answered.set_rcode(Rcode::NXDOMAIN);
    let mut chaos = soa(3_600, 300);
    chaos.class = Class::CH;
    answered.authorities.push(chaos);

    assert!(cacheable(&answered, &asked).denial.is_none());
}

/// The denial belongs at the **end** of the chain. An upstream asked for an
/// alias can answer with the alias and NXDOMAIN, and reading that as "the
/// alias does not exist" is wrong twice over: it plainly does, because it
/// has a CNAME, and the name that does not exist is the target.
#[test]
fn a_denial_after_an_alias_is_stored_at_the_target() {
    let asked = question(WWW, RecordType::A);
    let mut answered = reply(&asked, vec![alias(WWW, CDN)]);
    answered.set_rcode(Rcode::NXDOMAIN);
    // The zone of the name that does not exist, which is the target's and not the alias
    // owner's. The SOA has to be that zone's (RFC 2308 section 3), and a fixture naming the
    // first zone was accepted until review asked for the rule.
    let mut zone = soa(3_600, 300);
    zone.name = name(b"\x05other\x03com\x00");
    answered.authorities.push(zone);

    let kept = cacheable(&answered, &asked);
    assert_eq!(kept.sets.len(), 1, "the alias itself is worth keeping");
    let denial = kept.denial.expect("a denial");
    assert_eq!(denial.name, name(CDN), "the denial named the alias");
}

/// Two aliases at one name is a reply the DNS does not allow, and it is not a
/// denial either. This branch used to read one as a NODATA for the type that
/// was asked for. That denial says the name is not an alias, so the cache
/// dropped the alias it held for the name: one malformed reply emptied it.
/// Found by review.
#[test]
fn two_aliases_at_one_name_are_not_a_denial() {
    let asked = question(WWW, RecordType::A);
    let mut answered = reply(&asked, vec![alias(WWW, CDN), alias(WWW, BANK)]);
    answered.authorities.push(soa(3_600, 300));

    let kept = cacheable(&answered, &asked);
    assert!(kept.denial.is_none(), "a malformed reply became a denial");
    assert!(kept.sets.is_empty(), "nothing from such a reply is kept");
}

/// The same shape with NXDOMAIN, which denies every type rather than one. It
/// cleared every cached type at the name.
#[test]
fn two_aliases_with_nxdomain_are_not_a_denial_either() {
    let asked = question(WWW, RecordType::A);
    let mut answered = reply(&asked, vec![alias(WWW, CDN), alias(WWW, BANK)]);
    answered.set_rcode(Rcode::NXDOMAIN);
    answered.authorities.push(soa(3_600, 300));

    let kept = cacheable(&answered, &asked);
    assert!(kept.denial.is_none(), "a malformed reply became a denial");
    assert!(kept.sets.is_empty(), "nothing from such a reply is kept");
}

/// Two aliases further down a chain are the same reply, and the links the
/// chain already walked go with it. Keeping them would leave the cache
/// holding half of a reply this server refused to read.
#[test]
fn two_aliases_past_the_first_link_drop_the_whole_reply() {
    let asked = question(WWW, RecordType::A);
    let mut answered = reply(
        &asked,
        vec![alias(WWW, CDN), alias(CDN, BANK), alias(CDN, WWW)],
    );
    answered.authorities.push(soa(3_600, 300));

    let kept = cacheable(&answered, &asked);
    assert!(kept.denial.is_none(), "a malformed reply became a denial");
    assert!(kept.sets.is_empty(), "the first link outlived the reply");
}

/// The SOA of a denial has to belong to a zone the denied name is in.
///
/// RFC 2308 section 3 says the record is the zone's. Taking any SOA let an upstream set the
/// lifetime of the denial from a zone nobody asked about, and put that zone's SOA in the
/// answer a client reads. Found by review.
#[test]
fn a_denial_takes_the_soa_of_the_denied_name_and_no_other() {
    let asked = question(WWW, RecordType::A);

    // A stranger's zone, in the authority section of a denial for this name.
    let mut elsewhere = reply(&asked, Vec::new());
    elsewhere.set_rcode(Rcode::NXDOMAIN);
    let mut stranger = soa(3_600, 300);
    stranger.name = name(BANK);
    elsewhere.authorities.push(stranger);
    assert!(
        cacheable(&elsewhere, &asked).denial.is_none(),
        "an SOA for another zone became the lifetime of this denial"
    );

    // A name above it is the zone this name is in.
    let mut answered = reply(&asked, Vec::new());
    answered.set_rcode(Rcode::NXDOMAIN);
    let mut zone = soa(3_600, 300);
    zone.name = name(b"\x07example\x03com\x00");
    answered.authorities.push(zone);
    let denial = cacheable(&answered, &asked)
        .denial
        .expect("the zone above the denied name");
    assert_eq!(denial.ttl.seconds(), 300);

    // The name itself is not, for an NXDOMAIN. An SOA owned by the denied name says that
    // name is a zone apex, and an apex exists: the answer contradicts itself. Review found
    // the first version of this rule taking it.
    let mut itself = reply(&asked, Vec::new());
    itself.set_rcode(Rcode::NXDOMAIN);
    let mut apex = soa(3_600, 300);
    apex.name = name(WWW);
    itself.authorities.push(apex);
    assert!(
        cacheable(&itself, &asked).denial.is_none(),
        "an NXDOMAIN carrying the name's own SOA says the name exists"
    );

    // A NODATA is the other way: the apex of a zone holding no record of one type is the
    // ordinary case, and its own SOA is the right one.
    let mut nodata = reply(&question(WWW, RecordType::MX), Vec::new());
    let mut apex = soa(3_600, 300);
    apex.name = name(WWW);
    nodata.authorities.push(apex);
    assert!(
        cacheable(&nodata, &question(WWW, RecordType::MX))
            .denial
            .is_some(),
        "a NODATA at an apex carries that apex's SOA"
    );
}

/// A positive answer carries no denial, whatever its authority section
/// holds. An SOA beside an answer is a delegation record, not a denial.
#[test]
fn an_answer_is_not_read_as_a_denial() {
    let asked = question(WWW, RecordType::A);
    let mut answered = reply(&asked, vec![address(WWW, 1)]);
    answered.authorities.push(soa(3_600, 300));

    let kept = cacheable(&answered, &asked);
    assert_eq!(kept.sets.len(), 1);
    assert!(kept.denial.is_none());
}

/// ANY cannot be cached, and neither can the records inside its response.
/// A cached ANY answer cannot say whether it held every type, and an ANY
/// response is not a statement that the absent types are absent.
///
/// The reply carries an alias, because that is a record the chain walk
/// would otherwise pick up on its own: a response of addresses alone is
/// refused by the type comparison whether the guard is there or not, so it
/// tests nothing.
#[test]
fn nothing_from_an_any_response_is_kept() {
    let question = question(WWW, RecordType::ANY);
    let reply = reply(&question, vec![alias(WWW, CDN), address(CDN, 1)]);

    assert!(
        cacheable(&reply, &question).sets.is_empty(),
        "an ANY response was harvested through its alias chain"
    );
}

#[test]
fn a_failure_is_not_kept_here() {
    let question = question(WWW, RecordType::A);
    let mut reply = reply(&question, vec![address(WWW, 1)]);
    reply.set_rcode(Rcode::SERVFAIL);

    assert!(cacheable(&reply, &question).sets.is_empty());
}

/// A truncated reply is part of an answer. The client asks again over a
/// stream rather than returning one, so this is a guard.
#[test]
fn a_truncated_reply_is_not_kept() {
    let question = question(WWW, RecordType::A);
    let mut reply = reply(&question, vec![address(WWW, 1)]);
    reply.flags = reply.flags.with_truncated(true);

    assert!(cacheable(&reply, &question).sets.is_empty());
}

/// The authority and additional sections are not read at all. A forwarder does not need glue,
/// and the SOA of a negative answer is stored under the rules of the negative cache.
#[test]
fn the_other_sections_are_ignored() {
    let question = question(WWW, RecordType::A);
    let mut reply = reply(&question, vec![address(WWW, 1)]);
    reply.authorities.push(address(BANK, 66));
    reply.additionals.push(address(BANK, 67));

    let kept = cacheable(&reply, &question);
    assert_eq!(kept.sets.len(), 1);
    assert_eq!(*kept.sets[0].name(), name(WWW));
}
