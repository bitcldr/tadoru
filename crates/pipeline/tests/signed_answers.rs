//! The answers of a signed zone to a query with DO set, read from the octets that a client gets:
//! the records of each section, what a validator says of them, what stays where the reply does not
//! fit, and the reply to a query with DO clear.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/signed_zone.rs"]
mod signed_zone;

use dns_proto::{Message, RData, Rcode, Record, RecordType};
use pipeline::Transport;
use signed_zone::{
    Bits, CLEAR, DO, EXAMPLE, OTHER, Server, SizedKey, TestKey, Took, altered, damage,
    holds_whole_sets, judge, judge_drawn, keys_of, lines, name, plain, query, required_glue,
    signed,
};
use zone::Zone;
use zone::sign::ZoneKey;
use zone::signed_file::Denial;

/// The key of `example`, and the key of `other`.
fn keys() -> [TestKey; 2] {
    [TestKey::ed25519(1), TestKey::ed25519(2)]
}

fn zones(denial: Denial) -> Vec<Zone> {
    let [example, other] = keys();
    vec![
        signed("example", EXAMPLE, denial, &[example]).expect("a signed zone"),
        signed("other", OTHER, denial, &[other]).expect("a signed zone"),
    ]
}

/// One question, and what its reply holds with DO set.
struct Row {
    asked: &'static str,
    qtype: RecordType,
    rcode: Rcode,
    authoritative: bool,
    answers: &'static [&'static str],
    authorities: &'static [&'static str],
    additionals: &'static [&'static str],
    /// What a validator takes from it. `None` for a reply that a later part of the signing has to
    /// complete, or that proves nothing to a validator.
    took: Option<Took>,
}

const SOA: [&str; 2] = ["example SOA", "example RRSIG SOA"];

#[rustfmt::skip]
fn rows() -> Vec<Row> {
    use RecordType as T;
    use Rcode as R;
    let row = |asked, qtype, rcode, authoritative, answers, authorities, additionals, took| Row {
        asked, qtype, rcode, authoritative, answers, authorities, additionals, took,
    };
    vec![
        // Data.
        row("x.w.example", T::MX, R::NOERROR, true,
            &["x.w.example MX", "x.w.example RRSIG MX"], &[],
            &["xx.example A", "xx.example AAAA"], Some(Took::Data)),
        row("example", T::NS, R::NOERROR, true,
            &["example NS", "example NS", "example RRSIG NS"], &[],
            &["ns1.example A", "ns2.example A"], Some(Took::Data)),
        row("example", T::SOA, R::NOERROR, true, &SOA, &[], &[], Some(Took::Data)),
        row("example", T::DNSKEY, R::NOERROR, true,
            &["example DNSKEY", "example RRSIG DNSKEY"], &[], &[], Some(Took::Data)),
        row("ai.example", T::NSEC, R::NOERROR, true,
            &["ai.example NSEC", "ai.example RRSIG NSEC"], &[], &[], Some(Took::Data)),
        row("to-data.example", T::CNAME, R::NOERROR, true,
            &["to-data.example CNAME", "to-data.example RRSIG CNAME"], &[], &[], Some(Took::Data)),
        // DS at a delegation, with a DS set and with none.
        row("a.example", T::DS, R::NOERROR, true,
            &["a.example DS", "a.example RRSIG DS"], &[], &[], Some(Took::Data)),
        row("b.example", T::DS, R::NOERROR, true, &[],
            &["example SOA", "example RRSIG SOA", "b.example NSEC", "b.example RRSIG NSEC"], &[],
            Some(Took::NoData)),
        // DS at the apex: the record of the child proves nothing about the zone above.
        row("example", T::DS, R::NOERROR, true, &[],
            &["example SOA", "example RRSIG SOA", "example NSEC", "example RRSIG NSEC"], &[], None),
        // No data: at a name, at an empty non-terminal, and through a wildcard with no such type.
        row("ns1.example", T::MX, R::NOERROR, true, &[],
            &["example SOA", "example RRSIG SOA", "ns1.example NSEC", "ns1.example RRSIG NSEC"], &[],
            Some(Took::NoData)),
        row("deep.example", T::A, R::NOERROR, true, &[],
            &["example SOA", "example RRSIG SOA", "b.example NSEC", "b.example RRSIG NSEC"], &[],
            Some(Took::NoData)),
        row("a.z.w.example", T::AAAA, R::NOERROR, true, &[],
            &["example SOA", "example RRSIG SOA", "*.w.example NSEC", "*.w.example RRSIG NSEC",
              "x.y.w.example NSEC", "x.y.w.example RRSIG NSEC"], &[], Some(Took::NoData)),
        // One record proves both that the name is not there and that the wildcard has no such type.
        row("q.w.example", T::AAAA, R::NOERROR, true, &[],
            &["example SOA", "example RRSIG SOA", "*.w.example NSEC", "*.w.example RRSIG NSEC"], &[],
            Some(Took::NoData)),
        // No such name.
        row("ml.example", T::A, R::NXDOMAIN, true, &[],
            &["example SOA", "example RRSIG SOA", "leaf.deep.example NSEC",
              "leaf.deep.example RRSIG NSEC", "example NSEC", "example RRSIG NSEC"], &[],
            Some(Took::NoName)),
        // A wildcard, one and two labels up, and in the case of the question.
        row("q.w.example", T::MX, R::NOERROR, true,
            &["q.w.example MX", "q.w.example RRSIG MX"],
            &["*.w.example NSEC", "*.w.example RRSIG NSEC"],
            &["ai.example A", "ai.example AAAA"], Some(Took::Wildcard)),
        row("A.z.W.exAmple", T::MX, R::NOERROR, true,
            &["A.z.W.exAmple MX", "A.z.W.exAmple RRSIG MX"],
            &["x.y.w.example NSEC", "x.y.w.example RRSIG NSEC"],
            &["ai.example A", "ai.example AAAA"], Some(Took::Wildcard)),
        row("q.w.example", T::NSEC, R::NOERROR, true,
            &["q.w.example NSEC", "q.w.example RRSIG NSEC"],
            &["*.w.example NSEC", "*.w.example RRSIG NSEC"], &[], Some(Took::Wildcard)),
        // A delegation, with a DS set and with none.
        row("mc.a.example", T::MX, R::NOERROR, false, &[],
            &["a.example NS", "a.example NS", "a.example DS", "a.example RRSIG DS"],
            &["ns1.a.example A", "ns2.a.example A"], Some(Took::SignedReferral)),
        row("mc.b.example", T::MX, R::NOERROR, false, &[],
            &["b.example NS", "b.example NS", "b.example NSEC", "b.example RRSIG NSEC"],
            &["ns1.b.example A", "ns2.b.example A"], Some(Took::UnsignedReferral)),
        // The end of an alias of the zone, with the alias in front as it is.
        row("to-data.example", T::A, R::NOERROR, true,
            &["to-data.example CNAME", "ai.example A", "ai.example RRSIG A"], &[], &[],
            Some(Took::Data)),
        row("to-none.example", T::A, R::NXDOMAIN, true, &["to-none.example CNAME"],
            &["example SOA", "example RRSIG SOA", "leaf.deep.example NSEC",
              "leaf.deep.example RRSIG NSEC", "example NSEC", "example RRSIG NSEC"], &[],
            Some(Took::NoName)),
        // The signature has the name of the last hop, and not that of the question.
        row("to-wild.example", T::MX, R::NOERROR, true,
            &["to-wild.example CNAME", "q.r.w.example MX", "q.r.w.example RRSIG MX"],
            &["*.w.example NSEC", "*.w.example RRSIG NSEC"],
            &["ai.example A", "ai.example AAAA"], Some(Took::Wildcard)),
        row("to-cut.example", T::A, R::NOERROR, true, &["to-cut.example CNAME"],
            &["b.example NS", "b.example NS", "b.example NSEC", "b.example RRSIG NSEC"],
            &["ns1.b.example A", "ns2.b.example A"], Some(Took::UnsignedReferral)),
        row("leaf.zz.example", T::A, R::NOERROR, true,
            &["zz.example DNAME", "leaf.zz.example CNAME", "leaf.deep.example A",
              "leaf.deep.example RRSIG A"], &[], &[], Some(Took::Data)),
        // The zone that holds the last name signs, and not the first one.
        row("to-other.example", T::A, R::NOERROR, true,
            &["to-other.example CNAME", "host.other A", "host.other RRSIG A"], &[], &[],
            Some(Took::Data)),
        // ANY with nothing to give.
        row("deep.example", T::ANY, R::NOERROR, true, &[],
            &["example SOA", "example RRSIG SOA", "b.example NSEC", "b.example RRSIG NSEC"], &[],
            Some(Took::NoData)),
        row("ml.example", T::ANY, R::NXDOMAIN, true, &[],
            &["example SOA", "example RRSIG SOA", "leaf.deep.example NSEC",
              "leaf.deep.example RRSIG NSEC", "example NSEC", "example RRSIG NSEC"], &[],
            Some(Took::NoName)),
        // Not signed yet: the type RRSIG, a positive answer to ANY, and ANY behind an alias.
        row("ai.example", T::RRSIG, R::NOERROR, true, &[], &["example SOA"], &[], None),
        row("ai.example", T::ANY, R::NOERROR, true,
            &["ai.example A", "ai.example HINFO", "ai.example AAAA"], &[], &[], None),
        row("none.zz.example", T::ANY, R::NXDOMAIN, true,
            &["zz.example DNAME", "none.zz.example CNAME"], &["example SOA"], &[], None),
    ]
}

/// The keys that a validator of `reply` has: those of `other` where the answer ends there.
fn validator(zones: &[Zone], reply: &Message<'static>) -> resolver::ZoneKeys {
    let [example, other] = keys();
    let ends_there = reply
        .answers
        .last()
        .is_some_and(|record| record.name.is_subdomain_of(&name("other")));
    match ends_there {
        true => keys_of(&zones[1], other.dnskey()),
        false => keys_of(&zones[0], example.dnskey()),
    }
}

#[test]
fn each_answer_carries_its_signatures_and_its_proof() {
    let zones = zones(Denial::Nsec);
    let server = Server::serving(zones.clone());
    for row in rows() {
        let what = format!("{} {}", row.asked, row.qtype);
        let reply = server.whole(row.asked, row.qtype, DO);
        assert_eq!(reply.rcode(), row.rcode, "{what}");
        assert_eq!(reply.flags.authoritative(), row.authoritative, "{what}");
        assert!(!reply.flags.authentic_data(), "{what}");
        assert!(!reply.flags.truncated(), "{what}");
        assert_eq!(lines(&reply.answers), row.answers, "{what}");
        assert_eq!(lines(&reply.authorities), row.authorities, "{what}");
        assert_eq!(lines(&reply.additionals), row.additionals, "{what}");
        let took = judge(
            &reply,
            &name(row.asked),
            row.qtype,
            &validator(&zones, &reply),
        );
        match row.took {
            Some(wanted) => assert_eq!(took, Ok(wanted), "{what}"),
            None => assert!(took.is_err(), "{what}: {took:?}"),
        }
        // Over UDP the reply is the same where it fits, and an answer to ANY with records is one set.
        if row.qtype == RecordType::ANY && !row.answers.is_empty() {
            continue;
        }
        let udp = server.ask(&query(row.asked, row.qtype, DO), Transport::Udp);
        assert_eq!(Message::parse(&udp).unwrap(), reply, "{what}");
    }
}

/// The answers of the same zone with NSEC3. Each has the rows of the zone with NSEC, but for the
/// records of denial. The validator hashes the names for itself, and it takes no record too many.
#[test]
fn each_answer_of_a_zone_with_nsec3_carries_its_signatures_and_its_proof() {
    let zones = zones(Denial::Nsec3);
    let server = Server::serving(zones.clone());
    let others = |lines: Vec<String>| -> Vec<String> {
        let denies = |line: &String| line.ends_with(" NSEC") || line.ends_with(" NSEC3");
        lines.into_iter().filter(|line| !denies(line)).collect()
    };
    for row in rows() {
        // A zone with NSEC3 has no NSEC record.
        if row.qtype == RecordType::NSEC {
            continue;
        }
        let what = format!("{} {}", row.asked, row.qtype);
        let reply = server.whole(row.asked, row.qtype, DO);
        assert_eq!(reply.rcode(), row.rcode, "{what}");
        assert_eq!(reply.flags.authoritative(), row.authoritative, "{what}");
        assert_eq!(lines(&reply.answers), row.answers, "{what}");
        let wanted = row.authorities.iter().map(|line| (*line).to_owned());
        assert_eq!(
            others(lines(&reply.authorities)),
            others(wanted.collect()),
            "{what}"
        );
        assert_eq!(lines(&reply.additionals), row.additionals, "{what}");
        let keys = validator(&zones, &reply);
        let took = judge(&reply, &name(row.asked), row.qtype, &keys);
        match row.took {
            Some(wanted) => assert_eq!(took, Ok(wanted), "{what}"),
            None => assert!(took.is_err(), "{what}: {took:?}"),
        }
    }
}

/// The owners of the NSEC3 records of one answer of each kind, by RFC 5155 section 7.2. Another
/// program made these hashes, so they hold the hash and the choice of the records at once.
#[test]
fn the_nsec3_records_of_each_kind_of_answer_are_those_of_the_rfc() {
    use RecordType as T;
    // The hashes of `example`, `a.example`, `*.w.example`, `w.example`, `ns1.example`, `b.example`
    // and `deep.example`.
    const APEX: &str = "3msev9usmd4br9s97v51r2tdvmr9iqo1";
    const A: &str = "6cd522290vma0nr8lqu1ivtcofj94rga";
    const WILD: &str = "p9n5ptevjsjoskr5u50vc77gp9bdsck8";
    const W: &str = "tf4v2jbvf5iq28bheot32e5nsh2dbof3";
    const NS1: &str = "m1o89lfdo9rrf2f8r8ss42d81d09v48m";
    const B: &str = "b39f52k2414ait0pcpfjosgb4bs25jpe";
    const DEEP: &str = "0q0du8co5k5td9fre287h26rkhsjhpgc";
    let server = Server::serving(zones(Denial::Nsec3));
    for (asked, qtype, wanted) in [
        ("ns1.example", T::MX, &[NS1][..]),
        ("deep.example", T::A, &[DEEP]),
        ("b.example", T::DS, &[B]),
        // The match of the closest encloser, the cover of the next closer name, and the cover of the
        // wildcard.
        ("ml.example", T::A, &[APEX, WILD, A]),
        // One record covers the next closer name and matches the wildcard.
        ("a.z.w.example", T::AAAA, &[W, WILD]),
        ("q.w.example", T::MX, &[A]),
        ("mc.b.example", T::A, &[B]),
    ] {
        let reply = server.whole(asked, qtype, DO);
        let owners: Vec<String> = reply
            .authorities
            .iter()
            .filter(|record| record.record_type() == T::NSEC3)
            .map(|record| record.name.to_string())
            .map(|owner| owner.split('.').next().unwrap().to_owned())
            .collect();
        assert_eq!(owners, wanted, "{asked} {qtype}");
    }
}

/// The name of an NSEC3 record is no name of the zone (RFC 5155 section 7.2.8). A question there is a
/// name error, and a wildcard above it answers as for each other name that is not there. A wildcard
/// that exists only because of a name below it has a record with no type.
#[test]
fn a_question_at_the_name_of_a_hash_and_at_an_empty_wildcard_has_its_proof() {
    use RecordType as T;
    let head = "$TTL 300\n@ IN SOA ns admin 5 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n";
    let key = TestKey::ed25519(1);
    // The hash of `ns.example`.
    let hash = "kncb8asp44gj31sjvi5s29d8q49gb30r.example";
    for (more, asked, qtype, rcode, took) in [
        ("", hash, T::TXT, Rcode::NXDOMAIN, Took::NoName),
        (
            "* IN TXT \"x\"\n",
            hash,
            T::TXT,
            Rcode::NOERROR,
            Took::Wildcard,
        ),
        ("* IN TXT \"x\"\n", hash, T::A, Rcode::NOERROR, Took::NoData),
        (
            "* IN TXT \"x\"\n",
            hash,
            T::NSEC3,
            Rcode::NOERROR,
            Took::NoData,
        ),
        (
            "x.* IN TXT \"x\"\n",
            hash,
            T::TXT,
            Rcode::NOERROR,
            Took::NoData,
        ),
        (
            "x.* IN TXT \"x\"\n",
            "q.example",
            T::TXT,
            Rcode::NOERROR,
            Took::NoData,
        ),
        (
            "x.*.e IN TXT \"x\"\n",
            "q.e.example",
            T::TXT,
            Rcode::NOERROR,
            Took::NoData,
        ),
    ] {
        let text = format!("{head}{more}");
        let zone = signed("example", &text, Denial::Nsec3, std::slice::from_ref(&key)).unwrap();
        let holds = zone.transferable().iter().any(|form| {
            form.starts_with(b"\x20kncb8asp44gj31sjvi5s29d8q49gb30r\x07example\x00\x00\x32")
        });
        assert!(holds, "the zone has a record at {hash}");
        let keys = keys_of(&zone, key.dnskey());
        let reply = Server::serving(vec![zone]).whole(asked, qtype, DO);
        let what = format!("{asked} {qtype} with {more:?}");
        assert_eq!(reply.rcode(), rcode, "{what}");
        assert_eq!(
            judge(&reply, &name(asked), qtype, &keys),
            Ok(took),
            "{what}"
        );
    }
}

/// An octet of one signature is changed, and the validator refuses the answer: so the rows above
/// hold real signatures.
#[test]
fn the_validator_refuses_a_changed_signature() {
    for denial in [Denial::Nsec, Denial::Nsec3] {
        refuses_a_changed_signature(denial);
    }
}

fn refuses_a_changed_signature(denial: Denial) {
    let zones = zones(denial);
    let server = Server::serving(zones.clone());
    for row in rows() {
        if row.took.is_none() {
            continue;
        }
        let reply = server.whole(row.asked, row.qtype, DO);
        let keys = validator(&zones, &reply);
        let count = reply.answers.len() + reply.authorities.len();
        for at in 0..count {
            let mut reply = reply.clone();
            let answers = reply.answers.len();
            let record = match at < answers {
                true => &mut reply.answers[at],
                false => &mut reply.authorities[at - answers],
            };
            if !damage(record) {
                continue;
            }
            let took = judge(&reply, &name(row.asked), row.qtype, &keys);
            assert!(took.is_err(), "{} {} signature {at}", row.asked, row.qtype);
        }
    }
}

/// The judge of the fuzz target takes no broken proof for a DS question below the apex, also where
/// the proof holds the record of the apex. It takes each answer about the apex itself.
#[test]
fn the_judge_of_a_drawn_question_excuses_the_apex_alone() {
    let apex = name("example.test");
    let text = "$TTL 300\n@ IN SOA ns admin 5 3600 600 604800 300\n@ IN NS ns\n\
                ns IN A 192.0.2.1\nto-apex IN CNAME @\n";
    for denial in [Denial::Nsec, Denial::Nsec3] {
        let keys = [TestKey::ed25519(1)];
        let zone = signed("example.test", text, denial, &keys).expect("a zone");
        let validator = keys_of(&zone, keys[0].dnskey());
        let server = Server::serving(vec![zone]);
        for (asked, rcode, excused) in [
            ("0.example.test", Rcode::NXDOMAIN, false),
            ("ns.example.test", Rcode::NOERROR, false),
            ("example.test", Rcode::NOERROR, true),
            ("to-apex.example.test", Rcode::NOERROR, true),
        ] {
            let what = format!("{asked} {denial:?}");
            let whole = server.whole(asked, RecordType::DS, DO);
            assert_eq!(whole.rcode(), rcode, "{what}");
            let judged =
                |reply| judge_drawn(reply, &name(asked), RecordType::DS, &apex, &validator);
            assert!(judged(&whole).is_ok(), "{what}");
            let of_the_apex = |record: &Record<'_>| match &record.rdata {
                RData::Nsec(nsec) => nsec.type_bit_maps.contains(RecordType::SOA),
                RData::Nsec3(nsec3) => nsec3.type_bit_maps().contains(RecordType::SOA),
                _ => false,
            };
            let at_apex = whole.authorities.iter().position(of_the_apex);
            assert_eq!(at_apex.is_some(), asked != "ns.example.test", "{what}");
            // The signature stands behind its record.
            let at = at_apex.unwrap_or(2) + 1;
            let mut broken = whole.clone();
            assert!(damage(&mut broken.authorities[at]), "{what}");
            assert_eq!(judged(&broken).is_ok(), excused, "{what}");
        }
    }
}

/// Hold `server` to the octets of `bare` for each question with DO clear.
fn answers_the_same(server: &Server, bare: &Server, asked: &str, qtype: RecordType) {
    for (size, set) in [None, Some(512), Some(4_096)]
        .into_iter()
        .flat_map(|size| [false, true].map(|set| (size, set)))
    {
        let bits = Bits {
            size,
            recursion: set,
            authentic: set,
            checking_disabled: set,
            dnssec: false,
        };
        let query = query(asked, qtype, bits);
        for transport in [Transport::Udp, Transport::Tcp] {
            let (signed, bare) = (server.ask(&query, transport), bare.ask(&query, transport));
            assert_eq!(signed, bare, "{asked} {qtype} {bits:?} {transport:?}");
        }
    }
}

/// The questions whose answer the signed form gives, also with DO clear.
const GENERATED: [(&str, RecordType); 7] = [
    ("example", RecordType::DNSKEY),
    ("example", RecordType::NSEC),
    ("example", RecordType::NSEC3PARAM),
    ("example", RecordType::ANY),
    ("ai.example", RecordType::NSEC),
    ("q.w.example", RecordType::NSEC),
    ("b.example", RecordType::NSEC),
];

/// With DO clear the zone answers as the same zone with no signature, octet for octet.
#[test]
fn a_query_with_do_clear_gets_the_answer_of_the_unsigned_zone() {
    let bare = Server::serving(vec![
        plain("example", EXAMPLE).unwrap(),
        plain("other", OTHER).unwrap(),
    ]);
    for denial in [Denial::Nsec, Denial::Nsec3] {
        let server = Server::serving(zones(denial));
        for row in rows() {
            if !GENERATED.contains(&(row.asked, row.qtype)) {
                answers_the_same(&server, &bare, row.asked, row.qtype);
            }
        }
    }
}

/// The questions that the signed form answers with DO clear keep the octets that they had before an
/// answer took its signatures. The hash is that of those replies.
#[test]
fn a_question_for_a_generated_record_with_do_clear_keeps_its_octets() {
    let server = Server::serving(zones(Denial::Nsec));
    let mut hasher = blake3::Hasher::new();
    for (asked, qtype) in GENERATED {
        for transport in [Transport::Udp, Transport::Tcp] {
            let reply = server.ask(&query(asked, qtype, CLEAR), transport);
            assert!(
                Message::parse(&reply)
                    .unwrap()
                    .answers
                    .iter()
                    .all(|record| { record.record_type() != RecordType::RRSIG }),
                "{asked} {qtype}"
            );
            hasher.update(&reply);
        }
    }
    assert_eq!(hasher.finalize().to_hex().as_str(), GENERATED_OCTETS);
}

const GENERATED_OCTETS: &str = "f31fdc9e880f0a6847d6ac9de8c5dc1eef108b707cf35d30680ffe9ec3694170";

/// AD stays clear, CD comes back as it came, and neither changes a record.
#[test]
fn the_bits_of_a_query_change_no_record_of_a_signed_answer() {
    let server = Server::serving(zones(Denial::Nsec));
    for row in rows() {
        let wanted = server.whole(row.asked, row.qtype, DO);
        for (authentic, checking_disabled, recursion) in [
            (true, false, false),
            (false, true, false),
            (true, true, true),
        ] {
            let bits = Bits {
                authentic,
                checking_disabled,
                recursion,
                ..DO
            };
            let reply = server.whole(row.asked, row.qtype, bits);
            assert_eq!(reply.flags.checking_disabled(), checking_disabled);
            assert!(!reply.flags.authentic_data());
            let of = |reply: &Message<'static>| {
                [&reply.answers, &reply.authorities, &reply.additionals].map(Vec::clone)
            };
            assert_eq!(of(&reply), of(&wanted), "{} {}", row.asked, row.qtype);
        }
    }
}

/// A denial lives for the smaller of the TTL and the MINIMUM of the SOA. The record of the signature
/// goes with its set, and the Original TTL is what the key signed.
#[test]
fn the_signature_of_a_denial_lives_as_long_as_its_soa() {
    let server = Server::serving(zones(Denial::Nsec));
    // The first zone has a MINIMUM below the TTL of its SOA, and the second one above it.
    for (asked, lives, original) in [("ns1.example", 1_800, 3_600), ("ns.other", 600, 600)] {
        let reply = server.whole(asked, RecordType::MX, DO);
        let [soa, signature, ..] = &reply.authorities[..] else {
            panic!("{asked}");
        };
        assert_eq!(soa.ttl.seconds(), lives, "{asked}");
        assert_eq!(signature.ttl.seconds(), lives, "{asked}");
        let RData::Rrsig(rrsig) = &signature.rdata else {
            panic!("{asked}");
        };
        assert_eq!(rrsig.type_covered(), RecordType::SOA);
        assert_eq!(rrsig.original_ttl(), original, "{asked}");
    }
}

/// The signature of a set that a wildcard made has the owner of that set, and the Labels field of the
/// wildcard.
#[test]
fn the_signature_of_a_wildcard_keeps_its_labels() {
    let server = Server::serving(zones(Denial::Nsec));
    for asked in ["q.w.example", "A.z.w.example", "to-wild.example"] {
        let reply = server.whole(asked, RecordType::MX, DO);
        let [.., set, signature] = &reply.answers[..] else {
            panic!("{asked}");
        };
        assert_eq!(set.record_type(), RecordType::MX);
        assert_eq!(set.name.to_string(), signature.name.to_string(), "{asked}");
        let RData::Rrsig(rrsig) = &signature.rdata else {
            panic!("{asked}");
        };
        assert_eq!(rrsig.labels(), 2, "{asked}");
    }
}

/// Each key that signs a set has its signature in the answer, for Ed25519 and for ECDSA P-256, and a
/// validator that trusts either key takes the answer.
#[test]
fn two_keys_give_two_signatures_for_each_set() {
    holds_two_signatures(&[TestKey::ed25519(1), TestKey::ed25519(2)]);
    holds_two_signatures(&[TestKey::p256(), TestKey::p256()]);
}

fn holds_two_signatures(keys: &[TestKey; 2]) {
    let zone = signed("example", EXAMPLE, Denial::Nsec, keys).unwrap();
    let server = Server::serving(vec![zone.clone()]);
    for row in rows() {
        let Some(wanted) = row.took else {
            continue;
        };
        if row.asked == "to-other.example" {
            continue;
        }
        let reply = server.whole(row.asked, row.qtype, DO);
        let twice = |rows: &[&str]| -> Vec<String> {
            rows.iter()
                .flat_map(|row| {
                    let count = 1 + usize::from(row.contains(" RRSIG ") || row.ends_with("DNSKEY"));
                    vec![(*row).to_owned(); count]
                })
                .collect()
        };
        let what = format!("{} {}", row.asked, row.qtype);
        assert_eq!(lines(&reply.answers), twice(row.answers), "{what}");
        assert_eq!(lines(&reply.authorities), twice(row.authorities), "{what}");
        for key in keys {
            let validator = keys_of(&zone, key.dnskey());
            let took = judge(&reply, &name(row.asked), row.qtype, &validator);
            assert_eq!(took, Ok(wanted.clone()), "{what}");
        }
    }
}

/// A set with no signature gives a bare SERVFAIL with DO set, and never an answer in part. The set is
/// data with DO clear.
#[test]
fn a_set_with_no_signature_is_a_server_failure() {
    let whole = zones(Denial::Nsec).swap_remove(0);
    let without = |line: &str| {
        let zone = altered(&whole, |records| {
            let before = records.len();
            records.retain(|record| signed_zone::line(record) != line);
            assert_eq!(before - records.len(), 1, "{line}");
        });
        Server::serving(vec![zone])
    };
    use RecordType as T;
    let cases = [
        ("ai.example RRSIG A", "ai.example", T::A),
        ("ai.example RRSIG A", "to-data.example", T::A),
        ("*.w.example RRSIG MX", "q.w.example", T::MX),
        ("example RRSIG SOA", "ml.example", T::A),
        ("example RRSIG SOA", "ns1.example", T::MX),
        ("a.example RRSIG DS", "mc.a.example", T::A),
    ];
    for (line, asked, qtype) in cases {
        let server = without(line);
        for _ in 0..2 {
            let reply = server.whole(asked, qtype, DO);
            assert_eq!(reply.rcode(), Rcode::SERVFAIL, "{line}");
            assert!(!reply.flags.authoritative(), "{line}");
            let count = [&reply.answers, &reply.authorities, &reply.additionals].map(Vec::len);
            assert_eq!(count, [0; 3], "{line}");
            let options = reply.edns.as_ref().map(|edns| edns.options().count());
            assert_eq!(options, Some(0), "{line}");
        }
        assert_ne!(server.whole(asked, qtype, CLEAR).rcode(), Rcode::SERVFAIL);
    }
}

/// At each size from 512 octets to the whole reply, no set goes out in part, and TC says whether a
/// needed record is missing. Over TCP the reply is whole.
#[test]
fn a_signed_answer_that_does_not_fit_holds_whole_sets() {
    // One signature of RSA 2048 for each set passes 512 octets, and two pass the default size.
    for keys in [
        vec![SizedKey::rsa(256, 1)],
        vec![SizedKey::rsa(256, 1), SizedKey::rsa(256, 2)],
    ] {
        for denial in [Denial::Nsec, Denial::Nsec3] {
            holds_whole_sets_at_each_size(denial, &keys);
        }
    }
}

fn holds_whole_sets_at_each_size(denial: Denial, keys: &[SizedKey]) {
    let zone = signed("example", EXAMPLE, denial, keys).unwrap();
    let server = Server::serving(vec![zone]);
    let mut largest = 0;
    let mut kept_at_apex = false;
    for row in rows() {
        if row.qtype == RecordType::ANY || row.asked == "to-other.example" {
            continue;
        }
        let whole = server.whole(row.asked, row.qtype, DO);
        let mut out = Vec::new();
        whole.write(&mut out).unwrap();
        let full = u16::try_from(out.len()).unwrap();
        largest = largest.max(full);
        for size in 512..=full.max(512) {
            let bits = Bits {
                size: Some(size),
                ..DO
            };
            let cut = server.ask(&query(row.asked, row.qtype, bits), Transport::Udp);
            assert!(cut.len() <= usize::from(size));
            let cut = Message::parse(&cut).unwrap().into_owned();
            holds_whole_sets(&whole, &cut, required_glue(&whole));
            if size == full.max(512) {
                assert_eq!(cut, whole, "{} {}", row.asked, row.qtype);
            }
            // The signature of the record of denial at the apex goes, and that of the SOA stays.
            if denial == Denial::Nsec
                && row.asked == "ml.example"
                && cut.authorities.len() + keys.len() == whole.authorities.len()
            {
                let mut kept = lines(&cut.authorities);
                kept.dedup();
                assert_eq!(kept, row.authorities[..5]);
                kept_at_apex = true;
            }
        }
    }
    assert!(largest > [512, 1_232][keys.len() - 1], "{largest}");
    assert_eq!(kept_at_apex, denial == Denial::Nsec);
}

/// Every seed of the fuzz target `signed_answer` holds, and the name of each says what its first
/// question gets.
#[test]
fn the_seeds_of_the_fuzz_target_hold() {
    let seeds = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/seeds/signed_answer");
    let mut kinds = Vec::new();
    for entry in std::fs::read_dir(seeds).unwrap() {
        let path = entry.unwrap().path();
        let octets = std::fs::read(&path).unwrap();
        let mut draw = signed_zone::draws(&octets);
        let took = signed_zone::hold_a_drawn_zone(&mut draw, signed_zone::QUESTIONS);
        let took = took.and_then(|(_, took)| took.into_iter().next()).unwrap();
        assert_eq!(
            path.file_name().unwrap().to_str(),
            Some(&*format!("{took:?}"))
        );
        kinds.push(took);
    }
    kinds.sort();
    assert_eq!(kinds.len(), 7, "{kinds:?}");
}

/// Drawn zones and questions, with the assertions of the fuzz target.
#[test]
fn a_drawn_signed_answer_holds_the_rules() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut draw = |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % below
    };
    let (mut zones, mut kinds) = (0, std::collections::BTreeMap::new());
    for _ in 0..1_200 {
        let Some((denial, all)) = signed_zone::hold_a_drawn_zone(&mut draw, 12) else {
            continue;
        };
        zones += 1;
        for took in all {
            *kinds.entry((denial == Denial::Nsec3, took)).or_insert(0) += 1;
        }
    }
    // Enough zones take a signature, and each kind of answer comes up often with each chain.
    assert!(zones > 100, "{zones}");
    assert_eq!(kinds.len(), 14, "{kinds:?}");
    assert!(kinds.values().all(|count| *count > 3), "{kinds:?}");
}

/// Serve `zone` on loopback over UDP and TCP on one port, and give the port. The threads end with the
/// process.
fn serve(zone: &Zone) -> u16 {
    use std::io::{Read, Write};
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = udp.local_addr().unwrap().port();
    let tcp = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let over = |zone: Zone| Server::serving(vec![zone]);
    let held = zone.clone();
    std::thread::spawn(move || {
        let server = over(held);
        let mut buffer = [0_u8; 4_096];
        while let Ok((length, from)) = udp.recv_from(&mut buffer) {
            let reply = server.ask(&buffer[..length], Transport::Udp);
            udp.send_to(&reply, from).unwrap();
        }
    });
    let held = zone.clone();
    std::thread::spawn(move || {
        let server = over(held);
        for stream in tcp.incoming() {
            let mut stream = stream.unwrap();
            let mut length = [0_u8; 2];
            while stream.read_exact(&mut length).is_ok() {
                let mut query = vec![0; usize::from(u16::from_be_bytes(length))];
                stream.read_exact(&mut query).unwrap();
                let reply = server.ask(&query, Transport::Tcp);
                let length = u16::try_from(reply.len()).unwrap().to_be_bytes();
                stream.write_all(&[&length[..], &reply].concat()).unwrap();
            }
        }
    });
    port
}

/// `delv` shares no code with this server, and it takes each kind of answer as fully validated with the
/// key of the zone as its only anchor. It needs `delv` on this machine, and fails where it is absent.
///
/// `cargo test -p pipeline --test signed_answers -- --ignored --nocapture delv`
#[test]
#[ignore = "needs delv of BIND on this machine"]
fn delv_validates_each_answer() {
    use RecordType as T;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let questions = [
        ("x.w.example", T::MX, false),
        ("example", T::DNSKEY, false),
        ("q.w.example", T::MX, false),
        ("a.z.w.example", T::MX, false),
        ("ns1.example", T::MX, true),
        ("deep.example", T::A, true),
        ("a.z.w.example", T::AAAA, true),
        ("ml.example", T::A, true),
        ("a.example", T::DS, false),
        ("b.example", T::DS, true),
    ];
    for (denial, key) in [Denial::Nsec, Denial::Nsec3]
        .into_iter()
        .flat_map(|denial| [TestKey::ed25519(1), TestKey::p256()].map(|key| (denial, key)))
    {
        let dnskey = key.dnskey().clone();
        let zone = signed_zone::signed_at("example", EXAMPLE, denial, &[key], now).unwrap();
        let port = serve(&zone).to_string();
        let file = tempfile::NamedTempFile::new().unwrap();
        let anchor = format!(
            "trust-anchors {{ \"example.\" static-key 257 3 {} \"{}\"; }};\n",
            dnskey.algorithm().value(),
            base64_of(dnskey.public_key())
        );
        std::fs::write(file.path(), anchor).unwrap();
        for (asked, qtype, negative) in questions {
            for transport in ["+notcp", "+tcp"] {
                let output = std::process::Command::new("delv")
                    .args(["@127.0.0.1", "-p", &port, "-a"])
                    .arg(file.path())
                    .args(["+root=example", transport, asked, &qtype.to_string()])
                    .output()
                    .expect("delv runs");
                let text = String::from_utf8_lossy(&output.stdout).into_owned();
                println!("$ delv {transport} {asked} {qtype}\n{text}");
                let wanted = match negative {
                    true => "; negative response, fully validated",
                    false => "; fully validated",
                };
                let error = String::from_utf8_lossy(&output.stderr);
                assert!(
                    text.lines().any(|line| line == wanted),
                    "{asked}: {text}{error}"
                );
            }
        }
    }
}

/// `octets` in base64 with its padding.
fn base64_of(octets: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    octets
        .chunks(3)
        .flat_map(|chunk| {
            let held = [0, 1, 2].map(|at| u32::from(chunk.get(at).copied().unwrap_or(0)));
            let bits = held[0] << 16 | held[1] << 8 | held[2];
            (0..4).map(move |at| match at <= chunk.len() {
                true => char::from(LETTERS[(bits >> (18 - 6 * at)) as usize & 63]),
                false => '=',
            })
        })
        .collect()
}
