//! The answers of a signed zone to a query with DO set, read from the octets that a client gets:
//! the records of each section, what a validator says of them, what stays where the reply does not
//! fit, and the reply to a query with DO clear.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/signed_zone.rs"]
mod signed_zone;

use dns_proto::{Message, RData, Rcode, Record, RecordType};
use pipeline::Transport;
use resolver::{CryptoBudget, SerialTime, ZoneKeys};
use signed_zone::{
    Bits, CLEAR, DO, EXAMPLE, OTHER, Server, SizedKey, TestKey, Took, altered, anchor_of, damage,
    holds_whole_sets, judge, judge_drawn, keys_of, lines, name, plain, query, required_glue, serve,
    signed, signed_serving,
};
use tadoru_core::RecordSet;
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
            &["xx.example A", "xx.example RRSIG A", "xx.example AAAA", "xx.example RRSIG AAAA"],
            Some(Took::Data)),
        row("example", T::NS, R::NOERROR, true,
            &["example NS", "example NS", "example RRSIG NS"], &[],
            &["ns1.example A", "ns1.example RRSIG A", "ns2.example A", "ns2.example RRSIG A"],
            Some(Took::Data)),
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
            &["ai.example A", "ai.example RRSIG A", "ai.example AAAA", "ai.example RRSIG AAAA"],
            Some(Took::Wildcard)),
        row("A.z.W.exAmple", T::MX, R::NOERROR, true,
            &["A.z.W.exAmple MX", "A.z.W.exAmple RRSIG MX"],
            &["x.y.w.example NSEC", "x.y.w.example RRSIG NSEC"],
            &["ai.example A", "ai.example RRSIG A", "ai.example AAAA", "ai.example RRSIG AAAA"],
            Some(Took::Wildcard)),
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
            &["to-data.example CNAME", "to-data.example RRSIG CNAME", "ai.example A",
              "ai.example RRSIG A"], &[], &[],
            Some(Took::Data)),
        row("to-none.example", T::A, R::NXDOMAIN, true, &["to-none.example CNAME", "to-none.example RRSIG CNAME"],
            &["example SOA", "example RRSIG SOA", "leaf.deep.example NSEC",
              "leaf.deep.example RRSIG NSEC", "example NSEC", "example RRSIG NSEC"], &[],
            Some(Took::NoName)),
        // The signature has the name of the last hop, and not that of the question.
        row("to-wild.example", T::MX, R::NOERROR, true,
            &["to-wild.example CNAME", "to-wild.example RRSIG CNAME", "q.r.w.example MX",
              "q.r.w.example RRSIG MX"],
            &["*.w.example NSEC", "*.w.example RRSIG NSEC"],
            &["ai.example A", "ai.example RRSIG A", "ai.example AAAA", "ai.example RRSIG AAAA"],
            Some(Took::Wildcard)),
        row("to-cut.example", T::A, R::NOERROR, true, &["to-cut.example CNAME", "to-cut.example RRSIG CNAME"],
            &["b.example NS", "b.example NS", "b.example NSEC", "b.example RRSIG NSEC"],
            &["ns1.b.example A", "ns2.b.example A"], Some(Took::UnsignedReferral)),
        row("leaf.zz.example", T::A, R::NOERROR, true,
            &["zz.example DNAME", "zz.example RRSIG DNAME", "leaf.zz.example CNAME",
              "leaf.deep.example A", "leaf.deep.example RRSIG A"], &[], &[], Some(Took::Data)),
        // The zone that holds the last name signs, and not the first one.
        row("to-other.example", T::A, R::NOERROR, true,
            &["to-other.example CNAME", "to-other.example RRSIG CNAME", "host.other A",
              "host.other RRSIG A"], &[], &[],
            Some(Took::Data)),
        // ANY with nothing to give.
        row("deep.example", T::ANY, R::NOERROR, true, &[],
            &["example SOA", "example RRSIG SOA", "b.example NSEC", "b.example RRSIG NSEC"], &[],
            Some(Took::NoData)),
        row("ml.example", T::ANY, R::NXDOMAIN, true, &[],
            &["example SOA", "example RRSIG SOA", "leaf.deep.example NSEC",
              "leaf.deep.example RRSIG NSEC", "example NSEC", "example RRSIG NSEC"], &[],
            Some(Took::NoName)),
        // The type RRSIG and ANY give the signatures of the name. The judge reads one type at a
        // time, so it takes neither: another test verifies each signature.
        row("ai.example", T::RRSIG, R::NOERROR, true,
            &["ai.example RRSIG A", "ai.example RRSIG HINFO", "ai.example RRSIG AAAA",
              "ai.example RRSIG NSEC"], &[], &[], None),
        row("ai.example", T::ANY, R::NOERROR, true,
            &["ai.example A", "ai.example RRSIG A", "ai.example HINFO", "ai.example RRSIG HINFO",
              "ai.example AAAA", "ai.example RRSIG AAAA", "ai.example NSEC",
              "ai.example RRSIG NSEC"], &[], &[], None),
        row("none.zz.example", T::ANY, R::NXDOMAIN, true,
            &["zz.example DNAME", "zz.example RRSIG DNAME", "none.zz.example CNAME"],
            &["example SOA", "example RRSIG SOA", "leaf.deep.example NSEC",
              "leaf.deep.example RRSIG NSEC", "b.example NSEC", "b.example RRSIG NSEC"], &[],
            Some(Took::NoName)),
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
        if matches!(row.qtype, RecordType::ANY | RecordType::RRSIG) && !row.answers.is_empty() {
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
        let answers = row.answers.iter().map(|line| (*line).to_owned());
        assert_eq!(lines(&reply.answers), others(answers.collect()), "{what}");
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
            // The judge of the last zone takes an alias of another zone as it is.
            if matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.signer_name() != keys.zone()) {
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
            // The type RRSIG gives the signatures, whatever DO says.
            if !GENERATED.contains(&(row.asked, row.qtype)) && row.qtype != RecordType::RRSIG {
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
        // Over plain UDP ANY and the type RRSIG keep a part of the answer, with TC clear.
        if matches!(row.qtype, RecordType::ANY | RecordType::RRSIG)
            || row.asked == "to-other.example"
        {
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
        ("to-data.example", T::A, false),
        ("leaf.zz.example", T::A, false),
        ("to-wild.example", T::MX, false),
        ("ai.example", T::ANY, false),
    ];
    let aliases = [
        ("q.wc.example", T::A, false),
        ("q.to-wc.example", T::A, false),
        ("x.d.example", T::A, false),
        ("data.dd.example", T::ANY, false),
    ];
    let forms = [Denial::Nsec, Denial::Nsec3]
        .into_iter()
        .flat_map(|denial| {
            [TestKey::ed25519(1), TestKey::p256()].map(|key| (EXAMPLE, &questions[..], denial, key))
        });
    let others = [Denial::Nsec, Denial::Nsec3]
        .map(|denial| (ALIASES, &aliases[..], denial, TestKey::ed25519(1)));
    for (text, questions, denial, key) in forms.chain(others) {
        let dnskey = key.dnskey().clone();
        let zone = signed_zone::signed_at("example", text, denial, &[key], now).unwrap();
        let port = serve(move || {
            let server = Server::serving(vec![zone.clone()]);
            move |query: &[u8], transport| server.ask(query, transport)
        })
        .to_string();
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), anchor_of("example.", &dnskey)).unwrap();
        for &(asked, qtype, negative) in questions {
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

/// A zone for the aliases that the zone of [`EXAMPLE`] does not have: of a wildcard, of one DNAME
/// used two times, and to each kind of name behind a DNAME.
const ALIASES: &str = "$TTL 3600\n\
@ IN SOA ns admin 5 3600 600 604800 1800\n\
@ NS ns\n\
ns A 192.0.2.1\n\
ai A 192.0.2.9\n\
ai TXT \"a text that is longer than an address\"\n\
*.wc CNAME ai\n\
*.to-wc CNAME x.wc\n\
*.to-none CNAME nothing\n\
*.to-out CNAME host.example.net.\n\
d DNAME e\n\
x.e CNAME y.d\n\
y.e A 192.0.2.10\n\
mx MX 1 any.wa\n\
*.wa A 192.0.2.11\n\
svc SVCB 1 q.wc\n\
https HTTPS 1 q.wc\n\
glue NS ns.glue\n\
ns.glue A 192.0.2.15\n\
dd DNAME to\n\
data.to A 192.0.2.12\n\
data.to TXT \"a text that is longer than an address\"\n\
a.ent.to A 192.0.2.13\n\
ds.to NS ns\n\
ds.to DS 57855 13 2 0000000000000000000000000000000000000000000000000000000000000000\n\
cut.to NS ns\n\
*.any A 192.0.2.14\n\
*.any TXT \"t\"\n";

fn aliases_zone(denial: Denial) -> (Server, ZoneKeys) {
    let [key, _] = keys();
    let zone = signed("example", ALIASES, denial, &[TestKey::ed25519(1)]).expect("a signed zone");
    let validator = keys_of(&zone, key.dnskey());
    (Server::serving(vec![zone]), validator)
}

/// The lines of a section but for the records of denial, which differ with the chain.
fn without_denial(records: &[Record<'_>]) -> Vec<String> {
    let denies = |line: &String| line.ends_with(" NSEC") || line.ends_with(" NSEC3");
    lines(records)
        .into_iter()
        .filter(|line| !denies(line))
        .collect()
}

/// Each alias of a wildcard brings the proof that no closer name is there, and a validator takes the
/// chain hop by hop. A proof that the end of the chain needs too goes in one time.
#[test]
fn a_wildcard_alias_brings_its_proof() {
    for denial in [Denial::Nsec, Denial::Nsec3] {
        let (server, keys) = aliases_zone(denial);
        let to_ai = ["ai.example A", "ai.example RRSIG A"];
        let one = ["q.wc.example CNAME", "q.wc.example RRSIG CNAME"];
        let two = [
            "q.to-wc.example CNAME",
            "q.to-wc.example RRSIG CNAME",
            "x.wc.example CNAME",
            "x.wc.example RRSIG CNAME",
        ];
        for (asked, rcode, answers, took) in [
            (
                "q.wc.example",
                Rcode::NOERROR,
                [&one[..], &to_ai].concat(),
                Took::Data,
            ),
            (
                "q.to-wc.example",
                Rcode::NOERROR,
                [&two[..], &to_ai].concat(),
                Took::Data,
            ),
            (
                "q.to-none.example",
                Rcode::NXDOMAIN,
                vec!["q.to-none.example CNAME", "q.to-none.example RRSIG CNAME"],
                Took::NoName,
            ),
            (
                "q.to-out.example",
                Rcode::NOERROR,
                vec!["q.to-out.example CNAME", "q.to-out.example RRSIG CNAME"],
                Took::Aliases,
            ),
        ] {
            let reply = server.whole(asked, RecordType::A, DO);
            assert_eq!(reply.rcode(), rcode, "{asked}");
            assert_eq!(lines(&reply.answers), answers, "{asked}");
            assert!(!reply.flags.authentic_data(), "{asked}");
            // The judge refuses a proof that is missing, and a record that no claim needs.
            let judged = judge(&reply, &name(asked), RecordType::A, &keys);
            assert_eq!(judged, Ok(took), "{asked} {denial:?}");
            let mut owners = lines(&reply.authorities);
            let all = owners.len();
            owners.sort();
            owners.dedup();
            let signatures = owners
                .iter()
                .filter(|line| line.contains(" RRSIG "))
                .count();
            assert!(
                all > 0 && all == owners.len() && signatures > 0,
                "{asked} {all}"
            );

            let clear = server.whole(asked, RecordType::A, CLEAR);
            assert!(
                clear
                    .answers
                    .iter()
                    .chain(&clear.authorities)
                    .all(|record| !matches!(
                        record.record_type(),
                        RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3
                    )),
                "{asked}"
            );
        }
    }
}

/// A chain that uses one DNAME two times holds it one time, and a question for the CNAME below a
/// DNAME ends at the alias that it made, also where the target is not there.
#[test]
fn a_dname_goes_in_one_time_and_answers_a_question_for_its_alias() {
    let (server, keys) = aliases_zone(Denial::Nsec);
    let reply = server.whole("x.d.example", RecordType::A, DO);
    assert_eq!(
        lines(&reply.answers),
        [
            "d.example DNAME",
            "d.example RRSIG DNAME",
            "x.d.example CNAME",
            "x.e.example CNAME",
            "x.e.example RRSIG CNAME",
            "y.d.example CNAME",
            "y.e.example A",
            "y.e.example RRSIG A",
        ]
    );
    assert_eq!(
        judge(&reply, &name("x.d.example"), RecordType::A, &keys),
        Ok(Took::Data)
    );
    let bare = Server::serving(vec![plain("example", ALIASES).unwrap()]);
    let reply = bare.whole("x.d.example", RecordType::A, DO);
    assert_eq!(
        lines(&reply.answers),
        [
            "d.example DNAME",
            "x.d.example CNAME",
            "x.e.example CNAME",
            "y.d.example CNAME",
            "y.e.example A",
        ]
    );
    for (server, signed) in [(&server, true), (&bare, false)] {
        let reply = server.whole("none.d.example", RecordType::CNAME, DO);
        assert_eq!(reply.rcode(), Rcode::NOERROR, "signed {signed}");
        assert_eq!(
            without_denial(&reply.answers)
                .into_iter()
                .filter(|line| !line.contains(" RRSIG "))
                .collect::<Vec<_>>(),
            ["d.example DNAME", "none.d.example CNAME"],
            "signed {signed}"
        );
        assert!(reply.authorities.is_empty(), "signed {signed}");
    }
}

/// The count of the signatures of `section`, where each verifies alone over its set.
fn verified_signatures(section: &[Record<'static>], keys: &ZoneKeys) -> Result<usize, String> {
    let mut verified = 0;
    for signature in section {
        let RData::Rrsig(rrsig) = &signature.rdata else {
            continue;
        };
        let covered = rrsig.type_covered();
        let of = |held: &&Record<'static>| held.name == signature.name;
        let set = section
            .iter()
            .filter(of)
            .filter(|held| held.record_type() == covered)
            .cloned()
            .collect();
        let set = RecordSet::new(set)
            .and_then(|set| set.with_signatures(vec![signature.clone()]))
            .unwrap_or_else(|| panic!("no set for {}", signed_zone::line(signature)));
        keys.verify(
            &set,
            SerialTime::from_unix(signed_zone::NOW),
            &mut CryptoBudget::default(),
        )
        .map_err(|why| format!("{}: {why:?}", signed_zone::line(signature)))?;
        verified += 1;
    }
    Ok(verified)
}

/// The set of each signature of `section`, with its signatures, verifies.
fn each_signature_verifies(section: &[Record<'static>], keys: &ZoneKeys) -> usize {
    verified_signatures(section, keys).unwrap_or_else(|why| panic!("{why}"))
}

/// Two keys give two signatures for each set of the reply to the type RRSIG, also for the NSEC
/// record that a wildcard made, and the change of one octet of either is found.
#[test]
fn each_of_two_signatures_is_held_to_account() {
    let [first, second] = [TestKey::ed25519(1), TestKey::ed25519(2)];
    let anchor = first.dnskey().clone();
    let zone = signed("example", ALIASES, Denial::Nsec, &[first, second]).expect("a signed zone");
    let validator = keys_of(&zone, &anchor);
    let server = Server::serving(vec![zone]);
    let ask = |qtype| server.whole("q.any.example", qtype, DO).answers;
    let data: Vec<Record<'static>> = ask(RecordType::ANY)
        .into_iter()
        .chain(ask(RecordType::NSEC))
        .filter(|record| record.record_type() != RecordType::RRSIG)
        .collect();
    let signatures = ask(RecordType::RRSIG);
    // A, TXT and NSEC, each with two.
    assert_eq!(signatures.len(), 6, "{:?}", lines(&signatures));
    let section = [data.clone(), signatures].concat();
    assert_eq!(verified_signatures(&section, &validator), Ok(6));
    for at in data.len()..section.len() {
        let mut broken = section.clone();
        assert!(damage(&mut broken[at]));
        assert!(verified_signatures(&broken, &validator).is_err(), "{at}");
    }
}

/// ANY gives each set with a signature that verifies, the apex with the SOA that is served. The type
/// RRSIG gives the same signatures, and over plain UDP those of one type.
#[test]
fn any_and_the_type_rrsig_give_the_signatures() {
    for denial in [Denial::Nsec, Denial::Nsec3] {
        let (server, keys) = aliases_zone(denial);
        for asked in ["example", "ai.example", "q.any.example"] {
            let any = server.whole(asked, RecordType::ANY, DO);
            assert!(each_signature_verifies(&any.answers, &keys) > 0, "{asked}");
            let chained = server.whole(asked, RecordType::RRSIG, DO);
            let signatures: Vec<&Record<'_>> = any
                .answers
                .iter()
                .filter(|record| record.record_type() == RecordType::RRSIG)
                .collect();
            // A wildcard NSEC record goes with a question for NSEC alone, and its signature with the
            // type RRSIG.
            let chained_of: Vec<&Record<'_>> = chained
                .answers
                .iter()
                .filter(|record| {
                    asked != "q.any.example"
                        || !matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == RecordType::NSEC)
                })
                .collect();
            assert_eq!(chained_of.len(), signatures.len(), "{asked}");
            for signature in &signatures {
                assert!(chained_of.contains(signature), "{asked}");
            }
            let wildcard = asked == "q.any.example";
            assert_eq!(!chained.authorities.is_empty(), wildcard, "{asked}");
            assert_eq!(!any.authorities.is_empty(), wildcard, "{asked}");
        }
    }
    // The SOA of ANY at the apex is the one that is served, not the one of the source.
    let [key, _] = keys();
    let anchor = key.dnskey().clone();
    let zone = signed_serving("example", ALIASES, 9, Denial::Nsec, &[key]).expect("a signed zone");
    let validator = keys_of(&zone, &anchor);
    let any = Server::serving(vec![zone]).whole("example", RecordType::ANY, DO);
    let soa: Vec<u32> = any
        .answers
        .iter()
        .filter_map(|record| match &record.rdata {
            RData::Soa(soa) => Some(soa.serial.value()),
            _ => None,
        })
        .collect();
    assert_eq!(soa, [9]);
    each_signature_verifies(&any.answers, &validator);
    let (server, _) = aliases_zone(Denial::Nsec);
    let udp = server.ask(&query("ai.example", RecordType::RRSIG, DO), Transport::Udp);
    let udp = Message::parse(&udp).unwrap();
    assert!(!udp.flags.truncated());
    let [one] = &udp.answers[..] else {
        panic!("{:?}", lines(&udp.answers));
    };
    let RData::Rrsig(rrsig) = &one.rdata else {
        panic!("no signature");
    };
    // The signatures have one size, so the lowest type code wins.
    assert_eq!(rrsig.type_covered(), RecordType::A);
}

/// ANY and the type RRSIG behind a DNAME. Over plain UDP one set stays at the end of the chain. An end
/// with no record keeps its SOA or its delegation whole.
#[test]
fn any_and_rrsig_behind_a_dname_keep_what_the_end_needs() {
    let (server, _) = aliases_zone(Denial::Nsec);
    let chain = ["dd.example DNAME", "dd.example RRSIG DNAME"];
    for qtype in [RecordType::ANY, RecordType::RRSIG] {
        for (asked, end) in [
            ("data.dd.example", "data.to.example"),
            ("ent.dd.example", "ent.to.example"),
            ("ds.dd.example", "ds.to.example"),
            ("cut.dd.example", "cut.to.example"),
            ("none.dd.example", "none.to.example"),
        ] {
            let tcp = server.whole(asked, qtype, DO);
            let reply = server.ask(&query(asked, qtype, DO), Transport::Udp);
            let udp = Message::parse(&reply).unwrap().into_owned();
            let what = format!("{asked} {qtype}");
            assert!(!udp.flags.truncated(), "{what}");
            assert_eq!(udp.rcode(), tcp.rcode(), "{what}");
            assert_eq!(&lines(&udp.answers)[..2], chain, "{what}");
            assert_eq!(udp.authorities, tcp.authorities, "{what}");
            assert_eq!(
                !udp.additionals.is_empty(),
                !tcp.additionals.is_empty() && end != "data.to.example",
                "{what}"
            );
            if end != "data.to.example" {
                assert_eq!(udp.answers, tcp.answers, "{what}");
                continue;
            }
            let at_end: Vec<String> = lines(&udp.answers)
                .into_iter()
                .filter(|line| line.starts_with("data.to.example"))
                .collect();
            let wanted: &[&str] = match qtype {
                RecordType::ANY => &["data.to.example A", "data.to.example RRSIG A"],
                _ => &["data.to.example RRSIG A"],
            };
            assert_eq!(at_end, wanted, "{what}");
            assert!(
                lines(&tcp.answers).len() > lines(&udp.answers).len(),
                "{what}"
            );
        }
    }
}

/// The size at which a reply behind a DNAME just fits holds it whole with TC clear. One octet
/// less drops a record that the answer can lose, or sets TC. Without DO the reply is smaller.
#[test]
fn any_and_rrsig_behind_a_dname_truncate_at_the_first_record_that_does_not_fit() {
    let (server, _) = aliases_zone(Denial::Nsec);
    let mut cut_off = 0;
    for qtype in [RecordType::ANY, RecordType::RRSIG] {
        for asked in [
            "data.dd.example",
            "ent.dd.example",
            "ds.dd.example",
            "cut.dd.example",
            "none.dd.example",
        ] {
            let sized = |size: u16, dnssec: bool| {
                let bits = Bits {
                    size: Some(size),
                    dnssec,
                    ..DO
                };
                server.ask(&query(asked, qtype, bits), Transport::Udp)
            };
            let whole = sized(4_096, true);
            let what = format!("{asked} {qtype} {}", whole.len());
            assert!(sized(4_096, false).len() < whole.len(), "{what}");
            let size = u16::try_from(whole.len()).unwrap();
            if size <= 512 {
                continue;
            }
            assert_eq!(sized(size, true), whole, "{what}");
            let less = sized(size - 1, true);
            let less = Message::parse(&less).unwrap();
            let whole = Message::parse(&whole).unwrap();
            if less.additionals.len() == whole.additionals.len() {
                assert!(less.flags.truncated(), "{what}");
                cut_off += 1;
            } else {
                assert!(!less.flags.truncated(), "{what}");
                assert_eq!(less.answers, whole.answers, "{what}");
                assert_eq!(less.authorities, whole.authorities, "{what}");
            }
        }
    }
    assert!(cut_off >= 1, "{cut_off}");
}

/// Each set of the additional section that the zone holds with authority brings its signatures: a set
/// that a wildcard made with the owner of that set, and a target that a wildcard alias leads to.
#[test]
fn the_additional_section_holds_the_signatures() {
    let (server, keys) = aliases_zone(Denial::Nsec);
    for (asked, qtype, additionals) in [
        (
            "mx.example",
            RecordType::MX,
            &["any.wa.example A", "any.wa.example RRSIG A"][..],
        ),
        (
            "svc.example",
            RecordType::SVCB,
            &[
                "q.wc.example CNAME",
                "q.wc.example RRSIG CNAME",
                "ai.example A",
                "ai.example RRSIG A",
            ],
        ),
        (
            "https.example",
            RecordType::HTTPS,
            &[
                "q.wc.example CNAME",
                "q.wc.example RRSIG CNAME",
                "ai.example A",
                "ai.example RRSIG A",
            ],
        ),
        // Sibling glue is data of the zone and has a signature. Glue below the cut has none.
        (
            "cut.to.example",
            RecordType::A,
            &["ns.example A", "ns.example RRSIG A"],
        ),
        ("glue.example", RecordType::A, &["ns.glue.example A"]),
    ] {
        let reply = server.whole(asked, qtype, DO);
        assert_eq!(lines(&reply.additionals), additionals, "{asked}");
        for signature in &reply.additionals {
            let RData::Rrsig(rrsig) = &signature.rdata else {
                continue;
            };
            // A wildcard made the set, so the signature counts the labels of the wildcard.
            if signature.name != name("ai.example") {
                assert_eq!(rrsig.labels(), 2, "{asked}");
            }
        }
        each_signature_verifies(&reply.additionals, &keys);
    }
}

/// A chain from one signed zone into another: each zone signs its own sets.
#[test]
fn each_hop_of_a_chain_is_signed_by_its_zone() {
    let [first, second] = keys();
    let one = "$TTL 3600\n@ IN SOA ns admin 5 3600 600 604800 1800\n@ NS ns\nns A 192.0.2.1\n\
               go CNAME on.d.two.\n";
    let two = "$TTL 3600\n@ IN SOA ns admin 5 3600 600 604800 1800\n@ NS ns\nns A 192.0.2.2\n\
               d DNAME e\non.e A 192.0.2.3\n";
    let server = Server::serving(vec![
        signed("one", one, Denial::Nsec, &[first]).unwrap(),
        signed("two", two, Denial::Nsec, &[second]).unwrap(),
    ]);
    let reply = server.whole("go.one", RecordType::A, DO);
    let signers: Vec<(String, String)> = reply
        .answers
        .iter()
        .filter_map(|record| match &record.rdata {
            RData::Rrsig(rrsig) => {
                Some((signed_zone::line(record), rrsig.signer_name().to_string()))
            }
            _ => None,
        })
        .collect();
    let wanted = [
        ("go.one RRSIG CNAME", "one."),
        ("d.two RRSIG DNAME", "two."),
        ("on.e.two RRSIG A", "two."),
    ];
    let wanted = wanted.map(|(line, signer)| (line.to_owned(), signer.to_owned()));
    assert_eq!(signers, wanted);
}

/// The count of the records of `reply` that are written as `line`.
fn times(reply: &Message<'_>, line: &str) -> usize {
    lines(&reply.answers)
        .iter()
        .filter(|held| *held == line)
        .count()
}

/// A signed zone below its signed parent holds its own NSEC record at the name of the cut. Where a
/// wildcard alias of the parent leads into it and both records belong to one reply, the reply ends
/// behind the last alias of the parent. What led there stays: an alias of a zone that is not signed,
/// of a third signed zone, or of the child. With NSEC3 the two records have other owners, and the
/// reply holds the whole chain.
#[test]
fn an_alias_into_a_child_with_the_same_owner_of_a_proof_ends_the_reply() {
    const HEAD: &str =
        "$TTL 300\n@ IN SOA ns admin 5 3600 600 604800 300\n@ NS ns\nns A 192.0.2.1\n";
    let keys = [TestKey::ed25519(1)];
    let child = format!("{HEAD}@ A 192.0.2.7\n*.w CNAME d.example.\n");
    let outside = format!("{HEAD}a CNAME d.example.\n");
    let of_parent = ["d.example CNAME", "d.example RRSIG CNAME"];
    let cut_proof = ["child.example NSEC", "child.example RRSIG NSEC"];
    // What each question brings before the alias of the parent, and the proofs that go with it.
    let starts: [(&str, &[&str], &[&str]); 4] = [
        ("d.example", &[], &[]),
        ("a.plain.test", &["a.plain.test CNAME"], &[]),
        (
            "a.other.test",
            &["a.other.test CNAME", "a.other.test RRSIG CNAME"],
            &[],
        ),
        (
            "x.w.child.example",
            &["x.w.child.example CNAME", "x.w.child.example RRSIG CNAME"],
            &["*.w.child.example NSEC", "*.w.child.example RRSIG NSEC"],
        ),
    ];
    for (target, rcode) in [
        ("child.example.", Rcode::NOERROR),
        ("nothing.child.example.", Rcode::NXDOMAIN),
    ] {
        let parent = format!("{HEAD}child NS ns.child\nns.child A 192.0.2.3\n* CNAME {target}\n");
        for denial in [Denial::Nsec, Denial::Nsec3] {
            let server = Server::serving(vec![
                signed("example", &parent, denial, &keys).unwrap(),
                signed("child.example", &child, denial, &keys).unwrap(),
                plain("plain.test", &outside).unwrap(),
                signed("other.test", &outside, denial, &keys).unwrap(),
            ]);
            for (asked, before, proofs) in starts {
                let reply = server.whole(asked, RecordType::AAAA, DO);
                let what = format!("{asked} {target} {denial:?}");
                let chain = [before, &of_parent].concat();
                assert_eq!(lines(&reply.answers), chain, "{what}");
                assert!(!reply.flags.authentic_data(), "{what}");
                let soa = reply
                    .authorities
                    .iter()
                    .any(|record| record.record_type() == RecordType::SOA);
                if denial == Denial::Nsec {
                    assert_eq!(reply.rcode(), Rcode::NOERROR, "{what}");
                    let proof = [proofs, &cut_proof].concat();
                    assert_eq!(lines(&reply.authorities), proof, "{what}");
                    assert!(!soa && reply.additionals.is_empty(), "{what}");
                } else {
                    assert_eq!(reply.rcode(), rcode, "{what}");
                    assert!(soa, "{what}");
                }
            }
        }
    }
}

/// Where the chain starts in the child, what one cut keeps can hold the two records too, so the
/// reply is cut again, behind the alias of the child.
#[test]
fn a_cut_that_keeps_two_versions_is_cut_again() {
    const HEAD: &str =
        "$TTL 300\n@ IN SOA ns admin 5 3600 600 604800 300\n@ NS ns\nns A 192.0.2.1\n";
    let keys = [TestKey::ed25519(1)];
    let parent = format!("{HEAD}child NS ns.child\nns.child A 192.0.2.3\n* CNAME child.example.\n");
    let child = format!("{HEAD}@ A 192.0.2.7\n* CNAME d.example.\n");
    let server = Server::serving(vec![
        signed("example", &parent, Denial::Nsec, &keys).unwrap(),
        signed("child.example", &child, Denial::Nsec, &keys).unwrap(),
    ]);
    // `!` sorts before `*`, so the NSEC record at the apex of the child covers the name.
    let reply = server.whole("!.child.example", RecordType::AAAA, DO);
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(
        lines(&reply.answers),
        ["!.child.example CNAME", "!.child.example RRSIG CNAME"]
    );
    assert_eq!(
        lines(&reply.authorities),
        ["child.example NSEC", "child.example RRSIG NSEC"]
    );
    let RData::Rrsig(rrsig) = &reply.authorities[1].rdata else {
        panic!("no signature");
    };
    assert_eq!(rrsig.signer_name(), &name("child.example"));
}

/// Chains through a parent, its child and a third zone, drawn from a fixed seed: the reply to a
/// name that is an alias is never NOERROR with an empty answer.
#[test]
fn a_drawn_chain_through_a_parent_and_its_child_is_never_empty() {
    let mut state = 0x5eed_2240_u64;
    let mut draw = |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % below).unwrap()
    };
    let keys = [TestKey::ed25519(1)];
    let apexes = ["example", "child.example", "other.test"];
    const NAMES: [&str; 3] = ["a", "d", "x.w"];
    const PATTERNS: [&str; 3] = ["*", "*.w", "q"];
    let mut cut = 0;
    for _ in 0..600 {
        let mut texts = apexes.map(|apex| {
            let delegation = match apex {
                "example" => "child NS ns.child\nns.child A 192.0.2.3\n",
                _ => "",
            };
            format!(
                "$TTL 300\n@ IN SOA ns admin 5 3600 600 604800 300\n@ NS ns\n\
                 ns A 192.0.2.1\n@ A 192.0.2.7\n{delegation}"
            )
        });
        for text in &mut texts {
            for pattern in PATTERNS {
                if draw(2) == 0 {
                    continue;
                }
                let target = match draw(4) {
                    0 => String::from("child.example."),
                    1 => String::from("nothing.child.example."),
                    _ => format!("{}.{}.", NAMES[draw(3)], apexes[draw(3)]),
                };
                text.push_str(&format!("{pattern} CNAME {target}\n"));
            }
        }
        let denial = [Denial::Nsec, Denial::Nsec3][draw(2)];
        let signs = draw(2) == 0;
        let zones: Option<Vec<Zone>> = apexes
            .iter()
            .zip(&texts)
            .map(|(apex, text)| match *apex == "other.test" && !signs {
                true => plain(apex, text),
                false => signed(apex, text, denial, &keys),
            })
            .collect();
        // A zone, or the set of them, is refused where a chain comes back to its start.
        let Some(zones) = zones else {
            continue;
        };
        if zone::Zones::new(zones.clone(), zone::Served::Upstream).is_err() {
            continue;
        }
        let server = Server::serving(zones);
        for _ in 0..8 {
            let asked = format!("{}.{}", NAMES[draw(3)], apexes[draw(3)]);
            let what = format!("{asked} {denial:?} signs {signs}\n{texts:?}");
            let bare = server.whole(&asked, RecordType::AAAA, CLEAR);
            let reply = server.whole(&asked, RecordType::AAAA, DO);
            let aliases = |reply: &Message<'_>| {
                reply
                    .answers
                    .iter()
                    .filter(|record| record.record_type() == RecordType::CNAME)
                    .count()
            };
            if reply.rcode() == Rcode::SERVFAIL {
                assert_eq!(bare.rcode(), Rcode::SERVFAIL, "{what}");
                continue;
            }
            if aliases(&bare) == 0 {
                continue;
            }
            assert!(aliases(&reply) > 0, "{what}");
            cut += usize::from(aliases(&reply) < aliases(&bare));
        }
    }
    // Enough chains meet the two records of a cut.
    assert!(cut > 20, "{cut}");
}

/// A chain that ends at the owner of its DNAME holds that DNAME and its signature one time, over
/// each transport, and over plain UDP one other set of the name beside it.
#[test]
fn a_dname_at_the_end_of_its_own_chain_goes_in_one_time() {
    let text = "$TTL 300\n@ IN SOA ns admin 5 3600 600 604800 300\n@ NS ns\nns A 192.0.2.1\n\
                x DNAME example.\nx TXT \"a text that is longer than an address\"\nx A 192.0.2.5\n";
    let keys = [TestKey::ed25519(1)];
    let servers = [
        (
            Server::serving(vec![signed("example", text, Denial::Nsec, &keys).unwrap()]),
            1,
        ),
        (Server::serving(vec![plain("example", text).unwrap()]), 0),
    ];
    for (server, signatures) in &servers {
        for qtype in [RecordType::ANY, RecordType::DNAME, RecordType::RRSIG] {
            if qtype == RecordType::RRSIG && *signatures == 0 {
                continue;
            }
            for transport in [Transport::Udp, Transport::Tcp] {
                let reply = server.ask(&query("x.x.example", qtype, DO), transport);
                let reply = Message::parse(&reply).unwrap().into_owned();
                let what = format!("{qtype} {transport:?} {:?}", lines(&reply.answers));
                assert!(!reply.flags.truncated(), "{what}");
                assert_eq!(times(&reply, "x.example DNAME"), 1, "{what}");
                assert_eq!(times(&reply, "x.x.example CNAME"), 1, "{what}");
                assert_eq!(
                    times(&reply, "x.example RRSIG DNAME"),
                    *signatures,
                    "{what}"
                );
                assert_eq!(lines(&reply.answers)[0], "x.example DNAME", "{what}");
                if qtype == RecordType::ANY && transport == Transport::Udp {
                    // The chain, and one set of the name with its signature.
                    assert_eq!(reply.answers.len(), 3 + 2 * signatures, "{what}");
                }
            }
        }
    }
}

/// An alias of a zone that is not signed leads into a signed zone: the type RRSIG over plain UDP
/// keeps the signatures of one type at the end of the chain.
#[test]
fn the_type_rrsig_behind_an_unsigned_alias_keeps_one_type() {
    let head = "$TTL 300\n@ IN SOA ns admin 5 3600 600 604800 300\n@ NS ns\nns A 192.0.2.1\n";
    let [key, _] = keys();
    let server = Server::serving(vec![
        signed("example", ALIASES, Denial::Nsec, &[key]).unwrap(),
        plain("plain.test", &format!("{head}a CNAME ai.example.\n")).unwrap(),
    ]);
    for bits in [DO, CLEAR] {
        let udp = server.ask(
            &query("a.plain.test", RecordType::RRSIG, bits),
            Transport::Udp,
        );
        let udp = Message::parse(&udp).unwrap();
        assert!(!udp.flags.truncated(), "{bits:?}");
        let wanted = ["a.plain.test CNAME", "ai.example RRSIG A"];
        assert_eq!(lines(&udp.answers), wanted, "{bits:?}");
        let tcp = server.whole("a.plain.test", RecordType::RRSIG, bits);
        assert!(tcp.answers.len() > udp.answers.len(), "{bits:?}");
    }
}

/// The type RRSIG at an alias name, and at a name that a wildcard alias makes: the signatures of
/// that name, with no record of the target, and the proof of the wildcard.
#[test]
fn the_type_rrsig_at_an_alias_gives_the_signatures_of_that_name() {
    let (server, _) = aliases_zone(Denial::Nsec);
    for (asked, labels, wildcard) in [("x.e.example", 3, false), ("q.wc.example", 2, true)] {
        let reply = server.whole(asked, RecordType::RRSIG, DO);
        let covered: Vec<RecordType> = reply
            .answers
            .iter()
            .map(|record| {
                assert_eq!(record.name, name(asked), "{asked}");
                let RData::Rrsig(rrsig) = &record.rdata else {
                    panic!("{:?}", lines(&reply.answers));
                };
                assert_eq!(rrsig.labels(), labels, "{asked}");
                rrsig.type_covered()
            })
            .collect();
        assert!(covered.contains(&RecordType::CNAME), "{asked} {covered:?}");
        assert!(covered.len() == 2, "{asked} {covered:?}");
        assert_eq!(!reply.authorities.is_empty(), wildcard, "{asked}");
    }
}

/// A mapping that overflows at the second use of a DNAME answers YXDOMAIN with that DNAME one
/// time.
#[test]
fn a_name_that_is_too_long_behind_one_dname_holds_it_one_time() {
    let long = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(50),
    ]
    .join(".");
    let text = format!(
        "$TTL 300\n@ IN SOA ns admin 5 3600 600 604800 300\n@ NS ns\nns A 192.0.2.1\n\
         d DNAME eeee\nx.eeee CNAME {long}.d\n"
    );
    let keys = [TestKey::ed25519(1)];
    let servers = [
        Server::serving(vec![signed("example", &text, Denial::Nsec, &keys).unwrap()]),
        Server::serving(vec![plain("example", &text).unwrap()]),
    ];
    for server in &servers {
        for bits in [DO, CLEAR] {
            let reply = server.whole("x.d.example", RecordType::A, bits);
            assert_eq!(reply.rcode(), Rcode::YXDOMAIN);
            assert_eq!(
                times(&reply, "d.example DNAME"),
                1,
                "{:?}",
                lines(&reply.answers)
            );
        }
    }
    // At the first use of the DNAME too, the reply holds it, with its signature where DO is set.
    let asked = format!("{long}.d.example");
    for (server, signatures) in servers.iter().zip([1, 0]) {
        let reply = server.whole(&asked, RecordType::A, DO);
        assert_eq!(reply.rcode(), Rcode::YXDOMAIN);
        assert_eq!(times(&reply, "d.example DNAME"), 1);
        assert_eq!(times(&reply, "d.example RRSIG DNAME"), signatures);
    }
}
