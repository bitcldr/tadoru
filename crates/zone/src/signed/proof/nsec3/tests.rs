//! Which record of a chain of hashes proves each case. The oracle scans the records and uses no
//! index. A validator judges the same proofs in the tests of `pipeline`.

use std::sync::Arc;

use dns_proto::{
    Algorithm, Class, Dnskey, DnskeyFlags, HashedName, Name, Nsec3, RData, Record, RecordType, Ttl,
    TypeBitmap,
};

use super::super::{Chain, ProofError};
use super::Hashes;
use crate::fixtures::{signed_nsec3_chain, signed_records};
use crate::sign::{nsec3_chain_by, nsec3_hash_of};
use crate::{Found, Zone, ZoneId};

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// `relative` below the apex of the zone of the tests, or the apex for `@`.
fn below(relative: &str) -> Name<'static> {
    match relative {
        "@" => name("example.test"),
        _ => name(&format!("{relative}.example.test")),
    }
}

fn read(body: &str) -> Zone {
    let text = format!(
        "$TTL 300\n@ IN SOA ns admin 5 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n{body}"
    );
    let id = ZoneId::new("example-test").unwrap();
    Zone::read(id, name("example.test"), &text).unwrap()
}

/// The overlay of the proof tests of NSEC with the NSEC3 chain of `source` in place of its chain.
fn signed(source: Zone) -> Zone {
    let mut records = super::super::tests::unchained(&source);
    records.extend(signed_nsec3_chain(&source, 1, 3));
    let soa = super::super::tests::soa(&source);
    source.with_signed(soa, records).unwrap()
}

/// The NSEC3 records of `zone`, in no order that the index gives.
fn chain_of(zone: &Zone) -> Vec<Record<'static>> {
    let held = zone.signed().unwrap();
    held.owners
        .values()
        .flatten()
        .filter(|record| record.record_type() == RecordType::NSEC3)
        .cloned()
        .collect()
}

/// The hash in the owner of `record`, and the next hash that it names.
fn span(zone: &Zone, record: &Record<'_>) -> (Vec<u8>, Vec<u8>) {
    let owner = Nsec3::hashed_owner(&record.name, zone.apex()).unwrap();
    let RData::Nsec3(nsec3) = &record.rdata else {
        panic!("{record:?}");
    };
    (owner.to_vec(), nsec3.next_hashed_owner_name().to_vec())
}

/// What a proof needs of one name: the record of its hash, or the one whose span holds it.
#[derive(Debug, Clone, Copy)]
enum Need {
    Match(&'static str),
    Cover(&'static str),
}

/// The owner of the record that answers `need`, found by a scan of all records.
fn owner(zone: &Zone, need: Need) -> Name<'static> {
    let (Need::Match(relative) | Need::Cover(relative)) = need;
    let hash = nsec3_hash_of(&below(relative)).to_vec();
    let mut found = chain_of(zone).into_iter().filter(|record| {
        let (from, next) = span(zone, record);
        match need {
            Need::Match(_) => from == hash,
            Need::Cover(_) if from < next => from < hash && hash < next,
            Need::Cover(_) => from < hash || hash < next,
        }
    });
    let record = found
        .next()
        .unwrap_or_else(|| panic!("no record for {need:?}"));
    assert!(found.next().is_none(), "two records for {need:?}");
    record.name
}

/// The owners of the records of the proof of `asked` and `rtype`, each with one signature of its
/// type, and the owner of the wildcard.
fn proof_of(
    zone: &Zone,
    asked: &Name<'_>,
    rtype: RecordType,
) -> (Vec<Name<'static>>, Option<String>) {
    let found = zone.look_up(asked, rtype);
    let proof = zone.proof(asked, &found).unwrap();
    let owners = proof
        .records()
        .map(|proven| {
            assert_eq!(proven.record.record_type(), RecordType::NSEC3);
            assert_eq!(proven.record.class, Class::IN);
            let [signature] = proven.signatures else {
                panic!("{:?}", proven.signatures);
            };
            assert_eq!(signature.name, proven.record.name);
            let RData::Rrsig(rrsig) = &signature.rdata else {
                panic!("{signature:?}");
            };
            assert_eq!(rrsig.type_covered(), RecordType::NSEC3);
            proven.record.name.clone()
        })
        .collect();
    (owners, proof.wildcard().map(Name::to_string))
}

/// The owners of `needs`, each one time, in the order of the needs.
fn expected(zone: &Zone, needs: &[Need]) -> Vec<Name<'static>> {
    let mut owners = Vec::new();
    for need in needs {
        let owner = owner(zone, *need);
        if !owners.contains(&owner) {
            owners.push(owner);
        }
    }
    owners
}

/// The order of the records of a proof is no part of its sense.
fn sorted(mut names: Vec<Name<'static>>) -> Vec<String> {
    let mut texts: Vec<String> = names.drain(..).map(|name| name.to_string()).collect();
    texts.sort();
    texts
}

/// Break: drop the arm of one row, match where a cover is due, or leave the wildcard out.
#[test]
fn each_case_of_an_answer_has_its_records_of_denial() {
    use Need::{Cover as C, Match as M};
    use RecordType as T;
    let zone = signed(super::super::tests::source());
    let cases: [(&str, T, &[Need], Option<&str>); 20] = [
        // Answers that need none.
        ("ns", T::A, &[], None),
        ("alias", T::A, &[], None),
        ("x.d", T::A, &[], None),
        ("sub", T::DS, &[], None),
        ("www.sub", T::A, &[], None),
        // No data: the record of the name, also of an empty non-terminal.
        ("ns", T::MX, &[M("ns")], None),
        ("ns", T::NSEC, &[M("ns")], None),
        ("@", T::DS, &[M("@")], None),
        ("bare", T::DS, &[M("bare")], None),
        ("ent", T::MX, &[M("ent")], None),
        // A referral with no DS set.
        ("www.bare", T::A, &[M("bare")], None),
        // No such name.
        ("nx", T::A, &[M("@"), C("nx"), C("*")], None),
        ("a.b.nx", T::A, &[M("@"), C("nx"), C("*")], None),
        ("y.x.w", T::A, &[M("x.w"), C("y.x.w"), C("*.x.w")], None),
        ("y.ent", T::A, &[M("ent"), C("y.ent"), C("*.ent")], None),
        // A wildcard gives the set.
        ("q.w", T::TXT, &[C("q.w")], Some("*.w")),
        ("b.q.w", T::TXT, &[C("q.w")], Some("*.w")),
        ("y.al", T::A, &[C("y.al")], Some("*.al")),
        // A wildcard with no data of the type.
        ("q.w", T::MX, &[M("w"), C("q.w"), M("*.w")], None),
        ("b.q.w", T::MX, &[M("w"), C("q.w"), M("*.w")], None),
    ];
    for (asked, rtype, needs, wildcard) in cases {
        let (got, held) = proof_of(&zone, &below(asked), rtype);
        let wildcard = wildcard.map(|owner| below(owner).to_string());
        assert_eq!(
            (sorted(got), held),
            (sorted(expected(&zone, needs)), wildcard),
            "{asked} {rtype}"
        );
    }
}

/// RFC 5155 section 7.2.8. With no wildcard, the hash name of a record does not exist. A wildcard
/// that applies answers there, as at each other name that does not exist.
#[test]
fn the_hash_name_of_a_record_is_a_name_that_does_not_exist() {
    use Need::{Cover as C, Match as M};
    use RecordType as T;
    let plain = signed(read(""));
    let hashed = |zone: &Zone, relative: &str| {
        Nsec3::owner_of(&nsec3_hash_of(&below(relative)), zone.apex()).unwrap()
    };
    let asked = hashed(&plain, "ns");
    let label: &'static str = String::leak(
        asked
            .to_string()
            .split('.')
            .next()
            .unwrap()
            .to_ascii_lowercase(),
    );
    let denial = expected(&plain, &[M("@"), C(label), C("*")]);
    for rtype in [T::A, T::NSEC3, T::RRSIG] {
        let (got, wildcard) = proof_of(&plain, &asked, rtype);
        assert_eq!(
            (sorted(got), wildcard),
            (sorted(denial.clone()), None),
            "{rtype}"
        );
    }
    let wild = signed(read("* IN TXT \"w\"\n"));
    let asked = hashed(&wild, "ns");
    let (got, wildcard) = proof_of(&wild, &asked, T::TXT);
    assert_eq!(got, expected(&wild, &[C(label)]));
    assert_eq!(wildcard, Some(below("*").to_string()));
    for rtype in [T::A, T::NSEC3] {
        let (got, wildcard) = proof_of(&wild, &asked, rtype);
        let nodata = expected(&wild, &[M("@"), C(label), M("*")]);
        assert_eq!((sorted(got), wildcard), (sorted(nodata), None), "{rtype}");
    }
    // With a name below it, the hash name is an empty non-terminal of the zone.
    let below_it = signed(read(&format!("x.{label} IN TXT \"x\"\n")));
    let asked = hashed(&below_it, "ns");
    let (got, _) = proof_of(&below_it, &asked, T::A);
    assert_eq!(got, expected(&below_it, &[M(label)]));
    // Below a DNAME at the apex nothing is denied.
    let text = "$TTL 300\n@ IN SOA ns.other.test. admin 5 3600 600 604800 300\n\
                @ IN NS ns.other.test.\n@ IN DNAME other.test.\n";
    let id = ZoneId::new("example-test").unwrap();
    let renamed = signed(Zone::read(id, name("example.test"), text).unwrap());
    let [record]: [Record<'static>; 1] = chain_of(&renamed).try_into().unwrap();
    let found = renamed.look_up(&record.name, T::A);
    assert!(matches!(found, Found::Rewritten { .. }), "{found:?}");
    let proof = renamed.proof(&record.name, &found).unwrap();
    assert_eq!(proof.records().count(), 0);
}

/// A wildcard that only a name below it makes has a record of its own with no type, which the
/// proof of no data matches (RFC 5155 section 7.2.5).
#[test]
fn an_empty_wildcard_is_matched_by_the_proof_of_no_data() {
    use Need::{Cover as C, Match as M};
    let zone = signed(read("x.*.e IN TXT \"x\"\n"));
    let asked = below("q.e");
    assert_eq!(zone.look_up(&asked, RecordType::AAAA), Found::NoData);
    let (got, wildcard) = proof_of(&zone, &asked, RecordType::AAAA);
    let needs = [M("e"), C("q.e"), M("*.e")];
    assert_eq!(
        (sorted(got), wildcard),
        (sorted(expected(&zone, &needs)), None)
    );
    let matched = owner(&zone, M("*.e"));
    let record = chain_of(&zone)
        .into_iter()
        .find(|record| record.name == matched)
        .unwrap();
    let RData::Nsec3(nsec3) = &record.rdata else {
        panic!("{record:?}");
    };
    assert_eq!(nsec3.type_bit_maps(), &TypeBitmap::from_types(&[]));
}

/// A question of 255 octets, of labels of one octet, in both cases: the next closer name is the
/// label below the closest encloser.
#[test]
fn a_question_of_the_longest_name_covers_its_next_closer_name() {
    use Need::{Cover as C, Match as M};
    let zone = signed(super::super::tests::source());
    for (encloser, needs) in [
        ("", [M("@"), C("zz"), C("*")]),
        ("Ent.", [M("ent"), C("zz.ent"), C("*.ent")]),
    ] {
        let tail = format!("Zz.{encloser}Example.Test");
        // Each label of one octet takes two, and the last one fills the name.
        let left = 255 - name(&tail).wire_len();
        // What is left of a division by four goes into the front.
        let front = ["", "y", "Y.", "Yy."][left % 4];
        let labels = format!("{front}{}", "x.X.".repeat(left / 4));
        let asked = name(&format!("{labels}{tail}"));
        assert_eq!(asked.wire_len(), 255);
        let (got, _) = proof_of(&zone, &asked, RecordType::A);
        assert_eq!(sorted(got), sorted(expected(&zone, &needs)), "{encloser}");
    }
}

fn hashes_of(zone: &mut Zone) -> &mut Vec<HashedName> {
    let held = Arc::make_mut(zone.signed.as_mut().unwrap());
    let Chain::Nsec3(Hashes { list, .. }) = &mut held.chain else {
        panic!("no chain of hashes");
    };
    list
}

/// A hash of the index that no record has, as where two names have one hash.
fn with_hash_of(zone: &Zone, relative: &str) -> Zone {
    let mut zone = zone.clone();
    let hash = nsec3_hash_of(&below(relative));
    let list = hashes_of(&mut zone);
    let at = list.binary_search(&hash).unwrap_err();
    list.insert(at, hash);
    zone
}

/// RFC 5155 section 7.2.9. Break: take the record before a hash that the list holds, or leave the
/// name of the question out where it is not the next closer name.
#[test]
fn a_hash_that_meets_a_name_of_the_zone_gives_no_proof() {
    use RecordType as T;
    let zone = signed(super::super::tests::source());
    for (asked, rtype, met) in [
        ("nx", T::A, "nx"),
        ("a.b.nx", T::A, "nx"),
        ("a.b.nx", T::A, "a.b.nx"),
        ("nx", T::A, "*"),
        ("q.w", T::TXT, "q.w"),
        ("b.q.w", T::TXT, "b.q.w"),
        ("q.w", T::MX, "q.w"),
        ("b.q.w", T::MX, "b.q.w"),
    ] {
        let met_zone = with_hash_of(&zone, met);
        let asked_name = below(asked);
        let found = met_zone.look_up(&asked_name, rtype);
        assert_eq!(
            met_zone.proof(&asked_name, &found),
            Err(ProofError::HashMet),
            "{asked} {rtype} {met}"
        );
    }
}

/// A hash before the first record of the chain and one after the last are both in the span of the
/// last record.
#[test]
fn a_hash_outside_the_first_and_the_last_wraps() {
    let zone = signed(super::super::tests::source());
    let mut hashes: Vec<Vec<u8>> = chain_of(&zone)
        .iter()
        .map(|record| span(&zone, record).0)
        .collect();
    hashes.sort();
    let (first, last) = (hashes.first().unwrap(), hashes.last().unwrap());
    let outside = |beyond: &dyn Fn(&[u8]) -> bool| {
        (0..100_000)
            .map(|at| format!("n{at}"))
            .find(|text| beyond(&nsec3_hash_of(&below(text))))
            .unwrap()
    };
    let tail = Nsec3::owner_of(&HashedName::try_from(last.as_slice()).unwrap(), zone.apex());
    for asked in [
        outside(&|hash| hash < first.as_slice()),
        outside(&|hash| hash > last.as_slice()),
    ] {
        let (got, _) = proof_of(&zone, &below(&asked), RecordType::A);
        assert!(got.contains(tail.as_ref().unwrap()), "{asked}: {got:?}");
    }
}

/// A zone of the apex alone has one record, which matches the apex and covers each other name.
#[test]
fn a_zone_of_its_apex_alone_has_one_record() {
    let text = "$TTL 300\n@ IN SOA ns.other.test. admin 5 3600 600 604800 300\n\
                @ IN NS ns.other.test.\n";
    let id = ZoneId::new("example-test").unwrap();
    let zone = signed(Zone::read(id, name("example.test"), text).unwrap());
    let [record]: [Record<'static>; 1] = chain_of(&zone).try_into().unwrap();
    for (asked, rtype) in [("nx", RecordType::A), ("@", RecordType::MX)] {
        let (got, _) = proof_of(&zone, &below(asked), rtype);
        assert_eq!(got, std::slice::from_ref(&record.name), "{asked}");
    }
}

/// The zone of RFC 5155 appendix A.
const APPENDIX_A: &str = "$ORIGIN example.\n$TTL 3600\n\
     @ IN SOA ns1 bugs.x.w 1 3600 300 3600000 3600\n\
     @ IN NS ns1\n@ IN NS ns2\n@ IN MX 1 xx\n\
     2t7b4g4vsa5smi47k61mv5bv1a22bojr IN A 192.0.2.127\n\
     a IN NS ns1.a\na IN NS ns2.a\n\
     a IN DS 58470 5 1 3079F1593EBAD6DC121E202A8B766A6A4837206C\n\
     ns1.a IN A 192.0.2.5\nns2.a IN A 192.0.2.6\n\
     ai IN A 192.0.2.9\nai IN HINFO \"cpu\" \"os\"\nai IN AAAA 2001:db8::f00:baa9\n\
     c IN NS ns1.c\nc IN NS ns2.c\nns1.c IN A 192.0.2.7\nns2.c IN A 192.0.2.8\n\
     ns1 IN A 192.0.2.1\nns2 IN A 192.0.2.2\n\
     *.w IN MX 1 ai\nx.w IN MX 1 xx\nx.y.w IN MX 1 xx\n\
     xx IN A 192.0.2.10\nxx IN HINFO \"cpu\" \"os\"\nxx IN AAAA 2001:db8::f00:baaa\n";

/// The zone of the appendix with a chain of its salt and iterations. The gate takes the parameters
/// of this server alone, so the test puts that chain in place of the one that the gate took. It has
/// no opt-out, unlike the chain of the RFC.
fn appendix() -> Zone {
    const SALT: &[u8] = &[0xAA, 0xBB, 0xCC, 0xDD];
    let id = ZoneId::new("example").unwrap();
    let source = Zone::read(id, name("example"), APPENDIX_A).unwrap();
    let chain = nsec3_chain_by(&source, SALT, 12);
    let list: Vec<HashedName> = chain
        .iter()
        .filter(|record| record.record_type() == RecordType::NSEC3)
        .map(|record| Nsec3::hashed_owner(&record.name, source.apex()).unwrap())
        .collect();
    let replaced = signed_records(&source, chain, 1, 3);
    let mut zone = {
        // The signatures of the tests of this form have another TTL than the sets of this zone.
        let apex = source.apex().clone();
        let key = Dnskey::new(
            DnskeyFlags::new(257),
            Dnskey::PROTOCOL,
            Algorithm::ECDSAP256SHA256,
            vec![1; 64],
        );
        let ttl = Ttl::new(3_600).unwrap();
        let mut records = vec![Record::new(apex, Class::IN, ttl, RData::Dnskey(key))];
        records.extend(signed_nsec3_chain(&source, 1, 3));
        let soa = super::super::tests::soa(&source);
        source.with_signed(soa, records).unwrap()
    };
    let held = Arc::make_mut(zone.signed.as_mut().unwrap());
    let kinds = [RecordType::NSEC3, RecordType::NSEC3PARAM];
    for records in held.owners.values_mut() {
        records.retain(|record| match &record.rdata {
            RData::Rrsig(rrsig) => !kinds.contains(&rrsig.type_covered()),
            _ => !kinds.contains(&record.record_type()),
        });
    }
    held.owners.retain(|_, records| !records.is_empty());
    for record in replaced {
        let records = held.owners.entry(crate::key_of(&record.name)).or_default();
        records.push(record);
        records.sort_by_key(|record| {
            let covered = match &record.rdata {
                RData::Rrsig(rrsig) => rrsig.type_covered().value(),
                _ => 0,
            };
            (record.record_type().value(), covered)
        });
    }
    held.chain = Chain::Nsec3(Hashes {
        salt: SALT.to_vec(),
        iterations: 12,
        list,
    });
    zone
}

/// RFC 5155 appendix B, each example, with the labels of its hashes. The chain here has a record for
/// each unsigned delegation too, so the records of B.1 and B.3 are written out for it.
#[test]
fn the_examples_of_rfc_5155_have_their_records() {
    use RecordType as T;
    let zone = appendix();
    let [apex, ns1, ent, c, x_w, ns2, w, wild] = [
        "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
        "2t7b4g4vsa5smi47k61mv5bv1a22bojr",
        "ji6neoaepv8b5o6k4ev33abha8ht9fgc",
        "4g6p9u5gvfshp30pqecj98b3maqbn1ck",
        "b4um86eghhds6nea196smvmlo4ors995",
        "q04jkcevqvmu85r014c7dkba38o0ji5r",
        "k8udemvp1j2f7eg6jebps17vp3n8i58h",
        "r53bq7cc2uvmubfu5ocmm6pers9tk9en",
    ]
    .map(|label| format!("{label}.example"));
    type Example<'a> = (&'a str, &'a str, T, Vec<&'a String>, Option<&'a str>);
    let cases: [Example<'_>; 8] = [
        // B.1: the closest encloser x.w, the cover of c.x.w and that of *.x.w.
        ("B.1", "a.c.x.w", T::A, vec![&x_w, &apex, &c], None),
        ("B.2", "ns1", T::MX, vec![&ns1], None),
        ("B.2.1", "y.w", T::A, vec![&ent], None),
        // B.3: an unsigned delegation has a record of its own, and a signed one needs none.
        ("B.3", "mc.c", T::MX, vec![&c], None),
        ("B.3 with DS", "mc.a", T::MX, vec![], None),
        ("B.4", "a.z.w", T::MX, vec![&ns2], Some("*.w.example")),
        ("B.5", "a.z.w", T::AAAA, vec![&w, &ns2, &wild], None),
        ("B.6", "@", T::DS, vec![&apex], None),
    ];
    for (section, asked, rtype, owners, wildcard) in cases {
        let asked = match asked {
            "@" => name("example"),
            _ => name(&format!("{asked}.example")),
        };
        let (got, held) = proof_of(&zone, &asked, rtype);
        let owners = owners.iter().map(|owner| name(owner)).collect();
        assert_eq!(
            (sorted(got), held),
            (
                sorted(owners),
                wildcard.map(|owner| name(owner).to_string())
            ),
            "{section}"
        );
    }
}
