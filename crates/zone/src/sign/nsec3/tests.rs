use std::cell::Cell;
use std::sync::Arc;

use dns_proto::{Algorithm, Rrsig, Serial, Ttl};

use super::*;
use crate::difference::Owners;
use crate::sign::tests::{
    FREE, NOW, TestKey, at, changed, check, first_of, made, name, next_of, read, rules_of, same,
};
use crate::sign::{Draft, Judged, KeyShape, Reuse, takes_signature};
use crate::signed_file::{
    self, Change, Denial, Encoded, Made, Policy, SignedFile, SignedFileError,
};
use crate::{Found, MAX_NAMES, MAX_SET_RECORDS, ZoneId};

const DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn zone(apex: &str, text: &str) -> Arc<Zone> {
    let id = ZoneId::new("example-test").unwrap();
    Arc::new(Zone::read(id, name(apex), text).unwrap())
}

fn first(source: &Arc<Zone>, keys: &[TestKey], n: u32) -> Arc<Zone> {
    first_of(source, keys, n, Denial::Nsec3)
}

fn next(source: &Arc<Zone>, served: &Arc<Zone>, keys: &[TestKey]) -> Judged {
    next_of(source, served, keys, NOW, Denial::Nsec3)
}

/// The first label of the owner of the NSEC3 record of `of`.
fn label(of: &str) -> String {
    let owner = Nsec3::owner_of(&hash_of(&name(of)), &Name::root()).unwrap();
    owner.to_string().trim_end_matches('.').to_owned()
}

/// The records of the overlay of `zone`.
fn overlay(zone: &Zone) -> Vec<Record<'static>> {
    zone.signed().unwrap().records().cloned().collect()
}

fn covers(record: &Record<'_>, rtype: RecordType) -> bool {
    matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == rtype)
}

fn is_nsec3(record: &Record<'_>) -> bool {
    record.record_type() == RecordType::NSEC3
}

/// The zone of RFC 5155 appendix A, without the records that a signer makes. The chain there leaves
/// the delegation `c.example` out by opt-out. This server has no opt-out, so by hand the flags are
/// 0, `c.example` has a record with NS alone, and the record of `a.example` names that one. The hash
/// of `c.example` comes from the program `nsec3hash` of BIND.
#[test]
fn the_zone_of_rfc_5155_gets_the_chain_of_the_rfc() {
    let source = zone(
        "example",
        "$ORIGIN example.\n$TTL 3600\n\
         @ IN SOA ns1 bugs.x.w 1 3600 300 3600000 3600\n\
         @ IN NS ns1\n@ IN NS ns2\n@ IN MX 1 xx\n\
         2t7b4g4vsa5smi47k61mv5bv1a22bojr IN A 192.0.2.127\n\
         a IN NS ns1.a\na IN NS ns2.a\n\
         a IN DS 58470 5 1 3079F1593EBAD6DC121E202A8B766A6A4837206C\n\
         ns1.a IN A 192.0.2.5\nns2.a IN A 192.0.2.6\n\
         ai IN A 192.0.2.9\nai IN HINFO \"KLH\" \"ITS\"\nai IN AAAA 2001:db8::f00:baa9\n\
         c IN NS ns1.c\nc IN NS ns2.c\nns1.c IN A 192.0.2.7\nns2.c IN A 192.0.2.8\n\
         ns1 IN A 192.0.2.1\nns2 IN A 192.0.2.2\n\
         *.w IN MX 1 ai\nx.w IN MX 1 xx\nx.y.w IN MX 1 xx\n\
         xx IN A 192.0.2.10\nxx IN HINFO \"KLH\" \"TOPS\"\nxx IN AAAA 2001:db8::f00:baaa\n",
    );
    const SALT: &[u8] = &[0xAA, 0xBB, 0xCC, 0xDD];
    let sha1 = |octets: &[u8]| Ok::<_, Infallible>(Sha1::digest(octets).into());
    let hashing = Hashing {
        iterations: 12,
        salt: SALT,
        hash: |name: &Name<'_>| Nsec3::hash(name, SALT, 12, sha1).unwrap(),
    };
    let chain = chain_by(&source, &hashing, &FREE).unwrap();
    let lines: Vec<String> = chain
        .iter()
        .map(|(key, record)| {
            assert_eq!(*key, key_of(&record.name));
            assert_eq!(record.class, Class::IN);
            assert_eq!(record.ttl.seconds(), 3_600);
            format!("{} {}", record.name, record.rdata)
        })
        .collect();
    let mut expected = vec![String::from("example. 1 0 12 AABBCCDD")];
    let records = [
        (
            "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
            " NS SOA MX RRSIG DNSKEY NSEC3PARAM",
        ),
        ("2t7b4g4vsa5smi47k61mv5bv1a22bojr", " A RRSIG"),
        ("2vptu5timamqttgl4luu9kg21e0aor3s", " MX RRSIG"),
        ("35mthgpgcu1qg68fab165klnsnk3dpvl", " NS DS RRSIG"),
        ("4g6p9u5gvfshp30pqecj98b3maqbn1ck", " NS"),
        ("b4um86eghhds6nea196smvmlo4ors995", " MX RRSIG"),
        ("gjeqe526plbf1g8mklp59enfd789njgi", " A HINFO AAAA RRSIG"),
        ("ji6neoaepv8b5o6k4ev33abha8ht9fgc", ""),
        ("k8udemvp1j2f7eg6jebps17vp3n8i58h", ""),
        ("kohar7mbb8dc2ce8a9qvl8hon4k53uhi", " A RRSIG"),
        ("q04jkcevqvmu85r014c7dkba38o0ji5r", " A RRSIG"),
        ("r53bq7cc2uvmubfu5ocmm6pers9tk9en", " MX RRSIG"),
        ("t644ebqk9bibcna874givr6joj62mlhv", " A HINFO AAAA RRSIG"),
    ];
    for (at, (owner, types)) in records.iter().enumerate() {
        let next = records[(at + 1) % records.len()].0.to_ascii_uppercase();
        expected.push(format!("{owner}.example. 1 0 12 AABBCCDD {next}{types}"));
    }
    assert_eq!(lines, expected);
}

/// The hashes come from the program `nsec3hash` of BIND, with no salt and no more iterations.
#[test]
fn a_hash_has_no_salt_and_no_more_iterations() {
    for (of, expected) in [
        ("example.test", "jbas736chung3bb701jkjdhqkqlhvug7"),
        ("NS.Example.test", "gspqm39nh1aj967t5rb35mbb97hb60bg"),
        ("www.example.test", "v3n2r9chqlp7tdetolmmakfms81udcje"),
        ("*.w.example.test", "6aaa8aamu38f11grsetovl2h0dmjbit0"),
        ("y.w.example.test", "ov7i1peo7no0g18fkcq39jfk8egh30r8"),
    ] {
        assert_eq!(label(of), expected, "{of}");
    }
}

/// Cuts with a DS set, with glue and with none, an empty non-terminal with a wildcard below it, and
/// names turned off.
fn body() -> String {
    format!(
        "www IN A 192.0.2.80\nsub IN NS ns.sub\nsub IN DS 1 13 2 {DIGEST}\nns.sub IN A 192.0.2.2\n\
         bare IN NS ns.bare\nns.bare IN A 192.0.2.5\nself IN NS self\nself IN A 192.0.2.3\n\
         x.y IN A 192.0.2.4\n;off gone IN A 192.0.2.9\n;off half IN A 192.0.2.9\n\
         x.half IN A 192.0.2.9\n"
    )
}

/// The parameters are the same for each record, the lifetime is the smaller one of the SOA, and
/// NSEC3PARAM is at the apex alone.
#[test]
fn a_version_has_a_record_for_each_name_and_the_parameters_at_the_apex() {
    let keys = [TestKey::csk(1)];
    let source = zone(
        "Example.test",
        &format!(
            "$TTL 900\n@ 3600 IN SOA ns a 5 3600 600 604800 60\n@ IN NS ns\nNS IN A 192.0.2.1\n{}\
             x.dept IN NS ns.example.net.\nglue IN NS ns.deep.glue\nns.deep.glue IN A 192.0.2.6\n",
            body()
        ),
    );
    let signed = first(&source, &keys, 6);
    check(&signed, &keys, NOW);
    let mut found: Vec<String> = Vec::new();
    for record in signed.served_records() {
        if [RecordType::NSEC3, RecordType::NSEC3PARAM].contains(&record.record_type()) {
            assert_eq!(record.ttl.seconds(), 60);
            found.push(format!("{} {}", record.name, record.rdata));
        }
    }
    found.sort();
    let mut names = [
        ("example.test", " NS SOA RRSIG DNSKEY NSEC3PARAM"),
        ("ns.example.test", " A RRSIG"),
        ("www.example.test", " A RRSIG"),
        ("sub.example.test", " NS DS RRSIG"),
        ("bare.example.test", " NS"),
        ("self.example.test", " NS"),
        ("y.example.test", ""),
        ("x.y.example.test", " A RRSIG"),
        ("half.example.test", ""),
        ("x.half.example.test", " A RRSIG"),
        // A delegation alone makes the empty name above it. The names between a delegation and its
        // glue are names of the zone below, so `deep.glue` has no record.
        ("dept.example.test", ""),
        ("x.dept.example.test", " NS"),
        ("glue.example.test", " NS"),
    ]
    .map(|(of, types)| (label(of), types));
    names.sort();
    let mut expected = vec![String::from("example.test. 1 0 0 -")];
    for (at, (owner, types)) in names.iter().enumerate() {
        let next = names[(at + 1) % names.len()].0.to_ascii_uppercase();
        expected.push(format!("{owner}.example.test. 1 0 0 - {next}{types}"));
    }
    expected.sort();
    assert_eq!(found, expected);
    same(next(&source, &signed, &keys));
}

#[test]
fn the_apex_alone_names_itself() {
    let source = zone(
        "example.test",
        "$TTL 300\n@ IN SOA ns.example.net. a 5 3600 600 604800 300\n@ IN NS ns.example.net.\n",
    );
    let chain = chain(&source, &FREE).unwrap();
    assert_eq!(chain.len(), 2);
    let RData::Nsec3(nsec3) = &chain[1].1.rdata else {
        panic!("no NSEC3 record");
    };
    assert_eq!(nsec3.next_hashed_owner_name(), hash_of(source.apex()));
    let keys = [TestKey::csk(1)];
    check(&first(&source, &keys, 6), &keys, NOW);
}

/// Each of the three goes out before a signature, and without a key.
#[test]
fn a_zone_that_can_have_no_nsec3_chain_is_refused_by_name() {
    let keys = [TestKey::csk(1)];
    let refused = |source: &Arc<Zone>| {
        let before = made(&keys);
        let asked = takes_signature(source, Denial::Nsec3);
        let rules = rules_of(30, Denial::Nsec3);
        let run = Draft::of(source.clone(), Reuse::Nothing, rules, &keys, at(NOW), &FREE);
        assert_eq!(run.map(|_| ()), asked);
        let signatures = made(&keys) - before;
        // A zone that is taken is signed, so the count can tell.
        assert_eq!(signatures == 0, asked.is_err(), "{signatures}");
        // The other chain takes each of these.
        assert_eq!(takes_signature(source, Denial::Nsec), Ok(()));
        asked
    };

    // A delegation at the hash of a name, with and without a DS set. The same name with data, and
    // an empty non-terminal there, are allowed.
    let at_hash = label("www.example.test");
    let at_cut = SignedError::HashAtCut {
        name: name(&format!("{at_hash}.example.test")),
    };
    for (body, expected) in [
        (format!("{at_hash} IN NS ns\n"), Err(at_cut.clone().into())),
        (
            format!("{at_hash} IN NS ns\n{at_hash} IN DS 1 13 2 {DIGEST}\n"),
            Err(at_cut.into()),
        ),
        (format!("{at_hash} IN A 192.0.2.7\n"), Ok(())),
        (format!("x.{at_hash} IN NS ns\n"), Ok(())),
    ] {
        let source = read(5, &format!("www IN A 192.0.2.80\n{body}"));
        assert_eq!(refused(&source), expected, "{body}");
    }

    let long = |last: usize| {
        let apex = [63, 63, 63, last].map(|length| "a".repeat(length));
        let soa = "$TTL 300\n@ IN SOA ns.example.net. a 5 3600 600 604800 300\n";
        zone(&apex.join("."), &format!("{soa}@ IN NS ns.example.net.\n"))
    };
    assert_eq!(long(28).apex().wire_len(), 222);
    assert_eq!(refused(&long(28)), Ok(()));
    assert_eq!(refused(&long(29)), Err(SignedError::ApexTooLong.into()));

    // The hash of the test tells names apart by the count of their labels alone.
    let short = Hashing {
        iterations: 0,
        salt: &[],
        hash: |name: &Name<'_>| [u8::try_from(name.label_count()).unwrap(); 20],
    };
    let twice = chain_by(&read(5, "x.y IN A 192.0.2.1\n"), &short, &FREE);
    let (one, other) = (name("y.example.test"), name("ns.example.test"));
    let names = SignedError::HashTwice { one, other };
    assert_eq!(twice.unwrap_err(), names.into());
}

/// NSEC3 has a record for a wildcard that only a name below it makes, which NSEC has not.
#[test]
fn an_empty_wildcard_is_signed() {
    let keys = [TestKey::csk(1)];
    let source = read(5, "x.*.a IN A 192.0.2.1\n");
    assert_eq!(takes_signature(&source, Denial::Nsec3), Ok(()));
    assert!(takes_signature(&source, Denial::Nsec).is_err());
    let signed = first(&source, &keys, 6);
    check(&signed, &keys, NOW);
    let empty = name(&format!("{}.example.test", label("*.a.example.test")));
    let found = signed
        .served_records()
        .find(|record| record.name == empty && is_nsec3(record));
    let RData::Nsec3(nsec3) = &found.unwrap().rdata else {
        panic!("no NSEC3 record");
    };
    assert_eq!(nsec3.type_bit_maps().types().count(), 0);
}

/// A name of the source can be the hash of another name of it: with data, and with none but a name
/// below it. Its records and the NSEC3 record there have nothing to do with each other.
#[test]
fn a_name_with_data_at_a_hash_keeps_its_own_records_and_types() {
    let keys = [TestKey::csk(1)];
    let (data, empty) = (label("www.example.test"), label("ns.example.test"));
    let source = read(
        5,
        &format!("www IN A 192.0.2.80\n{data} IN A 192.0.2.7\nx.{empty} IN A 192.0.2.8\n"),
    );
    let signed = first(&source, &keys, 6);
    check(&signed, &keys, NOW);
    let owner = name(&format!("{data}.example.test"));
    match signed.look_up(&owner, RecordType::A) {
        Found::Data([record]) => assert_eq!(record.rdata.to_string(), "192.0.2.7"),
        other => panic!("{other:?}"),
    }
    let types = |of: &str| {
        let owner = name(&format!("{}.example.test", label(of)));
        let mut found = signed
            .served_records()
            .filter(|record| record.name == owner);
        found.find_map(|record| match &record.rdata {
            RData::Nsec3(nsec3) => Some(nsec3.type_bit_maps().to_string()),
            _ => None,
        })
    };
    assert_eq!(types(&format!("{data}.example.test")).unwrap(), "A RRSIG");
    assert_eq!(types(&format!("{empty}.example.test")).unwrap(), "");

    // Each of the two signatures at the hash stays where it covers its own set.
    let version = same(next(&source, &signed, &keys));
    assert_eq!(version.work().signatures, 0);
    let mut records = overlay(&signed);
    records.retain(|record| record.name != owner || !covers(record, RecordType::NSEC3));
    let soa = signed.soa_record().unwrap().clone();
    let error = Zone::clone(&source).with_signed(soa, records).unwrap_err();
    let name = name("www.example.test");
    assert_eq!(error, SignedError::ChainUnsigned { name });
}

#[test]
fn a_question_for_the_keys_and_one_for_the_parameters_get_one_set_each() {
    let keys = [TestKey::csk(1), TestKey::csk(2)];
    let signed = first(&read(5, ""), &keys, 6);
    let types = |rtype| match signed.look_up(signed.apex(), rtype) {
        Found::Data(records) => records.iter().map(Record::record_type).collect::<Vec<_>>(),
        other => panic!("{other:?}"),
    };
    use RecordType as T;
    assert_eq!(types(T::DNSKEY), [T::DNSKEY; 2]);
    assert_eq!(types(T::NSEC3PARAM), [T::NSEC3PARAM]);
    let mut any = types(T::ANY);
    any.sort_by_key(|rtype| rtype.value());
    assert_eq!(any, [T::NS, T::SOA, T::DNSKEY, T::DNSKEY, T::NSEC3PARAM]);
    let nsec = first_of(&read(5, ""), &keys, 6, Denial::Nsec);
    let asked = nsec.look_up(nsec.apex(), T::NSEC3PARAM);
    assert!(matches!(asked, Found::NoData));
}

fn made_with(denial: Denial) -> Made {
    Made {
        key: [3; 32],
        policy: Policy {
            algorithm: Algorithm::ECDSAP256SHA256,
            split_keys: false,
            denial,
            signature_days: 30,
        },
        base: signed_file::Base::NoRow,
        change: Change::Renewal,
    }
}

fn file_of(zone: &Zone, denial: Denial) -> std::io::Result<Vec<u8>> {
    let mut file = Vec::new();
    Encoded::of(zone)
        .unwrap()
        .write_to(&made_with(denial), &mut file)?;
    Ok(file)
}

/// A DNAME at the apex takes no data below it (RFC 6672 section 2.4), but the NSEC3 records are
/// there (RFC 5155 section 10.2). Most owners of the chain are in no map of the source.
#[test]
fn a_version_comes_back_through_its_file_also_with_a_dname_at_the_apex() {
    let keys = [TestKey::csk(1)];
    let dname = zone(
        "example.test",
        "$TTL 300\n@ IN SOA ns.example.net. a 5 3600 600 604800 300\n@ IN NS ns.example.net.\n\
         @ IN DNAME example.org.\n",
    );
    for source in [read(5, &body()), dname] {
        let signed = first(&source, &keys, 6);
        check(&signed, &keys, NOW);
        let file = file_of(&signed, Denial::Nsec3).unwrap();
        let load =
            |file: &[u8]| SignedFile::read_from(source.apex(), file.len() as u64, &mut &*file);
        let back = load(&file).unwrap().onto(Zone::clone(&source)).unwrap();
        assert_eq!(back.signed(), signed.signed());
        assert_eq!(back.digest(), signed.digest());
        same(next(&source, &Arc::new(back), &keys));

        // The kind of the header is that of the chain, in both directions.
        assert!(file_of(&signed, Denial::Nsec).is_err());
        let nsec = first_of(&source, &keys, 6, Denial::Nsec);
        assert!(file_of(&nsec, Denial::Nsec3).is_err());
        for (zone, denial) in [(&signed, Denial::Nsec), (&nsec, Denial::Nsec3)] {
            // The writer makes no such file, so the test takes the kind away from it.
            let mut encoded = Encoded::of(zone).unwrap();
            encoded.denial = None;
            let mut file = Vec::new();
            encoded.write_to(&made_with(denial), &mut file).unwrap();
            let error = load(&file).unwrap_err();
            let refused = SignedFileError::Overlay(SignedError::OtherDenial);
            assert_eq!(error.to_string(), refused.to_string());
        }
    }
}

/// The owner of the first NSEC3 record is in no map of the source, so a walk over the source alone
/// passes it by.
#[test]
fn a_signature_that_changes_at_a_hash_alone_is_a_change_and_in_the_difference() {
    let keys = [TestKey::csk(1)];
    let source = read(5, &body());
    let signed = first(&source, &keys, 6);
    let mut records = overlay(&signed);
    let old = records
        .iter_mut()
        .find(|record| covers(record, RecordType::NSEC3))
        .unwrap();
    let RData::Rrsig(rrsig) = &mut old.rdata else {
        panic!("no signature");
    };
    // It ends in an hour, so the next run makes it again.
    *rrsig = Rrsig::new(
        rrsig.type_covered(),
        rrsig.algorithm(),
        rrsig.labels(),
        rrsig.original_ttl(),
        u32::try_from(NOW).unwrap() + 3_600,
        rrsig.signature_inception(),
        rrsig.key_tag(),
        rrsig.signer_name().clone(),
        rrsig.signature().to_vec(),
    );
    let old = old.clone();
    assert!(!source.holds().any(|record| record.name == old.name));
    let soa = signed.soa_record().unwrap().clone();
    let served = Arc::new(Zone::clone(&source).with_signed(soa, records).unwrap());
    let version = changed(next(&source, &served, &keys))
        .finish(Serial::new(7), &keys, &FREE)
        .unwrap();
    // That one and the one of the SOA.
    assert_eq!(version.work().signatures, 2);
    check(version.zone(), &keys, NOW);
    let difference = served
        .difference(version.zone(), Owners::All, usize::MAX)
        .unwrap();
    let at_hash = |records: &[Record<'static>]| -> Vec<Record<'static>> {
        let at = records.iter().filter(|record| record.name == old.name);
        at.cloned().collect()
    };
    assert_eq!(at_hash(difference.deleted()), std::slice::from_ref(&old));
    let [new] = &at_hash(difference.added())[..] else {
        panic!("one signature comes");
    };
    assert!(covers(new, RecordType::NSEC3));
}

/// The signatures of the data stay, and no record of the other chain does.
#[test]
fn a_run_after_a_version_with_the_other_chain_makes_its_own() {
    let keys = [TestKey::csk(1)];
    let source = read(5, &body());
    let mut served = first_of(&source, &keys, 6, Denial::Nsec);
    // The DNSKEY set, the NS set of the apex, four A sets and the DS set of `sub`.
    const DATA: usize = 7;
    for (n, denial, chain) in [
        // Ten names have an NSEC3 record, and the parameters have a signature too.
        (7, Denial::Nsec3, 10 + 1),
        (8, Denial::Nsec, 8),
        (9, Denial::Nsec3, 10 + 1),
    ] {
        let judged = next_of(&source, &served, &keys, NOW, denial);
        let version = changed(judged)
            .finish(Serial::new(n), &keys, &FREE)
            .unwrap();
        let work = version.work();
        assert_eq!((work.kept, work.signatures), (DATA, chain + 1), "{n}");
        assert_eq!(version.zone().signed().unwrap().denial(), Some(denial));
        check(version.zone(), &keys, NOW);
        served = Arc::new(version.into_zone());
        same(next_of(&source, &served, &keys, NOW, denial));
    }
}

/// What one change of a source signs again, with one key and signatures that can all stay.
#[test]
fn a_change_signs_its_set_and_the_records_of_the_chain_that_name_it() {
    let signed = |from: &str, to: &str| {
        let keys = [TestKey::csk(1)];
        let served = first(&read(5, from), &keys, 5);
        let version = changed(next(&read(6, to), &served, &keys))
            .finish(Serial::new(6), &keys, &FREE)
            .unwrap();
        check(version.zone(), &keys, NOW);
        version.work().signatures
    };
    let plain = format!("a IN A 192.0.2.80\n{}", body());
    for (what, more, expected) in [
        ("a new name", "b IN A 192.0.2.82\n", 4),
        // The set, three records and the ones before them, and the SOA.
        ("two new empty names", "p.q.b IN A 192.0.2.82\n", 4 + 2 * 2),
        ("a new type", "a IN TXT \"a\"\n", 3),
        ("new data of an old type", "a IN A 192.0.2.82\n", 2),
        ("a new cut", "b IN NS ns.example.net.\n", 3),
        ("the first DS", &format!("bare IN DS 1 13 2 {DIGEST}\n"), 3),
        ("glue", "ns.sub IN A 192.0.2.99\n", 1),
    ] {
        assert_eq!(
            signed(&plain, &format!("{plain}{more}")),
            expected,
            "{what}"
        );
    }
    let keys = [TestKey::csk(1)];
    let served = first(&read(5, &plain), &keys, 5);
    let version = same(next(&read(6, &plain), &served, &keys));
    assert_eq!(version.work().signatures, 0, "the serial of the source");
}

/// The size alone, because a zone this large takes long to sign in a debug build.
#[test]
fn a_deep_zone_with_the_most_names_fits_a_set_with_one_key_and_not_with_two() {
    // Each of these names makes two empty names, and the last one makes five more.
    let mut text = String::from(
        "$TTL 300\n@ IN SOA ns.example.net. a 5 3600 600 604800 300\n@ IN NS ns.example.net.\n",
    );
    for host in 0..99_997 {
        text += &format!("a.b.{host} IN A 192.0.2.1\n");
    }
    text += "a.b.c.d.e.f.g.last IN A 192.0.2.1\n";
    let source = zone("example.test", &text);
    assert_eq!(keys(&source).count(), MAX_NAMES);
    let records = |keys: usize| {
        let shape = KeyShape {
            keys,
            sign_keys: keys,
            sign_rest: keys,
            signature: 64,
            public_key: 64,
        };
        source.signed_size(&shape, Denial::Nsec3).records
    };
    assert_eq!((records(1), records(2)), (800_004, 1_200_007));
    assert!((records(1)..records(2)).contains(&MAX_SET_RECORDS));
}

/// Asked here and not through a run, whose later questions would hide a builder that never asks.
#[test]
fn the_builder_asks_whether_to_stop() {
    let mut text = String::new();
    for host in 0..STRIDE {
        text += &format!("h{host} IN A 192.0.2.80\n");
    }
    let source = read(5, &text);
    // Each of the two loops asks before its first name and before name 4,096.
    for last in 1..=4 {
        let asked = Cell::new(0);
        let stop = || {
            asked.set(asked.get() + 1);
            asked.get() == last
        };
        let limit = Limit {
            stop: &stop,
            ..FREE
        };
        let stopped = DraftError::Stopped(Work::default());
        assert_eq!(chain(&source, &limit).unwrap_err(), stopped, "{last}");
        assert_eq!(asked.get(), last);
    }
}

/// A version of [`body`] whose overlay a test changes, record by record.
struct Gate {
    source: Arc<Zone>,
    signed: Arc<Zone>,
    /// The names of the source in the order of their hashes, with the owner of each record.
    names: Vec<(Name<'static>, Name<'static>)>,
}

impl Gate {
    fn new() -> Self {
        let source = read(5, &body());
        let signed = first(&source, &[TestKey::csk(1)], 6);
        let names = hashed(&source, |_| Ok::<_, SignedError>(())).unwrap();
        let names = names.iter().map(|of| (name_of(of.key), of.owner.clone()));
        let names = names.collect();
        Self {
            source,
            signed,
            names,
        }
    }

    fn judge(&self, change: impl FnOnce(&mut Vec<Record<'static>>)) -> Result<(), SignedError> {
        let mut records = overlay(&self.signed);
        change(&mut records);
        let soa = self.signed.soa_record().unwrap().clone();
        let source = Zone::clone(&self.source);
        source.with_signed(soa, records).map(|_| ())
    }

    /// The place in the order of the hashes of `of`.
    fn place(&self, of: &str) -> usize {
        let of = name(of);
        self.names.iter().position(|(name, _)| *name == of).unwrap()
    }

    /// Gives the record at `at` in the order of the hashes other parts.
    fn alter(&self, records: &mut [Record<'static>], at: usize, change: impl FnOnce(&mut Parts)) {
        let owner = &self.names[at].1;
        let mut found = records
            .iter_mut()
            .filter(|record| is_nsec3(record) && record.name == *owner);
        let record = found.next().unwrap();
        let RData::Nsec3(nsec3) = &record.rdata else {
            panic!("no NSEC3 record");
        };
        let mut parts = Parts {
            algorithm: nsec3.hash_algorithm(),
            flags: nsec3.flags(),
            iterations: nsec3.iterations(),
            salt: nsec3.salt().to_vec(),
            next: nsec3.next_hashed_owner_name().to_vec(),
            types: nsec3.type_bit_maps().clone(),
        };
        change(&mut parts);
        record.rdata = RData::Nsec3(parts.record());
    }

    /// The record at `at` names the one at `next`.
    fn point(&self, records: &mut [Record<'static>], at: usize, next: usize) {
        let hash = Nsec3::hashed_owner(&self.names[next].1, self.source.apex()).unwrap();
        self.alter(records, at, |parts| parts.next = hash.to_vec());
    }
}

struct Parts {
    algorithm: Nsec3Hash,
    flags: u8,
    iterations: u16,
    salt: Vec<u8>,
    next: Vec<u8>,
    types: TypeBitmap<'static>,
}

impl Parts {
    fn record(self) -> Nsec3<'static> {
        let Self {
            algorithm,
            flags,
            iterations,
            salt,
            next,
            types,
        } = self;
        Nsec3::new(algorithm, flags, iterations, salt, next, types).unwrap()
    }
}

fn chain_error(gate: &Gate, at: usize) -> Result<(), SignedError> {
    let name = gate.names[at].0.clone();
    Err(SignedError::Chain { name })
}

#[test]
fn the_gate_takes_each_hash_with_its_direct_successor_and_no_other_chain() {
    let gate = Gate::new();
    let last = gate.names.len() - 1;
    assert_eq!(gate.judge(|_| {}), Ok(()));

    // A record goes, with its signature and without it.
    for with_signature in [true, false] {
        let gone = |record: &Record<'static>| {
            record.name == gate.names[2].1
                && (is_nsec3(record) || with_signature && covers(record, RecordType::NSEC3))
        };
        assert_eq!(
            gate.judge(|records| records.retain(|record| !gone(record))),
            chain_error(&gate, 2)
        );
    }
    // It names itself, the one before it, and the one after the next. The last one ends early.
    for (at, to) in [(2, 2), (2, 1), (2, 4), (last, 1), (0, 0)] {
        assert_eq!(
            gate.judge(|records| gate.point(records, at, to)),
            chain_error(&gate, at),
            "{at} {to}"
        );
    }
    // Each record is there and each is named once, but A names C, C names B and B names D.
    assert_eq!(
        gate.judge(|records| {
            gate.point(records, 1, 3);
            gate.point(records, 3, 2);
            gate.point(records, 2, 4);
        }),
        chain_error(&gate, 1)
    );
    // The names of B are left out by both of its neighbours, and its own record stays.
    assert_eq!(
        gate.judge(|records| {
            gate.point(records, 1, 3);
            gate.point(records, 2, 3);
        }),
        chain_error(&gate, 1)
    );
    // A second record at one hash.
    assert_eq!(
        gate.judge(|records| {
            let mut second = records.clone();
            gate.point(&mut second, 2, 4);
            second.retain(|record| is_nsec3(record) && record.name == gate.names[2].1);
            records.extend(second);
        }),
        chain_error(&gate, 2)
    );

    // One more record, at the hash of a name that is not there, of glue, and of a name turned off.
    for of in [
        "zz.example.test",
        "ns.sub.example.test",
        "gone.example.test",
    ] {
        let owner = name(&format!("{}.example.test", label(of)));
        let more = |records: &mut Vec<Record<'static>>, keep: fn(&Record<'static>) -> bool| {
            let mut second = records.clone();
            second.retain(|record| record.name == gate.names[2].1 && keep(record));
            second
                .iter_mut()
                .for_each(|record| record.name = owner.clone());
            records.extend(second);
        };
        let rtype = RecordType::NSEC3;
        let expected = SignedError::Owner {
            name: owner.clone(),
            rtype,
        };
        assert_eq!(gate.judge(|records| more(records, |_| true)), Err(expected));
        // Its signature alone covers nothing.
        let expected = SignedError::Covered {
            name: owner.clone(),
            covered: rtype,
        };
        assert_eq!(
            gate.judge(|records| more(records, |record| covers(record, RecordType::NSEC3))),
            Err(expected)
        );
    }
}

#[test]
fn the_gate_holds_the_types_and_the_signature_of_each_nsec3_record() {
    use RecordType as T;
    let gate = Gate::new();
    for (of, list) in [
        ("sub.example.test", &[T::NS, T::RRSIG][..]),
        ("bare.example.test", &[T::NS, T::RRSIG]),
        ("bare.example.test", &[]),
        ("self.example.test", &[T::NS, T::A]),
        ("www.example.test", &[T::A]),
        ("www.example.test", &[T::A, T::RRSIG, T::NSEC3]),
        ("y.example.test", &[T::A, T::RRSIG]),
        ("y.example.test", &[T::RRSIG]),
        ("example.test", &[T::NS, T::SOA, T::RRSIG, T::DNSKEY]),
    ] {
        let at = gate.place(of);
        let types = TypeBitmap::from_types(list);
        let name = name(of);
        assert_eq!(
            gate.judge(|records| gate.alter(records, at, |parts| parts.types = types)),
            Err(SignedError::ChainTypes { name }),
            "{of} {list:?}"
        );
    }
    for (name, owner) in &gate.names {
        let name = name.clone();
        assert_eq!(
            gate.judge(|records| records
                .retain(|record| record.name != *owner || !covers(record, T::NSEC3))),
            Err(SignedError::ChainUnsigned { name })
        );
    }
}

#[test]
fn the_gate_holds_the_parameters_the_lifetime_and_the_case() {
    let gate = Gate::new();
    let owner = &gate.names[2].1;
    let (nsec3, param) = (RecordType::NSEC3, RecordType::NSEC3PARAM);
    let parameters = |name: &Name<'static>, rtype| {
        let name = name.clone();
        Err(SignedError::Parameters { name, rtype })
    };
    let changes: [fn(&mut Parts); 6] = [
        |parts| parts.algorithm = Nsec3Hash::new(2),
        |parts| parts.flags = 1,
        |parts| parts.flags = 2,
        |parts| parts.iterations = 1,
        |parts| parts.salt = vec![1],
        |parts| parts.next = vec![1; 21],
    ];
    for change in changes {
        assert_eq!(
            gate.judge(|records| gate.alter(records, 2, change)),
            parameters(owner, nsec3)
        );
    }
    let apex = gate.source.apex();
    let other = |hash: u8, flags, iterations, salt: &'static [u8]| {
        Nsec3Param::new(Nsec3Hash::new(hash), flags, iterations, salt).unwrap()
    };
    let is_param = |record: &Record<'_>| record.record_type() == RecordType::NSEC3PARAM;
    for wrong in [
        other(2, 0, 0, &[]),
        other(1, 1, 0, &[]),
        other(1, 0, 1, &[]),
        other(1, 0, 0, &[1]),
    ] {
        let wrong = RData::Nsec3Param(wrong);
        // In the place of the right one, and beside it.
        for beside in [false, true] {
            let judged = gate.judge(|records| {
                let found = records.iter_mut().find(|record| is_param(record)).unwrap();
                let mut second = found.clone();
                second.rdata = wrong.clone();
                match beside {
                    true => records.push(second),
                    false => *found = second,
                }
            });
            assert_eq!(judged, parameters(apex, param));
        }
    }
    let param_at = |owner: Name<'static>| {
        gate.judge(|records| {
            let mut second = records
                .iter()
                .find(|record| is_param(record))
                .unwrap()
                .clone();
            second.name = owner;
            records.push(second);
        })
    };
    let twice = SignedError::Twice {
        name: apex.clone(),
        rtype: param,
    };
    assert_eq!(param_at(apex.clone()), Err(twice));
    let www = name("www.example.test");
    let elsewhere = SignedError::Owner {
        name: www.clone(),
        rtype: param,
    };
    assert_eq!(param_at(www.clone()), Err(elsewhere));

    // The parameters go, or their signature. A signature of them stays alone.
    for gone in [is_param, |record: &Record<'_>| {
        covers(record, RecordType::NSEC3PARAM)
    }] {
        assert_eq!(
            gate.judge(|records| records.retain(|record| !gone(record))),
            Err(SignedError::NoParameters)
        );
    }
    // The parameters stand alone.
    let of = gate.names[0].0.clone();
    assert_eq!(
        gate.judge(|records| records
            .retain(|record| !is_nsec3(record) && !covers(record, RecordType::NSEC3))),
        Err(SignedError::Chain { name: of })
    );
    // Signatures with no chain.
    let chainless = |covered: RecordType| {
        gate.judge(|records| {
            records.retain(|record| {
                !is_nsec3(record)
                    && !is_param(record)
                    && (covers(record, covered)
                        || !covers(record, RecordType::NSEC3)
                            && !covers(record, RecordType::NSEC3PARAM))
            });
        })
    };
    for covered in [nsec3, param] {
        let refused = chainless(covered).unwrap_err();
        assert!(
            matches!(refused, SignedError::Covered { covered: found, .. } if found == covered),
            "{refused:?}"
        );
    }
    assert_eq!(chainless(RecordType::DNSKEY), Err(SignedError::NoChain));

    // An owner that is no hash, another lifetime, and a capital letter.
    let edit = |of: &dyn Fn(&Record<'static>) -> bool, change: &dyn Fn(&mut Record<'static>)| {
        gate.judge(|records| change(records.iter_mut().find(|record| of(record)).unwrap()))
    };
    let no_hash = SignedError::Owner {
        name: www.clone(),
        rtype: nsec3,
    };
    let the_record = |record: &Record<'static>| is_nsec3(record) && record.name == *owner;
    assert_eq!(
        edit(&the_record, &|record| record.name = www.clone()),
        Err(no_hash)
    );
    let signature_of = |rtype| {
        move |record: &Record<'static>| {
            covers(record, rtype) && (rtype != RecordType::NSEC3 || record.name == *owner)
        }
    };
    let capital = |record: &mut Record<'static>| {
        record.name = name(&record.name.to_string().to_ascii_uppercase());
    };
    let shorter = |record: &mut Record<'static>| record.ttl = Ttl::new(299).unwrap();
    for (of, name, rtype) in [
        (
            &the_record as &dyn Fn(&Record<'static>) -> bool,
            owner,
            nsec3,
        ),
        (&is_param, apex, param),
        (&signature_of(nsec3), owner, RecordType::RRSIG),
        (&signature_of(param), apex, RecordType::RRSIG),
    ] {
        let name = name.clone();
        let lifetime = SignedError::Ttl {
            name: name.clone(),
            rtype,
        };
        assert_eq!(edit(of, &shorter), Err(lifetime));
        assert_eq!(
            edit(of, &capital),
            Err(SignedError::Capitals { name, rtype })
        );
    }
}

#[test]
fn the_gate_takes_one_kind_of_chain() {
    let gate = Gate::new();
    let nsec = first_of(&gate.source, &[TestKey::csk(1)], 6, Denial::Nsec);
    let mut other = overlay(&nsec);
    other.retain(|record| {
        record.record_type() == RecordType::NSEC || covers(record, RecordType::NSEC)
    });
    let both = Err(SignedError::TwoChains);
    assert_eq!(gate.judge(|records| records.extend(other.clone())), both);
    // One record of the other kind is enough, also where the parameters are that record.
    let one = other
        .iter()
        .find(|record| record.record_type() == RecordType::NSEC);
    assert_eq!(
        gate.judge(|records| records.push(one.unwrap().clone())),
        both
    );
    let mut records = overlay(&nsec);
    let gone = overlay(&gate.signed);
    let param = gone
        .iter()
        .find(|record| record.record_type() == RecordType::NSEC3PARAM);
    records.push(param.unwrap().clone());
    assert_eq!(gate.judge(|all| *all = records), both);
    // A stray signature over the other kind, at a name that has a signature.
    let stray = other
        .iter()
        .find(|record| covers(record, RecordType::NSEC) && record.name == name("www.example.test"))
        .unwrap();
    let (name, covered) = (stray.name.clone(), RecordType::NSEC);
    assert_eq!(
        gate.judge(|records| records.push(stray.clone())),
        Err(SignedError::Covered { name, covered })
    );
}
