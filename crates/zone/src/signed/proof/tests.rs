//! Which record of the chain proves each case. A validator judges the same proofs in the tests of
//! `pipeline`, which also hold the examples of RFC 4035 appendix B.

use std::sync::Arc;

use dns_proto::{
    Algorithm, Class, Dnskey, DnskeyFlags, Name, RData, Record, RecordType, Rrsig, Ttl,
};

use super::{Chain, ProofError};
use crate::fixtures::signed_chain;
use crate::signed::SignedError;
use crate::{Found, Zone, ZoneId};

const DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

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

/// A name with each kind of answer: a wildcard of a set and of a CNAME, an empty non-terminal, a
/// CNAME, a DNAME, a delegation with a DS set and one without.
pub(super) fn source() -> Zone {
    read(&format!(
        "*.w IN TXT \"w\"\nx.w IN TXT \"x\"\na.ent IN TXT \"a\"\nalias IN CNAME ns\n\
         *.al IN CNAME ns\nd IN DNAME other.test.\nsub IN NS ns.sub\nsub IN DS 1 13 2 {DIGEST}\n\
         ns.sub IN A 192.0.2.2\nbare IN NS ns.bare\nns.bare IN A 192.0.2.3\n"
    ))
}

/// The overlay of `source` with no record of the chain: a DNSKEY set and two signatures.
pub(super) fn unchained(source: &Zone) -> Vec<Record<'static>> {
    let apex = source.apex().clone();
    let ttl = Ttl::new(300).unwrap();
    let key = Dnskey::new(
        DnskeyFlags::new(257),
        Dnskey::PROTOCOL,
        Algorithm::ECDSAP256SHA256,
        vec![1; 64],
    );
    let signature = |covered| {
        let signature = Rrsig::new(
            covered,
            Algorithm::ECDSAP256SHA256,
            u8::try_from(apex.rrsig_label_count()).unwrap(),
            300,
            2_000_000_000,
            1_900_000_000,
            1,
            apex.clone(),
            vec![2; 64],
        );
        Record::new(apex.clone(), Class::IN, ttl, RData::Rrsig(signature))
    };
    vec![
        Record::new(apex.clone(), Class::IN, ttl, RData::Dnskey(key)),
        signature(RecordType::SOA),
        signature(RecordType::DNSKEY),
    ]
}

pub(super) fn soa(source: &Zone) -> Record<'static> {
    source
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .unwrap()
        .clone()
}

fn signed(source: Zone) -> Zone {
    let mut records = unchained(&source);
    records.extend(signed_chain(&source, 1, 3));
    let soa = soa(&source);
    source.with_signed(soa, records).unwrap()
}

/// The owners of the records of the proof of `relative` and `rtype`, and the owner of the wildcard.
fn proof(zone: &Zone, relative: &str, rtype: RecordType) -> (Vec<Name<'static>>, Option<String>) {
    let name = below(relative);
    let found = zone.look_up(&name, rtype);
    let proof = zone.proof(&name, &found).unwrap();
    let owners = proof
        .records()
        .map(|proven| {
            assert_eq!(proven.record.record_type(), RecordType::NSEC);
            let [signature] = proven.signatures else {
                panic!("{:?}", proven.signatures);
            };
            assert_eq!(signature.name, proven.record.name);
            let RData::Rrsig(rrsig) = &signature.rdata else {
                panic!("{signature:?}");
            };
            assert_eq!(rrsig.type_covered(), RecordType::NSEC);
            proven.record.name.clone()
        })
        .collect();
    (owners, proof.wildcard().map(Name::to_string))
}

/// Break: drop the arm of one row in `Zone::proof`, or take the record after the name as its cover.
#[test]
fn each_case_of_an_answer_has_its_records_of_denial() {
    use RecordType as T;
    let zone = signed(source());
    let cases: [(&str, T, &[&str], Option<&str>); 22] = [
        // Answers that need none.
        ("ns", T::A, &[], None),
        ("ns", T::NSEC, &[], None),
        ("alias", T::A, &[], None),
        ("x.d", T::A, &[], None),
        ("sub", T::DS, &[], None),
        ("www.sub", T::A, &[], None),
        // No data.
        ("ns", T::MX, &["ns"], None),
        ("@", T::DS, &["@"], None),
        ("bare", T::DS, &["bare"], None),
        ("ent", T::MX, &["d"], None),
        // A referral with no DS set.
        ("www.bare", T::A, &["bare"], None),
        // No such name: the name, then the wildcard that is not there.
        ("nx", T::A, &["ns", "@"], None),
        ("b", T::A, &["alias", "@"], None),
        // One record proves both.
        ("a", T::A, &["@"], None),
        // The last record of the chain holds what is after its owner.
        ("zz", T::A, &["x.w", "@"], None),
        ("y.x.w", T::A, &["x.w"], None),
        // A wildcard gives the set.
        ("q.w", T::TXT, &["*.w"], Some("*.w")),
        ("z.w", T::TXT, &["x.w"], Some("*.w")),
        ("y.al", T::A, &["*.al"], Some("*.al")),
        ("y.al", T::NSEC, &["*.al"], Some("*.al")),
        // A wildcard with no data of the type: its own record, and the cover of the name.
        ("q.w", T::MX, &["*.w"], None),
        ("z.w", T::MX, &["*.w", "x.w"], None),
    ];
    for (asked, rtype, owners, wildcard) in cases {
        let got = proof(&zone, asked, rtype);
        let owners: Vec<Name<'static>> = owners.iter().map(|owner| below(owner)).collect();
        let wildcard = wildcard.map(|owner| below(owner).to_string());
        // A wildcard that answers one label below the apex has nothing to do with `*.example.test`.
        assert_eq!(got, (owners, wildcard), "{asked} {rtype}");
    }
}

fn data(found: Found<'_>) -> Vec<Record<'static>> {
    match found {
        Found::Data(records) => records.to_vec(),
        Found::Made(records) => records,
        other => panic!("{other:?}"),
    }
}

/// Break: answer NSEC with the tail of the overlay of the apex, which holds the DNSKEY set too, or
/// leave the type to the source.
#[test]
fn a_question_for_nsec_gets_the_record_of_the_chain() {
    use RecordType as T;
    let zone = signed(source());
    let at = |relative: &str| zone.look_up(&below(relative), T::NSEC);
    for owner in ["@", "ns", "alias", "d", "x.w", "*.w"] {
        let records = data(at(owner));
        let [record] = records.as_slice() else {
            panic!("{owner}: {records:?}");
        };
        assert_eq!(
            (&record.name, record.record_type()),
            (&below(owner), T::NSEC)
        );
    }
    for (asked, wildcard) in [("q.w", "*.w"), ("y.al", "*.al")] {
        let Found::Made(made) = at(asked) else {
            panic!("{asked}: {:?}", at(asked));
        };
        let mut expected = data(at(wildcard));
        expected[0].name = below(asked);
        assert_eq!(made, expected, "{asked}");
    }
    assert_eq!(at("ent"), Found::NoData);
    assert_eq!(at("nx"), Found::Missing);
    assert!(matches!(at("bare"), Found::Referral(_)));
    assert!(matches!(at("sub"), Found::Referral(_)));
    // A zone that is not signed has none.
    let unsigned = source();
    assert_eq!(unsigned.look_up(&below("ns"), T::NSEC), Found::NoData);
    assert_eq!(unsigned.look_up(&below("q.w"), T::NSEC), Found::NoData);
}

#[test]
fn each_set_of_signatures_stands_beside_its_set() {
    use RecordType as T;
    let zone = signed(source());
    let covered = |relative: &str, rtype| -> Vec<T> {
        let signatures = zone.signatures(&below(relative), rtype);
        signatures
            .iter()
            .map(|record| match &record.rdata {
                RData::Rrsig(rrsig) => rrsig.type_covered(),
                other => panic!("{other:?}"),
            })
            .collect()
    };
    for (owner, rtype) in [
        ("@", T::SOA),
        ("@", T::DNSKEY),
        ("@", T::NSEC),
        ("ns", T::NSEC),
    ] {
        assert_eq!(covered(owner, rtype), [rtype], "{owner} {rtype}");
    }
    assert_eq!(covered("ns", T::A), []);
    assert_eq!(covered("nx", T::NSEC), []);
    assert_eq!(source().signatures(&below("@"), T::SOA), []);
}

#[test]
fn a_proof_is_refused_where_none_can_be_given() {
    let zone = signed(source());
    let outside = name("other.test");
    let found = zone.look_up(&outside, RecordType::A);
    assert_eq!(zone.proof(&outside, &found), Err(ProofError::Outside));
    let asked = below("nx");
    let unsigned = source();
    let found = unsigned.look_up(&asked, RecordType::A);
    assert_eq!(unsigned.proof(&asked, &found), Err(ProofError::NotSigned));
    let stopped = signed(source()).with_stopped(Arc::from("behind"));
    let found = Found::Missing;
    assert_eq!(stopped.proof(&asked, &found), Err(ProofError::NotSigned));
}

/// Break: let `check_chain` pass an overlay with no record of the chain.
#[test]
fn a_signed_form_with_no_chain_is_refused() {
    let records = unchained(&source());
    let soa = soa(&source());
    let got = source().with_signed(soa, records);
    assert_eq!(got.unwrap_err(), SignedError::NoChain);
}

/// The owners of the example of RFC 4034 section 6.1, in the order that it writes them out, and the
/// one that covers each name between two of them, both by hand: no comparison of the crate judges
/// its own order here.
#[test]
fn the_index_has_the_canonical_order_of_the_names() {
    let text = "$TTL 300\n@ IN SOA ns.other.test. admin 5 3600 600 604800 300\n\
                @ IN NS ns.other.test.\n\
                a IN A 192.0.2.1\nyljkjljk.a IN A 192.0.2.1\nZ.a IN A 192.0.2.1\n\
                zABC.a IN A 192.0.2.1\nz IN A 192.0.2.1\n\\001.z IN A 192.0.2.1\n\
                *.z IN A 192.0.2.1\n\\200.z IN A 192.0.2.1\n";
    let id = ZoneId::new("example").unwrap();
    let zone = signed(Zone::read(id, name("example"), text).unwrap());
    let order = [
        "example",
        "a.example",
        "yljkjljk.a.example",
        "Z.a.example",
        "zABC.a.EXAMPLE",
        "z.example",
        "\\001.z.example",
        "*.z.example",
        "\\200.z.example",
    ];
    let held = zone.signed().unwrap();
    let Chain::Nsec(names) = &held.chain else {
        panic!("no chain of names");
    };
    let owners: Vec<Name<'static>> = (0..names.starts.len())
        .map(|at| held.matching(names.key(at)).unwrap().record.name.clone())
        .collect();
    assert_eq!(owners, order.map(name));
    // Each name that is not in the zone, with the owner before it in that order.
    for (asked, before) in [
        ("0.example", "example"),
        ("B.a.example", "a.example"),
        ("zz.a.example", "zABC.a.EXAMPLE"),
        ("b.example", "zABC.a.EXAMPLE"),
        ("y.z.EXAMPLE", "*.z.example"),
        ("\\002.z.example", "\\001.z.example"),
        ("\\201.z.example", "\\200.z.example"),
        ("zz.example", "\\200.z.example"),
    ] {
        let got = held.covering(names, &name(asked)).unwrap();
        assert_eq!(got.record.name, name(before), "{asked}");
    }
    // A question in another case than the zone has.
    let asked = name("YLJKJLJK.A.EXAMPLE");
    let found = zone.look_up(&asked, RecordType::MX);
    let proof = zone.proof(&asked, &found).unwrap();
    let got: Vec<_> = proof.records().map(|one| one.record.name.clone()).collect();
    assert_eq!(got, [name("yljkjljk.a.example")]);
}

/// A zone of the apex and its name server: each name outside them is covered by one of the two.
#[test]
fn a_small_zone_wraps_at_its_last_record() {
    let zone = signed(read(""));
    assert_eq!(
        proof(&zone, "zz", RecordType::A).0,
        [below("ns"), below("@")]
    );
    assert_eq!(proof(&zone, "a", RecordType::A).0, [below("@")]);
}
