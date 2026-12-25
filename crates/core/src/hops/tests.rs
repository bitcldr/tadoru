use dns_proto::{Name, Nsec, RData, Record, RecordType, Ttl, TypeBitmap};

use super::*;
use crate::value::RecordSet;

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn record(owner: &str, ttl: u32, rdata: RData<'static>) -> Record<'static> {
    Record::new(name(owner), Class::IN, Ttl::new(ttl).unwrap(), rdata)
}

fn nsec(owner: &str, next: &str) -> Record<'static> {
    let rdata = RData::Nsec(Nsec {
        next_domain_name: name(next),
        type_bit_maps: TypeBitmap::from_types(&[RecordType::A]),
    });
    record(owner, 300, rdata)
}

fn proof(owner: &str, judged: bool, denials: &[Record<'static>]) -> HopProof {
    let sets = denials
        .iter()
        .map(|denial| RecordSet::new(vec![denial.clone()]).unwrap())
        .collect();
    HopProof {
        owner: name(owner),
        class: Class::IN,
        covered: RecordType::CNAME,
        judged,
        sets: Evidence::new(sets, Vec::new()).unwrap(),
    }
}

fn proofs(entries: &[HopProof]) -> HopProofs {
    let mut proofs = HopProofs::default();
    for entry in entries {
        proofs.push(entry.clone());
    }
    proofs
}

#[test]
fn a_set_goes_in_one_time() {
    let one = nsec("a.example", "c.example");
    let held = proofs(&[
        proof("x.example", true, std::slice::from_ref(&one)),
        proof("y.example", false, std::slice::from_ref(&one)),
    ]);
    let added = held.additions(&[]).unwrap();
    assert_eq!(added.records, std::slice::from_ref(&one));
    // The second proof added nothing, so it does not decide AD.
    assert!(added.judged);

    let mut aged = one.clone();
    aged.ttl = Ttl::new(7).unwrap();
    let added = held.additions(&[aged]).unwrap();
    assert!(added.records.is_empty());
    assert!(added.judged);
}

#[test]
fn a_proof_that_was_not_judged_is_said() {
    let held = proofs(&[proof("x.example", false, &[nsec("a.example", "c.example")])]);
    assert!(!held.additions(&[]).unwrap().judged);
}

#[test]
fn two_versions_of_one_set_give_nothing() {
    let one = nsec("a.example", "c.example");
    let other = nsec("A.example", "b.example");
    let held = proofs(&[
        proof("x.example", true, std::slice::from_ref(&one)),
        proof("y.example", true, std::slice::from_ref(&other)),
    ]);
    assert!(held.additions(&[]).is_err());
    let held = proofs(&[proof("x.example", true, std::slice::from_ref(&one))]);
    assert!(held.additions(&[other]).is_err());
}

#[test]
fn one_proof_for_each_alias_and_the_judged_one_wins() {
    let mut held = proofs(&[proof("x.example", false, &[nsec("a.example", "c.example")])]);
    held.merge(proofs(&[proof(
        "X.example",
        true,
        &[nsec("d.example", "f.example")],
    )]));
    held.push(proof("x.example", false, &[nsec("g.example", "i.example")]));
    let added = held.additions(&[]).unwrap();
    assert_eq!(added.records, [nsec("d.example", "f.example")]);
    assert!(added.judged);
}

#[test]
fn a_proof_goes_with_its_alias() {
    let mut held = proofs(&[
        proof("x.example", true, &[nsec("a.example", "c.example")]),
        proof("y.example", true, &[nsec("d.example", "f.example")]),
    ]);
    let alias = record("Y.example", 60, RData::Cname(name("z.example")));
    let address = record("x.example", 60, RData::A(std::net::Ipv4Addr::LOCALHOST));
    held.retain(&[alias, address]);
    let added = held.additions(&[]).unwrap();
    assert_eq!(added.records, [nsec("d.example", "f.example")]);
    held.retain(&[]);
    assert!(held.is_empty());
}

/// `denial` with a signature by `signer`, as a part of a reply holds it.
fn signed(denial: &Record<'static>, signer: &str) -> [Record<'static>; 2] {
    let rrsig = dns_proto::Rrsig::new(
        RecordType::NSEC,
        dns_proto::Algorithm::ED25519,
        2,
        300,
        2,
        1,
        7,
        name(signer),
        vec![1; 64],
    );
    let owner = denial.name.clone();
    [
        denial.clone(),
        Record::new(owner, Class::IN, denial.ttl, RData::Rrsig(rrsig)),
    ]
}

/// A proof of the alias at `owner` whose one set is `denial`, signed by `signer`.
fn signed_proof(owner: &str, denial: &Record<'static>, signer: &str) -> HopProof {
    let [set, signature] = signed(denial, signer);
    let set = RecordSet::new(vec![set]).unwrap();
    let set = set.with_signatures(vec![signature]).unwrap();
    HopProof {
        sets: Evidence::new(vec![set], Vec::new()).unwrap(),
        ..proof(owner, true, &[])
    }
}

/// The clash names the zone that comes first in the chain, and says whether another zone signed
/// the other part.
#[test]
fn a_clash_names_the_zone_that_comes_first_in_the_chain() {
    let one = nsec("c.example", "d.example");
    let other = nsec("c.example", "e.c.example");
    let held = proofs(&[signed_proof("x.example", &one, "example")]);
    for (signer, two_zones) in [("c.example", true), ("example", false)] {
        let clash = held.additions(&signed(&other, signer)).unwrap_err();
        assert_eq!((clash.zone, clash.two_zones), (name("example"), two_zones));
        assert_eq!(clash.alias, name("x.example"));
    }
    let held = proofs(&[
        signed_proof("x.example", &one, "example"),
        signed_proof("y.c.example", &other, "c.example"),
    ]);
    let clash = held.additions(&[]).unwrap_err();
    assert_eq!((clash.zone, clash.two_zones), (name("example"), true));
    assert_eq!(
        (clash.alias, clash.covered),
        (name("x.example"), RecordType::CNAME)
    );
}
