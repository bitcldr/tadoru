use std::net::Ipv4Addr;

use dns_proto::{Algorithm, Class, Nsec, Rrsig, Ttl, TypeBitmap};
use tadoru_core::RecordSet;

use super::*;

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
    Record::new(name(owner), Class::IN, Ttl::new(300).unwrap(), rdata)
}

/// A signature over `covered` at `owner` with `labels`, by `example`.
fn rrsig(owner: &str, covered: RecordType, labels: u8) -> Record<'static> {
    let rrsig = Rrsig::new(
        covered,
        Algorithm::ED25519,
        labels,
        300,
        2,
        1,
        7,
        name("example"),
        vec![1; 64],
    );
    record(owner, RData::Rrsig(rrsig))
}

fn alias(owner: &str, labels: u8) -> [Record<'static>; 2] {
    let cname = record(owner, RData::Cname(name("to.example")));
    [cname, rrsig(owner, RecordType::CNAME, labels)]
}

fn nsec(owner: &str, next: &str) -> [Record<'static>; 2] {
    let rdata = RData::Nsec(Nsec {
        next_domain_name: name(next),
        type_bit_maps: TypeBitmap::from_types(&[RecordType::CNAME]),
    });
    [record(owner, rdata), rrsig(owner, RecordType::NSEC, 2)]
}

/// The NSEC set that shows `x.w.example` is not there, and one far from it.
fn authorities() -> Vec<Record<'static>> {
    [
        nsec("*.w.example", "z.example"),
        nsec("z.example", "example"),
    ]
    .concat()
}

fn judged(validation: Validation, proof: Evidence) -> Judged {
    Judged {
        owner: name("x.w.example"),
        class: Class::IN,
        rtype: Some(RecordType::CNAME),
        validation,
        ttl: None,
        negative: None,
        proof,
        spans: None,
        by: None,
    }
}

fn one_set(records: [Record<'static>; 2]) -> Evidence {
    let [set, signature] = records;
    let set = RecordSet::new(vec![set]).unwrap();
    let set = set.with_signatures(vec![signature]).unwrap();
    Evidence::new(vec![set], Vec::new()).unwrap()
}

#[test]
fn an_alias_that_no_wildcard_made_has_no_proof() {
    for labels in [3, 4] {
        assert_eq!(
            hop_proofs(&alias("x.w.example", labels), &authorities(), &[]),
            None
        );
    }
    let address = record("x.w.example", RData::A(Ipv4Addr::LOCALHOST));
    let signed = [address, rrsig("x.w.example", RecordType::A, 2)];
    assert_eq!(hop_proofs(&signed, &authorities(), &[]), None);
    // A signature with no alias beside it.
    let alone = [rrsig("x.w.example", RecordType::CNAME, 2)];
    assert_eq!(hop_proofs(&alone, &authorities(), &[]), None);
}

#[test]
fn a_wildcard_alias_takes_the_sets_that_its_proof_reads() {
    let proofs = hop_proofs(&alias("x.w.example", 2), &authorities(), &[]).unwrap();
    let added = proofs.additions(&[]).unwrap();
    assert!(!added.judged);
    let owners: Vec<String> = added
        .records
        .iter()
        .map(|record| record.name.to_string())
        .collect();
    assert_eq!(owners, ["*.w.example.", "*.w.example."]);
    assert_eq!(hop_proofs(&alias("x.w.example", 2), &[], &[]), None);
}

#[test]
fn the_proof_of_validation_stands_alone_for_a_secure_set() {
    let chosen = one_set(nsec("w.example", "z.example"));
    let secure = [judged(Validation::Secure, chosen.clone())];
    let proofs = hop_proofs(&alias("x.w.example", 2), &authorities(), &secure).unwrap();
    let added = proofs.additions(&[]).unwrap();
    assert!(added.judged);
    assert_eq!(added.records[0].name, name("w.example"));
    // Validation found no proof to choose, so none is taken from the reply.
    let secure = [judged(Validation::Secure, Evidence::default())];
    assert_eq!(
        hop_proofs(&alias("x.w.example", 2), &authorities(), &secure),
        None
    );
    let unchecked = [judged(Validation::Unchecked, chosen)];
    let proofs = hop_proofs(&alias("x.w.example", 2), &[], &unchecked).unwrap();
    assert!(!proofs.additions(&[]).unwrap().judged);
}

/// A proof of an alias is one of the zone that signed the alias: a set that only a zone below it
/// signed picks no other zone.
#[test]
fn a_set_of_another_signer_does_not_move_the_proof_of_an_alias() {
    let [set, mut signature] = nsec("a.w.example", "y.w.example");
    let RData::Rrsig(held) = &signature.rdata else {
        panic!("a signature");
    };
    signature.rdata = RData::Rrsig(Rrsig::new(
        held.type_covered(),
        Algorithm::ED25519,
        3,
        300,
        2,
        1,
        7,
        name("w.example"),
        vec![1; 64],
    ));
    let mut more = authorities();
    more.extend([set, signature]);
    let proofs = hop_proofs(&alias("x.w.example", 2), &more, &[]).unwrap();
    let added = proofs.additions(&[]).unwrap();
    let owners: Vec<String> = added
        .records
        .iter()
        .map(|record| record.name.to_string())
        .collect();
    assert_eq!(owners, ["*.w.example.", "*.w.example."]);
}

/// A validator gives a set no more time than its signatures hold, and the proof of the set gets no
/// more.
#[test]
fn a_judged_proof_lasts_no_longer_than_its_set() {
    let kept = alias("x.w.example", 2);
    let sets = authorities();
    let set = RecordSet::new(vec![sets[0].clone()]).unwrap();
    let proof = Evidence::new(vec![set], Vec::new()).unwrap();
    let mut held = judged(Validation::Secure, proof);
    held.ttl = Ttl::new(50);
    let proofs = hop_proofs(&kept, &[], &[held]).unwrap();
    assert_eq!(proofs.additions(&[]).unwrap().records[0].ttl.seconds(), 50);
}

/// A chain with more iterations than this build computes proves nothing, so the alias takes no
/// set of it: the one set of such a plan can be of any name.
#[test]
fn a_chain_past_the_iteration_bound_gives_no_proof() {
    let taken = |iterations: u16| {
        let evidence = || crate::denial::tests_zone(0, iterations);
        // A name that the zone of the example does not hold, under its wildcard.
        proofs_from(&alias("q.w.example", 2), evidence, &[])
    };
    assert!(taken(12).is_some());
    assert_eq!(taken(crate::nsec3::MAX_ITERATIONS + 1), None);
}
