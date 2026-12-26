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
        read: std::time::Instant::now(),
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

/// The TTL of the first record that goes behind an empty authority section.
fn first_ttl(held: &HopProofs) -> u32 {
    held.additions(&[]).unwrap().records[0].ttl.seconds()
}

#[test]
fn a_proof_loses_the_time_since_it_was_read() {
    let secs = std::time::Duration::from_secs;
    let mut held = proofs(&[proof("x.example", true, &[nsec("a.example", "c.example")])]);
    let base = std::time::Instant::now();
    held.read_by(base.checked_sub(secs(50)).unwrap());
    // A later time does not move it on.
    held.read_by(base);
    let now = base + secs(50);
    held.settle(now);
    assert_eq!(first_ttl(&held), 200);
    held.settle(now);
    assert_eq!(first_ttl(&held), 200);
    held.settle(now + secs(500));
    assert_eq!(first_ttl(&held), 0);
}

/// Two parts can hold one set with other signatures, as a zone that signs again does.
#[test]
fn other_signatures_of_one_set_are_no_clash() {
    let denial = nsec("a.example", "c.example");
    let [set, signature] = signed(&denial, "example");
    let mut again = signature.clone();
    let RData::Rrsig(rrsig) = &again.rdata else {
        panic!("a signature");
    };
    let other = dns_proto::Rrsig::new(
        RecordType::NSEC,
        rrsig.algorithm(),
        2,
        300,
        4,
        3,
        7,
        name("example"),
        vec![2; 64],
    );
    again.rdata = RData::Rrsig(other);
    let held = proofs(&[signed_proof("x.example", &denial, "example")]);
    let (mut other, mut again_short) = (set.clone(), again.clone());
    other.ttl = Ttl::new(7).unwrap();
    again_short.ttl = Ttl::new(7).unwrap();
    let mut authorities = vec![other, again_short];
    let added = held.additions(&authorities).unwrap();
    assert!(added.records.is_empty() && added.judged);
    added.put(&mut authorities);
    // The copy of the judged proof takes the place of the other one, with its TTL.
    assert_eq!(authorities, [set.clone(), signature.clone()]);
    assert_eq!(authorities[1].ttl, signature.ttl);
    // The copy of the judged proof replaces one that was not judged.
    let whole = RecordSet::new(vec![set.clone()]).unwrap();
    let unjudged = HopProof {
        owner: name("w.example"),
        judged: false,
        sets: Evidence::new(
            vec![whole.with_signatures(vec![again]).unwrap()],
            Vec::new(),
        )
        .unwrap(),
        ..proof("w.example", false, &[])
    };
    let held = proofs(&[unjudged, signed_proof("x.example", &denial, "example")]);
    let added = held.additions(&[]).unwrap();
    assert_eq!(added.records, [set, signature]);
}

/// The set of `denial` with a signature by each of `signers`, in their order.
fn signed_by_all(denial: &Record<'static>, signers: &[&str]) -> Vec<Record<'static>> {
    let mut records = vec![denial.clone()];
    records.extend(
        signers
            .iter()
            .map(|signer| signed(denial, signer)[1].clone()),
    );
    records
}

/// A proof of the alias at `owner` whose one set is `denial`, signed by each of `signers`.
fn proof_by_all(owner: &str, denial: &Record<'static>, signers: &[&str]) -> HopProof {
    let mut records = signed_by_all(denial, signers);
    let signatures = records.split_off(1);
    let set = RecordSet::new(records).unwrap();
    let set = set.with_signatures(signatures).unwrap();
    HopProof {
        sets: Evidence::new(vec![set], Vec::new()).unwrap(),
        ..proof(owner, true, &[])
    }
}

/// A foreign signature does not change what a clash says, first or last, in the first part, in the
/// other part, or in both. Each row holds the signers of the two parts, the zone of the clash and
/// whether two zones made it.
#[test]
fn a_foreign_signature_changes_no_clash_first_or_last() {
    let one = nsec("c.example", "d.example");
    let other = nsec("c.example", "e.c.example");
    let rows: [(&[&str], &[&str], bool); 8] = [
        // One zone, and a foreign signature on one part.
        (&["foreign.test", "example"], &["example"], false),
        (&["example"], &["foreign.test", "example"], false),
        // One zone, and other foreign signatures on each part.
        (
            &["foreign.test", "example"],
            &["other.test", "example"],
            false,
        ),
        // One zone, and a longer name above the set on one part, which did not sign the other.
        (&["c.example", "example"], &["example"], false),
        // Two zones.
        (&["foreign.test", "example"], &["c.example"], true),
        (&["example"], &["foreign.test", "c.example"], true),
        (
            &["foreign.test", "example"],
            &["other.test", "c.example"],
            true,
        ),
        // The foreign name is longer than the name of the zone.
        (&["a.b.foreign.test", "example"], &["c.example"], true),
    ];
    let turned = |signers: &[&'static str]| signers.iter().rev().copied().collect::<Vec<_>>();
    for (first, last, two_zones) in rows {
        for first in [first.to_vec(), turned(first)] {
            for last in [last.to_vec(), turned(last)] {
                let row = format!("{first:?} {last:?}");
                // The other part is the authority section, and then the proof of a later alias.
                let held = proofs(&[proof_by_all("x.example", &one, &first)]);
                let end = held.additions(&signed_by_all(&other, &last)).unwrap_err();
                let held = proofs(&[
                    proof_by_all("x.example", &one, &first),
                    proof_by_all("y.c.example", &other, &last),
                ]);
                let hop = held.additions(&[]).unwrap_err();
                for clash in [&end, &hop] {
                    assert_eq!(clash.two_zones, two_zones, "{row}");
                    assert_eq!(clash.zone, name("example"), "{row}");
                }
                assert_eq!(end.alias, name("x.example"), "{row}");
                // Where one zone made both, the alias is that of the proof that did not fit.
                let alias = if two_zones {
                    "x.example"
                } else {
                    "y.c.example"
                };
                assert_eq!(hop.alias, name(alias), "{row}");
            }
        }
    }
}

/// A part with no signature is no part of another zone.
#[test]
fn a_part_with_no_signature_makes_no_second_zone() {
    let one = nsec("c.example", "d.example");
    let other = nsec("c.example", "e.c.example");
    let held = proofs(&[proof_by_all(
        "x.example",
        &one,
        &["foreign.test", "example"],
    )]);
    let clash = held.additions(std::slice::from_ref(&other)).unwrap_err();
    assert_eq!((clash.zone, clash.two_zones), (name("example"), false));
    let held = proofs(&[proof("x.example", true, &[one])]);
    let clash = held.additions(&signed(&other, "example")).unwrap_err();
    assert_eq!((clash.zone, clash.two_zones), (Name::root(), false));
}

/// Where no signer can be of the set, the clash names no zone.
#[test]
fn a_clash_with_no_signer_above_the_set_names_no_zone() {
    let one = nsec("c.example", "d.example");
    let other = nsec("c.example", "e.c.example");
    for signers in [["a.test", "b.test"], ["b.test", "a.test"]] {
        let held = proofs(&[proof_by_all("x.example", &one, &signers)]);
        let clash = held.additions(&signed(&other, "example")).unwrap_err();
        assert_eq!((clash.zone, clash.two_zones), (Name::root(), true));
    }
}

/// A set keeps a shorter time of its own, and each set loses the time since it was read.
#[test]
fn a_ttl_for_the_proofs_never_lengthens_a_set() {
    let entry = Ttl::new(30).unwrap();
    for (ttl, waited, left) in [(300, 0, 30), (5, 0, 5), (60, 10, 30), (12, 10, 2)] {
        let mut one = proof("x.example", false, &[nsec("a.example", "c.example")]);
        let set = one.sets.sets()[0].clone().with_ttl(Ttl::new(ttl).unwrap());
        one.sets = Evidence::new(vec![set], Vec::new()).unwrap();
        one.read -= std::time::Duration::from_secs(waited);
        let mut held = proofs(&[one]);
        held.set_ttl(entry);
        let added = held.additions(&[]).unwrap();
        assert_eq!(
            added.records[0].ttl,
            Ttl::new(left).unwrap(),
            "{ttl} {waited}"
        );
    }
}

/// The part of a second that one settle leaves counts at the next one.
#[test]
fn two_settles_keep_the_part_of_a_second() {
    let mut one = proof("x.example", false, &[nsec("a.example", "c.example")]);
    let set = one.sets.sets()[0].clone().with_ttl(Ttl::new(5).unwrap());
    one.sets = Evidence::new(vec![set], Vec::new()).unwrap();
    let read = one.read;
    let mut held = proofs(&[one]);
    for (after, left) in [(600, 5), (1_200, 4)] {
        held.settle(read + std::time::Duration::from_millis(after));
        let added = held.additions(&[]).unwrap();
        assert_eq!(added.records[0].ttl, Ttl::new(left).unwrap(), "{after}");
    }
}
