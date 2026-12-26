//! Denial proofs whose sets hold signatures of several signers. The place of a signature among the
//! others says nothing, so each case runs with the foreign one first and last.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::tests::{name, nsec, rfc_5155_zone, zone};
use super::*;
use crate::crypto::testing::Signer;
use crate::keys::Support;
use crate::signature::{CryptoLimits, signature_for_test};
use dns_proto::{Algorithm, Class, Dnskey, DnskeyFlags, Record, Rrsig};

const NOW: SerialTime = SerialTime::new(500);
const WINDOW: (u32, u32) = (1, 1_000_000);

/// Where the foreign signatures stand.
#[derive(Debug, Clone, Copy)]
enum Place {
    First,
    Last,
}

const PLACES: [Place; 2] = [Place::First, Place::Last];

/// A zone that signs, with one key.
struct Key {
    zone: Name<'static>,
    signer: Signer,
    record: Dnskey<'static>,
}

impl Key {
    fn of(zone: &str) -> Self {
        let signer = Signer::new();
        let record = Dnskey::new(
            DnskeyFlags::new(257),
            3,
            Algorithm::ED25519,
            signer.public_key(),
        );
        Self {
            zone: name(zone),
            signer,
            record,
        }
    }

    fn keys(&self) -> ZoneKeys {
        let set = RecordSet::new(vec![Record::new(
            self.zone.clone(),
            Class::IN,
            Ttl::new(3600).unwrap(),
            RData::Dnskey(self.record.clone()),
        )])
        .unwrap();
        ZoneKeys::from_secure(&set, Support::default()).unwrap()
    }

    /// The signature of this zone over `set`, which holds under the key.
    fn signature(&self, set: &RecordSet) -> Record<'static> {
        let tag = self.record.key_tag();
        let ttl = set.ttl().seconds();
        signature_for_test(set, &self.signer, tag, &self.zone, WINDOW, ttl)
    }
}

/// `set` with the good signature and the foreign ones, at `place`.
fn with_both(set: &RecordSet, good: &Key, foreign: &[&Key], place: Place) -> RecordSet {
    let good = [good.signature(set)];
    let foreign: Vec<_> = foreign.iter().map(|key| key.signature(set)).collect();
    let signatures = match place {
        Place::First => [&foreign[..], &good[..]].concat(),
        Place::Last => [&good[..], &foreign[..]].concat(),
    };
    set.clone().with_signatures(signatures).unwrap()
}

/// `evidence` with each set changed, and with the signatures over the SOA of `apex` where one is
/// given.
fn changed(
    evidence: &Evidence,
    apex: Option<&Key>,
    change: impl Fn(&RecordSet) -> RecordSet,
) -> Evidence {
    let over_soa = apex.map(|key| {
        let rrsig = Rrsig::new(
            RecordType::SOA,
            Algorithm::ED25519,
            u8::try_from(key.zone.label_count()).unwrap(),
            300,
            9,
            1,
            7,
            key.zone.clone(),
            vec![1; 64],
        );
        let ttl = Ttl::new(300).unwrap();
        Record::new(key.zone.clone(), Class::IN, ttl, RData::Rrsig(rrsig))
    });
    let sets = evidence.sets().iter().map(change).collect();
    Evidence::new(sets, over_soa.into_iter().collect()).unwrap()
}

/// The proof of `claim`, and the crypto calls it cost.
fn checked(claim: Claim<'_>, evidence: &Evidence, key: &Key) -> (Result<Proof, Failure>, u32) {
    let mut budget = CryptoBudget::default();
    let proof = plan(claim, evidence, &mut budget)
        .map_err(Failure::Unproven)
        .and_then(|plan| plan.verify(&key.keys(), NOW, &mut budget));
    (proof, budget.calls())
}

/// The sets of `evidence` that the proof of `claim` uses and no others, as a reply carries them.
/// The set of the apex, which names the zone by its SOA bit, is then often not there.
fn used(claim: Claim<'_>, evidence: &Evidence) -> Evidence {
    let plan = plan(claim, evidence, &mut CryptoBudget::default()).unwrap();
    let sets = plan.uses().iter().map(|set| (*set).clone()).collect();
    Evidence::new(sets, vec![]).unwrap()
}

/// Each claim gives the same proof, at the same cost, with a foreign signature on every set as with
/// the good one alone. The foreign signers are above the zone, beside it, and at a name of it.
#[track_caller]
fn a_foreign_signer_changes_nothing(
    evidence: &Evidence,
    good: &Key,
    foreign: &[&str],
    claims: &[Claim<'_>],
) {
    let foreign: Vec<Key> = foreign.iter().map(|zone| Key::of(zone)).collect();
    let all: Vec<&Key> = foreign.iter().collect();
    let groups: Vec<&[&Key]> = all
        .iter()
        .map(std::slice::from_ref)
        .chain([&all[..]])
        .collect();
    for claim in claims {
        for evidence in [evidence.clone(), used(*claim, evidence)] {
            let alone = changed(&evidence, None, |set| {
                with_both(set, good, &[], Place::Last)
            });
            let expected = checked(*claim, &alone, good);
            assert!(expected.0.is_ok(), "{claim:?} holds alone: {expected:?}");
            for signers in &groups {
                for (place, apex) in PLACES
                    .map(|place| [(place, None), (place, Some(good))])
                    .concat()
                {
                    let both = changed(&evidence, apex, |set| with_both(set, good, signers, place));
                    let named: Vec<String> =
                        signers.iter().map(|key| key.zone.to_string()).collect();
                    let case = format!(
                        "{claim:?}, {} sets, {named:?} {place:?}, SOA {}",
                        evidence.sets().len(),
                        apex.is_some()
                    );
                    assert_eq!(checked(*claim, &both, good), expected, "{case}");
                    assert_eq!(
                        record(&good.zone, &both),
                        record(&good.zone, &alone),
                        "{case}"
                    );
                }
            }
        }
    }
}

#[test]
fn nsec_holds_with_a_foreign_signature_first_and_last() {
    let (nope, a, wild) = (
        name("nope.example.com"),
        name("a.example.com"),
        name("q.w.example.com"),
    );
    let (encloser, cut) = (name("w.example.com"), name("sub.example.com"));
    let empty = name("c.example.com");
    let (mx, ds) = (RecordType::MX, RecordType::DS);
    a_foreign_signer_changes_nothing(
        &zone(),
        &Key::of("example.com"),
        &[
            ".",
            "com",
            "example.org",
            "nope.example.com",
            "a.example.com",
            "c.example.com",
            "w.example.com",
        ],
        &[
            Claim::NoName { name: &nope },
            Claim::NoData {
                name: &a,
                qtype: mx,
            },
            Claim::NoData {
                name: &empty,
                qtype: mx,
            },
            Claim::NoData {
                name: &cut,
                qtype: ds,
            },
            Claim::Wildcard {
                name: &wild,
                closest_encloser: &encloser,
            },
            Claim::Unsigned { cut: &cut },
        ],
    );
}

#[test]
fn nsec3_holds_with_a_foreign_signature_first_and_last() {
    let (nope, ns1) = (name("a.c.x.w.example"), name("ns1.example"));
    let (wild, encloser, cut) = (name("a.z.w.example"), name("w.example"), name("c.example"));
    a_foreign_signer_changes_nothing(
        &rfc_5155_zone(1, 12),
        &Key::of("example"),
        &[".", "test", "x.w.example", "ns1.example"],
        &[
            Claim::NoName { name: &nope },
            Claim::NoData {
                name: &ns1,
                qtype: RecordType::MX,
            },
            Claim::Wildcard {
                name: &wild,
                closest_encloser: &encloser,
            },
            Claim::Unsigned { cut: &cut },
        ],
    );
}

/// An NSEC whose next name is below its owner has both names inside the owner. Its SOA bit is clear,
/// so the owner is no apex, and a signature that names the owner as its zone is the foreign one.
#[test]
fn a_name_with_names_below_it_is_no_zone() {
    let a = name("a.example.com");
    let set = nsec(
        "a.example.com",
        "x.a.example.com",
        &[RecordType::A],
        "example.com",
    );
    a_foreign_signer_changes_nothing(
        &Evidence::new(vec![set], vec![]).unwrap(),
        &Key::of("example.com"),
        &["a.example.com", "com"],
        &[Claim::NoData {
            name: &a,
            qtype: RecordType::MX,
        }],
    );
}

/// A foreign signature on one set of two is passed over too.
#[test]
fn a_foreign_signature_on_one_set_of_the_proof_is_passed_over() {
    let (good, foreign) = (Key::of("example.com"), Key::of("com"));
    let nope = name("nope.example.com");
    for owner in ["dname.example.com", "example.com"] {
        let owner = name(owner);
        for place in PLACES {
            let evidence = changed(&zone(), None, |set| {
                let others: &[&Key] = match *set.name() == owner {
                    true => &[&foreign],
                    false => &[],
                };
                with_both(set, &good, others, place)
            });
            let (proof, calls) = checked(Claim::NoName { name: &nope }, &evidence, &good);
            assert!(proof.is_ok(), "{owner} {place:?}: {proof:?}");
            assert_eq!(calls, 2, "{owner} {place:?}");
        }
    }
}

/// The shape of a record inside `w.example.com` fits that name as well as the real zone. The owner
/// of the SOA of the reply then names the zone.
#[test]
fn the_soa_names_the_zone_where_two_signers_fit() {
    let (good, inner) = (Key::of("example.com"), Key::of("w.example.com"));
    let asked = name("b.w.example.com");
    let claim = Claim::NoData {
        name: &asked,
        qtype: RecordType::MX,
    };
    let set = nsec(
        "b.w.example.com",
        "d.w.example.com",
        &[RecordType::A],
        "example.com",
    );
    let evidence = Evidence::new(vec![set], vec![]).unwrap();
    for place in PLACES {
        let both = changed(&evidence, Some(&good), |set| {
            with_both(set, &good, &[&inner], place)
        });
        let (proof, _) = checked(claim, &both, &good);
        assert!(proof.is_ok(), "{place:?}: {proof:?}");
        // The same for a reply of the inner zone, whose parent signature is the foreign one.
        let both = changed(&evidence, Some(&inner), |set| {
            with_both(set, &inner, &[&good], place)
        });
        let (proof, _) = checked(claim, &both, &inner);
        assert!(proof.is_ok(), "{place:?}: {proof:?}");
    }
}

/// Foreign signatures alone prove nothing, on every set or on one of the two that a proof needs, and
/// they cost no crypto call. A signature that only names the zone proves nothing either.
#[test]
fn foreign_signatures_alone_are_refused() {
    let nope = name("nope.example.com");
    let hashed = name("a.c.x.w.example");
    // The NSEC of an apex can be of neither foreign zone, and an NSEC3 of another zone is in no chain.
    // So the plan fails before the keys are asked.
    let refused = Failure::Unproven(Unproven::Missing);
    let cases = [
        (zone(), "example.com", &nope),
        (rfc_5155_zone(0, 12), "example", &hashed),
    ];
    for (evidence, apex, asked) in &cases {
        let good = Key::of(apex);
        let claim = Claim::NoName { name: asked };
        let foreign = [Key::of("."), Key::of("test")];
        let only_foreign = |set: &RecordSet| {
            let signatures = foreign.iter().map(|key| key.signature(set)).collect();
            set.clone().with_signatures(signatures).unwrap()
        };
        let all = changed(evidence, Some(&good), only_foreign);
        let (proof, calls) = checked(claim, &all, &good);
        assert_eq!(proof, Err(refused), "{apex}");
        assert_eq!(calls, 0, "{apex}");

        let used = plan(claim, evidence, &mut CryptoBudget::default()).unwrap();
        for one in used.uses() {
            let evidence = changed(evidence, Some(&good), |set| {
                match set.name() == one.name() {
                    true => only_foreign(set),
                    false => with_both(set, &good, &[], Place::Last),
                }
            });
            let (proof, calls) = checked(claim, &evidence, &good);
            assert_eq!(proof, Err(refused), "{apex}");
            assert_eq!(calls, 0, "{apex}");
        }

        let impostor = Key::of(apex);
        let forged = changed(evidence, Some(&good), |set| {
            with_both(set, &impostor, &[&foreign[0]], Place::First)
        });
        let (proof, _) = checked(claim, &forged, &good);
        assert!(
            matches!(proof, Err(Failure::Unverified(_))),
            "{apex}: {proof:?}"
        );
    }
}

/// A signature that names `zone`, with the key tag of `key`, and does not hold.
fn broken(zone: &Name<'_>, key: &Key, set: &RecordSet, n: u8) -> Record<'static> {
    let mut signature = vec![0; 64];
    signature[0] = n;
    let rrsig = Rrsig::new(
        set.rtype(),
        Algorithm::ED25519,
        u8::try_from(set.name().rrsig_label_count()).unwrap(),
        300,
        WINDOW.1,
        WINDOW.0,
        key.record.key_tag(),
        zone.clone().into_owned(),
        signature,
    );
    Record::new(
        set.name().clone(),
        Class::IN,
        set.ttl(),
        RData::Rrsig(rrsig),
    )
}

/// The bounds of the crypto calls hold for a set with many signatures. Signatures of another signer
/// cost no call, however many stand in front and whatever key tag they have. Signatures that name
/// the zone and do not hold end the check at the bound of one set, before the good one.
#[test]
fn the_bound_on_the_signature_checks_holds() {
    let (good, other) = (Key::of("example.com"), name("com"));
    let a = name("a.example.com");
    let claim = Claim::NoData {
        name: &a,
        qtype: RecordType::MX,
    };
    let crowded = |signer: &Name<'_>, count: u8| {
        changed(&zone(), Some(&good), |set| {
            let mut signatures: Vec<_> =
                (0..count).map(|n| broken(signer, &good, set, n)).collect();
            signatures.push(good.signature(set));
            set.clone().with_signatures(signatures).unwrap()
        })
    };
    let (proof, calls) = checked(claim, &crowded(&other, 200), &good);
    assert!(proof.is_ok(), "{proof:?}");
    assert_eq!(calls, 1);

    let bound = CryptoLimits::default().per_set;
    let count = u8::try_from(bound).unwrap();
    let (proof, calls) = checked(claim, &crowded(&good.zone, count - 1), &good);
    assert!(proof.is_ok(), "{proof:?}");
    assert_eq!(calls, bound);
    let (proof, calls) = checked(claim, &crowded(&good.zone, count), &good);
    let spent = Unverified::Spent(CryptoLimit::PerSet);
    assert_eq!(proof, Err(Failure::Unverified(spent)));
    assert_eq!(calls, bound);
}

/// A set with some thousand signatures of one zone and a last one of another names the zone that it
/// names with one signature of each, and the choice reads each signer twice. Break: the other
/// signers of the set looked for again for each signer.
#[test]
fn the_choice_of_the_zone_reads_each_signer_twice() {
    let (good, other) = (name("example.com"), name("test"));
    let mut many = vec![&good; 4_000];
    many.push(&other);
    let read = std::cell::Cell::new(0);
    let signers = many.iter().map(|signer| {
        read.set(read.get() + 1);
        *signer
    });
    let chosen = likely_of(signers, None, |_| true, |signer| *signer == good);
    assert_eq!(chosen, Some(&good));
    assert_eq!(read.get(), 2 * many.len());
}

/// The proof of `claim` in the zone of `good`, with `other`, a set of another zone, before the sets
/// of `evidence` and after them, and with its signatures in both orders. It is the same proof, at
/// the same cost and with the same label, as with no such set.
#[track_caller]
fn another_set_changes_nothing(
    claim: Claim<'_>,
    evidence: &Evidence,
    good: &Key,
    other: &RecordSet,
    signers: [&Key; 2],
) {
    let alone = changed(evidence, Some(good), |set| {
        with_both(set, good, &[], Place::Last)
    });
    let expected = checked(claim, &alone, good);
    assert!(expected.0.is_ok(), "{expected:?}");
    let [real, foreign] = signers;
    for place in PLACES {
        let other = with_both(other, real, &[foreign], place);
        for first in [true, false] {
            let mut sets = alone.sets().to_vec();
            sets.insert(if first { 0 } else { sets.len() }, other.clone());
            let both = Evidence::new(sets, alone.soa_signatures().to_vec()).unwrap();
            let case = format!("{place:?}, the other set first: {first}");
            assert_eq!(proof_zone(&claim, &both), Some(&good.zone), "{case}");
            assert_eq!(checked(claim, &both, good), expected, "{case}");
            assert_eq!(
                record(&good.zone, &both),
                record(&good.zone, &alone),
                "{case}"
            );
        }
    }
}

/// A set of a zone that says nothing of the name has a foreign signature that names a zone above the
/// name. The shape of its record fits none of the signers that can speak, so it names no zone, and
/// the zone of the proof stays. Break: a signer that does not fit taken where none fits.
#[test]
fn a_set_that_fits_no_signer_names_no_zone() {
    let nope = name("nope.example.com");
    another_set_changes_nothing(
        Claim::NoName { name: &nope },
        &zone(),
        &Key::of("example.com"),
        &nsec("a.example.org", "z.example.org", &[RecordType::A], "."),
        [&Key::of("example.org"), &Key::of("nope.example.com")],
    );
}

/// An NSEC of the parent zone with a foreign signature that names the child stays out of the proof
/// of the child. For a child with NSEC3 it would hide the NSEC3 records, and for a child with NSEC
/// it covers the name first. Break: each set with a signature of the zone taken into its group.
#[test]
fn a_parent_record_with_a_signature_of_the_child_stays_out() {
    let hashed = name("a.c.x.w.example");
    another_set_changes_nothing(
        Claim::NoName { name: &hashed },
        &rfc_5155_zone(0, 12),
        &Key::of("example"),
        &nsec(".", "zz", &[RecordType::NS, RecordType::SOA], "."),
        [&Key::of("."), &Key::of("example")],
    );
    let nope = name("nope.example.com");
    another_set_changes_nothing(
        Claim::NoName { name: &nope },
        &zone(),
        &Key::of("example.com"),
        &nsec("aaa.com", "z.com", &[RecordType::NS], "com"),
        [&Key::of("com"), &Key::of("example.com")],
    );
}

/// The NSEC at the apex of a child, with a foreign signature that names the parent, does not hide
/// the NSEC3 proof of the parent: its SOA bit says that it is of the child. Break: as above.
#[test]
fn a_child_apex_with_a_signature_of_the_parent_stays_out() {
    let cut = name("c.example");
    let apex = nsec(
        "c.example",
        "a.c.example",
        &[RecordType::NS, RecordType::SOA],
        "c.example",
    );
    let (child, parent) = (Key::of("c.example"), Key::of("example"));
    another_set_changes_nothing(
        Claim::Unsigned { cut: &cut },
        &rfc_5155_zone(1, 12),
        &parent,
        &apex,
        [&child, &parent],
    );
}
