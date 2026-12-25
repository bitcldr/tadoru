//! Our validator judges the records of denial that a signed zone gives with each answer, for NSEC
//! and for NSEC3: the examples of RFC 4035 appendix B on the zone of its appendix A, and drawn zones
//! and questions.
//!
//! The signatures here verify against nothing, so this judges which records a proof takes. It does
//! not check a signature.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use dns_proto::{Algorithm, Class, Dnskey, DnskeyFlags, Name, RData, Record, RecordType, Ttl};
use resolver::CryptoBudget;
use resolver::denial::{Claim, Unproven, plan};
use tadoru_core::{Evidence, RecordSet};
use zone::signed_file::Denial;
use zone::{Found, Proven, Zone, ZoneId};

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// The zone of `text` at `apex` with its chain in the form `denial`, or `None` where no signed form
/// can be made of it.
fn signed(apex: &str, text: &str, denial: Denial) -> Option<Zone> {
    let id = ZoneId::new("example-test").unwrap();
    let zone = Zone::read(id, name(apex), text).ok()?;
    let soa = zone
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)?
        .clone();
    let key = Dnskey::new(
        DnskeyFlags::new(257),
        Dnskey::PROTOCOL,
        Algorithm::ECDSAP256SHA256,
        vec![1; 64],
    );
    let ttl = Ttl::new(3_600).unwrap();
    let mut overlay = vec![Record::new(name(apex), Class::IN, ttl, RData::Dnskey(key))];
    overlay.extend(match denial {
        Denial::Nsec => zone::fixtures::signed_chain(&zone, 1, 2),
        Denial::Nsec3 => zone::fixtures::signed_nsec3_chain(&zone, 1, 2),
    });
    zone.with_signed(soa, overlay).ok()
}

/// The zone of RFC 4035 appendix A, without its keys and signatures.
const APPENDIX_A: &str = "$TTL 3600\n\
@ IN SOA ns1 bugs.x.w 1081539377 3600 300 3600000 3600\n\
@ NS ns1\n\
@ NS ns2\n\
@ MX 1 xx\n\
a NS ns1.a\n\
a NS ns2.a\n\
a DS 57855 5 1 B6DCD485719ADCA18E5F3D48A2331627FDD3636B\n\
ns1.a A 192.0.2.5\n\
ns2.a A 192.0.2.6\n\
ai A 192.0.2.9\n\
ai HINFO \"cpu\" \"os\"\n\
ai AAAA 2001:db8::f00:baa9\n\
b NS ns1.b\n\
b NS ns2.b\n\
ns1.b A 192.0.2.7\n\
ns2.b A 192.0.2.8\n\
ns1 A 192.0.2.1\n\
ns2 A 192.0.2.2\n\
*.w MX 1 ai\n\
x.w MX 1 xx\n\
x.y.w MX 1 xx\n\
xx A 192.0.2.10\n\
xx HINFO \"cpu\" \"other\"\n\
xx AAAA 2001:db8::f00:baaa\n";

/// What the validator says of `proven` for the answer `found`: the number of sets that it takes, or
/// why it refuses. `None` where the answer claims nothing.
fn judge(
    zone: &Zone,
    asked: &Name<'static>,
    qtype: RecordType,
    proven: &[Proven<'_>],
) -> Option<Result<usize, Unproven>> {
    let found = zone.look_up(asked, qtype);
    let whole = zone.proof(asked, &found).unwrap();
    let encloser = whole.wildcard().and_then(Name::parent);
    let claim = match &found {
        Found::Missing => Claim::NoName { name: asked },
        Found::NoData => Claim::NoData { name: asked, qtype },
        Found::Made(_) | Found::MadeAlias(_) => Claim::Wildcard {
            name: asked,
            closest_encloser: encloser.as_ref().expect("a wildcard"),
        },
        Found::Referral(cut) if cut.ds().is_empty() => Claim::Unsigned { cut: cut.name() },
        _ => return None,
    };
    Some(verdict(claim, proven))
}

/// What the validator says of `proven` for `claim`: the number of sets that it takes, or why it
/// refuses.
fn verdict(claim: Claim<'_>, proven: &[Proven<'_>]) -> Result<usize, Unproven> {
    let sets = proven
        .iter()
        .map(|proven| {
            RecordSet::new(vec![proven.record.clone()])
                .and_then(|set| set.with_signatures(proven.signatures.to_vec()))
                .expect("a set")
        })
        .collect();
    let evidence = Evidence::new(sets, Vec::new()).expect("evidence");
    let planned = plan(claim, &evidence, &mut CryptoBudget::default());
    planned.map(|planned| planned.uses().len())
}

/// The proof of one answer, which the validator accepts whole and refuses with any one record left
/// out. It returns the owners of the records.
fn judged(zone: &Zone, asked: &Name<'static>, qtype: RecordType) -> Vec<String> {
    let found = zone.look_up(asked, qtype);
    let proof = zone.proof(asked, &found).unwrap();
    let proven: Vec<Proven<'_>> = proof.records().copied().collect();
    let what = format!("{asked} {qtype} {found:?}");
    match judge(zone, asked, qtype, &proven) {
        // Each record is one that the validator takes, and none is one too many.
        Some(verdict) => assert_eq!(verdict, Ok(proven.len()), "{what}"),
        None => assert_eq!(proven, [], "{what}"),
    }
    for at in 0..proven.len() {
        let mut short = proven.clone();
        short.remove(at);
        let verdict = judge(zone, asked, qtype, &short).expect("a claim");
        assert!(verdict.is_err(), "{what} without record {at}");
    }
    proven
        .iter()
        .map(|proven| proven.record.name.to_string())
        .collect()
}

/// What an example of appendix B answers, and so what its records of denial have to prove.
#[derive(Debug, Clone, Copy)]
enum Answer {
    Data,
    SecureReferral,
    UnsignedReferral(&'static str),
    NameError,
    NoData,
    /// The closest encloser of a wildcard answer.
    Wildcard(&'static str),
}

/// The answer of `zone` to one example, which is of the kind `answer` and takes a wildcard that the
/// example names. The validator accepts its records for the claim of that kind, and refuses them
/// with any one left out. The claim comes from the example alone, so an answer of another kind
/// fails also where it has no record of denial either. It returns the owners of the records.
fn example(zone: &Zone, asked: &str, qtype: RecordType, answer: Answer) -> Vec<Name<'static>> {
    use Answer as A;
    let what = format!("{asked} {qtype}");
    let asked = name(asked);
    let found = zone.look_up(&asked, qtype);
    let as_expected = match (answer, &found) {
        (A::Data, Found::Data(_)) => true,
        (A::SecureReferral, Found::Referral(cut)) => !cut.ds().is_empty(),
        (A::UnsignedReferral(at), Found::Referral(cut)) => {
            cut.ds().is_empty() && *cut.name() == name(at)
        }
        (A::NameError, Found::Missing) => true,
        (A::NoData, Found::NoData) => true,
        (A::Wildcard(_), Found::Made(_)) => true,
        _ => false,
    };
    assert!(as_expected, "{what}: {found:?}");
    let proof = zone.proof(&asked, &found).unwrap();
    let source = match answer {
        A::Wildcard(at) => Some(name(&format!("*.{at}"))),
        _ => None,
    };
    assert_eq!(proof.wildcard(), source.as_ref(), "{what}");
    let proven: Vec<Proven<'_>> = proof.records().copied().collect();
    let owners = proven.iter().map(|one| one.record.name.clone()).collect();
    let encloser;
    let cut;
    let claim = match answer {
        A::Data | A::SecureReferral => {
            assert_eq!(proven, [], "{what}");
            return owners;
        }
        A::UnsignedReferral(at) => {
            cut = name(at);
            Claim::Unsigned { cut: &cut }
        }
        A::NameError => Claim::NoName { name: &asked },
        A::NoData => Claim::NoData {
            name: &asked,
            qtype,
        },
        A::Wildcard(at) => {
            encloser = name(at);
            Claim::Wildcard {
                name: &asked,
                closest_encloser: &encloser,
            }
        }
    };
    // The record of the child says nothing of the DS set of the parent.
    if qtype == RecordType::DS {
        assert_eq!(verdict(claim, &proven), Err(Unproven::Missing), "{what}");
        return owners;
    }
    assert_eq!(verdict(claim, &proven), Ok(proven.len()), "{what}");
    for at in 0..proven.len() {
        let mut short = proven.clone();
        short.remove(at);
        assert!(verdict(claim, &short).is_err(), "{what} without {at}");
    }
    owners
}

/// The examples of RFC 4035 appendix B, on a chain of names.
#[test]
fn the_examples_of_rfc_4035_have_their_records() {
    use Answer as A;
    use RecordType as T;
    let zone = signed("example", APPENDIX_A, Denial::Nsec).expect("the zone of appendix A");
    // The examples of appendix B, in its order, each with the owners of its records of denial.
    let cases: [(&str, T, Answer, &[&str]); 8] = [
        ("x.w.example", T::MX, A::Data, &[]),
        ("ml.example", T::A, A::NameError, &["b.example", "example"]),
        ("ns1.example", T::MX, A::NoData, &["ns1.example"]),
        ("mc.a.example", T::MX, A::SecureReferral, &[]),
        (
            "mc.b.example",
            T::MX,
            A::UnsignedReferral("b.example"),
            &["b.example"],
        ),
        (
            "a.z.w.example",
            T::MX,
            A::Wildcard("w.example"),
            &["x.y.w.example"],
        ),
        (
            "a.z.w.example",
            T::AAAA,
            A::NoData,
            &["*.w.example", "x.y.w.example"],
        ),
        // B.8: the child answers a DS question at its apex with its own record.
        ("example", T::DS, A::NoData, &["example"]),
    ];
    for (asked, qtype, answer, owners) in cases {
        let got = example(&zone, asked, qtype, answer);
        let owners: Vec<Name<'static>> = owners.iter().map(|owner| name(owner)).collect();
        assert_eq!(got, owners, "{asked} {qtype}");
    }
}

/// The questions of appendix B on a chain of hashes. Which records they take is the business of the
/// tests of `zone`, so this gives the kind of each answer and how many records it can take: one
/// record can serve two places of a proof.
#[test]
fn the_questions_of_the_examples_have_proofs_of_hashes() {
    use Answer as A;
    use RecordType as T;
    let zone = signed("example", APPENDIX_A, Denial::Nsec3).expect("the zone of appendix A");
    let cases = [
        ("x.w.example", T::MX, A::Data, 0..=0),
        ("ml.example", T::A, A::NameError, 2..=3),
        ("ns1.example", T::MX, A::NoData, 1..=1),
        ("y.w.example", T::A, A::NoData, 1..=1),
        ("mc.a.example", T::MX, A::SecureReferral, 0..=0),
        (
            "mc.b.example",
            T::MX,
            A::UnsignedReferral("b.example"),
            1..=1,
        ),
        ("a.z.w.example", T::MX, A::Wildcard("w.example"), 1..=1),
        ("a.z.w.example", T::AAAA, A::NoData, 2..=3),
        ("example", T::DS, A::NoData, 1..=1),
    ];
    for (asked, qtype, answer, records) in cases {
        let owners = example(&zone, asked, qtype, answer);
        assert!(
            records.contains(&owners.len()),
            "{asked} {qtype}: {owners:?}"
        );
    }
}

/// A step of xorshift, so a failure repeats from its seed.
fn draw(state: &mut u64, below: u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state % below
}

/// A name of one to three labels below the apex, from a small alphabet, so names meet.
fn drawn_name(state: &mut u64) -> String {
    const LABELS: [&str; 5] = ["a", "b", "c", "*", "zz"];
    let count = 1 + draw(state, 3);
    let labels: Vec<&str> = (0..count)
        .map(|_| LABELS[draw(state, LABELS.len() as u64) as usize])
        .collect();
    labels.join(".")
}

/// Each negative and wildcard answer of a drawn zone has a proof that the validator accepts, and that
/// it refuses with a record left out. Left out here: the type RRSIG, for which a validator takes no
/// denial, and DS at the apex, which the parent proves.
#[test]
fn a_drawn_answer_has_a_proof_that_the_validator_accepts() {
    use RecordType as T;
    let types = [T::A, T::TXT, T::NS, T::DS, T::MX, T::NSEC, T::CNAME];
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let (mut zones, mut claims) = (BTreeMap::new(), BTreeMap::new());
    for _ in 0..1_500 {
        let mut text = String::from(
            "$TTL 300\n@ IN SOA ns admin 5 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
        );
        for _ in 0..=draw(&mut state, 6) {
            let owner = drawn_name(&mut state);
            let line = match draw(&mut state, 6) {
                0 => format!("{owner} IN A 192.0.2.2\n"),
                1 | 2 => format!("{owner} IN TXT \"t\"\n"),
                3 => format!("{owner} IN CNAME ns\n"),
                4 => format!("{owner} IN NS ns\n"),
                _ => format!(
                    "{owner} IN NS ns\n{owner} IN DS 1 13 2 {}\n",
                    "0".repeat(64)
                ),
            };
            text.push_str(&line);
        }
        // A zone that the reader refuses, or that takes no chain, has nothing to judge.
        let (denial, form) = match draw(&mut state, 2) {
            0 => (Denial::Nsec, "nsec"),
            _ => (Denial::Nsec3, "nsec3"),
        };
        let Some(zone) = signed("example.test", &text, denial) else {
            continue;
        };
        *zones.entry(form).or_insert(0) += 1;
        for _ in 0..40 {
            let asked = name(&format!("{}.example.test", drawn_name(&mut state)));
            let qtype = types[draw(&mut state, types.len() as u64) as usize];
            judged(&zone, &asked, qtype);
            let kind = match zone.look_up(&asked, qtype) {
                Found::Missing => "name error",
                Found::NoData => "no data",
                Found::Made(_) | Found::MadeAlias(_) => "wildcard",
                Found::Referral(cut) if cut.ds().is_empty() => "unsigned referral",
                _ => continue,
            };
            *claims.entry((form, kind)).or_insert(0) += 1;
        }
        // The apex, which the drawn names never give.
        for qtype in [T::A, T::MX, T::NSEC] {
            judged(&zone, &name("example.test"), qtype);
        }
    }
    // Enough zones of each form pass the reader, and each kind of claim comes up often in each.
    for (form, floor) in [("nsec", 200), ("nsec3", 300)] {
        assert!(zones.get(form) > Some(&floor), "{form}: {zones:?}");
    }
    for (form, kind, floor) in [
        ("nsec", "name error", 5_000),
        ("nsec", "no data", 1_000),
        ("nsec", "unsigned referral", 200),
        ("nsec", "wildcard", 400),
        ("nsec3", "name error", 5_000),
        ("nsec3", "no data", 3_000),
        ("nsec3", "unsigned referral", 200),
        ("nsec3", "wildcard", 250),
    ] {
        let count = claims.get(&(form, kind));
        assert!(count > Some(&floor), "{form} {kind}: {claims:?}");
    }
}
