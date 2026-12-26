use std::cell::Cell;
use std::cmp::Ordering;

use dns_proto::transfer::Difference;
use dns_proto::{Class, Nsec, Nsec3Param, Rrsig, Serial};

use super::*;
use crate::copy::CopyReadError;
use crate::fixtures::{CopyChain, generic_records, signed_copy};
use crate::signed_file::Denial;
use crate::{Found, MAX_RECORDS, ZoneError};

mod ends;

const NSEC: &str = include_str!("../../../tests/data/signed/nsec.zone");
const NSEC3: &str = include_str!("../../../tests/data/signed/nsec3.zone");
const OPT_OUT: &str = include_str!("../../../tests/data/signed/opt-out.zone");
const RFC4035: &str = include_str!("../../../tests/data/signed/rfc4035.zone");
const RFC5155: &str = include_str!("../../../tests/data/signed/rfc5155.zone");

/// A zone with a name of each kind that a chain has to have: data, a wildcard, an empty non-terminal,
/// and delegations with and without a DS set.
const SOURCE: &str = "$TTL 900\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                      ns IN A 192.0.2.1\nwww IN A 192.0.2.2\nwww IN TXT \"t\"\n\
                      deep.empty IN A 192.0.2.3\n*.wild IN A 192.0.2.4\n\
                      safe IN NS ns.safe\nns.safe IN A 192.0.2.5\n\
                      safe IN DS 1 13 2 0000000000000000000000000000000000000000000000000000000000000000\n\
                      plain IN NS ns.plain\nns.plain IN A 192.0.2.6\n";

type Records = Vec<Record<'static>>;

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name")
}

fn id() -> crate::ZoneId {
    crate::ZoneId::new("copied").expect("an id")
}

fn zone(text: &str) -> Zone {
    Zone::read(id(), name("example.test"), text).expect("a zone")
}

/// The chain by `salt` and `iterations`, named by an NSEC3PARAM record.
fn hashed(salt: &[u8], iterations: u16) -> CopyChain {
    CopyChain::Nsec3 {
        salt: salt.to_vec(),
        iterations,
        named: true,
    }
}

/// The same chain with no NSEC3PARAM record.
fn unnamed(salt: &[u8]) -> CopyChain {
    CopyChain::Nsec3 {
        salt: salt.to_vec(),
        iterations: 0,
        named: false,
    }
}

fn copy_of(records: Records) -> Result<Copy, CopyError> {
    let soa = records
        .iter()
        .find(|record| record.record_type() == RecordType::SOA);
    let apex = soa.map_or_else(|| name("example.test"), |soa| soa.name.clone());
    Copy::whole_signed(id(), apex, records)
}

/// The faults of the chains of `records`, which are refused for them.
fn faults(records: Records) -> Vec<ChainReason> {
    match copy_of(records) {
        Err(CopyError::NoChain { faults, .. }) => {
            faults.into_iter().map(|fault| fault.reason).collect()
        }
        other => panic!("{other:?}"),
    }
}

fn gap(at: &str) -> ChainReason {
    ChainReason::Gap { name: name(at) }
}

/// The NSEC3 owner of `of` in `example.test`, by `salt` and no more iterations.
fn owner(of: &str, salt: &[u8]) -> Name<'static> {
    Nsec3::owner_of(&hash_by(&name(of), salt, 0), &name("example.test")).expect("an owner")
}

fn is_over(record: &Record<'_>, covered: RecordType) -> bool {
    super::super::covered(record) == Some(covered)
}

/// Change the one signature over `covered` at `at` by its parts: the labels, the signer and the
/// signature.
fn change_signature(
    records: &mut Records,
    at: &str,
    covered: RecordType,
    change: impl Fn(&Rrsig<'static>) -> (u8, Name<'static>, Vec<u8>),
) {
    let at = name(at);
    let mut changed = 0;
    for record in records
        .iter_mut()
        .filter(|record| record.name == at && is_over(record, covered))
    {
        let RData::Rrsig(rrsig) = &record.rdata else {
            continue;
        };
        let (labels, signer, signature) = change(rrsig);
        record.rdata = RData::Rrsig(Rrsig::new(
            covered,
            rrsig.algorithm(),
            labels,
            rrsig.original_ttl(),
            rrsig.signature_expiration(),
            rrsig.signature_inception(),
            rrsig.key_tag(),
            signer,
            signature,
        ));
        changed += 1;
    }
    assert_eq!(changed, 1, "{covered} at {at}");
}

/// Take away what `gone` says, at least one record.
fn without(records: &Records, gone: impl Fn(&Record<'static>) -> bool) -> Records {
    let kept: Records = records
        .iter()
        .filter(|record| !gone(record))
        .cloned()
        .collect();
    assert!(kept.len() < records.len());
    kept
}

/// The chain that the proofs of `copy` come from.
fn denial(copy: &Copy) -> Denial {
    copy.zone()
        .signed()
        .and_then(Signed::denial)
        .expect("a chain")
}

/// The exact form of each record, sorted.
fn forms<'r>(records: impl IntoIterator<Item = &'r Record<'static>>) -> Vec<Vec<u8>> {
    let mut forms: Vec<_> = records.into_iter().map(crate::digest::wire_form).collect();
    forms.sort();
    forms
}

/// `copy` through the text of `secondary.zone`.
fn read_back(copy: &Copy) -> Copy {
    let at = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_790_000_000);
    let from = "192.0.2.1:53".parse().expect("an address");
    let text = copy.to_text(from, at, at, crate::copy::CopyMark::Absent);
    let apex = copy.zone().apex().clone();
    let refused = Copy::read(id(), apex.clone(), &text);
    assert!(
        matches!(
            refused,
            Err(CopyReadError::Refused(CopyError::Signed { .. }))
        ),
        "{refused:?}"
    );
    Copy::read_signed(id(), apex, &text).expect("a copy").1
}

/// The zones of other signers load, with no warning, and each record stays as it came, also through the
/// file. `whole` refuses each of them.
#[test]
fn the_zones_of_other_signers_load() {
    for (text, kind) in [
        (RFC4035, Denial::Nsec),
        (NSEC, Denial::Nsec),
        (NSEC3, Denial::Nsec3),
    ] {
        let records = generic_records(text);
        let copy = copy_of(records.clone()).expect("a copy");
        assert_eq!(denial(&copy), kind);
        assert_eq!(copy.zone().warnings(), []);
        assert_eq!(forms(copy.received()), forms(&records));
        assert_eq!(read_back(&copy), copy);
        assert!(copy.zone().is_copy());
        assert_eq!(copy.zone().copy_denial(), Some(kind));
        // The chain is gone in a stopped zone, and its form is not.
        let stopped = copy.zone().stopped_from(Arc::from("expired"));
        assert_eq!(stopped.copy_denial(), Some(kind));
        assert_eq!(stopped.signed().unwrap().denial(), None);
        let apex = copy.zone().apex().clone();
        assert!(matches!(
            Copy::whole(id(), apex, records),
            Err(CopyError::Signed { .. })
        ));
    }
}

/// A chain that uses opt-out says nothing of the names that it leaves out.
#[test]
fn a_zone_with_opt_out_is_refused() {
    for text in [OPT_OUT, RFC5155] {
        assert_eq!(faults(generic_records(text)), [ChainReason::OptOut]);
    }
    // A chain that leaves no name out, with the flag on one record.
    let mut records = signed_copy(&zone(SOURCE), &[hashed(&[], 0)], 1);
    assert!(copy_of(records.clone()).is_ok());
    let at = owner("www.example.test", &[]);
    for record in &mut records {
        if let RData::Nsec3(nsec3) = &record.rdata
            && record.name == at
        {
            record.rdata = RData::Nsec3(nsec3_with(nsec3, 1, nsec3.next_hashed_owner_name()));
        }
    }
    assert_eq!(faults(records), [ChainReason::OptOut]);
}

fn nsec3_with(nsec3: &Nsec3<'static>, flags: u8, next: &[u8]) -> Nsec3<'static> {
    Nsec3::new(
        nsec3.hash_algorithm(),
        flags,
        nsec3.iterations(),
        nsec3.salt().to_vec(),
        next.to_vec(),
        nsec3.type_bit_maps().clone(),
    )
    .expect("an NSEC3 record")
}

/// A copy with no record of a signer is the one of `whole`, also where the caller takes a signed one.
#[test]
fn an_unsigned_copy_is_the_same_by_both_rules() {
    let records: Records = zone(SOURCE).holds().cloned().collect();
    let copy = copy_of(records.clone()).expect("a copy");
    assert_eq!(
        copy,
        Copy::whole(id(), name("example.test"), records).expect("a copy")
    );
    assert!(copy.zone().signed().is_none());
    assert_eq!(read_unsigned(&copy), copy);
}

fn read_unsigned(copy: &Copy) -> Copy {
    let at = std::time::SystemTime::UNIX_EPOCH;
    let from = "192.0.2.1:53".parse().expect("an address");
    let text = copy.to_text(from, at, at, crate::copy::CopyMark::Absent);
    let apex = copy.zone().apex().clone();
    Copy::read_signed(id(), apex, &text).expect("a copy").1
}

/// A signed NSEC ring that is closed and skips a name. Only the names of the source can say so.
fn ring(owners: &[(&str, &[RecordType])]) -> Records {
    let mut records: Records = Vec::new();
    let nexts = owners.iter().cycle().skip(1);
    for ((owner, types), (next, _)) in owners.iter().zip(nexts) {
        let mut types = types.to_vec();
        types.extend([RecordType::RRSIG, RecordType::NSEC]);
        let nsec = Nsec {
            next_domain_name: name(next),
            type_bit_maps: TypeBitmap::from_types(&types),
        };
        let ttl = Ttl::new(300).expect("a lifetime");
        records.push(Record::new(name(owner), Class::IN, ttl, RData::Nsec(nsec)));
    }
    records
}

/// `chain`, records of NSEC or NSEC3, in the place of the chain of `records`, each signed.
fn with_chain(records: &Records, chain: Records) -> Records {
    let of_a_chain = |rtype: RecordType| [RecordType::NSEC, RecordType::NSEC3].contains(&rtype);
    let mut records = without(records, |record| {
        of_a_chain(record.record_type()) || super::super::covered(record).is_some_and(of_a_chain)
    });
    let source = zone(SOURCE);
    records.extend(crate::fixtures::signed_records(&source, chain, 1, 1));
    records
}

#[test]
fn a_closed_nsec_ring_that_skips_a_name_is_refused() {
    use RecordType as T;
    let whole: [(&str, &[T]); 8] = [
        ("example.test", &[T::SOA, T::NS, T::DNSKEY]),
        ("deep.empty.example.test", &[T::A]),
        ("ns.example.test", &[T::A]),
        ("plain.example.test", &[T::NS]),
        ("safe.example.test", &[T::NS, T::DS]),
        ("*.wild.example.test", &[T::A]),
        ("www.example.test", &[T::A, T::TXT]),
        // Not a name of the zone. It takes the place of a skipped one, so the count stays right.
        ("zz.example.test", &[T::A]),
    ];
    let records = signed_copy(&zone(SOURCE), &[CopyChain::Nsec], 1);
    let copy = copy_of(with_chain(&records, ring(&whole[..7]))).expect("a copy");
    assert_eq!(copy.zone().warnings(), []);
    for skipped in 1..7 {
        for others in [7, 8] {
            let mut owners = whole[..others].to_vec();
            owners.remove(skipped);
            // The first name whose record does not name its successor.
            let at = whole[skipped - 1].0;
            assert_eq!(
                faults(with_chain(&records, ring(&owners))),
                [gap(at)],
                "without {}",
                whole[skipped].0
            );
        }
    }
}

/// The same for the hashes: a record is taken out and the ring is closed over it. The names go in and
/// out one time each, the empty non-terminals and the delegation with no DS set among them.
#[test]
fn a_closed_nsec3_ring_that_skips_a_name_is_refused() {
    for salt in [&[][..], &[0xaa, 0xbb]] {
        let records = signed_copy(&zone(SOURCE), &[hashed(salt, 0)], 1);
        let chain: Records = records
            .iter()
            .filter(|record| record.record_type() == RecordType::NSEC3)
            .cloned()
            .collect();
        assert_eq!(
            chain.len(),
            9,
            "seven names with a record and two empty ones"
        );
        assert!(copy_of(with_chain(&records, chain.clone())).is_ok());
        let next_of = |record: &Record<'static>| match &record.rdata {
            RData::Nsec3(nsec3) => nsec3.next_hashed_owner_name().to_vec(),
            _ => unreachable!(),
        };
        for skipped in 0..chain.len() {
            let before = (skipped + chain.len() - 1) % chain.len();
            let mut ring = chain.clone();
            let next = next_of(&ring[skipped]);
            if let RData::Nsec3(nsec3) = &chain[before].rdata {
                ring[before].rdata = RData::Nsec3(nsec3_with(nsec3, 0, &next));
            }
            ring.remove(skipped);
            let short = with_chain(&records, ring.clone());
            assert_eq!(faults(short.clone()), [ChainReason::TooFew]);
            // A signed owner that no name has makes the count right, and only the names say so.
            let mut extra = ring[0].clone();
            extra.name = name("00000000000000000000000000000000.example.test");
            ring.push(extra);
            let [ChainReason::Gap { .. }] = faults(with_chain(&records, ring))[..] else {
                panic!("{skipped}");
            };
        }
    }
}

/// A link of the chain that is not there, that names another next name, or that has no signature.
#[test]
fn a_break_of_the_chain_is_refused() {
    let at = "www.example.test";
    let nsec = signed_copy(&zone(SOURCE), &[CopyChain::Nsec], 1);
    let salt = [7];
    let nsec3 = signed_copy(&zone(SOURCE), &[hashed(&salt, 0)], 1);
    for (records, owner, rtype) in [
        (&nsec, name(at), RecordType::NSEC),
        (&nsec3, owner(at, &salt), RecordType::NSEC3),
    ] {
        let here = |record: &Record<'static>| record.name == owner;
        let hashed = rtype == RecordType::NSEC3;
        let cheap = |fault| match hashed {
            true => ChainReason::TooFew,
            false => fault,
        };
        let gone = without(records, |record| {
            here(record) && record.record_type() == rtype
        });
        assert_eq!(faults(gone), [cheap(gap(at))], "{rtype}");
        let unsigned = without(records, |record| here(record) && is_over(record, rtype));
        assert_eq!(faults(unsigned), [cheap(gap(at))], "{rtype}");
        let mut jumps = records.clone();
        for record in jumps.iter_mut().filter(|record| here(record)) {
            match &record.rdata {
                RData::Nsec(nsec) => {
                    record.rdata = RData::Nsec(Nsec {
                        next_domain_name: name("ns.example.test"),
                        type_bit_maps: nsec.type_bit_maps.clone(),
                    });
                }
                RData::Nsec3(nsec3) => {
                    record.rdata = RData::Nsec3(nsec3_with(nsec3, 0, &[9; 20]));
                }
                _ => {}
            }
        }
        assert_eq!(faults(jumps), [gap(at)], "{rtype}");
    }
}

/// A signature that a validator does not use is none: each set that has to be signed refuses the copy,
/// and an A set gives a warning.
#[test]
fn a_signature_that_no_validator_uses_is_none() {
    type Parts = (u8, Name<'static>, Vec<u8>);
    type Change = fn(&Rrsig<'static>) -> Parts;
    fn parts(rrsig: &Rrsig<'static>) -> Parts {
        let signer = rrsig.signer_name().clone();
        (rrsig.labels(), signer, rrsig.signature().to_vec())
    }
    let changes: [(&str, Change); 5] = [
        ("empty", |rrsig| {
            (parts(rrsig).0, parts(rrsig).1, Vec::new())
        }),
        ("signer", |rrsig| {
            (parts(rrsig).0, name("test"), parts(rrsig).2)
        }),
        ("signer below", |rrsig| {
            (parts(rrsig).0, name("www.example.test"), parts(rrsig).2)
        }),
        ("few labels", |rrsig| {
            (parts(rrsig).0 - 1, parts(rrsig).1, parts(rrsig).2)
        }),
        ("many labels", |rrsig| {
            (parts(rrsig).0 + 1, parts(rrsig).1, parts(rrsig).2)
        }),
    ];
    let records = signed_copy(&zone(SOURCE), &[CopyChain::Nsec], 1);
    let unsigned = |at: &str, rtype| {
        Err(CopyError::Unsigned {
            id: id(),
            name: name(at),
            rtype,
        })
    };
    for (what, change) in changes {
        let with = |at: &str, covered| {
            let mut records = records.clone();
            change_signature(&mut records, at, covered, change);
            records
        };
        let soa = with("example.test", RecordType::SOA);
        assert_eq!(
            copy_of(soa),
            unsigned("example.test", RecordType::SOA),
            "{what}"
        );
        let ds = with("safe.example.test", RecordType::DS);
        assert_eq!(
            copy_of(ds),
            unsigned("safe.example.test", RecordType::DS),
            "{what}"
        );
        for at in ["www.example.test", "*.wild.example.test"] {
            assert_eq!(faults(with(at, RecordType::NSEC)), [gap(at)], "{what}");
            let copy = copy_of(with(at, RecordType::A)).expect("a copy");
            assert_eq!(
                copy.zone().warnings(),
                [ZoneWarning::SetUnsigned {
                    id: id(),
                    name: name(at),
                    rtype: RecordType::A,
                    count: 1,
                }],
                "{what}"
            );
        }
    }
    // The signer in another case is the same name, and a second signature that is wrong takes nothing.
    let mut records = records;
    change_signature(&mut records, "example.test", RecordType::SOA, |rrsig| {
        (rrsig.labels(), name("EXAMPLE.test"), vec![1])
    });
    let mut other = records.clone();
    change_signature(&mut other, "example.test", RecordType::SOA, |rrsig| {
        (rrsig.labels(), rrsig.signer_name().clone(), Vec::new())
    });
    records.extend(
        other
            .into_iter()
            .filter(|record| is_over(record, RecordType::SOA)),
    );
    assert!(copy_of(records).is_ok());
}

/// Each set with no signature counts, and the first one is named. A delegation and its glue do not.
#[test]
fn sets_with_no_signature_give_one_warning() {
    let records = signed_copy(&zone(SOURCE), &[CopyChain::Nsec], 1);
    let gone = |record: &Record<'static>| {
        [RecordType::A, RecordType::TXT, RecordType::DNSKEY]
            .iter()
            .any(|rtype| is_over(record, *rtype))
    };
    let copy = copy_of(without(&records, gone)).expect("a copy");
    let wanted = [
        ZoneWarning::KeysUnsigned { id: id() },
        ZoneWarning::SetUnsigned {
            id: id(),
            name: name("deep.empty.example.test"),
            rtype: RecordType::A,
            count: 5,
        },
    ];
    assert_eq!(copy.zone().warnings(), wanted);
    // A DNSKEY set that is not there at all.
    let keys = |record: &Record<'static>| {
        record.record_type() == RecordType::DNSKEY || is_over(record, RecordType::DNSKEY)
    };
    let copy = copy_of(without(&records, keys)).expect("a copy");
    let [
        ZoneWarning::KeysUnsigned { .. },
        ZoneWarning::BitmapDiffers { count: 1, .. },
    ] = copy.zone().warnings()
    else {
        panic!("{:?}", copy.zone().warnings());
    };
}

/// The sets that the signer made count too, because a question gets them: the NSEC3PARAM set, an NSEC set
/// beside the NSEC3 chain that gives the proofs, and a DNSKEY set that is gone where its signature stayed.
#[test]
fn a_set_of_the_signer_with_no_signature_gives_a_warning() {
    let source = zone(SOURCE);
    let both = signed_copy(&source, &[CopyChain::Nsec, hashed(&[], 0)], 1);
    let unsigned = |name: Name<'static>, rtype| ZoneWarning::SetUnsigned {
        id: id(),
        name,
        rtype,
        count: 1,
    };
    let apex = name("example.test");
    let www = name("www.example.test");
    let rows = [
        (&apex, RecordType::NSEC3PARAM),
        (&www, RecordType::NSEC),
        (&apex, RecordType::NSEC),
    ];
    for (at, rtype) in rows {
        let copy = copy_of(without(&both, |record| {
            record.name == *at && is_over(record, rtype)
        }))
        .expect("a copy");
        assert_eq!(denial(&copy), Denial::Nsec3);
        assert_eq!(copy.zone().warnings(), [unsigned(at.clone(), rtype)]);
        let Found::Data([_]) = copy.zone().look_up(at, rtype) else {
            panic!("no {rtype} set at {at}");
        };
    }
    for kind in [CopyChain::Nsec, hashed(&[], 0)] {
        let place = match kind {
            CopyChain::Nsec => apex.clone(),
            CopyChain::Nsec3 { .. } => owner("example.test", &[]),
        };
        let mut records = signed_copy(&source, &[kind], 1);
        records.retain(|record| record.record_type() != RecordType::DNSKEY);
        change_types(&mut records, &place, |types| {
            types.retain(|rtype| *rtype != RecordType::DNSKEY)
        });
        let copy = copy_of(records).expect("a copy");
        assert_eq!(
            copy.zone().warnings(),
            [ZoneWarning::KeysUnsigned { id: id() }]
        );
    }
}

/// A record of another chain at the owner of a hash fills no gap, also where its next hash is the right one
/// and a stray record keeps the count of the first chain.
#[test]
fn a_record_of_another_chain_fills_no_gap() {
    let source = zone(SOURCE);
    let with = |chains: &[CopyChain]| {
        let mut records = signed_copy(&source, chains, 1);
        let at = owner("www.example.test", &[1]);
        let is = |record: &&mut Record<'static>| {
            record.name == at && record.record_type() == RecordType::NSEC3
        };
        let record = records.iter_mut().find(is).expect("a record");
        let mut stray = record.clone();
        stray.name = name("00000000000000000000000000000000.example.test");
        let RData::Nsec3(nsec3) = &record.rdata else {
            unreachable!()
        };
        let next = nsec3.next_hashed_owner_name().to_vec();
        let types = nsec3.type_bit_maps().clone();
        let other = Nsec3::new(Nsec3Hash::SHA1, 0, 0, vec![2], next, types);
        record.rdata = RData::Nsec3(other.expect("a record"));
        records.extend(crate::fixtures::signed_records(&source, vec![stray], 1, 1));
        records
    };
    assert_eq!(faults(with(&[hashed(&[1], 0)])), [gap("www.example.test")]);
    let copy = copy_of(with(&[hashed(&[1], 0), hashed(&[2], 0)])).expect("a copy");
    let Chain::Nsec3(hashes) = &copy.zone().signed().expect("a form").chain else {
        panic!("NSEC");
    };
    assert_eq!(hashes.salt, [2]);
}

/// The warnings of a signed form come before the other ones, so the bound leaves none of them out.
#[test]
fn the_warnings_of_the_signed_form_are_kept() {
    let mut text = String::from(SOURCE);
    text.push_str("alias IN CNAME www\n");
    let copied = zone(&text);
    let mut records = signed_copy(&copied, &[CopyChain::Nsec], 1);
    let mx = |at: usize| {
        let ttl = Ttl::new(900).expect("a lifetime");
        let rdata = RData::Mx {
            preference: u16::try_from(at).expect("a number"),
            exchange: name("alias.example.test"),
        };
        Record::new(name("www.example.test"), Class::IN, ttl, rdata)
    };
    records.extend((0..200).map(mx));
    // A delegation with no glue gives its warning while the source compiles, before the gate.
    records.retain(|record| record.name != name("ns.plain.example.test"));
    let copy = copy_of(records).expect("a copy");
    let warnings = copy.zone().warnings();
    assert_eq!(warnings.len(), Copy::MAX_WARNINGS + 1);
    assert!(matches!(
        warnings[0],
        ZoneWarning::SetUnsigned { count: 1, .. }
    ));
    assert!(matches!(
        warnings[1],
        ZoneWarning::BitmapDiffers { count: 1, .. }
    ));
    assert!(matches!(warnings[2], ZoneWarning::NoGlue { .. }));
    assert!(matches!(warnings.last(), Some(ZoneWarning::More { .. })));
}

/// A record that a signer puts at the apex alone, or in the zone alone, is refused anywhere else.
#[test]
fn a_record_of_the_signer_at_a_wrong_place_is_refused() {
    let records = signed_copy(&zone(SOURCE), &[hashed(&[], 0)], 1);
    for (rtype, at) in [
        (RecordType::DNSKEY, "www.example.test"),
        (RecordType::NSEC3PARAM, "www.example.test"),
        (RecordType::NSEC3, "example.org"),
        (RecordType::RRSIG, "test"),
    ] {
        let mut moved = records.clone();
        let found = records.iter().find(|record| record.record_type() == rtype);
        let mut one = found.expect("a record").clone();
        one.name = name(at);
        moved.push(one);
        let refused = CopyError::OffApex {
            id: id(),
            name: name(at),
            rtype,
        };
        assert_eq!(copy_of(moved), Err(refused));
    }
}

/// Which chain gives the proofs at each step from NSEC to NSEC3 and back. A chain of NSEC3 counts from
/// the moment that the apex names it.
#[test]
fn a_chain_of_hashes_counts_from_its_nsec3param_record() {
    let source = zone(SOURCE);
    let new = hashed(&[1], 0);
    let steps: [(&[CopyChain], Denial); 7] = [
        (&[CopyChain::Nsec], Denial::Nsec),
        (&[CopyChain::Nsec, unnamed(&[1])], Denial::Nsec),
        (&[CopyChain::Nsec, new.clone()], Denial::Nsec3),
        (std::slice::from_ref(&new), Denial::Nsec3),
        (&[new.clone(), CopyChain::Nsec], Denial::Nsec3),
        (&[unnamed(&[1]), CopyChain::Nsec], Denial::Nsec),
        (&[CopyChain::Nsec], Denial::Nsec),
    ];
    let mut copy: Option<Copy> = None;
    for (serial, (chains, wanted)) in (1..).zip(steps) {
        let mut records = signed_copy(&source, chains, 1);
        let served = serial_of(&mut records, serial);
        let whole = copy_of(records).expect("a copy");
        let applied = match &copy {
            None => whole.clone(),
            Some(before) => before
                .apply_signed([&difference(before, &whole)])
                .expect("a copy"),
        };
        assert_eq!(applied, whole, "step {serial}");
        assert_eq!(whole.zone().soa().serial, served);
        assert_eq!(denial(&applied), wanted, "step {serial}");
        assert_eq!(applied.zone().warnings(), [], "step {serial}");
        let zone = applied.zone();
        let asked = name("none.example.test");
        let proof = zone.proof(&asked, &Found::Missing).expect("a proof");
        let wanted = match wanted {
            Denial::Nsec => RecordType::NSEC,
            Denial::Nsec3 => RecordType::NSEC3,
        };
        assert!(proof.records().count() > 1);
        for proven in proof.records() {
            assert_eq!(proven.record.record_type(), wanted, "step {serial}");
            assert!(!proven.signatures.is_empty());
        }
        copy = Some(applied);
    }
    // NSEC3 with no NSEC3PARAM record and nothing beside it is no chain.
    let alone = signed_copy(&source, &[unnamed(&[1])], 1);
    assert_eq!(faults(alone), [gap("example.test")]);
}

/// Give the SOA record of `records` the serial `serial`.
fn serial_of(records: &mut Records, serial: u32) -> Serial {
    let serial = Serial::new(serial);
    for record in records {
        if let RData::Soa(soa) = &mut record.rdata {
            soa.serial = serial;
        }
    }
    serial
}

/// The difference from `one` to `other`.
fn difference(one: &Copy, other: &Copy) -> Difference {
    let of = |copy: &Copy| -> HashMap<Vec<u8>, Record<'static>> {
        let rows = copy
            .received()
            .map(|record| (crate::digest::wire_form(record), record.clone()));
        rows.collect()
    };
    let (before, after) = (of(one), of(other));
    let split = |from: &HashMap<Vec<u8>, Record<'static>>, to: &HashMap<_, _>| {
        let only = from.iter().filter(|(form, _)| !to.contains_key(*form));
        let (soa, rest): (Records, Records) = only
            .map(|(_, record)| record.clone())
            .partition(|record| record.record_type() == RecordType::SOA);
        (soa[0].clone(), rest)
    };
    let (older, deleted) = split(&before, &after);
    let (newer, added) = split(&after, &before);
    Difference::new(older, newer, deleted, added).expect("a difference")
}

/// The index of the proofs has the names of the source in the order of the chain, and no record of
/// another chain and none that no name needs.
#[test]
fn the_index_holds_the_records_of_the_names_alone() {
    let source = zone(SOURCE);
    let salt = [3];
    let mut records = signed_copy(&source, &[CopyChain::Nsec, hashed(&salt, 2)], 1);
    let mut stray = records
        .iter()
        .find(|record| record.record_type() == RecordType::NSEC3)
        .expect("a record")
        .clone();
    stray.name = name("00000000000000000000000000000000.example.test");
    records.extend(crate::fixtures::signed_records(&source, vec![stray], 1, 1));
    let copy = copy_of(records).expect("a copy");
    let all = [
        "example.test",
        "deep.empty.example.test",
        "empty.example.test",
        "ns.example.test",
        "plain.example.test",
        "safe.example.test",
        "wild.example.test",
        "*.wild.example.test",
        "www.example.test",
    ];
    let mut list: Vec<HashedName> = all.iter().map(|at| hash_by(&name(at), &salt, 2)).collect();
    list.sort_unstable();
    let wanted = Chain::Nsec3(Hashes {
        salt: salt.to_vec(),
        iterations: 2,
        list,
    });
    let chain = &copy.zone().signed().expect("a form").chain;
    assert_eq!(*chain, wanted);
    let Chain::Nsec3(hashes) = chain else {
        unreachable!()
    };
    assert_eq!(hashes.list.capacity(), hashes.list.len());
}

/// The faults that put a chain out, each beside a second chain that is whole. The records come in both
/// orders, and the choice is the same.
#[test]
fn a_chain_that_is_out_leaves_the_next_one() {
    let source = zone(SOURCE);
    type Damage = fn(&mut Records);
    fn each_nsec3(records: &mut Records, change: impl Fn(&Nsec3<'static>) -> Nsec3<'static>) {
        for record in records {
            if let RData::Nsec3(nsec3) = &record.rdata
                && nsec3.salt() == [1]
            {
                record.rdata = RData::Nsec3(change(nsec3));
            }
        }
    }
    let cases: [(&str, Damage, ChainReason); 8] = [
        (
            "opt-out",
            |records| {
                each_nsec3(records, |old| {
                    nsec3_with(old, 1, old.next_hashed_owner_name())
                })
            },
            ChainReason::OptOut,
        ),
        (
            "another flag",
            |records| {
                each_nsec3(records, |old| {
                    nsec3_with(old, 2, old.next_hashed_owner_name())
                })
            },
            ChainReason::Unsupported,
        ),
        (
            "a long next hash",
            |records| each_nsec3(records, |old| nsec3_with(old, 0, &[1; 21])),
            ChainReason::Unsupported,
        ),
        (
            "no records",
            |records| {
                records.retain(
                    |record| !matches!(&record.rdata, RData::Nsec3(old) if old.salt() == [1]),
                );
            },
            ChainReason::TooFew,
        ),
        (
            "a flag of the parameters",
            |records| parameters(records, Nsec3Hash::SHA1, 1, 0),
            ChainReason::Unsupported,
        ),
        (
            "another algorithm",
            |records| parameters(records, Nsec3Hash::new(2), 0, 0),
            ChainReason::Unsupported,
        ),
        (
            "too many iterations",
            |records| parameters(records, Nsec3Hash::SHA1, 0, 151),
            ChainReason::Unsupported,
        ),
        (
            "a next hash that jumps",
            |records| each_nsec3(records, |old| nsec3_with(old, 0, &[1; 20])),
            // The name with the smallest hash.
            ChainReason::Gap {
                name: smallest(&[1]),
            },
        ),
    ];
    for (what, damage, fault) in cases {
        let mut one = signed_copy(&source, &[hashed(&[1], 0)], 1);
        damage(&mut one);
        assert_eq!(faults(one), std::slice::from_ref(&fault), "{what}");
        for chains in [
            [hashed(&[1], 0), hashed(&[2], 0)],
            [hashed(&[1], 0), CopyChain::Nsec],
        ] {
            let mut records = signed_copy(&source, &chains, 1);
            damage(&mut records);
            let copy = copy_of(records.clone()).expect("a copy");
            records.reverse();
            assert_eq!(copy_of(records).as_ref(), Ok(&copy), "{what}");
            match &copy.zone().signed().expect("a form").chain {
                Chain::Nsec3(hashes) => assert_eq!(hashes.salt, [2], "{what}"),
                Chain::Nsec(_) => assert_eq!(chains[1], CopyChain::Nsec, "{what}"),
            }
        }
    }
}

/// The name of [`SOURCE`] with the smallest hash by `salt`.
fn smallest(salt: &[u8]) -> Name<'static> {
    let source = zone(SOURCE);
    let keys = crate::sign::nsec3::keys(&source);
    keys.map(|key| name_of(key))
        .min_by_key(|name| hash_by(name, salt, 0))
        .expect("a name")
}

/// Change the NSEC3PARAM record with the salt 1.
fn parameters(records: &mut Records, algorithm: Nsec3Hash, flags: u8, iterations: u16) {
    for record in records {
        if let RData::Nsec3Param(param) = &record.rdata
            && param.salt() == [1]
        {
            let param = Nsec3Param::new(algorithm, flags, iterations, param.salt().to_vec());
            record.rdata = RData::Nsec3Param(param.expect("parameters"));
        }
    }
}

/// A set of NSEC3 records with two forms of parameters puts both chains out, and the choice goes on.
#[test]
fn chains_that_share_an_owner_are_out_and_a_third_one_wins() {
    let source = zone(SOURCE);
    let share = |chains: &[CopyChain]| {
        let mut records = signed_copy(&source, chains, 1);
        // A record of the second chain at an owner of the first.
        let of = |salt: u8| {
            let is = |record: &&Record<'static>| match &record.rdata {
                RData::Nsec3(nsec3) => nsec3.salt() == [salt],
                _ => false,
            };
            records.iter().find(is).expect("a record").clone()
        };
        let (at, mut moved) = (of(1).name, of(2));
        moved.name = at;
        records.push(moved);
        records
    };
    let (one, two, three) = (hashed(&[1], 0), hashed(&[2], 0), hashed(&[3], 0));
    let shared = ChainReason::SharedOwner;
    assert_eq!(
        faults(share(&[one.clone(), two.clone()])),
        [shared.clone(), shared]
    );
    let copy = copy_of(share(&[one, two, three])).expect("a copy");
    let Chain::Nsec3(hashes) = &copy.zone().signed().expect("a form").chain else {
        panic!("NSEC");
    };
    assert_eq!(hashes.salt, [3]);
}

/// A refusal keeps the first five faults.
#[test]
fn a_refusal_names_five_chains_at_most() {
    let source = zone(SOURCE);
    let chains: Vec<CopyChain> = (0..7).map(|salt| hashed(&[salt], 151)).collect();
    let records = signed_copy(&source, &chains, 1);
    assert_eq!(faults(records.clone()), vec![ChainReason::Unsupported; 5]);
    let refused = copy_of(records).expect_err("a refusal").to_string();
    assert_eq!(
        refused
            .matches("NSEC3: this server does not support")
            .count(),
        5,
        "{refused}"
    );
}

/// The bounds of the iterations and of the salt.
#[test]
fn the_most_iterations_and_the_longest_salt_are_taken() {
    let source = zone(SOURCE);
    for (chain, taken) in [
        (hashed(&[], 0), true),
        (hashed(&[5; 255], 0), true),
        (hashed(&[5; 255], 150), true),
        (hashed(&[], 150), true),
        (hashed(&[], 151), false),
    ] {
        let records = signed_copy(&source, std::slice::from_ref(&chain), 1);
        let copy = copy_of(records);
        assert_eq!(copy.is_ok(), taken, "{chain:?}");
        if let Ok(copy) = copy {
            assert_eq!(read_back(&copy), copy);
            let asked = name("none.example.test");
            assert!(copy.zone().proof(&asked, &Found::Missing).is_ok());
        }
    }
}

/// NSEC has no record for a wildcard that only names below it make, so no proof for an answer from it.
/// NSEC3 has one.
#[test]
fn an_empty_wildcard_needs_nsec3() {
    let source = zone(&format!("{SOURCE}a.*.none IN A 192.0.2.9\n"));
    let chain = signed_copy(&source, &[hashed(&[], 0)], 1);
    assert!(copy_of(chain).is_ok());
    // Each name with data has its NSEC record.
    let owners = [
        ("example.test", &[RecordType::SOA, RecordType::NS][..]),
        ("deep.empty.example.test", &[RecordType::A]),
        ("a.*.none.example.test", &[RecordType::A]),
        ("ns.example.test", &[RecordType::A]),
        ("plain.example.test", &[RecordType::NS]),
        ("safe.example.test", &[RecordType::NS, RecordType::DS]),
        ("*.wild.example.test", &[RecordType::A]),
        ("www.example.test", &[RecordType::A, RecordType::TXT]),
    ];
    let mut records = signed_copy(&source, &[], 1);
    records.extend(crate::fixtures::signed_records(
        &source,
        ring(&owners),
        1,
        1,
    ));
    let wildcard = name("*.none.example.test");
    assert_eq!(
        faults(records),
        [ChainReason::EmptyWildcard { name: wildcard }]
    );
}

/// The chain of `source` by `hash`, a function of the test, with the number of the calls.
fn choose_by(
    copy: &Copy,
    hash: impl Fn(&Name<'_>) -> HashedName,
) -> (Result<Chain, CopyError>, usize) {
    let zone = copy.zone();
    let calls = Cell::new(0);
    let counted = |name: &Name<'_>, _: &[u8], _: u16| {
        calls.set(calls.get() + 1);
        hash(name)
    };
    let signed = zone.signed().expect("a form");
    let chosen = zone.choose(signed, &zone.needed(), counted);
    (chosen.map(|(chain, _)| chain), calls.get())
}

/// Two names with one hash put the chain out before a successor is compared.
#[test]
fn two_names_with_one_owner_are_out() {
    let records = signed_copy(&zone(SOURCE), &[hashed(&[], 0)], 1);
    let copy = copy_of(records).expect("a copy");
    let (chosen, _) = choose_by(&copy, |name| match name.label_count() {
        3 => hash_by(&super::super::name_of(&key_of(name)), &[], 0),
        _ => [0; 20],
    });
    let Err(CopyError::NoChain { faults, .. }) = chosen else {
        panic!("{chosen:?}");
    };
    assert_eq!(faults[0].reason, ChainReason::SharedOwner);
}

/// The work of the choice: a chain with too few signed records is not hashed at all, and all the chains
/// together hash one name at most for each signed owner of an NSEC3 record. The bitmaps are compared once,
/// for the chain that is whole.
#[test]
fn a_chain_is_hashed_only_where_it_can_be_whole() {
    let source = zone(SOURCE);
    let names = 9;
    let chains: Vec<CopyChain> = (0..100).map(|salt| hashed(&[salt], 0)).collect();
    let mut records = signed_copy(&source, &chains, 1);
    records.extend(ring_of_nsec(&source));
    // Nothing is damaged: the first one wins.
    let compared = |records: Records| {
        COMPARED.set(0);
        let copy = copy_of(records).expect("a copy");
        (copy, COMPARED.get())
    };
    let (copy, count) = compared(records.clone());
    assert_eq!(count, names);
    assert_eq!(choose_by_real(&copy).1, names);
    // The next hash of each record with the largest hash is wrong, so each chain fails at its last name.
    let mut last: HashMap<Vec<u8>, Name<'static>> = HashMap::new();
    for record in &records {
        if let RData::Nsec3(nsec3) = &record.rdata {
            let held = last
                .entry(nsec3.salt().to_vec())
                .or_insert_with(|| record.name.clone());
            if record.name.canonical_cmp(held) == Ordering::Greater {
                *held = record.name.clone();
            }
        }
    }
    let mut late = records.clone();
    for record in &mut late {
        if let RData::Nsec3(nsec3) = &record.rdata
            && last[nsec3.salt()] == record.name
        {
            record.rdata = RData::Nsec3(nsec3_with(nsec3, 0, &[0; 20]));
        }
    }
    let (copy, count) = compared(late);
    assert_eq!(denial(&copy), Denial::Nsec);
    // The two empty names have no NSEC record.
    assert_eq!(count, names - 2);
    assert_eq!(choose_by_real(&copy).1, 100 * names);
    // One signature of each chain is gone.
    let short = without(&records, |record| {
        is_over(record, RecordType::NSEC3) && last.values().any(|name| *name == record.name)
    });
    let (copy, count) = compared(short);
    assert_eq!(denial(&copy), Denial::Nsec);
    assert_eq!(count, names - 2);
    assert_eq!(choose_by_real(&copy).1, 0);
}

fn ring_of_nsec(source: &Zone) -> Records {
    crate::fixtures::signed_chain(source, 1, 1)
}

/// [`choose_by`] with the hash of each chain.
fn choose_by_real(copy: &Copy) -> (Result<Chain, CopyError>, usize) {
    let zone = copy.zone();
    let calls = Cell::new(0);
    let counted = |name: &Name<'_>, salt: &[u8], iterations: u16| {
        calls.set(calls.get() + 1);
        hash_by(name, salt, iterations)
    };
    let signed = zone.signed().expect("a form");
    let chosen = zone.choose(signed, &zone.needed(), counted);
    (chosen.map(|(chain, _)| chain), calls.get())
}

/// Change the types that the record of the chain at `at` names.
fn change_types(records: &mut Records, at: &Name<'_>, change: impl Fn(&mut Vec<RecordType>)) {
    let with = |types: &TypeBitmap<'static>| {
        let mut types: Vec<RecordType> = types.types().collect();
        change(&mut types);
        TypeBitmap::from_types(&types)
    };
    let mut changed = 0;
    for record in records.iter_mut().filter(|record| record.name == *at) {
        let rdata = match &record.rdata {
            RData::Nsec(nsec) => RData::Nsec(Nsec {
                next_domain_name: nsec.next_domain_name.clone(),
                type_bit_maps: with(&nsec.type_bit_maps),
            }),
            RData::Nsec3(nsec3) => {
                let next = nsec3.next_hashed_owner_name().to_vec();
                let salt = nsec3.salt().to_vec();
                let types = with(nsec3.type_bit_maps());
                let nsec3 = Nsec3::new(Nsec3Hash::SHA1, 0, nsec3.iterations(), salt, next, types);
                RData::Nsec3(nsec3.expect("a record"))
            }
            _ => continue,
        };
        record.rdata = rdata;
        changed += 1;
    }
    assert_eq!(changed, 1);
}

/// A bitmap that contradicts the zone gives one warning, and the octets of the proof stay as they came.
/// A habit of a signer that changes no answer gives none.
#[test]
fn a_bitmap_that_contradicts_the_zone_gives_a_warning() {
    use RecordType as T;
    type Change = fn(&mut Vec<RecordType>);
    let source = zone(SOURCE);
    let rows: [(&str, Change, bool); 18] = [
        ("www", |types| types.push(T::MX), true),
        ("www", |types| types.push(T::new(65_280)), true),
        ("www", |types| types.retain(|rtype| *rtype != T::TXT), true),
        ("@", |types| types.retain(|rtype| *rtype != T::DNSKEY), true),
        ("@", |types| types.push(T::DS), true),
        ("safe", |types| types.retain(|rtype| *rtype != T::DS), true),
        ("plain", |types| types.push(T::DS), true),
        ("plain", |types| types.retain(|rtype| *rtype != T::NS), true),
        ("plain", |types| types.push(T::SOA), true),
        ("empty", |types| types.push(T::A), true),
        // A question for NSEC there gets "no such type".
        ("www", |types| types.push(T::NSEC), true),
        ("empty", |types| types.push(T::NSEC), true),
        (
            "www",
            |types| types.retain(|rtype| *rtype != T::RRSIG),
            false,
        ),
        // The name has no record at all, so its bitmap is empty.
        ("empty", |types| types.push(T::RRSIG), true),
        // A question for NSEC3 gets "no such type" at each name.
        ("www", |types| types.push(T::NSEC3), true),
        // A validator takes no referral and no denial from a delegation with a CNAME.
        ("plain", |types| types.push(T::CNAME), true),
        ("plain", |types| types.push(T::A), false),
        ("plain", |types| types.push(T::NSEC), false),
    ];
    for kind in [CopyChain::Nsec, hashed(&[], 0)] {
        let nsec = kind == CopyChain::Nsec;
        let clean = signed_copy(&source, std::slice::from_ref(&kind), 1);
        for (at, (relative, change, warns)) in rows.iter().enumerate() {
            let full = match *relative {
                "@" => String::from("example.test"),
                relative => format!("{relative}.example.test"),
            };
            // With NSEC an empty name has no record, and each other name has an NSEC record.
            if nsec && *relative == "empty" {
                continue;
            }
            let warns = *warns && !(nsec && at == 10);
            let mut records = clean.clone();
            let place = match nsec {
                true => name(&full),
                false => owner(&full, &[]),
            };
            change_types(&mut records, &place, change);
            let copy = copy_of(records.clone()).expect("a copy");
            let warning = ZoneWarning::BitmapDiffers {
                id: id(),
                name: name(&full),
                count: 1,
            };
            let wanted: Vec<_> = warns.then_some(warning).into_iter().collect();
            assert_eq!(copy.zone().warnings(), wanted, "row {at} {kind:?}");
            assert_eq!(forms(copy.received()), forms(&records), "row {at}");
        }
        // More than one: the first in canonical order, and the count.
        let mut records = clean.clone();
        for at in ["www.example.test", "ns.example.test", "example.test"] {
            let place = match nsec {
                true => name(at),
                false => owner(at, &[]),
            };
            change_types(&mut records, &place, |types| types.push(T::MX));
        }
        let copy = copy_of(records).expect("a copy");
        let first = ZoneWarning::BitmapDiffers {
            id: id(),
            name: name("example.test"),
            count: 3,
        };
        assert_eq!(copy.zone().warnings(), [first]);
    }
    // The NSEC records of a zone that proves with NSEC3 are in the overlay, so a bit for NSEC is right,
    // and one that is not there is right too.
    let both = signed_copy(&source, &[CopyChain::Nsec, hashed(&[], 0)], 1);
    for with_bit in [true, false] {
        let mut records = both.clone();
        if with_bit {
            let place = owner("www.example.test", &[]);
            change_types(&mut records, &place, |types| types.push(T::NSEC));
        }
        let copy = copy_of(records).expect("a copy");
        assert_eq!(copy.zone().warnings(), [], "{with_bit}");
    }
}

/// Names in capital letters are the same names.
#[test]
fn a_copy_keeps_the_case_of_its_primary() {
    let loud = |name: &Name<'static>| Name::from_text(&name.to_string().to_uppercase()).unwrap();
    for kind in [CopyChain::Nsec, hashed(&[4], 1)] {
        let mut records = signed_copy(&zone(SOURCE), &[kind], 1);
        for record in &mut records {
            record.name = loud(&record.name);
            if let RData::Nsec(nsec) = &mut record.rdata {
                nsec.next_domain_name = loud(&nsec.next_domain_name);
            }
        }
        let copy = copy_of(records.clone()).expect("a copy");
        assert_eq!(copy.zone().warnings(), []);
        assert_eq!(forms(copy.received()), forms(&records));
        assert_eq!(read_back(&copy), copy);
    }
}

/// A chain that breaks in one difference and closes in the next is taken, because the end alone is
/// judged. A list that ends in the break is refused, and the copy before it stays.
#[test]
fn a_chain_can_break_between_two_differences() {
    let grown = zone(&format!("{SOURCE}new IN A 192.0.2.8\n"));
    let whole = |source: &Zone, serial| {
        let mut records = signed_copy(source, &[CopyChain::Nsec], 1);
        serial_of(&mut records, serial);
        records
    };
    let first = copy_of(whole(&zone(SOURCE), 1)).expect("a copy");
    let last = copy_of(whole(&grown, 3)).expect("a copy");
    // The step between has the new name with no record of the chain.
    let new = name("new.example.test");
    let is_new =
        |record: &Record<'static>| record.name == new && record.record_type() == RecordType::A;
    let address = last
        .received()
        .find(|record| is_new(record))
        .expect("a record")
        .clone();
    let soa = |serial| {
        let records = whole(&grown, serial);
        let soa = records
            .into_iter()
            .find(|record| record.record_type() == RecordType::SOA);
        soa.expect("a SOA record")
    };
    let break_it = Difference::new(soa(1), soa(2), vec![], vec![address]).expect("a difference");
    let refused = first.apply_signed([&break_it]);
    assert!(
        matches!(
            refused,
            Err(crate::copy::CopyApplyError::Refused(
                CopyError::NoChain { .. }
            ))
        ),
        "{refused:?}"
    );
    let rest = difference(&first, &last);
    let deleted = rest.deleted().to_vec();
    let added: Records = rest
        .added()
        .iter()
        .filter(|record| !is_new(record))
        .cloned()
        .collect();
    let close_it = Difference::new(soa(2), soa(3), deleted, added).expect("a difference");
    let applied = first.apply_signed([&break_it, &close_it]).expect("a copy");
    assert_eq!(applied, last);
    // Signatures alone.
    let mut renewed = signed_copy(&grown, &[CopyChain::Nsec], 9);
    serial_of(&mut renewed, 4);
    let renewed = copy_of(renewed).expect("a copy");
    let applied = last
        .apply_signed([&difference(&last, &renewed)])
        .expect("a copy");
    assert_eq!(applied, renewed);
    assert!(matches!(
        last.apply([&difference(&last, &renewed)]),
        Err(crate::copy::CopyApplyError::Refused(
            CopyError::Signed { .. }
        ))
    ));
}

/// The bound of the records counts the ones of the signer.
#[test]
fn the_bound_of_the_records_counts_the_signer() {
    let source = zone(SOURCE);
    let mut records = signed_copy(&source, &[CopyChain::Nsec], 1);
    // Signatures over nothing, which stay in the copy and in no answer.
    let filler = |at: usize| {
        let signature = Rrsig::new(
            RecordType::TXT,
            dns_proto::Algorithm::ED25519,
            2,
            300,
            2,
            1,
            1,
            name("example.test"),
            at.to_be_bytes().to_vec(),
        );
        let ttl = Ttl::new(300).expect("a lifetime");
        Record::new(
            name("ns.example.test"),
            Class::IN,
            ttl,
            RData::Rrsig(signature),
        )
    };
    records.extend((records.len()..MAX_RECORDS).map(filler));
    assert_eq!(records.len(), MAX_RECORDS);
    let copy = copy_of(records.clone()).expect("a copy");
    assert_eq!(copy.received().count(), MAX_RECORDS);
    records.push(filler(MAX_RECORDS));
    let refused = CopyError::Zone(ZoneError::TooManyRecords {
        id: id(),
        records: MAX_RECORDS + 1,
        limit: MAX_RECORDS,
    });
    assert_eq!(copy_of(records), Err(refused));
}

/// A signed copy has at most 144 MiB in wire form. The transfer of an unsigned one is not bound by it.
#[test]
fn the_bound_of_the_octets_is_for_a_signed_copy() {
    // 60,000 octets in each record.
    let long = |at: usize| {
        let ttl = Ttl::new(300).expect("a lifetime");
        let mut octets = at.to_be_bytes().to_vec();
        octets.resize(60_000, 0);
        let rtype = RecordType::new(65_280);
        let rdata = RData::parse(&octets, rtype, 0..octets.len())
            .expect("data")
            .into_owned();
        Record::new(name("ns.example.test"), Class::IN, ttl, rdata)
    };
    let source = zone(SOURCE);
    let size = |records: &Records| records.iter().map(Record::wire_len).sum::<usize>();
    let mut plain: Records = source.holds().cloned().collect();
    let mut signed = signed_copy(&source, &[CopyChain::Nsec], 1);
    let fits = (Copy::MAX_SIGNED_OCTETS - size(&signed)) / long(0).wire_len();
    plain.extend((0..=fits).map(long));
    signed.extend((0..fits).map(long));
    assert!(copy_of(signed.clone()).is_ok());
    signed.push(long(fits));
    let octets = size(&signed);
    let refused = CopyError::TooLarge {
        id: id(),
        octets,
        limit: Copy::MAX_SIGNED_OCTETS,
    };
    assert_eq!(copy_of(signed.clone()), Err(refused));
    assert!(copy_of(plain).is_ok());
    // The bound comes before the source compiles: this one breaks a rule of a zone too.
    let ttl = Ttl::new(300).expect("a lifetime");
    let alias = RData::Cname(name("www.example.test"));
    signed.push(Record::new(name("ns.example.test"), Class::IN, ttl, alias));
    let Err(CopyError::TooLarge { .. }) = copy_of(signed.clone()) else {
        panic!("the source compiled first");
    };
    signed.retain(|record| record.record_type() != RecordType::new(65_280));
    let Err(CopyError::Zone(_)) = copy_of(signed) else {
        panic!("no fault in the source");
    };
}

/// The lifetime of a denial: the smallest of the set, its signatures and the negative SOA. The copy,
/// its file and its transfer keep the ones that came.
#[test]
fn a_denial_lives_for_the_shortest_of_its_lifetimes() {
    let source = zone(SOURCE);
    let ttl = |seconds| Ttl::new(seconds).expect("a lifetime");
    for kind in [CopyChain::Nsec, hashed(&[], 0)] {
        for (set, over, wanted) in [
            (900, 900, 300),
            (300, 300, 300),
            (900, 60, 60),
            (60, 900, 60),
        ] {
            let mut records = signed_copy(&source, std::slice::from_ref(&kind), 1);
            for record in &mut records {
                let rtypes = [RecordType::NSEC, RecordType::NSEC3];
                if rtypes.contains(&record.record_type()) {
                    record.ttl = ttl(set);
                } else if rtypes.iter().any(|rtype| is_over(record, *rtype)) {
                    record.ttl = ttl(over);
                }
            }
            let copy = copy_of(records.clone()).expect("a copy");
            assert_eq!(forms(copy.received()), forms(&records));
            assert_eq!(forms(copy.zone().served_records()), forms(&records));
            let zone = copy.zone();
            let proof = zone.proof(&name("none.example.test"), &Found::Missing);
            let proof = proof.expect("a proof");
            for proven in proof.records() {
                let held = std::slice::from_ref(proven.record);
                assert_eq!(zone.denial_set_ttl(held, proven.signatures), ttl(wanted));
            }
            if kind == CopyChain::Nsec {
                // The set that a wildcard gives has it already.
                let Found::Made(made) =
                    zone.look_up(&name("x.wild.example.test"), RecordType::NSEC)
                else {
                    panic!("no NSEC record");
                };
                assert_eq!(made[0].ttl, ttl(wanted));
            }
        }
    }
}

fn verified(outcome: &crate::zonemd::ZonemdOutcome) -> bool {
    matches!(outcome, crate::zonemd::ZonemdOutcome::Verified { .. })
}

/// A set at two lifetimes goes out at the lowest one, so a secondary below that checks ZONEMD refuses
/// what it gets. Two lifetimes of the signatures over the ZONEMD set change nothing, because the digest
/// leaves them out.
#[test]
fn a_copy_of_a_copy_fails_its_zonemd_where_a_set_had_two_lifetimes() {
    use crate::zonemd::{HashAlgorithm, Scheme, simple_digest, verify};
    let source = zone(SOURCE);
    let second = |records: &mut Records, covered: RecordType, at: &str| {
        let at = name(at);
        let is = |record: &&Record<'static>| record.name == at && is_over(record, covered);
        let mut other = records.iter().find(is).expect("a signature").clone();
        other.ttl = Ttl::new(60).expect("a lifetime");
        let RData::Rrsig(rrsig) = &other.rdata else {
            unreachable!()
        };
        other.rdata = RData::Rrsig(Rrsig::new(
            covered,
            rrsig.algorithm(),
            rrsig.labels(),
            rrsig.original_ttl(),
            rrsig.signature_expiration(),
            rrsig.signature_inception(),
            2,
            rrsig.signer_name().clone(),
            vec![3; 64],
        ));
        records.push(other);
    };
    for (covered, at, right) in [
        (None, "", true),
        (Some(RecordType::A), "www.example.test", false),
        (Some(RecordType::ZONEMD), "example.test", true),
    ] {
        let mut records = signed_copy(&source, &[hashed(&[], 0)], 1);
        let apex = name("example.test");
        let rtype = RecordType::ZONEMD;
        change_types(&mut records, &owner("example.test", &[]), |types| {
            types.push(rtype)
        });
        let soa = records
            .iter()
            .find(|record| record.record_type() == RecordType::SOA);
        let RData::Soa(soa) = &soa.expect("a SOA record").rdata else {
            unreachable!()
        };
        let serial = soa.serial;
        let zonemd = |digest: Vec<u8>| {
            let ttl = Ttl::new(900).expect("a lifetime");
            let mut octets = serial.value().to_be_bytes().to_vec();
            octets.extend([Scheme::Simple.value(), HashAlgorithm::Sha384.value()]);
            octets.extend(digest);
            let rdata = RData::parse(&octets, rtype, 0..octets.len()).expect("data");
            Record::new(apex.clone(), Class::IN, ttl, rdata.into_owned())
        };
        let made = crate::fixtures::signed_records(&source, vec![zonemd(vec![0; 48])], 1, 1);
        let place = records.len();
        records.extend(made);
        if let Some(covered) = covered {
            second(&mut records, covered, at);
        }
        let digest = simple_digest(&apex, &records, HashAlgorithm::Sha384);
        let at = (place..records.len()).find(|at| records[*at].record_type() == rtype);
        records[at.expect("the ZONEMD record")] = zonemd(digest);
        assert!(verified(&verify(&apex, &records)));
        let copy = copy_of(records).expect("a copy");
        assert!(verified(&copy.verify_zonemd()));
        // The warning comes where the server below refuses the copy, and nowhere else.
        let mixed = copy.zone().warnings().iter();
        let mixed = mixed.filter(|warning| matches!(warning, ZoneWarning::MixedLifetimes { .. }));
        assert_eq!(mixed.count(), usize::from(!right), "{covered:?}");
        let below: Records = copy.zone().served_records().cloned().collect();
        let below = copy_of(below).expect("a copy");
        assert_eq!(verified(&below.verify_zonemd()), right, "{covered:?}");
    }
}
