//! The answers from the copy of a zone that another server signs, read from the octets that a client
//! gets. The zones of `crates/zone/tests/data/signed` come from the RFCs and from BIND, so no signer of
//! this repository has a part in them. The zones with two chains, and the drawn ones, have the
//! signatures of a key of these tests: they show what this server does with such records, and not that
//! another signer makes them so.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/signed_zone.rs"]
mod signed_zone;

use dns_proto::{Ds, Message, Nsec3, RData, Rcode, Record, RecordType, Rrsig, Ttl, TypeBitmap};
use pipeline::Transport;
use resolver::ZoneKeys;
use signed_zone::{
    CLEAR, DO, NOW, Server, TestKey, Took, anchor_of, judge, keys_of, lines, name, plain, query,
    serve,
};
use zone::copy::Copy;
use zone::fixtures::{CopyChain, generic_records, signed_copy};
use zone::sign::ZoneKey;
use zone::signed_file::Denial;
use zone::{Zone, ZoneId, ZoneWarning};

const RFC4035: &str = include_str!("../../zone/tests/data/signed/rfc4035.zone");
const NSEC: &str = include_str!("../../zone/tests/data/signed/nsec.zone");
const NSEC3: &str = include_str!("../../zone/tests/data/signed/nsec3.zone");

type Records = Vec<Record<'static>>;

/// The zone of the copy that a transfer of `records` gives.
fn copy_of(records: Records) -> Zone {
    let soa = records
        .iter()
        .find(|record| record.record_type() == RecordType::SOA)
        .expect("a SOA record");
    let apex = soa.name.clone();
    Copy::whole_signed(ZoneId::new("copy").unwrap(), apex, records)
        .expect("a copy")
        .into_zone()
}

/// The keys of `zone` as a validator that trusts its key-signing key has them.
fn keys(zone: &Zone) -> ZoneKeys {
    keys_of(zone, &anchor(zone))
}

fn anchor(zone: &Zone) -> dns_proto::Dnskey<'static> {
    let zone::Found::Data(set) = zone.look_up(zone.apex(), RecordType::DNSKEY) else {
        panic!("no DNSKEY set");
    };
    let entry = |record: &Record<'static>| match &record.rdata {
        RData::Dnskey(key) if key.flags().value() == 257 => Some(key.clone()),
        _ => None,
    };
    set.iter().find_map(entry).expect("a key-signing key")
}

/// A question for each kind of answer, and what a validator takes from it.
fn questions() -> Vec<(&'static str, RecordType, Took)> {
    use RecordType as T;
    vec![
        ("example.test", T::SOA, Took::Data),
        ("example.test", T::NS, Took::Data),
        ("example.test", T::DNSKEY, Took::Data),
        ("example.test", T::MX, Took::Data),
        ("mail.example.test", T::AAAA, Took::Data),
        ("MAIL.example.TEST", T::A, Took::Data),
        ("www.example.test", T::A, Took::Data),
        ("www.example.test", T::CNAME, Took::Data),
        ("old.example.test", T::DNAME, Took::Data),
        ("unknown.example.test", T::new(65_280), Took::Data),
        ("signed.example.test", T::DS, Took::Data),
        ("plain.example.test", T::DS, Took::NoData),
        ("mail.example.test", T::TXT, Took::NoData),
        ("example.test", T::A, Took::NoData),
        ("empty.example.test", T::A, Took::NoData),
        ("a.b.wild.example.test", T::TXT, Took::Wildcard),
        ("a.wild.example.test", T::A, Took::NoData),
        ("a.b.wild.example.test", T::A, Took::NoData),
        ("none.example.test", T::A, Took::NoName),
        ("a.none.example.test", T::A, Took::NoName),
        ("x.signed.example.test", T::A, Took::SignedReferral),
        ("x.plain.example.test", T::A, Took::UnsignedReferral),
    ]
}

/// Hold `zone` to each of [`questions`], and give the types of the records of denial that went out.
fn hold(zone: &Zone, what: &str) -> Vec<RecordType> {
    let validator = keys(zone);
    let server = Server::serving(vec![zone.clone()]);
    let mut denials = Vec::new();
    for (asked, qtype, wanted) in questions() {
        let reply = server.whole(asked, qtype, DO);
        assert!(!reply.flags.authentic_data(), "{asked} {qtype} {what}");
        let took = judge(&reply, &name(asked), qtype, &validator);
        assert_eq!(
            took,
            Ok(wanted),
            "{asked} {qtype} {what}: {:?}",
            lines(&reply.authorities)
        );
        denials.extend(
            reply
                .authorities
                .iter()
                .map(Record::record_type)
                .filter(|rtype| [RecordType::NSEC, RecordType::NSEC3].contains(rtype)),
        );
    }
    denials.sort_unstable();
    denials.dedup();
    denials
}

/// Each kind of answer from the zones that BIND signed is valid, with NSEC and with NSEC3 by a salt and
/// iterations.
#[test]
fn a_validator_takes_each_answer_of_a_copy_that_bind_signed() {
    for (text, denial) in [(NSEC, RecordType::NSEC), (NSEC3, RecordType::NSEC3)] {
        let zone = copy_of(generic_records(text));
        assert_eq!(zone.warnings(), []);
        assert_eq!(hold(&zone, "of BIND"), [denial]);
    }
}

/// The examples of RFC 4035 appendix B from the zone of appendix A, with the signatures of the RFC. This
/// server puts no NS set of the apex beside a positive answer.
#[test]
fn a_copy_gives_the_examples_of_rfc_4035() {
    use RecordType as T;
    const SOA: [&str; 2] = ["example SOA", "example RRSIG SOA"];
    let records = generic_records(RFC4035);
    let server = Server::serving(vec![copy_of(records.clone())]);
    type Row = (
        &'static str,
        RecordType,
        Rcode,
        &'static [&'static str],
        bool,
        &'static [&'static str],
    );
    // The question, the answer section, whether the SOA comes, and the rest of the authority section.
    #[rustfmt::skip]
    let rows: [Row; 8] = [
        ("x.w.example", T::MX, Rcode::NOERROR,
            &["x.w.example MX", "x.w.example RRSIG MX"], false, &[]),
        ("ml.example", T::A, Rcode::NXDOMAIN, &[], true,
            &["b.example NSEC", "b.example RRSIG NSEC", "example NSEC", "example RRSIG NSEC"]),
        ("ns1.example", T::MX, Rcode::NOERROR, &[], true,
            &["ns1.example NSEC", "ns1.example RRSIG NSEC"]),
        ("mc.a.example", T::MX, Rcode::NOERROR, &[], false,
            &["a.example NS", "a.example NS", "a.example DS", "a.example RRSIG DS"]),
        ("mc.b.example", T::MX, Rcode::NOERROR, &[], false,
            &["b.example NS", "b.example NS", "b.example NSEC", "b.example RRSIG NSEC"]),
        ("a.z.w.example", T::MX, Rcode::NOERROR,
            &["a.z.w.example MX", "a.z.w.example RRSIG MX"], false,
            &["x.y.w.example NSEC", "x.y.w.example RRSIG NSEC"]),
        ("a.z.w.example", T::AAAA, Rcode::NOERROR, &[], true,
            &["*.w.example NSEC", "*.w.example RRSIG NSEC",
              "x.y.w.example NSEC", "x.y.w.example RRSIG NSEC"]),
        ("example", T::DS, Rcode::NOERROR, &[], true,
            &["example NSEC", "example RRSIG NSEC"]),
    ];
    for (asked, qtype, rcode, answers, soa, authorities) in rows {
        let what = format!("{asked} {qtype}");
        let reply = server.whole(asked, qtype, DO);
        assert_eq!(reply.rcode(), rcode, "{what}");
        assert_eq!(lines(&reply.answers), answers, "{what}");
        let wanted: Vec<&str> = SOA
            .iter()
            .filter(|_| soa)
            .chain(authorities)
            .copied()
            .collect();
        assert_eq!(lines(&reply.authorities), wanted, "{what}");
        for record in reply.answers.iter().chain(&reply.authorities) {
            let of_the_rfc = records.iter().any(|held| held.rdata == record.rdata);
            assert!(of_the_rfc, "{what}: {record}");
        }
    }
}

/// The zone of the tests of this file, with a name of each kind of [`questions`].
const SOURCE: &str = "$TTL 900\n\
@ IN SOA ns admin 7 3600 600 604800 300\n\
@ IN NS ns\n\
@ IN MX 10 mail\n\
ns IN A 192.0.2.1\n\
mail IN A 192.0.2.2\n\
mail IN AAAA 2001:db8::2\n\
www IN CNAME mail\n\
*.wild IN TXT \"from a wildcard\"\n\
deep.empty IN A 192.0.2.3\n\
unknown IN TYPE65280 \\# 4 01020304\n\
signed IN NS ns.signed\n\
signed IN DS 12345 13 2 000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F\n\
ns.signed IN A 192.0.2.4\n\
plain IN NS ns.plain\n\
ns.plain IN A 192.0.2.5\n\
old IN DNAME new\n";

fn hashed(salt: &[u8], iterations: u16, named: bool) -> CopyChain {
    CopyChain::Nsec3 {
        salt: salt.to_vec(),
        iterations,
        named,
    }
}

/// The transfer of `source` with `chains`, each set signed by `key`. All names are in lower case.
fn transfer(source: &Zone, chains: &[CopyChain], key: &TestKey) -> Records {
    signed_by(signed_copy(source, chains, 1), key)
}

/// `records` with the DNSKEY record of `key`, and with a signature of it in place of each one.
fn signed_by(mut records: Records, key: &TestKey) -> Records {
    for record in &mut records {
        if record.record_type() == RecordType::DNSKEY {
            record.rdata = RData::Dnskey(key.dnskey().clone());
        }
    }
    let sets = records.clone();
    for record in &mut records {
        let RData::Rrsig(rrsig) = &record.rdata else {
            continue;
        };
        let covered = rrsig.type_covered();
        let of = |signature: Vec<u8>| {
            Rrsig::new(
                covered,
                key.dnskey().algorithm(),
                rrsig.labels(),
                rrsig.original_ttl(),
                u32::try_from(NOW).unwrap() + 86_400,
                u32::try_from(NOW).unwrap() - 86_400,
                key.dnskey().key_tag(),
                rrsig.signer_name().clone(),
                signature,
            )
        };
        // RFC 4034 section 3.1.8.1: the data with no signature, then each record in canonical order.
        let mut octets = wire_of(&RData::Rrsig(of(Vec::new())));
        let of_the_set =
            |held: &&Record<'_>| held.name == record.name && held.record_type() == covered;
        let mut set: Vec<Vec<u8>> = sets
            .iter()
            .filter(of_the_set)
            .map(|held| wire_of(&held.rdata))
            .collect();
        set.sort();
        for data in set {
            octets.extend_from_slice(record.name.wire());
            octets.extend_from_slice(&covered.value().to_be_bytes());
            octets.extend_from_slice(&[0, 1]);
            octets.extend_from_slice(&rrsig.original_ttl().to_be_bytes());
            octets.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
            octets.extend_from_slice(&data);
        }
        record.rdata = RData::Rrsig(of(key.sign(&octets).unwrap()));
    }
    records
}

fn wire_of(rdata: &RData<'_>) -> Vec<u8> {
    let mut octets = Vec::new();
    rdata.write(&mut octets);
    octets
}

fn source() -> Zone {
    plain("example.test", SOURCE).expect("a zone")
}

/// The proofs at each step of a primary that goes from NSEC to NSEC3 and back.
#[test]
fn each_step_of_a_change_of_the_chain_has_valid_answers() {
    use RecordType as T;
    let key = TestKey::ed25519(3);
    let named = hashed(&[0xab], 3, true);
    let steps: [(&[CopyChain], RecordType); 5] = [
        (&[CopyChain::Nsec], T::NSEC),
        (&[CopyChain::Nsec, hashed(&[0xab], 3, false)], T::NSEC),
        (&[CopyChain::Nsec, named.clone()], T::NSEC3),
        (std::slice::from_ref(&named), T::NSEC3),
        (&[hashed(&[0xcd; 255], 150, true)], T::NSEC3),
    ];
    for (at, (chains, wanted)) in steps.into_iter().enumerate() {
        let zone = copy_of(transfer(&source(), chains, &key));
        assert_eq!(zone.warnings(), [], "step {at}");
        assert_eq!(hold(&zone, &format!("at step {at}")), [wanted], "step {at}");
    }
}

/// Give each NSEC and NSEC3 record of `records` that `at` takes the lifetime `set`, and its signatures
/// `over`.
fn lifetimes(records: &mut Records, rtype: RecordType, set: u32, over: u32) {
    for record in records {
        let ttl = match &record.rdata {
            RData::Rrsig(rrsig) if rrsig.type_covered() == rtype => over,
            _ if record.record_type() == rtype => set,
            _ => continue,
        };
        record.ttl = Ttl::new(ttl).unwrap();
    }
}

/// Each NSEC or NSEC3 record that leaves, and each signature over it, lives for the shortest of its own
/// lifetime, the ones of its signatures and the one of the negative SOA. The Original TTL field stays.
#[test]
fn a_record_of_denial_lives_as_long_as_the_soa_at_most() {
    use RecordType as T;
    let key = TestKey::ed25519(3);
    for (set, over, wanted) in [(900, 900, 300), (900, 200, 200), (100, 900, 100)] {
        for (chains, denies) in [
            (vec![CopyChain::Nsec], T::NSEC),
            (vec![hashed(&[1], 1, true)], T::NSEC3),
            (vec![CopyChain::Nsec, hashed(&[1], 1, true)], T::NSEC3),
        ] {
            let mut records = transfer(&source(), &chains, &key);
            lifetimes(&mut records, T::NSEC, set, over);
            // The chain of the proofs is right, and the NSEC records beside it are not.
            let beside = chains.len() == 2;
            if !beside {
                lifetimes(&mut records, T::NSEC3, set, over);
            }
            let has_nsec = chains[0] == CopyChain::Nsec;
            let server = Server::serving(vec![copy_of(records.clone())]);
            let hold = |section: &[Record<'static>], rtype: RecordType, wanted: u32, what: &str| {
                let mut found = 0;
                for record in section {
                    let over = matches!(&record.rdata, RData::Rrsig(rrsig)
                        if rrsig.type_covered() == rtype);
                    if over || record.record_type() == rtype {
                        assert_eq!(record.ttl.seconds(), wanted, "{what}: {record}");
                        found += 1;
                    }
                    if let RData::Rrsig(rrsig) = &record.rdata
                        && over
                    {
                        assert_eq!(rrsig.original_ttl(), 300, "{what}");
                    }
                }
                assert!(found > 0, "{what}: no {rtype}");
            };
            for (asked, qtype) in [
                ("none.example.test", T::A),
                ("mail.example.test", T::TXT),
                ("plain.example.test", T::DS),
                ("x.plain.example.test", T::A),
                ("a.b.wild.example.test", T::TXT),
            ] {
                let reply = server.whole(asked, qtype, DO);
                let proof = if beside { 300 } else { wanted };
                hold(&reply.authorities, denies, proof, asked);
            }
            for asked in ["mail.example.test", "example.test", "a.wild.example.test"] {
                for bits in [DO, CLEAR] {
                    let reply = server.whole(asked, T::NSEC, bits);
                    if !has_nsec {
                        assert!(reply.answers.is_empty(), "{asked}");
                        continue;
                    }
                    hold(&reply.answers, T::NSEC, wanted, asked);
                    assert_eq!(reply.answers.len(), 1 + usize::from(bits.dnssec), "{asked}");
                }
            }
        }
    }
}

/// `records` without the signatures over the sets of `covered`.
fn unsigned(records: &Records, covered: RecordType) -> Records {
    let over = |record: &Record<'_>| {
        matches!(&record.rdata, RData::Rrsig(rrsig)
        if rrsig.type_covered() == covered)
    };
    records
        .iter()
        .filter(|record| !over(record))
        .cloned()
        .collect()
}

/// A DNSKEY set that is gone, with its signature still there: the copy has the warning of its keys alone,
/// and the question for the set gets a denial with its proof.
#[test]
fn a_dnskey_set_that_is_gone_is_denied_with_a_proof() {
    let key = TestKey::ed25519(3);
    for (chain, denial) in [
        (CopyChain::Nsec, RecordType::NSEC),
        (hashed(&[], 0, true), RecordType::NSEC3),
    ] {
        let mut records = signed_copy(&source(), std::slice::from_ref(&chain), 1);
        change_types(&mut records, "example.test", |types| {
            types.retain(|rtype| *rtype != RecordType::DNSKEY)
        });
        let mut records = signed_by(records, &key);
        // The keys come from the whole copy, as a validator that trusts the zone has them.
        let validator = keys(&copy_of(records.clone()));
        records.retain(|record| record.record_type() != RecordType::DNSKEY);
        let zone = copy_of(records);
        assert!(
            matches!(zone.warnings(), [ZoneWarning::KeysUnsigned { .. }]),
            "{:?}",
            zone.warnings()
        );
        assert_eq!(
            zone.signatures(zone.apex(), RecordType::DNSKEY).len(),
            1,
            "{chain:?}"
        );
        let reply = Server::serving(vec![zone]).whole("example.test", RecordType::DNSKEY, DO);
        assert_eq!(reply.rcode(), Rcode::NOERROR, "{chain:?}");
        assert!(reply.answers.is_empty(), "{chain:?}");
        let proof = |record: &Record<'_>| record.record_type() == denial;
        assert!(reply.authorities.iter().any(proof), "{chain:?}");
        let asked = name("example.test");
        let took = judge(&reply, &asked, RecordType::DNSKEY, &validator);
        assert_eq!(took, Ok(Took::NoData), "{chain:?}");
    }
}

/// Change the types that the record of denial of `at` names.
fn change_types(records: &mut Records, at: &str, change: impl Fn(&mut Vec<RecordType>)) {
    let at = name(at);
    let sha1 = |octets: &[u8]| {
        let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, octets);
        digest.as_ref().try_into()
    };
    let hash = Nsec3::hash(&at, &[], 0, sha1).unwrap();
    let hash = Nsec3::owner_of(&hash, &name("example.test")).unwrap();
    let with = |types: &TypeBitmap<'_>| {
        let mut types: Vec<_> = types.types().collect();
        change(&mut types);
        TypeBitmap::from_types(&types)
    };
    let mut changed = 0;
    for record in records {
        match &mut record.rdata {
            RData::Nsec(nsec) if record.name == at => {
                nsec.type_bit_maps = with(&nsec.type_bit_maps)
            }
            RData::Nsec3(nsec3) if record.name == hash => {
                let next = nsec3.next_hashed_owner_name().to_vec();
                let types = with(nsec3.type_bit_maps());
                *nsec3 = Nsec3::new(nsec3.hash_algorithm(), 0, 0, Vec::new(), next, types).unwrap();
            }
            _ => continue,
        }
        changed += 1;
    }
    assert_eq!(changed, 1);
}

/// A bitmap that makes a validator refuse a denial gives the warning: a CNAME at a delegation, and NSEC3 at a
/// name.
#[test]
fn a_bitmap_that_a_validator_refuses_gives_the_warning() {
    let key = TestKey::ed25519(3);
    for chain in [CopyChain::Nsec, hashed(&[], 0, true)] {
        for (at, bit, qtype) in [
            ("plain.example.test", RecordType::CNAME, RecordType::DS),
            ("mail.example.test", RecordType::NSEC3, RecordType::NSEC3),
        ] {
            let what = format!("{at} {bit} {chain:?}");
            let right = signed_copy(&source(), std::slice::from_ref(&chain), 1);
            let mut wrong = right.clone();
            change_types(&mut wrong, at, |types| types.push(bit));
            for (records, warns) in [(right, false), (wrong, true)] {
                let zone = copy_of(signed_by(records, &key));
                let differs =
                    |warning| matches!(warning, &ZoneWarning::BitmapDiffers { count: 1, .. });
                assert_eq!(zone.warnings().iter().any(differs), warns, "{what}");
                let validator = keys(&zone);
                let reply = Server::serving(vec![zone]).whole(at, qtype, DO);
                let took = judge(&reply, &name(at), qtype, &validator);
                assert_eq!(took.is_err(), warns, "{what}: {took:?}");
            }
        }
    }
}

/// A signature of another signer that stands before the right one in the copy changes no answer: the
/// reply has the right one first. The copy keeps both as they came.
#[test]
fn the_signature_of_the_zone_goes_out_first() {
    let key = TestKey::ed25519(3);
    for chain in [CopyChain::Nsec, hashed(&[], 0, true)] {
        let mut records = transfer(&source(), std::slice::from_ref(&chain), &key);
        let foreign = foreign_signatures(&records);
        records.extend(foreign);
        let zone = copy_of(records);
        assert_eq!(zone.warnings(), []);
        let stored = zone.signatures(zone.apex(), RecordType::SOA);
        assert!(!zone.is_usable(&stored[0]) && zone.is_usable(&stored[1]));
        hold(&zone, &format!("{chain:?}"));
    }
}

/// Also in the answers to ANY and the type RRSIG, behind an alias, beside the proof of a wildcard
/// alias and in the additional section, each set has the signature of the zone first.
#[test]
fn the_signature_of_the_zone_is_first_behind_each_path() {
    use RecordType as T;
    let key = TestKey::ed25519(3);
    let text = format!("{SOURCE}*.al IN CNAME mail\n");
    let source = plain("example.test", &text).expect("a zone");
    for chain in [CopyChain::Nsec, hashed(&[], 0, true)] {
        let mut records = transfer(&source, std::slice::from_ref(&chain), &key);
        let foreign = foreign_signatures(&records);
        records.extend(foreign);
        let server = Server::serving(vec![copy_of(records)]);
        for (asked, qtype) in [
            ("example.test", T::MX),
            ("example.test", T::ANY),
            ("a.b.wild.example.test", T::ANY),
            ("mail.example.test", T::RRSIG),
            ("a.b.wild.example.test", T::RRSIG),
            ("www.example.test", T::A),
            ("q.al.example.test", T::A),
            ("x.old.example.test", T::A),
        ] {
            let reply = server.whole(asked, qtype, DO);
            let what = format!("{asked} {qtype} {chain:?}");
            let mut signed = 0;
            for section in [&reply.answers, &reply.authorities, &reply.additionals] {
                let mut sets = Vec::new();
                for record in section {
                    let RData::Rrsig(rrsig) = &record.rdata else {
                        continue;
                    };
                    let set = (record.name.to_string(), rrsig.type_covered());
                    if sets.contains(&set) {
                        continue;
                    }
                    let signer = rrsig.signer_name().to_string();
                    assert_eq!(signer, "example.test.", "{what}: {record}");
                    sets.push(set);
                    signed += 1;
                }
            }
            assert!(signed > 0, "{what}");
        }
    }
}

/// A signature of another signer beside each signature of `records`, which sorts before it.
fn foreign_signatures(records: &Records) -> Records {
    records
        .iter()
        .filter_map(|record| {
            let RData::Rrsig(rrsig) = &record.rdata else {
                return None;
            };
            let mut record = record.clone();
            // The lowest algorithm sorts first.
            record.rdata = RData::Rrsig(Rrsig::new(
                rrsig.type_covered(),
                dns_proto::Algorithm::new(1),
                rrsig.labels(),
                rrsig.original_ttl(),
                rrsig.signature_expiration(),
                rrsig.signature_inception(),
                1,
                name("another.test"),
                vec![7; 64],
            ));
            Some(record)
        })
        .collect()
}

/// A set of the copy with no signature goes out as it is, as from its primary: a set of the source, one
/// that a wildcard gives and the sets of the signer. A denial keeps its proof.
#[test]
fn a_set_with_no_signature_goes_out_as_it_came() {
    use RecordType as T;
    let key = TestKey::ed25519(3);
    let nsec3 = hashed(&[], 0, true);
    for (chain, own) in [
        (vec![CopyChain::Nsec], T::NS),
        (vec![nsec3.clone()], T::NSEC3PARAM),
        // The NSEC sets beside the chain that gives the proofs.
        (vec![CopyChain::Nsec, nsec3], T::NSEC),
    ] {
        let records = transfer(&source(), &chain, &key);
        for (asked, qtype, covered, answers, proof) in [
            ("mail.example.test", T::A, T::A, 1, 0),
            ("www.example.test", T::A, T::A, 2, 0),
            ("example.test", T::DNSKEY, T::DNSKEY, 1, 0),
            ("example.test", T::NS, T::NS, 1, 0),
            ("a.b.wild.example.test", T::TXT, T::TXT, 1, 2),
            ("example.test", own, own, 1, 0),
        ] {
            let zone = copy_of(unsigned(&records, covered));
            assert!(
                matches!(
                    zone.warnings(),
                    [ZoneWarning::SetUnsigned { .. } | ZoneWarning::KeysUnsigned { .. }]
                ),
                "{:?}",
                zone.warnings()
            );
            let server = Server::serving(vec![zone]);
            for bits in [DO, CLEAR] {
                let what = format!("{asked} {qtype} {bits:?} {chain:?}");
                let reply = server.whole(asked, qtype, bits);
                assert_eq!(reply.rcode(), Rcode::NOERROR, "{what}");
                let of_the_alias = usize::from(bits.dnssec && asked.starts_with("www."));
                assert_eq!(reply.answers.len(), answers + of_the_alias, "{what}");
                // The alias keeps its signature beside the set that has none.
                let signed = reply.answers.iter().any(|held| {
                    matches!(&held.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == covered)
                });
                assert!(!signed, "{what}");
                let wanted = if bits.dnssec { proof } else { 0 };
                assert_eq!(reply.authorities.len(), wanted, "{what}");
            }
        }
    }
}

/// A proof that no message holds: three sets with 60 signatures of 512 octets each. The reply has whole
/// sets alone and TC, over TCP too, and never a part of a proof with TC clear.
#[test]
fn a_proof_past_a_whole_message_goes_out_with_tc() {
    let mut records = signed_copy(&source(), &[hashed(&[], 0, true)], 1);
    let mut more = Vec::new();
    records.retain(|record| {
        let RData::Rrsig(rrsig) = &record.rdata else {
            return true;
        };
        if rrsig.type_covered() != RecordType::NSEC3 {
            return true;
        }
        more.extend((0..60_u16).map(|tag| {
            let mut record = record.clone();
            record.rdata = RData::Rrsig(Rrsig::new(
                RecordType::NSEC3,
                rrsig.algorithm(),
                rrsig.labels(),
                rrsig.original_ttl(),
                rrsig.signature_expiration(),
                rrsig.signature_inception(),
                tag,
                rrsig.signer_name().clone(),
                vec![7; 512],
            ));
            record
        }));
        false
    });
    records.extend(more);
    let zone = copy_of(records);
    let asked = name("none.example.test");
    let proof = zone.proof(&asked, &zone::Found::Missing).expect("a proof");
    let size: usize = proof
        .records()
        .flat_map(|proven| std::iter::once(proven.record).chain(proven.signatures))
        .map(Record::wire_len)
        .sum();
    assert_eq!(proof.records().count(), 3);
    // Also with each owner as the two octets of a compressed name.
    let owners = 3 * 61 * 46;
    assert!(size - owners > 65_535, "{size}");
    let server = Server::serving(vec![zone]);
    for (transport, size) in [(Transport::Tcp, 65_535), (Transport::Udp, 4_096)] {
        let octets = server.ask(&query("none.example.test", RecordType::A, DO), transport);
        assert!(octets.len() <= size);
        let reply = Message::parse(&octets).expect("a reply");
        assert!(reply.flags.truncated(), "{transport:?}");
        assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
        let of = |record: &Record<'_>| match &record.rdata {
            RData::Rrsig(rrsig) => rrsig.type_covered() == RecordType::NSEC3,
            _ => false,
        };
        let sets = reply
            .authorities
            .iter()
            .filter(|record| record.record_type() == RecordType::NSEC3)
            .count();
        // The signatures over a set are a set too, which goes out whole or not at all.
        let signatures = reply.authorities.iter().filter(|record| of(record)).count();
        assert!(sets <= 3 && signatures < 180, "{transport:?}");
        assert!(
            [sets * 60, sets.saturating_sub(1) * 60].contains(&signatures),
            "{transport:?}"
        );
    }
}

/// A copy is held to the iterations that the validator of this server takes.
#[test]
fn the_bound_of_the_iterations_is_the_one_of_the_resolver() {
    assert_eq!(Copy::MAX_NSEC3_ITERATIONS, resolver::nsec3::MAX_ITERATIONS);
}

/// Drawn zones by a drawn chain load, and a validator takes each answer. With one record of the signer
/// left out the copy is refused, or it warns, or a validator still takes each answer.
#[test]
fn a_drawn_copy_answers_with_proofs_or_says_what_is_wrong() {
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut draw = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % u64::try_from(below).unwrap()).unwrap()
    };
    let head = "$TTL 900\n@ IN SOA ns admin 7 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n";
    let owners = ["a", "b", "a.b", "*.a", "c.b", "x.y.z", "*.z", "zz"];
    let key = TestKey::ed25519(3);
    let (mut refused, mut warned, mut clean) = (0, 0, 0);
    for round in 0..500 {
        let mut text = String::from(head);
        for owner in owners {
            text.push_str(&match draw(7) {
                0 | 1 => continue,
                2 => format!("{owner} IN TXT \"t\"\n"),
                3 => format!("{owner} IN NS ns\n"),
                4 => format!(
                    "{owner} IN NS ns\n{owner} IN DS 1 13 2 {}\n",
                    "0".repeat(64)
                ),
                5 => format!("{owner} IN MX 1 ns\n"),
                _ => format!("{owner} IN A 192.0.2.2\n"),
            });
        }
        let Some(source) = plain("example.test", &text) else {
            continue;
        };
        let salt = vec![7; [0, 1, 8, 255][draw(4)]];
        let nsec3 = hashed(&salt, u16::try_from(draw(12)).unwrap(), true);
        let chain = match draw(4) {
            0 => vec![CopyChain::Nsec],
            1 => vec![CopyChain::Nsec, nsec3],
            _ => vec![nsec3],
        };
        let records = transfer(&source, &chain, &key);
        let made: Vec<usize> = (0..records.len())
            .filter(|at| zone::made_by_a_signer(records[*at].record_type()))
            .collect();
        for gone in [None, Some(made[draw(made.len())])] {
            let what = || {
                format!(
                    "round {round}, {chain:?}, without {:?}, of\n{text}",
                    gone.map(|at| &records[at])
                )
            };
            let mut records = records.clone();
            if let Some(gone) = gone {
                records.remove(gone);
            }
            let id = ZoneId::new("copy").unwrap();
            let copy = match Copy::whole_signed(id, name("example.test"), records) {
                Ok(copy) => copy,
                Err(error) => {
                    assert!(gone.is_some(), "{error}: {}", what());
                    refused += 1;
                    continue;
                }
            };
            let zone = copy.into_zone();
            if !zone.warnings().is_empty() {
                assert!(gone.is_some(), "{:?}: {}", zone.warnings(), what());
                warned += 1;
                continue;
            }
            clean += 1;
            let validator = keys(&zone);
            let server = Server::serving(vec![zone]);
            for owner in owners
                .iter()
                .chain(&["none", "q.a", "q.b", "q.z", "y.z", "q.zz", ""])
            {
                for qtype in [
                    RecordType::A,
                    RecordType::TXT,
                    RecordType::DS,
                    RecordType::DNSKEY,
                    RecordType::NSEC3PARAM,
                    RecordType::NSEC,
                ] {
                    // The zone above answers the question for the DS set of the apex.
                    let asked = match *owner {
                        "" if qtype == RecordType::DS => continue,
                        "" => String::from("example.test"),
                        owner => format!("{owner}.example.test"),
                    };
                    let reply = server.whole(&asked, qtype, DO);
                    let took = judge(&reply, &name(&asked), qtype, &validator);
                    assert!(took.is_ok(), "{took:?}: {asked} {qtype}: {}", what());
                }
            }
        }
    }
    // The control is the run itself: each of the three comes up.
    assert!(
        refused > 30 && warned > 10 && clean > 100,
        "{refused} {warned} {clean}"
    );
}

/// `delv` takes the answers of a copy that BIND signed, below a zone of this server: as fully validated
/// where the zone above has its DS record, and as unsigned where it has none. The question for that
/// record goes to the zone above, as a resolver asks it.
///
/// `cargo test -p pipeline --test signed_copies -- --ignored --nocapture delv`
#[test]
#[ignore = "needs delv of BIND on this machine"]
fn delv_validates_a_copy_below_a_zone_of_this_server() {
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let mut asked = 0;
    for text in [NSEC, NSEC3] {
        let copy = copy_of(generic_records(text));
        let child = anchor(&copy);
        let mut octets = copy.apex().wire().to_vec();
        octets.extend(wire_of(&RData::Dnskey(child.clone())));
        let digest = ring::digest::digest(&ring::digest::SHA256, &octets);
        let ds = Ds::new(
            child.key_tag(),
            child.algorithm(),
            dns_proto::DigestType::SHA256,
            digest.as_ref().to_vec(),
        );
        for with_ds in [true, false] {
            let mut above = String::from(
                "$TTL 300\n@ IN SOA ns admin 5 3600 600 604800 300\n@ IN NS ns\n\
                 ns IN A 127.0.0.1\nexample IN NS ns\n",
            );
            if with_ds {
                above.push_str(&format!("example IN DS {}\n", RData::Ds(ds.clone())));
            }
            let key = TestKey::ed25519(1);
            let dnskey = key.dnskey().clone();
            let parent = signed_zone::signed_at("test", &above, Denial::Nsec3, &[key], now);
            let parent = parent.expect("a signed zone");
            let copy = copy.clone();
            let port = serve(move || {
                let above = Server::serving(vec![parent.clone()]);
                let below = Server::serving(vec![copy.clone()]);
                move |query: &[u8], transport| {
                    let question = &Message::parse(query).unwrap().questions[0];
                    let apex = name("example.test");
                    let is_below = question.name.is_subdomain_of(&apex)
                        && !(question.name == apex && question.qtype == RecordType::DS);
                    match is_below {
                        true => below.ask(query, transport),
                        false => above.ask(query, transport),
                    }
                }
            })
            .to_string();
            let file = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(file.path(), anchor_of("test.", &dnskey)).unwrap();
            for (question, qtype, took) in questions() {
                // The zones below the copy are not here.
                if [Took::SignedReferral, Took::UnsignedReferral].contains(&took)
                    || question.starts_with("www")
                {
                    continue;
                }
                let output = std::process::Command::new("delv")
                    .args(["@127.0.0.1", "-p", &port, "-a"])
                    .arg(file.path())
                    .args(["+root=test", question, &qtype.to_string()])
                    .output()
                    .expect("delv runs");
                let text = String::from_utf8_lossy(&output.stdout).into_owned();
                println!("$ delv {question} {qtype}, DS {with_ds}\n{text}");
                let negative = [Took::NoData, Took::NoName].contains(&took);
                let wanted = match (negative, with_ds) {
                    (false, true) => "; fully validated",
                    (true, true) => "; negative response, fully validated",
                    (false, false) => "; unsigned answer",
                    (true, false) => "; negative response, unsigned answer",
                };
                let error = String::from_utf8_lossy(&output.stderr);
                assert!(
                    text.lines().any(|line| line == wanted),
                    "{question} {qtype}, DS {with_ds}: {text}{error}"
                );
                asked += 1;
            }
        }
    }
    println!("{asked} questions");
}
