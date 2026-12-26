//! The apex of a copy whose keys the DS set of the parent names, and the proof by NSEC3 that the
//! copy holds no ZONEMD.

use dns_proto::{DigestType, Ds, Nsec3Param};

use super::*;
use crate::crypto::digest;

/// The DS record that names `key` at the apex, with the digest of `digest_type`.
fn ds_of(root: &Root, key: &Dnskey<'static>, digest_type: DigestType) -> RData<'static> {
    let mut data = Vec::new();
    root.apex.write_canonical(&mut data);
    RData::Dnskey(key.clone())
        .write_canonical(&mut data)
        .expect("the canonical form of a key");
    let digest = digest(DigestType::SHA256, &data).expect("SHA-256");
    let digest = digest.as_ref().to_vec();
    RData::Ds(Ds::new(
        key.key_tag(),
        Algorithm::ED25519,
        digest_type,
        digest,
    ))
}

/// The DS set of the parent, with these records.
fn ds_set(root: &Root, records: Vec<RData<'static>>) -> RecordSet {
    root.unsigned(&root.apex, records)
}

fn judge_ds(sets: &ApexSets<'_>, ds: &RecordSet) -> Result<ZonemdTrust, ZonemdDistrust> {
    let mut budget = CryptoBudget::uncounted(CryptoLimits::default());
    let trust = ApexTrust::Ds(ds);
    authenticate_apex(sets, trust, checked(), Support::default(), &mut budget)
}

/// The DS set of the parent that names the key signing key.
fn good_ds(root: &Root) -> RecordSet {
    ds_set(root, vec![ds_of(root, &root.ksk_key, DigestType::SHA256)])
}

/// The keys that the DS set of the parent names carry the same proof as a trust anchor: a good
/// copy, one with no ZONEMD, one that lost it, and one whose digest is not the signed one.
#[test]
fn the_ds_set_of_the_parent_names_the_keys() {
    let root = Root::new();
    let ds = good_ds(&root);
    assert_eq!(judge_ds(&root.sets(), &ds), Ok(ZonemdTrust::Secure));
    let absent = judge_ds(&root.without_zonemd(), &ds);
    assert_eq!(absent, Ok(ZonemdTrust::ProvedAbsent));
    let lost = ApexSets {
        zonemd: None,
        ..root.sets()
    };
    assert_eq!(judge_ds(&lost, &ds), Err(ZonemdDistrust::Missing));
    let signed = root.zonemd(0);
    let false_digest = root
        .zonemd(1)
        .with_signatures(vec![root.signature(&signed, WINDOW)])
        .expect("signatures over the set");
    let changed = ApexSets {
        zonemd: Some(false_digest),
        ..root.sets()
    };
    let (rtype, why) = (RecordType::ZONEMD, Unverified::Invalid);
    assert_eq!(
        judge_ds(&changed, &ds),
        Err(ZonemdDistrust::Signature { rtype, why })
    );
}

/// A DS set of the keys of another zone, one of the key that signs no DNSKEY set, and a copy with
/// no signature at all are refused.
#[test]
fn a_ds_set_that_names_no_signer_is_refused() {
    let root = Root::new();
    let stranger = judge_ds(&root.sets(), &good_ds(&Root::new()));
    assert_eq!(stranger, Err(ZonemdDistrust::Keys(Unmatched::NoKey)));
    let by_zsk = ds_set(&root, vec![ds_of(&root, &root.zsk_key, DigestType::SHA256)]);
    let (rtype, why) = (RecordType::DNSKEY, Unverified::NoKey);
    assert_eq!(
        judge_ds(&root.sets(), &by_zsk),
        Err(ZonemdDistrust::Signature { rtype, why })
    );
    let bare = ApexSets {
        apex: &root.apex,
        dnskey: None,
        soa: root.soa(),
        zonemd: Some(root.zonemd(0)),
        nsec: None,
        nsec3: None,
    };
    let found = judge_ds(&bare, &good_ds(&root));
    assert_eq!(found, Err(ZonemdDistrust::Keys(Unmatched::NoKey)));
}

/// A DS set with no pair that this server supports names no key here. The caller asks the parent
/// first, so this answer is a refusal and not a zone that DNSSEC does not cover.
#[test]
fn a_ds_set_with_no_supported_pair_is_refused() {
    let root = Root::new();
    let unknown = ds_of(&root, &root.ksk_key, DigestType::new(200));
    let found = judge_ds(&root.sets(), &ds_set(&root, vec![unknown.clone()]));
    assert_eq!(found, Err(ZonemdDistrust::Keys(Unmatched::Algorithm)));
    let good = ds_of(&root, &root.ksk_key, DigestType::SHA256);
    let mixed = judge_ds(&root.sets(), &ds_set(&root, vec![unknown, good]));
    assert_eq!(mixed, Ok(ZonemdTrust::Secure));
}

/// The parameters of an NSEC3 record.
#[derive(Clone, Copy)]
struct Params<'p> {
    hash: Nsec3Hash,
    flags: u8,
    iterations: u16,
    salt: &'p [u8],
}

/// An NSEC3 record at the hash of `of`, whose bitmap names `types`.
fn nsec3_at(
    root: &Root,
    of: &Name<'static>,
    params: &Params<'_>,
    types: &[RecordType],
) -> RecordSet {
    let hash = nsec3_hash(of, params.salt, params.iterations).expect("a hash");
    let owner = Nsec3::owner_of(&hash, &root.apex).expect("an owner");
    let nsec3 = Nsec3::new(
        params.hash,
        params.flags,
        params.iterations,
        params.salt.to_vec(),
        vec![0x11; Nsec3::SHA1_LEN],
        TypeBitmap::from_types(types),
    )
    .expect("an NSEC3");
    root.signed(root.unsigned(&owner, vec![RData::Nsec3(nsec3)]))
}

/// The records of a copy with no ZONEMD, with an NSEC3PARAM record for each of `params` in their
/// order and the NSEC3 records `chain`.
fn copy_with(root: &Root, params: &[Params<'_>], chain: &[RecordSet]) -> Vec<Record<'static>> {
    let apex = root.without_zonemd();
    let mut records: Vec<_> = [apex.dnskey.as_ref(), Some(&apex.soa)]
        .into_iter()
        .flatten()
        .chain(chain)
        .flat_map(records_of)
        .collect();
    for param in params {
        let salt = param.salt.to_vec();
        let param = Nsec3Param::new(param.hash, 0, param.iterations, salt).expect("an NSEC3PARAM");
        records.extend(records_of(
            &root.unsigned(&root.apex, vec![RData::Nsec3Param(param)]),
        ));
    }
    records
}

/// The records of `set` and of the signatures over it.
fn records_of(set: &RecordSet) -> Vec<Record<'static>> {
    let ttl = Ttl::new(86_400).expect("a lifetime");
    let mut records = set.to_records(ttl);
    records.extend(set.signature_records(ttl));
    records
}

const PLAIN: [RecordType; 4] = [
    RecordType::NS,
    RecordType::SOA,
    RecordType::RRSIG,
    RecordType::DNSKEY,
];

/// The proof of absence by NSEC3, over salts of each length to 40 octets and over iterations to
/// the limit, with the record of another name first in the copy: the server finds the record at
/// the hash of the apex by the parameters of the NSEC3PARAM record.
#[test]
fn the_nsec3_record_of_the_apex_is_found_by_its_own_parameters() {
    let root = Root::new();
    let ds = good_ds(&root);
    let below = name("aaa.");
    let named: Vec<RecordType> = PLAIN.into_iter().chain([RecordType::ZONEMD]).collect();
    for case in 0..=40_u8 {
        let salt: Vec<u8> = (0..case).map(|at| at.wrapping_mul(37) ^ case).collect();
        // 0 to 150, with both ends.
        let params = Params {
            hash: Nsec3Hash::SHA1,
            flags: case % 2,
            iterations: u16::from(case) * 15 / 4,
            salt: &salt,
        };
        let other = nsec3_at(&root, &below, &params, &[RecordType::NS]);
        for (types, expected) in [
            (&PLAIN[..], Ok(ZonemdTrust::ProvedAbsent)),
            (&named[..], Err(ZonemdDistrust::Missing)),
        ] {
            let at_apex = nsec3_at(&root, &root.apex, &params, types);
            let records = copy_with(&root, &[params], &[other.clone(), at_apex]);
            let sets = ApexSets::of(&root.apex, records.iter()).expect("an apex SOA");
            assert_eq!(judge_ds(&sets, &ds), expected, "case {case}");
        }
        // The record of the apex taken out: the one of another name proves nothing.
        let records = copy_with(&root, &[params], &[other]);
        let sets = ApexSets::of(&root.apex, records.iter()).expect("an apex SOA");
        assert_eq!(
            judge_ds(&sets, &ds),
            Err(ZonemdDistrust::Unproved),
            "case {case}"
        );
    }
}

/// A zone that changes its salt has one whole chain and a part of another, and the whole one proves
/// that the zone has no ZONEMD, wherever the owner of the other sorts and whichever chain the
/// NSEC3PARAM records name first. Breaks: the parameters of the first NSEC3 record of the copy, and
/// the first NSEC3PARAM record alone.
#[test]
fn a_part_of_a_second_chain_hides_no_proof() {
    let root = Root::new();
    let ds = good_ds(&root);
    let of = |salt| Params {
        hash: Nsec3Hash::SHA1,
        flags: 0,
        iterations: 1,
        salt,
    };
    let (whole, part) = (of(&[0xaa]), of(&[0xbb]));
    let at_apex = nsec3_at(&root, &root.apex, &whole, &PLAIN);
    let below = name("aaa.");
    let other = nsec3_at(&root, &below, &whole, &[RecordType::NS]);
    let mut places = std::collections::HashSet::new();
    for label in 0..32 {
        let stray = nsec3_at(
            &root,
            &name(&format!("n{label}.")),
            &part,
            &[RecordType::NS],
        );
        let mut chain = [at_apex.clone(), other.clone(), stray.clone()];
        chain.sort_by(|one, other| one.name().canonical_cmp(other.name()));
        places.insert(chain.iter().position(|set| *set == stray));
        for params in [&[whole][..], &[whole, part], &[part, whole]] {
            let records = copy_with(&root, params, &chain);
            let sets = ApexSets::of(&root.apex, records.iter()).expect("an apex SOA");
            let found = judge_ds(&sets, &ds);
            assert_eq!(found, Ok(ZonemdTrust::ProvedAbsent), "{label}");
        }
    }
    assert!(places.contains(&Some(0)) && places.contains(&Some(2)));
}

/// A signed record with the parameters of one chain, at the owner of the apex in another, proves
/// nothing, also beside the right record. Break: the owner compared alone.
#[test]
fn an_nsec3_record_at_the_owner_of_another_chain_is_unproved() {
    let root = Root::new();
    let ds = good_ds(&root);
    let of = |salt, iterations| Params {
        hash: Nsec3Hash::SHA1,
        flags: 0,
        iterations,
        salt,
    };
    let chain = of(&[0xaa], 1);
    let right = nsec3_at(&root, &root.apex, &chain, &PLAIN);
    for other in [of(&[0xbb], 1), of(&[0xaa], 2)] {
        let strange = nsec3_at(&root, &root.apex, &other, &PLAIN).rdata().to_vec();
        let both = [strange.clone(), right.rdata().to_vec()].concat();
        for rdata in [strange, both] {
            let moved = root.signed(root.unsigned(right.name(), rdata));
            let records = copy_with(&root, &[chain, other], &[moved]);
            let sets = ApexSets::of(&root.apex, records.iter()).expect("an apex SOA");
            assert_eq!(judge_ds(&sets, &ds), Err(ZonemdDistrust::Unproved));
        }
    }
}

/// The server hashes the apex for [`MOST_CHAINS`] chains and no more, and a chain that it cannot
/// judge takes no place. Break: no bound, or a bound that counts each record.
#[test]
fn the_count_of_the_chains_has_a_bound() {
    let root = Root::new();
    let ds = good_ds(&root);
    let salts: Vec<[u8; 1]> = (0..=u8::MAX).map(|at| [at]).take(MOST_CHAINS + 1).collect();
    let of = |hash, salt| Params {
        hash,
        flags: 0,
        iterations: 0,
        salt,
    };
    let last = of(Nsec3Hash::SHA1, &salts[MOST_CHAINS]);
    let at_apex = nsec3_at(&root, &root.apex, &last, &PLAIN);
    for (before, hash, expected) in [
        (
            MOST_CHAINS - 1,
            Nsec3Hash::SHA1,
            Ok(ZonemdTrust::ProvedAbsent),
        ),
        (MOST_CHAINS, Nsec3Hash::SHA1, Err(ZonemdDistrust::Unproved)),
        (
            MOST_CHAINS,
            Nsec3Hash::new(2),
            Ok(ZonemdTrust::ProvedAbsent),
        ),
    ] {
        let mut params: Vec<_> = salts[..before].iter().map(|salt| of(hash, salt)).collect();
        params.push(last);
        let records = copy_with(&root, &params, std::slice::from_ref(&at_apex));
        let sets = ApexSets::of(&root.apex, records.iter()).expect("an apex SOA");
        assert_eq!(judge_ds(&sets, &ds), expected, "{before} {hash:?}");
    }
}

/// An NSEC3 record with more iterations than the limit, with another hash or with an unknown flag
/// proves nothing, though its signature and its owner are right.
#[test]
fn an_nsec3_record_that_this_server_cannot_judge_is_unproved() {
    let root = Root::new();
    let ds = good_ds(&root);
    for (hash, flags, iterations) in [
        (Nsec3Hash::SHA1, 0, MAX_ITERATIONS + 1),
        (Nsec3Hash::new(2), 0, 1),
        (Nsec3Hash::SHA1, 2, 1),
    ] {
        let salt = &[0xaa, 0xbb];
        let params = Params {
            hash,
            flags,
            iterations,
            salt,
        };
        let at_apex = nsec3_at(&root, &root.apex, &params, &PLAIN);
        let records = copy_with(&root, &[params], &[at_apex]);
        let sets = ApexSets::of(&root.apex, records.iter()).expect("an apex SOA");
        let found = judge_ds(&sets, &ds);
        assert_eq!(found, Err(ZonemdDistrust::Unproved), "{hash:?} {flags}");
    }
}

/// A false signature over the NSEC3 record is a refusal of the signature.
#[test]
fn a_false_nsec3_record_is_refused_by_its_signature() {
    let root = Root::new();
    let params = Params {
        hash: Nsec3Hash::SHA1,
        flags: 0,
        iterations: 1,
        salt: &[],
    };
    let good = nsec3_at(&root, &root.apex, &params, &PLAIN);
    let mut records = copy_with(&root, &[params], &[]);
    for record in records_of(&good) {
        records.push(match &record.rdata {
            RData::Rrsig(_) => altered(&record, 3),
            _ => record,
        });
    }
    let sets = ApexSets::of(&root.apex, records.iter()).expect("an apex SOA");
    let (rtype, why) = (RecordType::NSEC3, Unverified::Invalid);
    assert_eq!(
        judge_ds(&sets, &good_ds(&root)),
        Err(ZonemdDistrust::Signature { rtype, why })
    );
}

/// A bitmap that names CNAME is of a name that is an alias, and no apex is one. It proves nothing
/// of ZONEMD, from NSEC and from NSEC3, also where it names ZONEMD.
#[test]
fn a_bitmap_that_names_an_alias_is_unproved() {
    let root = Root::new();
    let ds = good_ds(&root);
    let params = Params {
        hash: Nsec3Hash::SHA1,
        flags: 0,
        iterations: 0,
        salt: &[],
    };
    for types in [
        &[RecordType::SOA, RecordType::CNAME][..],
        &[RecordType::SOA, RecordType::CNAME, RecordType::ZONEMD],
    ] {
        let nsec = root.unsigned(&root.apex, vec![root.nsec("aaa.", types)]);
        let by_nsec = ApexSets {
            nsec: Some(root.signed(nsec)),
            ..root.without_zonemd()
        };
        assert_eq!(judge_ds(&by_nsec, &ds), Err(ZonemdDistrust::Unproved));
        let by_nsec3 = ApexSets {
            nsec: None,
            nsec3: Some(nsec3_at(&root, &root.apex, &params, types)),
            ..root.without_zonemd()
        };
        assert_eq!(judge_ds(&by_nsec3, &ds), Err(ZonemdDistrust::Unproved));
    }
}
