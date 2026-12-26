//! A zone that real keys sign: ring checks each signature against the DNSKEY that its own fields
//! name. This file writes what a signature covers by hand, but for the canonical form of the data,
//! which comes from `dns-proto`, as in the signer. One test holds that form to fixed octets.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use dns_proto::{Dnskey, Name, RData, Record, RecordType, Rrsig, Serial};
use signer::{
    KeyFile, KeyMode, KeyRole, NewKeyAlgorithm, RolloverState, SigningAlgorithm, StoredKey,
};
use support::{ed25519, holds, p256, rsa_key, stored};
use zone::sign::{
    Base, Covered, Draft, Judged, KeyShape, Limit, Reuse, SignatureDays, SigningRules, Version,
    ZoneKey,
};
use zone::signed_file::Denial;
use zone::{ContentDigest, RowState, Witnessed, Zone, ZoneId};

const FREE: Limit<'static> = Limit {
    signatures: usize::MAX,
    octets: usize::MAX,
    stop: &|| false,
};

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

fn source() -> Arc<Zone> {
    let text = "$TTL 300\n@ IN SOA ns admin 5 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n\
                www IN A 192.0.2.81\nwww IN A 192.0.2.80\n*.w IN MX 10 Mail\n\
                sub IN NS ns.sub\nns.sub IN A 192.0.2.2\n";
    let id = ZoneId::new("example-test").unwrap();
    Arc::new(Zone::read(id, Name::from_text("example.test").unwrap(), text).unwrap())
}

fn run(source: &Arc<Zone>, reuse: Reuse<'_>, base: Base, keys: &[StoredKey]) -> Judged {
    run_at(now(), source, reuse, base, keys)
}

fn run_at(
    now: SystemTime,
    source: &Arc<Zone>,
    reuse: Reuse<'_>,
    base: Base,
    keys: &[StoredKey],
) -> Judged {
    let rules = SigningRules {
        days: SignatureDays::new(30).unwrap(),
        denial: Denial::Nsec,
    };
    Draft::of(source.clone(), reuse, rules, keys, now, &FREE)
        .unwrap()
        .judge(base, keys, &FREE)
        .unwrap()
}

/// The version of a run that changes what is served, with the serial `n`.
fn signed(judged: Judged, keys: &[StoredKey], n: u32) -> Version {
    match judged {
        Judged::Changed(changed) => changed.finish(Serial::new(n), keys, &FREE).unwrap(),
        Judged::Same(_) => panic!("the version is the same"),
    }
}

fn base(served: &Arc<Zone>) -> Base {
    Base {
        served: Some(served.clone()),
        row: Some(row(served)),
    }
}

/// The row of a witness that served `zone` first and last.
fn row(zone: &Zone) -> Witnessed {
    let serial = zone.served_soa().serial;
    let digest = Some(zone.digest());
    let version = ContentDigest::VERSION;
    Witnessed::new(serial, serial, digest, version, RowState::Served).unwrap()
}

/// The records of the zone, as a transfer sends them, without the SOA at the end.
fn records(zone: &Zone) -> Vec<Record<'static>> {
    let mut records: Vec<Record<'static>> = zone.transfer_order().cloned().collect();
    records.pop();
    records
}

/// What `rrsig` covers over `set` (RFC 4034 section 3.1.8.1). `dns-proto` writes the data.
fn octets(rrsig: &Rrsig<'_>, set: &[&Record<'static>]) -> Vec<u8> {
    let rtype = rrsig.type_covered().value().to_be_bytes();
    let mut out = rtype.to_vec();
    out.extend([rrsig.algorithm().value(), rrsig.labels()]);
    out.extend(rrsig.original_ttl().to_be_bytes());
    out.extend(rrsig.signature_expiration().to_be_bytes());
    out.extend(rrsig.signature_inception().to_be_bytes());
    out.extend(rrsig.key_tag().to_be_bytes());
    out.extend(b"\x07example\x04test\x00");
    let data: BTreeSet<Vec<u8>> = set
        .iter()
        .map(|record| {
            let mut data = Vec::new();
            record.rdata.write_canonical(&mut data).unwrap();
            data
        })
        .collect();
    for data in data {
        out.extend(set[0].name.wire().to_ascii_lowercase());
        out.extend(rtype);
        out.extend([0, 1]);
        out.extend(rrsig.original_ttl().to_be_bytes());
        out.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
        out.extend(data);
    }
    out
}

/// How many signatures each key made, by its public key. Each signature is right by exactly one
/// DNSKEY of the zone that has the tag and the algorithm of its fields.
fn makers(zone: &Zone, algorithm: SigningAlgorithm) -> BTreeMap<Vec<u8>, usize> {
    let records = records(zone);
    let keys: Vec<&Dnskey<'static>> = records
        .iter()
        .filter_map(|record| match &record.rdata {
            RData::Dnskey(key) => Some(key),
            _ => None,
        })
        .collect();
    let mut made = BTreeMap::new();
    for record in &records {
        let RData::Rrsig(rrsig) = &record.rdata else {
            continue;
        };
        let set: Vec<&Record<'static>> = records
            .iter()
            .filter(|held| held.name == record.name && held.record_type() == rrsig.type_covered())
            .collect();
        let covered = octets(rrsig, &set);
        let by: Vec<&&Dnskey<'static>> = keys
            .iter()
            .filter(|key| key.key_tag() == rrsig.key_tag() && key.algorithm() == rrsig.algorithm())
            .filter(|key| holds(algorithm, key.public_key(), &covered, rrsig.signature()))
            .collect();
        assert_eq!(by.len(), 1, "{} {}", record.name, rrsig.type_covered());
        *made.entry(by[0].public_key().to_vec()).or_default() += 1;
    }
    made
}

/// NS, two A sets, MX, DNSKEY and SOA, and the NSEC records of the apex, `ns`, `www`, the wildcard
/// and the delegation. The NS set of the delegation and its glue have none.
const SETS: usize = 6 + 5;

/// Two keys of one algorithm for each algorithm, at once in one zone.
#[test]
fn two_active_keys_sign_each_set_with_their_own_fields() {
    let key = |algorithm, state, file: &[u8]| stored(algorithm, KeyRole::Csk, state, file);
    let rsa = SigningAlgorithm::RsaSha256;
    let new =
        |algorithm| StoredKey::generate(algorithm, KeyRole::Csk, RolloverState::Incoming).unwrap();
    for (algorithm, keys) in [
        (
            SigningAlgorithm::EcdsaP256Sha256,
            [
                key(
                    SigningAlgorithm::EcdsaP256Sha256,
                    RolloverState::Active,
                    &p256(),
                ),
                new(NewKeyAlgorithm::EcdsaP256Sha256),
            ],
        ),
        (
            SigningAlgorithm::Ed25519,
            [
                key(
                    SigningAlgorithm::Ed25519,
                    RolloverState::Active,
                    &ed25519(1),
                ),
                new(NewKeyAlgorithm::Ed25519),
            ],
        ),
        (
            rsa,
            [
                key(rsa, RolloverState::Active, &rsa_key("rsa-2048").pkcs8),
                key(rsa, RolloverState::Incoming, &rsa_key("rsa-2048-e33").pkcs8),
            ],
        ),
    ] {
        let source = source();
        let judged = run(&source, Reuse::Nothing, Base::default(), &keys);
        let version = signed(judged, &keys, 9);
        let made = makers(version.zone(), algorithm);
        let expected: BTreeMap<Vec<u8>, usize> = keys
            .iter()
            .map(|key| (key.dnskey().public_key().to_vec(), SETS))
            .collect();
        assert_eq!(made, expected, "{algorithm:?}");

        let one = |key: &StoredKey| {
            (
                key.sign(b"").unwrap().len(),
                key.dnskey().public_key().len(),
            )
        };
        // The exponents of the two RSA keys have other lengths, so the longer key is the bound.
        let (signature, public_key) = one(&keys[0]).max(one(&keys[1]));
        let size = source.signed_size(
            &KeyShape {
                keys: 2,
                sign_keys: 2,
                sign_rest: 2,
                signature,
                public_key,
            },
            Denial::Nsec,
        );
        assert_eq!(size.signatures, 2 * SETS);
        assert_eq!(size.records, records(version.zone()).len());
        let served: usize = version.zone().transferable().iter().map(Vec::len).sum();
        assert!(size.octets >= served && size.octets < served + 8);
    }
}

/// The set of a wildcard whose data has a name in capital letters, octet for octet.
#[test]
fn a_signature_of_a_wildcard_mx_covers_these_octets() {
    let algorithm = SigningAlgorithm::EcdsaP256Sha256;
    let keys = [stored(
        algorithm,
        KeyRole::Csk,
        RolloverState::Active,
        &p256(),
    )];
    let judged = run(&source(), Reuse::Nothing, Base::default(), &keys);
    let version = signed(judged, &keys, 5);
    let records = records(version.zone());
    let at_wildcard = |record: &&Record<'static>| record.name.wire().starts_with(b"\x01*");
    let found: Vec<&Record<'static>> = records.iter().filter(at_wildcard).collect();
    let mx: Vec<&Record<'static>> = found
        .iter()
        .copied()
        .filter(|record| record.record_type() == RecordType::MX)
        .collect();
    let rrsig = found.iter().find_map(|record| match &record.rdata {
        RData::Rrsig(rrsig) if rrsig.type_covered() == RecordType::MX => Some(rrsig),
        _ => None,
    });
    let (rrsig, tag) = (rrsig.unwrap(), keys[0].dnskey().key_tag().to_be_bytes());
    let expected: Vec<u8> = [
        // MX, algorithm 13, 3 labels without the wildcard, and a lifetime of 300 seconds.
        &b"\x00\x0f\x0d\x03\x00\x00\x01\x2c"[..],
        // 1,802,592,000 and 1,799,996,400: 30 days after the run, and one hour before it.
        b"\x6b\x71\x5f\x00\x6b\x49\xc3\xf0",
        &tag,
        b"\x07example\x04test\x00",
        b"\x01*\x01w\x07example\x04test\x00\x00\x0f\x00\x01\x00\x00\x01\x2c\x00\x15",
        b"\x00\x0a\x04mail\x07example\x04test\x00",
    ]
    .concat();
    assert_eq!(octets(rrsig, &mx), expected);
    let public = keys[0].dnskey().public_key();
    assert!(holds(algorithm, public, &expected, rrsig.signature()));
}

/// A rollover to a longer RSA key: no one size serves both keys, and the largest one is a bound.
#[test]
fn the_size_of_a_zone_with_two_rsa_sizes_is_an_upper_bound() {
    let algorithm = SigningAlgorithm::RsaSha256;
    let keys = [
        ("rsa-2048", RolloverState::Active),
        ("rsa-4096", RolloverState::Incoming),
    ]
    .map(|(name, state)| stored(algorithm, KeyRole::Csk, state, &rsa_key(name).pkcs8));
    let source = source();
    let version = signed(
        run(&source, Reuse::Nothing, Base::default(), &keys),
        &keys,
        5,
    );
    let served: usize = version.zone().transferable().iter().map(Vec::len).sum();
    let size = |signature: usize, public_key: usize| {
        source.signed_size(
            &KeyShape {
                keys: 2,
                sign_keys: 2,
                sign_rest: 2,
                signature,
                public_key,
            },
            Denial::Nsec,
        )
    };
    let public = keys.each_ref().map(|key| key.dnskey().public_key().len());
    let largest = size(512, public[1]);
    assert!(largest.octets >= served);
    // Each signature and the key of the short one is counted with the size of the long one.
    let over = SETS * 256 + public[1] - public[0];
    assert_eq!(largest.octets - served, over);
    assert!(size(256, public[0]).octets < served, "the control");
}

/// The shape of a key file: each count is that of the keys which sign, and each size is that of the
/// longest key.
/// Breaks: each key signs each set. The size of the first key counts.
#[test]
fn a_key_file_gives_the_shape_of_its_keys() {
    let generated = |role| {
        StoredKey::generate(
            NewKeyAlgorithm::EcdsaP256Sha256,
            role,
            RolloverState::Active,
        )
        .unwrap()
    };
    let rsa = |name: &str, state| {
        let algorithm = SigningAlgorithm::RsaSha256;
        stored(algorithm, KeyRole::Csk, state, &rsa_key(name).pkcs8)
    };
    let long = rsa("rsa-4096", RolloverState::Incoming);
    let longest = long.dnskey().public_key().len();
    let p256 = SigningAlgorithm::EcdsaP256Sha256;
    for (algorithm, mode, keys, expected) in [
        (
            p256,
            KeyMode::Csk,
            vec![generated(KeyRole::Csk)],
            (1, 1, 1, 64, 64),
        ),
        (
            p256,
            KeyMode::KskZsk,
            vec![generated(KeyRole::Ksk), generated(KeyRole::Zsk)],
            (2, 1, 1, 64, 64),
        ),
        (
            SigningAlgorithm::RsaSha256,
            KeyMode::Csk,
            vec![rsa("rsa-2048", RolloverState::Active), long],
            (2, 2, 2, 512, longest),
        ),
    ] {
        let apex = Name::from_text("example.test").unwrap();
        let shape = KeyFile::new(1, &apex, algorithm, mode, keys)
            .unwrap()
            .shape();
        let (keys, sign_keys, sign_rest, signature, public_key) = expected;
        let expected = KeyShape {
            keys,
            sign_keys,
            sign_rest,
            signature,
            public_key,
        };
        assert_eq!(shape, expected, "{algorithm:?}, {mode:?}");
    }
}

/// ECDSA gives another signature each time, so a second one of the SOA is another digest.
#[test]
fn a_run_with_no_change_keeps_the_digest_with_p256() {
    let algorithm = SigningAlgorithm::EcdsaP256Sha256;
    let keys = [stored(
        algorithm,
        KeyRole::Csk,
        RolloverState::Active,
        &p256(),
    )];
    let source = source();
    let first = signed(
        run(&source, Reuse::Nothing, Base::default(), &keys),
        &keys,
        5,
    );
    let again = signed(
        run(&source, Reuse::Nothing, Base::default(), &keys),
        &keys,
        5,
    );
    assert_ne!(first.zone().digest(), again.zone().digest(), "the control");
    let served = Arc::new(first.into_zone());
    match run(&source, Reuse::Signed(&served), base(&served), &keys) {
        Judged::Same(version) => {
            assert_eq!(version.zone().digest(), served.digest());
            assert_eq!((version.work().signatures, version.work().kept), (0, SETS));
        }
        Judged::Changed(_) => panic!("the version changed"),
    }
}

/// The other signatures were made ten days after that of the SOA, so its time comes first.
#[test]
fn a_due_signature_of_the_soa_alone_moves_the_serial_with_p256() {
    const DAY: Duration = Duration::from_secs(86_400);
    let algorithm = SigningAlgorithm::EcdsaP256Sha256;
    let keys = [stored(
        algorithm,
        KeyRole::Csk,
        RolloverState::Active,
        &p256(),
    )];
    let source = source();
    let made = |at: SystemTime| {
        let judged = run_at(at, &source, Reuse::Nothing, Base::default(), &keys);
        signed(judged, &keys, 5).into_zone()
    };
    let of_soa = |record: &Record<'static>| matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == RecordType::SOA);
    let added = |zone: &Zone, soa: bool| -> Vec<Record<'static>> {
        let mut added = records(zone);
        added.retain(|record| match record.record_type() {
            RecordType::RRSIG => of_soa(record) == soa,
            RecordType::DNSKEY | RecordType::NSEC => !soa,
            _ => false,
        });
        added
    };
    let (early, late) = (made(now()), made(now() + 10 * DAY));
    let soa = early.transfer_order().next().unwrap().clone();
    let mut both = added(&early, true);
    both.extend(added(&late, false));
    let served = Arc::new(Zone::clone(&source).with_signed(soa, both).unwrap());
    makers(&served, algorithm);

    let judge = |at| run_at(at, &source, Reuse::Signed(&served), base(&served), &keys);
    assert!(matches!(judge(now() + 14 * DAY), Judged::Same(_)));
    let version = signed(judge(now() + 16 * DAY), &keys, 6);
    assert_eq!(
        (version.work().signatures, version.work().kept),
        (1, SETS - 1)
    );
    assert_eq!(version.zone().served_soa().serial, Serial::new(6));
    let public = keys[0].dnskey().public_key().to_vec();
    let made = makers(version.zone(), algorithm);
    assert_eq!(made, BTreeMap::from([(public, SETS)]));
}

/// Two numbers of `ed25519` whose ZSKs have one key tag.
fn one_tag() -> (u32, u32) {
    let mut seen = BTreeMap::new();
    for number in 1.. {
        let tag = zsk(number, RolloverState::Active).dnskey().key_tag();
        if let Some(before) = seen.insert(tag, number) {
            return (before, number);
        }
    }
    unreachable!("there are 65,536 tags");
}

fn zsk(number: u32, state: RolloverState) -> StoredKey {
    let algorithm = SigningAlgorithm::Ed25519;
    stored(algorithm, KeyRole::Zsk, state, &ed25519(number))
}

/// The step of a ZSK rollover between two keys with one tag. A validator tries each key with the
/// tag, so the zone is right, and the server must not take the old signatures for new ones.
#[test]
fn a_rollover_between_two_keys_with_one_tag_signs_each_set_again() {
    let algorithm = SigningAlgorithm::Ed25519;
    let (old, new) = one_tag();
    let ksk = || stored(algorithm, KeyRole::Ksk, RolloverState::Active, &ed25519(0));
    let before = [
        ksk(),
        zsk(old, RolloverState::Active),
        zsk(new, RolloverState::Incoming),
    ];
    let after = [
        ksk(),
        zsk(old, RolloverState::Outgoing),
        zsk(new, RolloverState::Active),
    ];
    let public = |at: usize| after[at].dnskey().public_key().to_vec();
    assert_eq!(after[1].dnskey().key_tag(), after[2].dnskey().key_tag());
    let source = source();
    let first = signed(
        run(&source, Reuse::Nothing, Base::default(), &before),
        &before,
        5,
    );
    let served = Arc::new(first.into_zone());
    assert_eq!(
        makers(&served, algorithm),
        BTreeMap::from([(public(0), 1), (public(1), SETS - 1)])
    );
    let second = signed(
        run(&source, Reuse::Signed(&served), base(&served), &after),
        &after,
        6,
    );
    assert_eq!(second.work().kept, 1, "the DNSKEY set is the same");
    let served = Arc::new(second.into_zone());
    assert_eq!(
        makers(&served, algorithm),
        BTreeMap::from([(public(0), 1), (public(2), SETS - 1)])
    );
    let third = run(&source, Reuse::Signed(&served), base(&served), &after);
    assert!(matches!(third, Judged::Same(_)));
}

#[test]
fn the_role_and_the_state_of_a_key_say_what_it_signs() {
    use KeyRole::{Csk, Ksk, Zsk};
    use RolloverState::{Active, Incoming, Outgoing};
    for (role, state, keys, rest) in [
        (Csk, Incoming, true, true),
        (Csk, Active, true, true),
        (Csk, Outgoing, false, false),
        (Ksk, Incoming, true, false),
        (Ksk, Active, true, false),
        (Ksk, Outgoing, false, false),
        (Zsk, Incoming, false, false),
        (Zsk, Active, false, true),
        (Zsk, Outgoing, false, false),
    ] {
        let key = stored(SigningAlgorithm::Ed25519, role, state, &ed25519(1));
        let answers = (key.signs(Covered::Keys), key.signs(Covered::Rest));
        assert_eq!(answers, (keys, rest), "{role:?} {state:?}");
    }
}

#[test]
fn a_key_knows_its_own_signature_and_no_other() {
    let rsa = |name: &str| (SigningAlgorithm::RsaSha256, rsa_key(name).pkcs8);
    let edwards = |number| (SigningAlgorithm::Ed25519, ed25519(number));
    let read = |(algorithm, file): (SigningAlgorithm, Vec<u8>)| {
        stored(algorithm, KeyRole::Csk, RolloverState::Active, &file)
    };
    let new = StoredKey::generate(
        NewKeyAlgorithm::EcdsaP256Sha256,
        KeyRole::Csk,
        RolloverState::Active,
    );
    for (one, other) in [
        (read(rsa("rsa-2048")), read(rsa("rsa-2048-e33"))),
        (read(rsa("rsa-3072")), read(rsa("rsa-4096"))),
        (read(edwards(1)), read(edwards(2))),
        (
            read((SigningAlgorithm::EcdsaP256Sha256, p256())),
            new.unwrap(),
        ),
    ] {
        for (key, stranger) in [(&one, &other), (&other, &one)] {
            let mut signature = key.sign(b"octets").unwrap();
            assert!(key.made(b"octets", &signature));
            assert!(!key.made(b"Octets", &signature));
            assert!(!stranger.made(b"octets", &signature));
            assert!(!key.made(b"octets", &signature[1..]));
            signature[9] ^= 1;
            assert!(!key.made(b"octets", &signature));
        }
    }
}
