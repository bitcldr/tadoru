//! The cost of a signature, for the number of signatures that one run makes while others wait.
//!
//! `sign/` times one signature. The short input is 200 octets, a small set with its RRSIG fields.
//! The long one is 64 KiB. `limit/` makes, in a row on one thread, as many signatures as a run can
//! make under the lock: over short inputs, over long inputs that add up to 8 MiB, and over as many
//! short inputs by two active keys, which is twice the limit. `load/` and `generate/` time a key.
//! `zone/` times a run over a whole zone of 1,000, 10,000 and 100,000 names with one P-256 key: the
//! first version, a run after no change, a run after one change, and the digest of the version.
//!
//! The first line of the output is the first key and signature of the process. It holds the first
//! call for random numbers, which the timed cases never see.
//!
//! ```bash
//! cargo bench -p signer --bench sign
//! ```

// A benchmark panics where a program would answer, the same as a test: a fixture it cannot build is
// a run that measures nothing, and the message says which step failed.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../tests/support/mod.rs"]
mod support;

use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use criterion::measurement::WallTime;
use criterion::{BenchmarkGroup, BenchmarkId, Criterion, criterion_group, criterion_main};
use dns_proto::{Name, Serial};
use signer::{KeyRole, NewKeyAlgorithm, RolloverState, SigningAlgorithm, SigningKey, StoredKey};
use support::{base64, ed25519_pkcs8, holds, load, p256, p256_pkcs8, rsa_key, stored};
use zone::sign::{Base, Draft, Judged, Limit, Reuse, SignatureDays, SigningRules, Version};
use zone::signed_file::Denial;
use zone::{ContentDigest, RowState, Witnessed, Zone, ZoneId};

const SHORT: usize = 200;
const LONG: usize = 64 * 1024;
/// The most octets that one run signs under the lock.
const TOTAL: usize = 8 * 1024 * 1024;

fn keys() -> [(&'static str, SigningAlgorithm, Vec<u8>); 5] {
    let p256 = p256_pkcs8(
        &base64(support::RFC_6605_PRIVATE),
        &base64(support::RFC_6605_PUBLIC),
    );
    let ed25519 = ed25519_pkcs8(&base64(support::RFC_8080_PRIVATE));
    let rsa = |name| rsa_key(name).pkcs8;
    [
        ("ecdsap256sha256", SigningAlgorithm::EcdsaP256Sha256, p256),
        ("ed25519", SigningAlgorithm::Ed25519, ed25519),
        (
            "rsasha256-2048",
            SigningAlgorithm::RsaSha256,
            rsa("rsa-2048"),
        ),
        (
            "rsasha256-3072",
            SigningAlgorithm::RsaSha256,
            rsa("rsa-3072"),
        ),
        (
            "rsasha256-4096",
            SigningAlgorithm::RsaSha256,
            rsa("rsa-4096"),
        ),
    ]
}

/// The key, after a check that it signs.
fn read(algorithm: SigningAlgorithm, octets: &[u8]) -> SigningKey {
    let key = load(algorithm, KeyRole::Zsk, octets).expect("the key loads");
    let signed = key.sign(support::MESSAGE).expect("the key signs");
    let public = key.dnskey().public_key();
    assert!(holds(algorithm, public, support::MESSAGE, &signed));
    key
}

fn sign(c: &mut Criterion) {
    let start = Instant::now();
    let (key, _) = SigningKey::generate(NewKeyAlgorithm::EcdsaP256Sha256, KeyRole::Zsk).unwrap();
    black_box(key.sign(support::MESSAGE).unwrap());
    println!("the first key and signature: {:?}", start.elapsed());

    let mut group = c.benchmark_group("sign");
    for (name, algorithm, octets) in keys() {
        let key = read(algorithm, &octets);
        for length in [SHORT, LONG] {
            let input = vec![0xA5; length];
            group.bench_with_input(BenchmarkId::new(name, length), &input, |b, input| {
                b.iter(|| key.sign(black_box(input)).unwrap());
            });
        }
    }
    group.finish();
}

/// The most signatures that one run makes under the lock, per algorithm.
fn limit(name: &str) -> usize {
    match name {
        "ecdsap256sha256" | "ed25519" => 1_000,
        "rsasha256-2048" => 100,
        "rsasha256-3072" => 30,
        "rsasha256-4096" => 10,
        other => panic!("{other} has no limit"),
    }
}

fn limits(c: &mut Criterion) {
    let mut group = c.benchmark_group("limit");
    group.sample_size(10);
    for (name, algorithm, octets) in keys() {
        // Two keys of one algorithm cost the same, so one file serves for both.
        let keys = [read(algorithm, &octets), read(algorithm, &octets)];
        let count = limit(name);
        for (case, active, length) in [
            ("short", 1, SHORT),
            ("long", 1, TOTAL / count),
            ("short-two-keys", 2, SHORT),
        ] {
            let set = vec![0xA5; length];
            group.bench_function(BenchmarkId::new(name, case), |b| {
                b.iter(|| {
                    let signed = (0..count)
                        .flat_map(|_| keys.iter().take(active))
                        .map(|key| key.sign(black_box(&set)).unwrap());
                    signed.collect::<Vec<_>>()
                });
            });
        }
    }
    group.finish();
}

fn key(c: &mut Criterion) {
    let mut group = c.benchmark_group("load");
    for (name, algorithm, octets) in keys() {
        group.bench_function(name, |b| {
            b.iter(|| load(algorithm, KeyRole::Zsk, black_box(&octets)).unwrap());
        });
    }
    group.finish();
    let mut group = c.benchmark_group("generate");
    for (name, algorithm) in [
        ("ecdsap256sha256", NewKeyAlgorithm::EcdsaP256Sha256),
        ("ed25519", NewKeyAlgorithm::Ed25519),
    ] {
        group.bench_function(name, |b| {
            b.iter(|| SigningKey::generate(algorithm, KeyRole::Zsk).unwrap());
        });
    }
    group.finish();
}

/// A zone of about `names` names with one address each. `last` is the last octet of the first one.
/// `above` stands in front of each name but that one, so `a.b.` makes two empty names of each.
fn zone(names: usize, last: u8, above: &str) -> Arc<Zone> {
    let mut text = format!(
        "$TTL 300\n@ IN SOA ns admin {last} 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n\
         h0 IN A 192.0.2.{last}\n"
    );
    // The SOA, the NS and two addresses are there, and a zone has 100,000 records at most.
    for number in 1..names - 3 {
        text += &format!("{above}h{number} IN A 192.0.2.1\n");
    }
    let apex = Name::from_text("example.test").unwrap();
    Arc::new(Zone::read(ZoneId::new("example-test").unwrap(), apex, &text).unwrap())
}

/// The base of a run after `zone`, whose row is the one of a witness that served `zone` first and
/// last. The row holds a digest, so a timed loop does not build it.
fn base(zone: Arc<Zone>) -> Base {
    let serial = zone.served_soa().serial;
    let digest = Some(zone.digest());
    let version = ContentDigest::VERSION;
    let row = Witnessed::new(serial, serial, digest, version, RowState::Served);
    Base {
        served: Some(zone),
        row: Some(row.unwrap()),
    }
}

/// A whole run over `source` after `base`: the draft, the judgement, and the new version.
fn version(source: &Arc<Zone>, base: &Base, keys: &[StoredKey], denial: Denial) -> Version {
    let limit = Limit {
        signatures: usize::MAX,
        octets: usize::MAX,
        stop: &|| false,
    };
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let rules = SigningRules {
        days: SignatureDays::new(30).unwrap(),
        denial,
    };
    let reuse = match &base.served {
        Some(served) => Reuse::Signed(served),
        None => Reuse::Nothing,
    };
    let draft = Draft::of(source.clone(), reuse, rules, keys, now, &limit).unwrap();
    let next = base.row.map_or(Serial::new(1), |row| row.serial().plus(1));
    match draft.judge(base.clone(), keys, &limit).unwrap() {
        Judged::Same(version) => *version,
        Judged::Changed(changed) => changed.finish(next, keys, &limit).unwrap(),
    }
}

fn zones(c: &mut Criterion) {
    let algorithm = SigningAlgorithm::EcdsaP256Sha256;
    let keys = [stored(
        algorithm,
        KeyRole::Csk,
        RolloverState::Active,
        &p256(),
    )];
    for (name, denial, above) in [
        ("zone", Denial::Nsec, ""),
        ("zone-nsec3", Denial::Nsec3, ""),
        ("zone-nsec3-deep", Denial::Nsec3, "a.b."),
    ] {
        zones_of(c.benchmark_group(name), &keys, denial, above);
    }
}

fn zones_of(
    mut group: BenchmarkGroup<'_, WallTime>,
    keys: &[StoredKey],
    denial: Denial,
    above: &str,
) {
    let version = |source: &Arc<Zone>, base: &Base| version(source, base, keys, denial);
    group.sample_size(10);
    for names in [1_000, 10_000, 100_000] {
        let (source, other) = (zone(names, 1, above), zone(names, 2, above));
        let none = Base::default();
        let served = Arc::new(version(&source, &none).into_zone());
        let after = base(served.clone());
        // Each case does the work of its name: the signatures of a run with no change are 0, and
        // one changed set and the SOA make two.
        assert_eq!(version(&source, &after).work().signatures, 0);
        assert_eq!(version(&other, &after).work().signatures, 2);
        for (case, source, before) in [
            ("first", &source, &none),
            ("no-change", &source, &after),
            ("one-change", &other, &after),
        ] {
            group.bench_function(BenchmarkId::new(case, names), |b| {
                b.iter(|| version(black_box(source), before));
            });
        }
        group.bench_function(BenchmarkId::new("digest", names), |b| {
            b.iter(|| black_box(&served).digest());
        });
    }
    group.finish();
}

criterion_group!(benches, sign, limits, key, zones);
criterion_main!(benches);
