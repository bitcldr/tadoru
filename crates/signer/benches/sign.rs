//! The cost of a signature, for the number of signatures that one run makes while others wait.
//!
//! `sign/` times one signature. The short input is 200 octets, a small set with its RRSIG fields.
//! The long one is 64 KiB. `limit/` makes, in a row on one thread, as many signatures as a run can
//! make under the lock: over short inputs, over long inputs that add up to 8 MiB, and over as many
//! short inputs by two active keys, which is twice the limit. `load/` and `generate/` time a key.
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
use std::time::Instant;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use signer::{KeyRole, NewKeyAlgorithm, SigningAlgorithm, SigningKey};
use support::{base64, ed25519_pkcs8, holds, load, p256_pkcs8, rsa_key};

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

criterion_group!(benches, sign, limits, key);
criterion_main!(benches);
