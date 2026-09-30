//! The signature check: one signed set, per algorithm and per size of RSA key.
//!
//! `verify/` times `ZoneKeys::verify` over a set of one address record with one signature. That is
//! one crypto call with the checks around it, which is what a set costs in almost every case. The
//! keys are read once, before the timing, the way the chain store holds them.
//!
//! `spent/` times the worst set the budget allows: nine signatures by the key of the zone, each one
//! wrong. The check makes eight crypto calls, each on its own signed data, and stops with
//! `Spent(PerSet)`. A failed call costs what a good one costs, so the case is the bound of one set.
//! It stands in for many keys of one tag, which makes its eight calls on one signed data. So it
//! costs a little more than that shape.
//!
//! `handoff/` times the move of a step to the blocking pool of tokio and back, with `spawn_blocking`.
//! `handoff/block_on` runs a future that is ready at once, so it never parks the thread that waits.
//! `handoff/empty` moves nothing but the job. `handoff/rsasha256-2048` moves the check of one set.
//! ADR-057 keeps the steps on the blocking pool. It opens the question again where every algorithm
//! and key the check accepts costs under 100 microseconds at the 99th percentile on the Raspberry
//! Pi. These cases give the numbers that question needs, apart from the 99th percentile.
//!
//! The signatures come from `signature.txt`, which `signature.py` writes with openssl. ring signs
//! with an RSA key of 2048 bits at the least and with the exponent 65537 alone. This file needs a
//! key of 1024 bits and an exponent of 2^33 - 1 as well. Each case is checked before anything is
//! timed, so a fixture that went wrong stops the run.
//!
//! ```bash
//! cargo bench -p resolver --bench signature
//! ```
//!
//! The record goes in `docs/99-reference/benchmarks.md` with the commit.

// A benchmark panics where a program would answer, the same as a test: a fixture it cannot build is
// a run that measures nothing, and the message says which step failed.
#![allow(clippy::expect_used)]

use std::hint::black_box;
use std::sync::Arc;

use ariadne_core::{CryptoLimit, RecordSet};
use criterion::{Criterion, criterion_group, criterion_main};
use dns_proto::{Algorithm, Class, Dnskey, DnskeyFlags, Name, RData, Record, Rrsig, Ttl};
use resolver::{
    CandidateKeys, CryptoBudget, DsMatch, SerialTime, Sha1, Support, Unverified, ZoneKeys,
};

/// The values `signature.py` signed. A change to one is a change to both.
const ZONE: &str = "example.";
const OWNER: &str = "www.example.";
const ADDRESS: [u8; 4] = [192, 0, 2, 1];
const TTL: u32 = 3600;
const INCEPTION: u32 = 1_700_000_000;
const EXPIRATION: u32 = 2_000_000_000;
const FLAGS: u16 = 257;

/// A time inside the window of every signature.
const NOW: u32 = 1_790_000_000;

const FIXTURE: &str = include_str!("signature.txt");

/// One case: the keys of the zone, read, the set they sign, and the same set with only wrong
/// signatures.
struct Case {
    name: String,
    keys: ZoneKeys,
    set: RecordSet,
    wrong: RecordSet,
}

/// One more wrong signature than `CryptoLimits::per_set` allows calls, so the check stops at the
/// bound and not at the end of the signatures.
const WRONG: usize = 9;

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name")
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex from the fixture"))
        .collect()
}

fn record(owner: Name<'static>, rdata: RData<'static>) -> Record<'static> {
    let ttl = Ttl::new(TTL).expect("a TTL");
    Record::new(owner, Class::IN, ttl, rdata)
}

/// The set of `records` with these signatures, each by the key of `tag`.
fn signed(
    records: Vec<Record<'static>>,
    algorithm: Algorithm,
    tag: u16,
    signatures: Vec<Vec<u8>>,
) -> RecordSet {
    let set = RecordSet::new(records).expect("a set");
    let labels = u8::try_from(set.name().label_count()).expect("a label count");
    let signatures = signatures
        .into_iter()
        .map(|signature| {
            let rrsig = Rrsig::new(
                set.rtype(),
                algorithm,
                labels,
                TTL,
                EXPIRATION,
                INCEPTION,
                tag,
                name(ZONE),
                signature,
            );
            record(set.name().clone(), RData::Rrsig(rrsig))
        })
        .collect();
    set.with_signatures(signatures).expect("a signed set")
}

/// [`WRONG`] copies of `signature`, each with another of its last octets changed, so no two are
/// the same record. The length stays right, so each one reaches the crypto call.
fn wrong(signature: &[u8]) -> Vec<Vec<u8>> {
    (0..WRONG)
        .map(|at| {
            let mut wrong = signature.to_vec();
            let last = wrong.len() - 1 - at;
            wrong[last] ^= 0x01;
            wrong
        })
        .collect()
}

/// Each case of the fixture, with its keys authenticated and its set verified once.
fn cases() -> Vec<Case> {
    let now = SerialTime::new(NOW);
    FIXTURE
        .lines()
        .map(|line| {
            let fields: Vec<&str> = line.split(' ').collect();
            let [case, algorithm, key, over_keys, over_address] = fields[..] else {
                panic!("a fixture line of five fields: {line}");
            };
            let algorithm = Algorithm::new(algorithm.parse().expect("an algorithm number"));
            let dnskey = Dnskey::new(
                DnskeyFlags::new(FLAGS),
                Dnskey::PROTOCOL,
                algorithm,
                hex(key),
            );
            let tag = dnskey.key_tag();
            let key_set = signed(
                vec![record(name(ZONE), RData::Dnskey(dnskey.clone()))],
                algorithm,
                tag,
                vec![hex(over_keys)],
            );
            let address = || vec![record(name(OWNER), RData::A(ADDRESS.into()))];
            let set = signed(address(), algorithm, tag, vec![hex(over_address)]);
            let wrong = signed(address(), algorithm, tag, wrong(&hex(over_address)));

            // RSASHA1 is here as the cost of a zone that still signs with it, so it validates.
            let support = Support::new(Sha1::Validate);
            let candidates = CandidateKeys::new(&key_set, support).expect("a DNSKEY set");
            let DsMatch::Matched(entry) = candidates.match_anchor(&[dnskey]) else {
                panic!("{case}: the key matches itself");
            };
            let (keys, _) = entry
                .authenticate(now, &mut CryptoBudget::default())
                .unwrap_or_else(|why| panic!("{case}: the key set verifies: {why:?}"));
            keys.verify(&set, now, &mut CryptoBudget::default())
                .unwrap_or_else(|why| panic!("{case}: the address set verifies: {why:?}"));
            let mut budget = CryptoBudget::default();
            let spent = keys.verify(&wrong, now, &mut budget);
            assert!(
                matches!(spent, Err(Unverified::Spent(CryptoLimit::PerSet))),
                "{case}: the wrong signatures spend the set's calls: {spent:?}"
            );
            Case {
                name: case.to_owned(),
                keys,
                set,
                wrong,
            }
        })
        .collect()
}

fn verify(c: &mut Criterion) {
    let now = SerialTime::new(NOW);
    let cases = cases();
    let mut group = c.benchmark_group("verify");
    for case in &cases {
        group.bench_function(&case.name, |b| {
            b.iter(|| {
                let mut budget = CryptoBudget::default();
                black_box(case.keys.verify(black_box(&case.set), now, &mut budget))
            });
        });
    }
    group.finish();
}

fn spent(c: &mut Criterion) {
    let now = SerialTime::new(NOW);
    let cases = cases();
    let mut group = c.benchmark_group("spent");
    for case in &cases {
        group.bench_function(&case.name, |b| {
            b.iter(|| {
                let mut budget = CryptoBudget::default();
                black_box(case.keys.verify(black_box(&case.wrong), now, &mut budget))
            });
        });
    }
    group.finish();
}

fn handoff(c: &mut Criterion) {
    let now = SerialTime::new(NOW);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .build()
        .expect("a runtime");
    let case = cases()
        .into_iter()
        .find(|case| case.name == "rsasha256-2048")
        .expect("the case of 2048 bits");
    let case = Arc::new(case);

    let mut group = c.benchmark_group("handoff");
    group.bench_function("block_on", |b| {
        b.iter(|| runtime.block_on(async { black_box(()) }));
    });
    group.bench_function("empty", |b| {
        b.iter(|| {
            runtime.block_on(async {
                tokio::task::spawn_blocking(|| black_box(()))
                    .await
                    .expect("the job ran")
            })
        });
    });
    group.bench_function("rsasha256-2048", |b| {
        b.iter(|| {
            let case = Arc::clone(&case);
            runtime.block_on(async move {
                tokio::task::spawn_blocking(move || {
                    let mut budget = CryptoBudget::default();
                    black_box(case.keys.verify(&case.set, now, &mut budget)).is_ok()
                })
                .await
                .expect("the job ran")
            })
        });
    });
    group.finish();
}

criterion_group!(benches, verify, spent, handoff);
criterion_main!(benches);
