//! The cost of the gate of a signed copy, `Copy::whole_signed`, at the bound of the records of a copy.
//!
//! A secondary runs it for each transfer that a primary changes something with, for each row of
//! differences, and for each saved copy at a start.
//!
//! The first three zones have one address at each name, so each name has four records: the address, the
//! record of the chain, and a signature over each. The last one is the worst that a primary can send:
//! almost each name is an empty non-terminal, which has a record of the chain and a signature alone, and
//! each hash takes the most iterations with the longest salt.
//!
//! `failing` is a zone of two names, whose apex has 50,000 records. It has some 10,000 NSEC3 chains, and each
//! one but the last fails at its last name.
//!
//! ```bash
//! cargo bench -p zone --bench copy_signed
//! ```
//!
//! Record the numbers with the commit.

// A benchmark panics where a program would answer, the same as a test.
#![allow(clippy::expect_used)]

use std::convert::Infallible;
use std::hint::black_box;
use std::time::Duration;

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use dns_proto::{Name, Nsec3, Nsec3Hash, RData, Record};
use sha1::{Digest, Sha1};
use zone::copy::Copy;
use zone::fixtures::{CopyChain, signed_copy};
use zone::{MAX_RECORDS, Zone, ZoneId};

fn apex() -> Name<'static> {
    Name::from_text("example.test").expect("a name")
}

fn id() -> ZoneId {
    ZoneId::new("example-test").expect("an id")
}

/// The transfer of a zone with `leaves` addresses, each below `empty` empty non-terminals of its own.
fn transfer(leaves: usize, empty: usize, chain: CopyChain) -> Vec<Record<'static>> {
    let mut text = String::from(
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
    );
    let above = "a.".repeat(empty);
    for leaf in 0..leaves {
        text.push_str(&format!("{above}h{leaf} IN A 192.0.2.1\n"));
    }
    let source = Zone::read(id(), apex(), &text).expect("a zone");
    let records = signed_copy(&source, &[chain], 1);
    let short = MAX_RECORDS - records.len();
    assert!(short < MAX_RECORDS / 50, "{short} records below the bound");
    records
}

/// The hash of `name` by `salt`, with no more iterations.
fn hash(name: &Name<'_>, salt: &[u8]) -> [u8; 20] {
    let sha1 = |octets: &[u8]| Ok::<_, Infallible>(Sha1::digest(octets).into());
    let Ok(hash) = Nsec3::hash(name, salt, 0, sha1);
    hash
}

/// The transfer of a zone with many chains that fail at the last of its two names, and a whole one after
/// them.
fn failing() -> Vec<Record<'static>> {
    let mut text = String::from("$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n");
    text.push_str("ns IN A 192.0.2.1\n");
    for record in 0..50_000 {
        text.push_str(&format!("@ IN TXT \"{record}\"\n"));
    }
    let source = Zone::read(id(), apex(), &text).expect("a zone");
    let last = Name::from_text("ns.example.test").expect("a name");
    // The names go in the order of their hashes, so the apex has to have the first one.
    let salts: Vec<Vec<u8>> = (0..u32::MAX)
        .map(|salt| salt.to_be_bytes().to_vec())
        .filter(|salt| hash(&apex(), salt) < hash(&last, salt))
        .take((MAX_RECORDS - 50_010) / 5)
        .collect();
    let whole = salts.last().expect("a salt").clone();
    let chains: Vec<CopyChain> = salts
        .into_iter()
        .map(|salt| CopyChain::Nsec3 {
            salt,
            iterations: 0,
            named: true,
        })
        .collect();
    let mut records = signed_copy(&source, &chains, 1);
    for record in &mut records {
        let RData::Nsec3(nsec3) = &mut record.rdata else {
            continue;
        };
        let owner = Nsec3::owner_of(&hash(&last, nsec3.salt()), &apex());
        if nsec3.salt() != whole && owner.as_ref() == Some(&record.name) {
            let (salt, types) = (nsec3.salt().to_vec(), nsec3.type_bit_maps().clone());
            let wrong = Nsec3::new(Nsec3Hash::SHA1, 0, 0, salt, vec![0; 20], types);
            *nsec3 = wrong.expect("a record");
        }
    }
    records
}

fn copy_signed(c: &mut Criterion) {
    let hashed = |salt: usize, iterations| CopyChain::Nsec3 {
        salt: vec![7; salt],
        iterations,
        named: true,
    };
    let mut group = c.benchmark_group("copy_signed");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(10));
    for (label, records) in [
        ("nsec", transfer(24_990, 0, CopyChain::Nsec)),
        ("nsec3/0", transfer(24_990, 0, hashed(0, 0))),
        ("nsec3/150", transfer(24_990, 0, hashed(0, 150))),
        ("nsec3/worst", transfer(490, 100, hashed(255, 150))),
        ("nsec3/failing", failing()),
    ] {
        group.bench_function(label, |b| {
            b.iter_batched(
                || records.clone(),
                |records| {
                    let copy = Copy::whole_signed(id(), apex(), black_box(records));
                    copy.expect("a copy")
                },
                BatchSize::PerIteration,
            )
        });
    }
    group.finish();
}

criterion_group!(benches, copy_signed);
criterion_main!(benches);
