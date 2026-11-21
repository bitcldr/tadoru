//! One lookup of the cache, with and without the records that an answer is built from.
//!
//! `get/hit` is `Cache::get` alone: the read lock of a shard, the lookup, and the copy of the value
//! that the hit carries. `get/hit-records` adds `RecordSet::to_records`, which makes the `Record`s
//! of the answer section from the set. The gap of the two is the second copy that the audit finding
//! PERF-2 names. `get/miss` asks for a type that no name holds. The step of the resolver that
//! reads the cache for a query is `resolver::assemble`, which has its own bench
//! (`cargo bench -p resolver --bench assemble`). Each case cycles through many names, so the number
//! is not one entry kept hot in the processor cache.
//!
//! The record goes in `docs/99-reference/benchmarks.md` with the commit hash:
//!
//! ```bash
//! cargo bench -p cache --bench lookup
//! ```

// A benchmark panics where a program would answer, the same as a test.
#![allow(clippy::expect_used)]

use std::hint::black_box;
use std::net::Ipv4Addr;
use std::time::Instant;

use cache::{Cache, StaleLimits, TtlLimits};
use criterion::{Criterion, criterion_group, criterion_main};
use dns_proto::{Class, Name, RData, Record, RecordType, Ttl};
use tadoru_core::{CacheKey, Generation, Kept, RecordSet};

/// How many names the cache holds. Enough that the loop does not stay on a few cache lines.
const NAMES: u32 = 10_000;

fn key_of(n: u32) -> CacheKey {
    let name = Name::from_text(&format!("host{n}.example.test.")).expect("a name");
    CacheKey::new(name, Class::IN, Generation::INITIAL)
}

/// A cache of `NAMES` names, each with one A record of 300 seconds, and the keys to ask for them.
fn filled(now: Instant) -> (Cache, Vec<CacheKey>) {
    let cache = Cache::new(TtlLimits::default(), StaleLimits::OFF, Cache::DEFAULT_BYTES);
    let mut keys = Vec::new();
    for n in 0..NAMES {
        let key = key_of(n);
        let record = Record::new(
            key.name.clone(),
            Class::IN,
            Ttl::new(300).expect("a ttl"),
            RData::A(Ipv4Addr::new(192, 0, 2, (n % 250) as u8 + 1)),
        );
        let set = RecordSet::new(vec![record]).expect("a set");
        assert!(cache.insert(Generation::INITIAL, set, Kept::UNCHECKED, now));
        keys.push(key);
    }
    (cache, keys)
}

/// What the hit of name `n` must hold: the one record of `filled`, at that name, with its address.
fn check_set(hit: &cache::Hit, key: &CacheKey, n: usize) {
    let set = hit.set().expect("a positive answer");
    assert_eq!(
        set.name(),
        &key.name,
        "the set is at the name that was asked"
    );
    assert_eq!(set.class(), Class::IN);
    assert_eq!(set.rtype(), RecordType::A);
    let want = RData::A(Ipv4Addr::new(192, 0, 2, (n % 250) as u8 + 1));
    assert_eq!(set.rdata(), [want], "the set holds the address of its name");
}

fn lookups(c: &mut Criterion) {
    let now = Instant::now();
    let (cache, keys) = filled(now);
    let mut group = c.benchmark_group("get");

    let mut next = 0;
    group.bench_function("hit", |b| {
        b.iter(|| {
            next = (next + 1) % keys.len();
            let hit = cache
                .get(&keys[next], RecordType::A, now)
                .expect("a warm name");
            check_set(&hit, &keys[next], next);
            black_box(hit)
        })
    });

    let mut next = 0;
    group.bench_function("hit-records", |b| {
        b.iter(|| {
            next = (next + 1) % keys.len();
            let hit = cache
                .get(&keys[next], RecordType::A, now)
                .expect("a warm name");
            check_set(&hit, &keys[next], next);
            let set = hit.set().expect("a positive answer");
            let records = set.to_records(hit.ttl);
            assert_eq!(records.len(), 1, "one record in the answer section");
            assert_eq!(records[0].name, keys[next].name);
            assert_eq!(records[0].class, Class::IN);
            assert_eq!(records[0].rdata, set.rdata()[0]);
            black_box(records)
        })
    });

    let mut next = 0;
    group.bench_function("miss", |b| {
        b.iter(|| {
            next = (next + 1) % keys.len();
            let missed = cache.get(&keys[next], RecordType::AAAA, now);
            assert!(missed.is_none(), "no name holds an AAAA");
            black_box(missed)
        })
    });
    group.finish();
}

criterion_group!(benches, lookups);
criterion_main!(benches);
