//! One lookup of the cache, with and without the records that an answer is built from.
//!
//! `get/hit` is `Cache::get` alone: the read lock of a shard, the lookup, and the copy of the value
//! that the hit carries. `get/hit-records` adds `RecordSet::to_records`, which makes the `Record`s
//! of the answer section from the set. The gap of the two is the second copy of the records.
//! `get/miss` asks for a type that no name holds. The step of the resolver that reads the cache for
//! a query is `resolver::assemble`, which has its own bench
//! (`cargo bench -p resolver --bench assemble`). Each case cycles through many names, so the number
//! is not one entry kept hot in the processor cache.
//!
//! Two cases run eight threads over the one cache, each lookup a `Cache::record` and then a
//! `Cache::get`, under two read locks. `get/zipf-8-threads` reads a Zipf spread of the names, where
//! a few take most of the reads, and `get/uniform-8-threads` reads each name as often as the next.
//! The time is that of one lookup: the time of all of them over their count. The two show what the
//! shard count costs and gains, so they run under `taskset -c 0-7`, where the cache counts eight
//! cores, one for each thread.
//!
//! The `lookup` cases are the same three reads through `Cache::lookup`, as the step of the resolver
//! reads a name for a client with prefetch on: one read lock that counts the name, reads it, and
//! claims and marks it. `lookup/hit` runs on one thread, and `lookup/zipf-8-threads` and
//! `lookup/uniform-8-threads` beside the `get` cases of eight threads. `name/hash-*` time the seeded
//! hash of a name that picks the shard, at three lengths.
//!
//! The numbers go in the benchmark record with the commit hash:
//!
//! ```bash
//! cargo bench -p cache --bench lookup
//! taskset -c 0-7 cargo bench -p cache --bench lookup -- threads
//! ```

// A benchmark panics where a program would answer, the same as a test.
#![allow(clippy::expect_used)]

use std::hint::black_box;
use std::net::Ipv4Addr;
use std::sync::Barrier;
use std::time::{Duration, Instant};

use cache::{Cache, ClientRead, Hit, LookupMode, LookupResult, StaleLimits, TtlLimits};
use criterion::{Criterion, criterion_group, criterion_main};
use dns_proto::{Class, Name, RData, Record, RecordType, Ttl};
use tadoru_core::{CacheKey, Generation, Kept, Prefetch, RecordSet};

/// How many names the cache holds. Enough that the loop does not stay on a few cache lines.
const NAMES: u32 = 10_000;

fn key_of(n: u32) -> CacheKey<'static> {
    let name = Name::from_text(&format!("host{n}.example.test.")).expect("a name");
    CacheKey::new(name, Class::IN, Generation::INITIAL)
}

/// A cache of `NAMES` names, each with one A record of 300 seconds, and the keys to ask for them.
fn filled(now: Instant) -> (Cache, Vec<CacheKey<'static>>) {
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
fn check_set(hit: &cache::Hit, key: &CacheKey<'_>, n: usize) {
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

/// How many threads the cases of many threads run. The bench runs under `taskset -c 0-7`, so the
/// cache counts as many cores as there are threads, and its shard count is the one a machine of
/// eight cores gets.
const THREADS: usize = 8;

/// How many name indexes each sequence of the cases of many threads holds, before it wraps.
const SEQUENCE: usize = 65_536;

/// A sequence of name indexes, Zipf distributed with an exponent of 1 over `NAMES` names: the name
/// of rank `r` is asked in proportion to `1 / r`. A few names take most of the reads, which is what
/// a home network asks. A fixed xorshift seed makes it, so each run reads the same sequence.
fn zipf() -> Vec<usize> {
    let weights: Vec<f64> = (1..=NAMES).map(|rank| 1.0 / f64::from(rank)).collect();
    let total: f64 = weights.iter().sum();
    let mut cumulative = Vec::with_capacity(weights.len());
    let mut sum = 0.0;
    for weight in &weights {
        sum += weight / total;
        cumulative.push(sum);
    }
    let mut state: u64 = 0x2545_F491_4F6C_DD1D;
    (0..SEQUENCE)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let point = (state >> 11) as f64 / (1u64 << 53) as f64;
            cumulative
                .partition_point(|&below| below < point)
                .min(NAMES as usize - 1)
        })
        .collect()
}

/// A sequence that asks each name equally often, in order. The control: a spread of the shard
/// count shows in both cases where it is the cost of more shards, and in the Zipf case alone where
/// it is fewer hot names that share one lock.
fn uniform() -> Vec<usize> {
    (0..SEQUENCE).map(|n| n % NAMES as usize).collect()
}

/// The time that `THREADS` threads take for `iters` lookups together, from the moment before the
/// gate that starts them to the end of the last one. Each lookup is `read`, which counts the name
/// for admission and reads it, so the counter of the sketch is in the time. Each thread starts at
/// its own place in `order`.
fn on_threads(
    cache: &Cache,
    keys: &[CacheKey<'static>],
    order: &[usize],
    iters: u64,
    read: impl Fn(&Cache, &CacheKey<'static>, Instant) -> Hit + Sync,
) -> Duration {
    // Two gates: every thread is ready before the clock starts, and none reads before it.
    let ready = Barrier::new(THREADS + 1);
    let start = Barrier::new(THREADS + 1);
    let now = Instant::now();
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..THREADS)
            .map(|thread| {
                // The rest of the division goes to the first threads, so the shares add up.
                let share =
                    iters / THREADS as u64 + u64::from((thread as u64) < iters % THREADS as u64);
                let (ready, start, read) = (&ready, &start, &read);
                scope.spawn(move || {
                    let offset = thread * (SEQUENCE / THREADS);
                    ready.wait();
                    start.wait();
                    for n in 0..share {
                        let at = order[(offset + n as usize) % SEQUENCE];
                        let hit = read(cache, &keys[at], now);
                        check_set(&hit, &keys[at], at);
                        black_box(hit);
                    }
                    Instant::now()
                })
            })
            .collect();
        ready.wait();
        let began = Instant::now();
        start.wait();
        let ended = threads
            .into_iter()
            .map(|thread| thread.join().expect("a thread ends"))
            .max()
            .unwrap_or(began);
        ended.saturating_duration_since(began)
    })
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

    let zipf = zipf();
    group.bench_function("zipf-8-threads", |b| {
        b.iter_custom(|iters| on_threads(&cache, &keys, &zipf, iters, recorded));
    });
    let uniform = uniform();
    group.bench_function("uniform-8-threads", |b| {
        b.iter_custom(|iters| on_threads(&cache, &keys, &uniform, iters, recorded));
    });
    group.finish();

    let mut group = c.benchmark_group("lookup");
    let mut next = 0;
    group.bench_function("hit", |b| {
        b.iter(|| {
            next = (next + 1) % keys.len();
            let hit = looked(&cache, &keys[next], now);
            check_set(&hit, &keys[next], next);
            black_box(hit)
        })
    });
    group.bench_function("zipf-8-threads", |b| {
        b.iter_custom(|iters| on_threads(&cache, &keys, &zipf, iters, looked));
    });
    group.bench_function("uniform-8-threads", |b| {
        b.iter_custom(|iters| on_threads(&cache, &keys, &uniform, iters, looked));
    });
    group.finish();
}

/// A lookup of the old path of the resolver: `Cache::record`, then `Cache::get`, two read locks.
fn recorded(cache: &Cache, key: &CacheKey<'static>, now: Instant) -> Hit {
    cache.record(key);
    cache.get(key, RecordType::A, now).expect("a warm name")
}

/// A lookup of a client with prefetch on at the default of a server: `Cache::lookup`, which
/// counts the name, reads it, and claims and marks under one read lock. No entry is due, so it
/// claims nothing, and it marks each name once.
fn looked(cache: &Cache, key: &CacheKey<'static>, now: Instant) -> Hit {
    let client = ClientRead {
        prefetch: Prefetch::new(10, Ttl::new(10).expect("a ttl")).expect("a rule"),
        dropped: None,
    };
    match cache.lookup(key, RecordType::A, LookupMode::Asked(client), now) {
        LookupResult::Answer { hit, .. } => hit,
        other => panic!("a warm name, not {other:?}"),
    }
}

/// The seeded hash of one name, the hash that picks the shard and the counters of the sketch, at
/// three lengths: a short host name, a name of about 60 bytes, and one of 250 bytes, near the limit.
fn name_hashes(c: &mut Criterion) {
    use std::hash::BuildHasher;
    let hasher = std::collections::hash_map::RandomState::new();
    let label = "a".repeat(62);
    let names = [
        ("short", "host1.example.test.".to_string()),
        ("60", format!("{label}.test.")),
        (
            "250",
            format!("{label}.{label}.{label}.{}.", "b".repeat(59)),
        ),
    ];
    let mut group = c.benchmark_group("name");
    for (case, text) in names {
        let name = Name::from_text(&text).expect("a name");
        group.bench_function(format!("hash-{case}"), |b| {
            b.iter(|| black_box(hasher.hash_one(black_box(&name))))
        });
    }
    group.finish();
}

criterion_group!(benches, lookups, name_hashes);
criterion_main!(benches);
