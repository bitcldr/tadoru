//! `resolver::assemble` on a warm cache: the step that turns what the cache holds into the answer
//! of a query.
//!
//! `a/hit` asks for a name that holds one A record. `alias/hit` asks for a name that holds a CNAME
//! to a name that holds one A record, so the answer takes two lookups and two sets. Prefetch is on
//! in both, with the default of the server (10 percent, 10 seconds), because that is what a
//! server runs. So each read is a client's, and it also marks the name asked, as a client's hit
//! does. Each case cycles through many names, so the number is not one entry kept hot in
//! the processor cache. Each result is checked against the records the fixture holds (owner, class,
//! data, and for the alias the chain and its end), and the check is inside the timed call, so the
//! number includes a few comparisons of names. A wrong answer stops the run.
//!
//! `Cache::get` alone is the bench of the `cache` crate (`cargo bench -p cache --bench lookup`),
//! and the whole query is the bench of the `pipeline` crate. The three together show where a cost
//! of the cached path sits.
//!
//! ```bash
//! cargo bench -p resolver --bench assemble
//! ```
//!
//! Record the numbers with the commit hash.

// A benchmark panics where a program would answer, the same as a test.
#![allow(clippy::expect_used)]

use std::hint::black_box;
use std::net::Ipv4Addr;
use std::time::Instant;

use cache::{Cache, StaleLimits, TtlLimits};
use criterion::{Criterion, criterion_group, criterion_main};
use dns_proto::{Class, Name, Question, RData, Record, RecordType, Ttl};
use tadoru_core::{Generation, Kept, Prefetch, RecordSet};

/// How many names each case asks about.
const NAMES: u32 = 5_000;

fn name_of(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name")
}

fn insert(cache: &Cache, name: &str, rdata: RData<'static>, now: Instant) {
    let record = Record::new(
        name_of(name),
        Class::IN,
        Ttl::new(3_600).expect("a ttl"),
        rdata,
    );
    let set = RecordSet::new(vec![record]).expect("a set");
    assert!(cache.insert(Generation::INITIAL, set, Kept::UNCHECKED, now));
}

fn assembling(c: &mut Criterion) {
    let now = Instant::now();
    let cache = Cache::new(TtlLimits::default(), StaleLimits::OFF, Cache::DEFAULT_BYTES);
    for n in 0..NAMES {
        insert(
            &cache,
            &format!("host{n}.example.test."),
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            now,
        );
        insert(
            &cache,
            &format!("target{n}.example.test."),
            RData::A(Ipv4Addr::new(192, 0, 2, 2)),
            now,
        );
        insert(
            &cache,
            &format!("alias{n}.example.test."),
            RData::Cname(name_of(&format!("target{n}.example.test."))),
            now,
        );
    }
    // A client's read with prefetch on, on a route that does not validate, so it drops no state.
    let prefetch =
        Prefetch::new(10, Ttl::new(10).expect("a ttl")).map(|prefetch| cache::ClientRead {
            prefetch,
            dropped: None,
        });
    let ask = |prefix: &str, n: u32| Question {
        name: name_of(&format!("{prefix}{n}.example.test.")),
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    let hosts: Vec<_> = (0..NAMES).map(|n| ask("host", n)).collect();
    let aliases: Vec<_> = (0..NAMES).map(|n| ask("alias", n)).collect();
    // What each timed result must be: the records of the answer, by name, class and data.
    let check_host = |found: Option<resolver::CachedAnswer>, n: usize| {
        let found = found.expect("a warm name");
        assert_eq!(found.rcode, dns_proto::Rcode::NOERROR);
        let [record] = found.records.as_slice() else {
            panic!("one record in the answer")
        };
        assert_eq!(record.name, hosts[n].name);
        assert_eq!(record.class, Class::IN);
        assert_eq!(record.rdata, RData::A(Ipv4Addr::new(192, 0, 2, 1)));
        found
    };
    let check_alias = |found: Option<resolver::CachedAnswer>, n: usize| {
        let found = found.expect("a warm name");
        assert_eq!(found.rcode, dns_proto::Rcode::NOERROR);
        let [alias, end] = found.records.as_slice() else {
            panic!("the alias and the record at its end")
        };
        let target = name_of(&format!("target{n}.example.test."));
        assert_eq!(alias.name, aliases[n].name);
        assert_eq!(alias.rdata, RData::Cname(target.clone()));
        assert_eq!(end.name, target);
        assert_eq!(end.class, Class::IN);
        assert_eq!(end.rdata, RData::A(Ipv4Addr::new(192, 0, 2, 2)));
        found
    };
    // Every name is checked once before the timing, so a fixture that went wrong stops the run.
    for n in 0..hosts.len() {
        let found = resolver::assemble(&cache, &hosts[n], Generation::INITIAL, prefetch, None, now);
        check_host(found, n);
        let found = resolver::assemble(
            &cache,
            &aliases[n],
            Generation::INITIAL,
            prefetch,
            None,
            now,
        );
        check_alias(found, n);
    }

    let mut next = 0;
    c.bench_function("assemble/a-hit", |b| {
        b.iter(|| {
            next = (next + 1) % hosts.len();
            let found = resolver::assemble(
                &cache,
                &hosts[next],
                Generation::INITIAL,
                prefetch,
                None,
                now,
            );
            black_box(check_host(found, next))
        })
    });
    let mut next = 0;
    c.bench_function("assemble/alias-hit", |b| {
        b.iter(|| {
            next = (next + 1) % aliases.len();
            let found = resolver::assemble(
                &cache,
                &aliases[next],
                Generation::INITIAL,
                prefetch,
                None,
                now,
            );
            black_box(check_alias(found, next))
        })
    });
}

criterion_group!(benches, assembling);
criterion_main!(benches);
