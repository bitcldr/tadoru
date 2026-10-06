//! The zone lookup, and an independent implementation of it beside it.
//!
//! `Zones::covering_in` walks the suffixes of the query name and probes an index from an apex to its
//! zone. It did not always: it filtered the whole set and took the longest match, and the set has a
//! floor of 103 zones with `local_zones` on. This benchmark is what chose the index, and
//! `docs/99-reference/benchmarks.md` holds the numbers from before and after.
//!
//! So `zones/` is the crate's own lookup and `reference/` is an implementation written here. They are
//! the same algorithm now, which makes two things worth having. The times should agree, and a gap
//! means the crate's version carries a cost this one does not. And the answers must agree, which
//! `they_agree` asserts before anything is timed.
//!
//! That assertion earned its place on the first release run. The index was built inside a
//! `debug_assert!`, so a release build evaluated none of it, every lookup answered `None`, and every
//! test passed because a test build does evaluate it.
//!
//! `route-internet` is the case that matters, and it is the honest per-query number. `Policy::route`
//! asks the operator class and then the built-in class for a name neither holds, which is every query
//! for the internet. A first version of this benchmark measured one class and multiplied by four, and
//! review found the multiplier wrong: the recursion gate only asks for a client that is not allowed
//! recursion.
//!
//! The two classes are measured apart as well, because they are different sizes. An operator has ten
//! zones and this build has 103.
//!
//! Each case cycles through many names rather than repeating one. A repeated name keeps one hash
//! bucket and one branch hot. The matcher benchmark in `crates/blocklist` cycles for the same reason.
//!
//! ```bash
//! cargo bench -p zone
//! ```
//!
//! The record goes in `docs/99-reference/benchmarks.md` with the commit.

// A benchmark panics where a program would answer, the same as a test: a fixture it cannot build is
// a run that measures nothing, and the message says which step failed.
#![allow(clippy::expect_used)]

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use dns_proto::Name;
use zone::{Origin, Served, Zone, ZoneId, Zones};

/// How many zones of their own a homelab has. `at_the_limit` uses the number that `MAX_ZONES` allows.
const OPERATOR_ZONES: usize = 10;

/// A zone with one address record, which is all the lookup below needs.
fn zone_at(apex: &str) -> Zone {
    let text = format!(
        "$TTL 300\n\
         @   IN SOA ns.{apex}. admin.{apex}. ( 1 3600 600 604800 300 )\n\
         @   IN NS  ns.{apex}.\n\
         ns  IN A   127.0.0.1\n\
         nas IN A   192.168.1.10\n"
    );
    let id = apex.replace('.', "-");
    Zone::read(
        ZoneId::new(&id).expect("an id from an apex"),
        name(apex),
        &text,
    )
    .expect("a zone of one address")
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name")
}

/// The set a real server holds: an operator's zones, and the ones this build serves itself.
fn zones(operator: usize, served: Served) -> Zones {
    let mine: Vec<Zone> = (0..operator)
        .map(|at| zone_at(&format!("zone{at}.example")))
        .collect();
    Zones::new(mine, served).expect("a set of zones")
}

/// The lookup this replaced: filter the whole set, take the longest match of the class.
///
/// It is the oracle rather than a second guess at the new algorithm. A reference that walks the
/// suffixes the same way the crate does shares whatever the crate gets wrong, and `they_agree` then
/// proves two implementations of one mistake agree. Review found the first version of this file doing
/// exactly that.
///
/// It is also the baseline of every timing below, so a run shows the change rather than needing the
/// old numbers quoted beside it.
fn covering_in_by_walk<'z>(zones: &'z Zones, name: &Name<'_>, origin: Origin) -> Option<&'z Zone> {
    zones
        .iter()
        .filter(|zone| zone.origin() == origin)
        .filter(|zone| name.is_subdomain_of(zone.apex()))
        .max_by_key(|zone| zone.apex().label_count())
}

/// The same for both classes at once, which is what `Zones::covering` answers.
///
/// `true` sorts above `false`, so any zone an operator wrote beats every zone this build serves.
fn covering_by_walk<'z>(zones: &'z Zones, name: &Name<'_>) -> Option<&'z Zone> {
    zones
        .iter()
        .filter(|zone| name.is_subdomain_of(zone.apex()))
        .max_by_key(|zone| (zone.origin() == Origin::Operator, zone.apex().label_count()))
}

/// The indexed lookup answers what the walk answered, for every name a case asks about and the edges.
///
/// Without this the benchmark compares a structure against something that does a different job, and
/// the faster one wins by answering wrong. It runs before anything is timed.
///
/// Both readers are held: `covering_in` per class, and `covering` with its rule that an operator's
/// zone beats a served one whatever the lengths.
fn they_agree(zones: &Zones, names: &[Name<'static>]) {
    let mut edges: Vec<Name<'static>> = vec![
        Name::root(),
        // An apex asked for by itself, which is the shortest hit there is.
        name("zone0.example"),
        name("localhost"),
        name("home.arpa"),
        // A name under a served zone, and one under an operator zone.
        name("42.1.168.192.in-addr.arpa"),
        name("nas.zone0.example"),
        // Mixed case, which both readers treat as one name (RFC 1035 section 2.3.3).
        name("NAS.Zone0.Example"),
        // A name nobody holds, and a long one nobody holds.
        name("www.example.com"),
        name("a.b.c.d.e.f.g.h.i.j.example.com"),
    ];
    edges.extend_from_slice(names);

    for asked in &edges {
        for origin in [Origin::Operator, Origin::BuiltIn] {
            assert_eq!(
                zones.covering_in(asked, origin).map(Zone::apex),
                covering_in_by_walk(zones, asked, origin).map(Zone::apex),
                "the index and the walk disagree about {asked} in the {origin:?} class"
            );
        }
        assert_eq!(
            zones.covering(asked).map(Zone::apex),
            covering_by_walk(zones, asked).map(Zone::apex),
            "the index and the walk disagree about {asked} across both classes"
        );
    }
}

/// Names under an operator's own zones, spread across all of them.
fn operator_hits(count: usize) -> Vec<Name<'static>> {
    (0..512)
        .map(|at| name(&format!("host{at}.zone{}.example", at % count)))
        .collect()
}

/// Names a zone this build serves really holds, for whichever set is served.
///
/// The seven special names are there whatever `local_zones` says, and the private reverse zones are
/// there only with it on. A first version asked for reverse names in both, so the case labelled a
/// built-in hit was a miss in the smaller set, and the two groups were not measuring the same thing.
/// Review found that.
fn built_in_hits(served: Served) -> Vec<Name<'static>> {
    let mut out = Vec::new();
    // Under `localhost` and `home.arpa`, which are served either way.
    for at in 0..256usize {
        out.push(name(&format!("host{at}.localhost")));
        out.push(name(&format!("host{at}.home.arpa")));
    }
    if served == Served::Locally {
        for at in 0..256usize {
            out.push(name(&format!("{}.{}.168.192.in-addr.arpa", at, at % 32)));
        }
        for at in 64..128usize {
            out.push(name(&format!("{at}.3.2.1.100.in-addr.arpa")));
        }
    }
    out
}

/// Names nobody holds, which is every query for the internet.
fn misses() -> Vec<Name<'static>> {
    (0..512)
        .map(|at| name(&format!("www{at}.site{at}.example.com")))
        .collect()
}

/// One case, timed both ways over a cycle of names.
fn both_ways(
    group: &mut criterion::BenchmarkGroup<'_, criterion::measurement::WallTime>,
    label: &str,
    zones: &Zones,
    names: &[Name<'static>],
    origin: Origin,
) {
    let mut at = 0usize;
    group.bench_function(format!("indexed/{label}"), |bench| {
        bench.iter(|| {
            at = (at + 1) % names.len();
            let asked = names.get(at).expect("a name in the cycle");
            black_box(zones.covering_in(black_box(asked), origin));
        });
    });

    let mut at = 0usize;
    group.bench_function(format!("walked/{label}"), |bench| {
        bench.iter(|| {
            at = (at + 1) % names.len();
            let asked = names.get(at).expect("a name in the cycle");
            black_box(covering_in_by_walk(zones, black_box(asked), origin));
        });
    });
}

/// What `Policy::route` does for a name neither class holds, which is every query for the internet.
///
/// Two lookups, in the order the code asks them. This is the per-query number, measured rather than
/// worked out from the two halves.
fn route_both_ways(
    group: &mut criterion::BenchmarkGroup<'_, criterion::measurement::WallTime>,
    zones: &Zones,
    names: &[Name<'static>],
) {
    let mut at = 0usize;
    group.bench_function("indexed/route-internet", |bench| {
        bench.iter(|| {
            at = (at + 1) % names.len();
            let asked = names.get(at).expect("a name in the cycle");
            let first = zones.covering_in(black_box(asked), Origin::Operator);
            let second = zones.covering_in(black_box(asked), Origin::BuiltIn);
            black_box((first, second));
        });
    });

    let mut at = 0usize;
    group.bench_function("walked/route-internet", |bench| {
        bench.iter(|| {
            at = (at + 1) % names.len();
            let asked = names.get(at).expect("a name in the cycle");
            let first = covering_in_by_walk(zones, black_box(asked), Origin::Operator);
            let second = covering_in_by_walk(zones, black_box(asked), Origin::BuiltIn);
            black_box((first, second));
        });
    });
}

fn one_set(criterion: &mut Criterion, operator: usize, served: Served, note: &str) {
    let zones = zones(operator, served);
    let count = zones.len();

    let hits = operator_hits(operator);
    let inside = built_in_hits(served);
    let cold = misses();

    they_agree(&zones, &hits);
    they_agree(&zones, &inside);
    they_agree(&zones, &cold);

    let mut group = criterion.benchmark_group(format!("covering/{count}-zones-{note}"));
    both_ways(&mut group, "operator-hit", &zones, &hits, Origin::Operator);
    both_ways(&mut group, "operator-miss", &zones, &cold, Origin::Operator);
    both_ways(&mut group, "built-in-hit", &zones, &inside, Origin::BuiltIn);
    both_ways(&mut group, "built-in-miss", &zones, &cold, Origin::BuiltIn);
    route_both_ways(&mut group, &zones, &cold);
    group.finish();
}

/// A homelab: ten zones of an operator's own, and the reverse zones served here.
fn homelab(criterion: &mut Criterion) {
    one_set(criterion, OPERATOR_ZONES, Served::Locally, "local");
}

/// The same operator with `local_zones = false`. Then the set is six zones and the walk is short.
fn upstream_reverse(criterion: &mut Criterion) {
    one_set(criterion, OPERATOR_ZONES, Served::Upstream, "upstream");
}

/// The limit of what an operator can write, which is where a walk hurts most.
fn at_the_limit(criterion: &mut Criterion) {
    one_set(criterion, zone::MAX_ZONES, Served::Locally, "local");
}

criterion_group!(benches, homelab, upstream_reverse, at_the_limit);
criterion_main!(benches);
