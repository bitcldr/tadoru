//! Walking the zone set against walking the query name.
//!
//! `Zones::covering_in` filters the whole set and takes the longest match. The set is an operator's
//! zones plus the ones this build serves itself, which is 103 with `local_zones` on and six with it
//! off. The alternative is a map from an apex to its zone, probed against the suffixes of the query
//! name: that walks the name rather than the set.
//! `04-blocking-and-first-deploy/11-first-deploy-safety.md` left the choice open and said it waits
//! for a number.
//!
//! `route-internet` is the case that matters, and it is the honest per-query number. `Policy::route`
//! asks the operator class and then the built-in class for a name neither holds, which is every
//! query for the internet. A first version of this benchmark measured one class and multiplied by
//! four, and review found the multiplier wrong: the recursion gate only asks for a client that is
//! not allowed recursion.
//!
//! The two classes are measured apart as well, because they are different sizes. An operator has ten
//! zones and this build has 103, and the filter runs over the whole vector either way.
//!
//! Each case cycles through many names rather than repeating one. A repeated name keeps one hash
//! bucket and one branch hot, which flatters the map. The matcher benchmark in `crates/blocklist`
//! cycles for the same reason.
//!
//! The two implementations are asserted to agree before anything is timed. A benchmark that compares
//! a structure against a replacement, and never checks that the replacement answers the same, is a
//! benchmark of two different questions.
//!
//! ```bash
//! cargo bench -p zone
//! ```
//!
//! The record goes in `docs/99-reference/benchmarks.md` with the commit.

// A benchmark panics where a program would answer, the same as a test: a fixture it cannot build is
// a run that measures nothing, and the message says which step failed.
#![allow(clippy::expect_used)]

use std::collections::HashMap;
use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use dns_proto::Name;
use zone::{Origin, Served, Zone, ZoneId, Zones};

/// How many zones of their own a homelab has. `at_the_limit` uses the 50 that `MAX_ZONES` allows.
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

/// The map the alternative would keep: the wire bytes of every apex, to the zone at it.
///
/// Keyed by bytes rather than by `Name`, so a probe needs no `Name` to exist. A `HashMap<Vec<u8>, _>`
/// takes a `&[u8]` to `get`, which is what makes the lookup below allocation free.
fn by_wire(zones: &Zones) -> HashMap<Vec<u8>, &Zone> {
    zones
        .iter()
        .map(|zone| {
            let mut bytes = Vec::new();
            zone.apex().write(&mut bytes);
            bytes.make_ascii_lowercase();
            (bytes, zone)
        })
        .collect()
}

/// The map lookup: walk the name upwards, and stop at the first apex the map holds of this class.
///
/// It answers the longest match of that class by construction, because it starts at the name itself.
/// The walk it replaces has to see every zone before it can say which match is longest. That is right
/// for `covering_in`, which asks one class. It is not right for `Zones::covering`, which prefers an
/// operator zone at a shorter apex over a served one at a longer apex.
///
/// The name goes into the wire form once, into a buffer the caller keeps. A suffix of a name is a
/// suffix of those bytes starting at a label boundary, so every probe after the first is an offset
/// and a hash. A first version of this cloned a `Name` per label, which allocated once per label and
/// measured that rather than the lookup.
fn covering_by_map<'a>(
    map: &HashMap<Vec<u8>, &'a Zone>,
    scratch: &mut Vec<u8>,
    name: &Name<'_>,
    origin: Origin,
) -> Option<&'a Zone> {
    scratch.clear();
    name.write(scratch);
    scratch.make_ascii_lowercase();

    let mut at = 0usize;
    while at < scratch.len() {
        if let Some(zone) = map.get(&scratch[at..])
            && zone.origin() == origin
        {
            return Some(zone);
        }
        // Past the length byte and its label, which is the next suffix.
        let label = *scratch.get(at)? as usize;
        if label == 0 {
            break;
        }
        at += 1 + label;
    }
    None
}

/// The two implementations answer the same for every name a case asks about, and for the edges.
///
/// Without this the benchmark compares a structure against something that does a different job, and
/// the faster one wins by answering wrong. It runs before anything is timed.
fn they_agree(zones: &Zones, map: &HashMap<Vec<u8>, &Zone>, names: &[Name<'static>]) {
    let mut scratch = Vec::with_capacity(256);
    let mut edges: Vec<Name<'static>> = vec![
        Name::root(),
        // An apex asked for by itself, which is the shortest hit there is.
        name("zone0.example"),
        name("localhost"),
        name("home.arpa"),
        // A name under a served zone, and one under an operator zone.
        name("42.1.168.192.in-addr.arpa"),
        name("nas.zone0.example"),
        // A name nobody holds, and a long one nobody holds.
        name("www.example.com"),
        name("a.b.c.d.e.f.g.h.i.j.example.com"),
    ];
    edges.extend_from_slice(names);

    for asked in &edges {
        for origin in [Origin::Operator, Origin::BuiltIn] {
            let walked = zones.covering_in(asked, origin).map(Zone::apex);
            let mapped = covering_by_map(map, &mut scratch, asked, origin).map(Zone::apex);
            assert_eq!(
                walked, mapped,
                "the two disagree about {asked} in the {origin:?} class"
            );
        }
    }
}

/// Names under an operator's own zones, spread across all of them.
fn operator_hits(count: usize) -> Vec<Name<'static>> {
    (0..512)
        .map(|at| name(&format!("host{at}.zone{}.example", at % count)))
        .collect()
}

/// Private reverse names, which the built-in zones of RFC 6303 and RFC 7793 hold.
fn built_in_hits() -> Vec<Name<'static>> {
    let mut out = Vec::new();
    for at in 0..256usize {
        out.push(name(&format!("{}.{}.168.192.in-addr.arpa", at, at % 32)));
    }
    for at in 64..128usize {
        out.push(name(&format!("{at}.3.2.1.100.in-addr.arpa")));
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
    map: &HashMap<Vec<u8>, &Zone>,
    names: &[Name<'static>],
    origin: Origin,
) {
    let mut at = 0usize;
    group.bench_function(format!("walk/{label}"), |bench| {
        bench.iter(|| {
            at = (at + 1) % names.len();
            let asked = names.get(at).expect("a name in the cycle");
            black_box(zones.covering_in(black_box(asked), origin));
        });
    });

    let mut scratch = Vec::with_capacity(256);
    let mut at = 0usize;
    group.bench_function(format!("map/{label}"), |bench| {
        bench.iter(|| {
            at = (at + 1) % names.len();
            let asked = names.get(at).expect("a name in the cycle");
            black_box(covering_by_map(
                black_box(map),
                &mut scratch,
                black_box(asked),
                origin,
            ));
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
    map: &HashMap<Vec<u8>, &Zone>,
    names: &[Name<'static>],
) {
    let mut at = 0usize;
    group.bench_function("walk/route-internet", |bench| {
        bench.iter(|| {
            at = (at + 1) % names.len();
            let asked = names.get(at).expect("a name in the cycle");
            let first = zones.covering_in(black_box(asked), Origin::Operator);
            let second = zones.covering_in(black_box(asked), Origin::BuiltIn);
            black_box((first, second));
        });
    });

    let mut scratch = Vec::with_capacity(256);
    let mut at = 0usize;
    group.bench_function("map/route-internet", |bench| {
        bench.iter(|| {
            at = (at + 1) % names.len();
            let asked = names.get(at).expect("a name in the cycle");
            let first = covering_by_map(map, &mut scratch, black_box(asked), Origin::Operator);
            let second = covering_by_map(map, &mut scratch, black_box(asked), Origin::BuiltIn);
            black_box((first, second));
        });
    });
}

fn one_set(criterion: &mut Criterion, operator: usize, served: Served, note: &str) {
    let zones = zones(operator, served);
    let map = by_wire(&zones);
    let count = zones.len();

    let hits = operator_hits(operator);
    let reverse = built_in_hits();
    let cold = misses();

    they_agree(&zones, &map, &hits);
    they_agree(&zones, &map, &reverse);

    let mut group = criterion.benchmark_group(format!("covering/{count}-zones-{note}"));
    both_ways(
        &mut group,
        "operator-hit",
        &zones,
        &map,
        &hits,
        Origin::Operator,
    );
    both_ways(
        &mut group,
        "operator-miss",
        &zones,
        &map,
        &cold,
        Origin::Operator,
    );
    both_ways(
        &mut group,
        "built-in-hit",
        &zones,
        &map,
        &reverse,
        Origin::BuiltIn,
    );
    both_ways(
        &mut group,
        "built-in-miss",
        &zones,
        &map,
        &cold,
        Origin::BuiltIn,
    );
    route_both_ways(&mut group, &zones, &map, &cold);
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
    one_set(criterion, 50, Served::Locally, "local");
}

criterion_group!(benches, homelab, upstream_reverse, at_the_limit);
criterion_main!(benches);
