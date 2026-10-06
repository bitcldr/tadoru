//! The lookup inside one zone, with cuts and a DNAME and without them.
//!
//! `Zone::look_up` walks the suffixes of the question from the apex down where the zone holds a cut
//! or a DNAME, and skips the walk where it holds neither
//! (`docs/09-authoritative-zones/01-zone-lookup.md`). This benchmark holds both halves of that rule.
//! A zone with neither must cost what it did before cuts existed. The walk in a zone with them is
//! the price of a delegation, and this is where that price is measured.
//!
//! Two zones hold the same 1,000 hosts. `plain` holds those alone. `delegated` adds 100 cuts, each
//! with a server inside it and its glue, and one DNAME. The cases:
//!
//! - `data`: a host, in each zone. In `plain` the walk is skipped. In `delegated` it runs and finds
//!   no cut and no DNAME on the way.
//! - `missing`: a name neither zone holds, in each zone.
//! - `referral`: a name below a cut.
//! - `rewritten`: a name below the DNAME.
//!
//! Each case cycles through many names rather than repeating one, for the reason `covering.rs`
//! gives. `they_answer` asserts the answer of every name before anything is timed, so no case is
//! fast because it answers wrong.
//!
//! ```bash
//! cargo bench -p zone --bench lookup
//! ```
//!
//! The record goes in `docs/99-reference/benchmarks.md` with the commit.

// A benchmark panics where a program would answer, the same as a test: a fixture it cannot build is
// a run that measures nothing, and the message says which step failed.
#![allow(clippy::expect_used)]

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use dns_proto::{Name, RData, RecordType};
use zone::{Found, Zone, ZoneId};

/// How many hosts each zone holds.
const HOSTS: usize = 1_000;

/// How many cuts the delegated zone holds.
const CUTS: usize = 100;

/// How many names each case cycles through.
const CYCLE: usize = 512;

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name")
}

/// The hosts, two labels below the apex, so the walk has a step between the apex and the owner.
fn hosts() -> String {
    let mut text = String::from(
        "$TTL 300\n\
         @ IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @ IN NS  ns.example.test.\n\
         ns IN A 192.0.2.1\n",
    );
    for at in 0..HOSTS {
        text.push_str(&format!(
            "host{at}.group{} IN A 192.0.2.{}\n",
            at % 20,
            at % 250 + 1
        ));
    }
    text
}

/// The zone of the hosts alone, which skips the walk.
fn plain() -> Zone {
    Zone::read(
        ZoneId::new("plain").expect("an id"),
        name("example.test"),
        &hosts(),
    )
    .expect("the plain zone")
}

/// The zone of the hosts with the cuts and the DNAME, which walks.
fn delegated() -> Zone {
    let mut text = hosts();
    for at in 0..CUTS {
        text.push_str(&format!(
            "sub{at} IN NS ns.sub{at}\nns.sub{at} IN A 198.51.100.{}\n",
            at % 250 + 1
        ));
    }
    text.push_str("old IN DNAME other.test.\n");
    Zone::read(
        ZoneId::new("delegated").expect("an id"),
        name("example.test"),
        &text,
    )
    .expect("the zone with cuts")
}

fn data_names() -> Vec<Name<'static>> {
    (0..CYCLE)
        .map(|at| {
            let host = at * 7 % HOSTS;
            name(&format!("host{host}.group{}.example.test", host % 20))
        })
        .collect()
}

fn missing_names() -> Vec<Name<'static>> {
    (0..CYCLE)
        .map(|at| name(&format!("none{at}.group{}.example.test", at % 20)))
        .collect()
}

fn referral_names() -> Vec<Name<'static>> {
    (0..CYCLE)
        .map(|at| name(&format!("www{at}.sub{}.example.test", at % CUTS)))
        .collect()
}

fn rewritten_names() -> Vec<Name<'static>> {
    (0..CYCLE)
        .map(|at| name(&format!("host{at}.old.example.test")))
        .collect()
}

/// Every name of every case answers what its case says, before anything is timed.
fn they_answer(plain: &Zone, delegated: &Zone) {
    for asked in data_names() {
        for zone in [plain, delegated] {
            let Found::Data(records) = zone.look_up(&asked, RecordType::A) else {
                panic!("{asked} in {} answered no data", zone.id());
            };
            assert!(
                records.len() == 1 && records.iter().all(|record| record.name == asked),
                "{asked} in {} answered {records:?}",
                zone.id()
            );
        }
    }
    for asked in missing_names() {
        for zone in [plain, delegated] {
            assert_eq!(
                zone.look_up(&asked, RecordType::A),
                Found::Missing,
                "{asked} in {}",
                zone.id()
            );
        }
    }
    for (at, asked) in referral_names().into_iter().enumerate() {
        let Found::Referral(cut) = delegated.look_up(&asked, RecordType::A) else {
            panic!("{asked} answered no referral");
        };
        assert_eq!(
            cut.name(),
            &name(&format!("sub{}.example.test", at % CUTS)),
            "{asked} named another cut"
        );
    }
    for (at, asked) in rewritten_names().into_iter().enumerate() {
        let Found::Rewritten { alias, .. } = delegated.look_up(&asked, RecordType::A) else {
            panic!("{asked} was not mapped");
        };
        assert_eq!(alias.name, asked, "the CNAME of {asked} has another owner");
        assert_eq!(
            alias.rdata,
            RData::Cname(name(&format!("host{at}.other.test"))),
            "{asked} was mapped elsewhere"
        );
    }
}

/// One case: `look_up` for each name of the cycle in turn.
fn case(
    group: &mut criterion::BenchmarkGroup<'_, criterion::measurement::WallTime>,
    label: &str,
    zone: &Zone,
    names: &[Name<'static>],
) {
    let mut at = 0usize;
    group.bench_function(label, |bench| {
        bench.iter(|| {
            at = (at + 1) % names.len();
            let asked = names.get(at).expect("a name in the cycle");
            black_box(zone.look_up(black_box(asked), RecordType::A));
        });
    });
}

fn lookup(criterion: &mut Criterion) {
    let plain = plain();
    let delegated = delegated();
    they_answer(&plain, &delegated);

    let data = data_names();
    let missing = missing_names();
    let mut group = criterion.benchmark_group("look_up");
    case(&mut group, "plain/data", &plain, &data);
    case(&mut group, "plain/missing", &plain, &missing);
    case(&mut group, "delegated/data", &delegated, &data);
    case(&mut group, "delegated/missing", &delegated, &missing);
    case(
        &mut group,
        "delegated/referral",
        &delegated,
        &referral_names(),
    );
    case(
        &mut group,
        "delegated/rewritten",
        &delegated,
        &rewritten_names(),
    );
    group.finish();
}

criterion_group!(benches, lookup);
criterion_main!(benches);
