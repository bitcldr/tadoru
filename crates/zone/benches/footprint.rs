//! The cost of `Zone::footprint`, the charge of one version of a zone that a transfer retains
//! (`docs/12-zone-replication/02-axfr.md`, "The retained memory"), on zones of 1,000, 10,000 and
//! 100,000 records, and on zones of SVCB and APL records of the worst shape, whose nested parts the
//! charge walks one by one.
//!
//! The pipeline calls it once for each version that a transfer retains, after its cheap limits. A
//! zone of `size` holds exactly `size` records, which the benchmark checks before it times
//! anything. The zone is built once, outside the time. The cases are `footprint/<case>`.
//!
//! ```bash
//! cargo bench -p zone --bench footprint
//! ```
//!
//! The record goes in `docs/99-reference/benchmarks.md` with the commit.

// A benchmark panics where a program would answer, the same as a test: a fixture it cannot build is
// a run that measures nothing, and the message says which step failed.
#![allow(clippy::expect_used)]

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use dns_proto::Name;
use zone::{Zone, ZoneId};

/// The records of a zone besides its hosts: the SOA, the NS of the apex and its address.
const BESIDES: usize = 3;

/// A zone at `home.test` of the head and `count` lines of `line`, `#` in each its number.
fn zone(count: usize, line: &str) -> Zone {
    let mut text = String::from(
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
    );
    for n in 0..count {
        text.push_str(&line.replace('#', &n.to_string()));
        text.push('\n');
    }
    let zone = Zone::read(
        ZoneId::new("home-test").expect("an id"),
        Name::from_text("home.test").expect("a name"),
        &text,
    )
    .expect("the zone");
    assert_eq!(
        zone.holds().count(),
        count + BESIDES,
        "the records of the zone"
    );
    zone
}

fn footprint(c: &mut Criterion) {
    let ids = vec!["h"; 32_764].join(",");
    let items = vec!["1:0.0.0.0/0"; 16_383].join(" ");
    let cases = [
        ("1k", zone(1_000 - BESIDES, "host# IN A 10.0.0.1")),
        ("10k", zone(10_000 - BESIDES, "host# IN A 10.0.0.1")),
        ("100k", zone(100_000 - BESIDES, "host# IN A 10.0.0.1")),
        ("svcb-16", zone(16, &format!("s# IN SVCB 1 . alpn={ids}"))),
        ("apl-64", zone(64, &format!("a# IN APL {items}"))),
    ];
    let mut group = c.benchmark_group("footprint");
    for (name, zone) in &cases {
        group.bench_function(*name, |bench| bench.iter(|| black_box(zone).footprint()));
    }
    group.finish();
}

criterion_group!(benches, footprint);
criterion_main!(benches);
