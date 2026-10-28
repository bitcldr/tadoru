//! The cost of the digest of the content of a zone, `Zone::digest`, on zones of 1,000, 10,000 and
//! 100,000 records (ADR-194 Decision 3, `docs/12-zone-replication/01-serial-witness.md`).
//!
//! The digest runs once for each zone that a writer publishes, and once for each zone at a start.
//! It writes the wire form of each record, sorts the forms and hashes them with BLAKE3. A first
//! estimate of the design is 50 milliseconds for 100,000 records, against about 600 milliseconds
//! for one build of such a zone.
//!
//! A zone of `size` holds exactly `size` records: the SOA, the NS of the apex and its address, and
//! the hosts, two labels below the apex. The benchmark checks the size of each zone before it
//! times anything. The zone is built once, outside the time. The cases are `digest/<size>`.
//!
//! ```bash
//! cargo bench -p zone --bench digest
//! ```
//!
//! The record goes in `docs/99-reference/benchmarks.md` with the commit.

// A benchmark panics where a program would answer, the same as a test: a fixture it cannot build is
// a run that measures nothing, and the message says which step failed.
#![allow(clippy::expect_used)]

use std::hint::black_box;
use std::net::Ipv4Addr;

use criterion::{Criterion, criterion_group, criterion_main};
use dns_proto::Name;
use zone::{Zone, ZoneId};

/// The sizes of the zones, with the name of each case.
const SIZES: [(usize, &str); 3] = [(1_000, "1k"), (10_000, "10k"), (100_000, "100k")];

/// The records of a zone besides its hosts: the SOA, the NS of the apex and its address.
const BESIDES_HOSTS: usize = 3;

/// A zone at `home.test` that holds `records` records.
fn zone(records: usize) -> Zone {
    let mut text = String::from(
        "$TTL 300\n\
         @ IN SOA ns.home.test. admin.home.test. ( 1 3600 600 604800 300 )\n\
         @ IN NS  ns.home.test.\n\
         ns IN A 192.0.2.1\n",
    );
    for host in 0..records - BESIDES_HOSTS {
        let address = Ipv4Addr::from(0x0a00_0000 + u32::try_from(host).expect("a host number"));
        text.push_str(&format!(
            "host{host}.group{}.home.test. IN A {address}\n",
            host % 100
        ));
    }
    let zone = Zone::read(
        ZoneId::new("home-test").expect("an id"),
        Name::from_text("home.test").expect("a name").into_owned(),
        &text,
    )
    .expect("the zone");
    assert_eq!(zone.holds().count(), records, "the records of the zone");
    zone
}

fn digest(c: &mut Criterion) {
    let mut group = c.benchmark_group("digest");
    for (size, label) in SIZES {
        let zone = zone(size);
        group.bench_function(label, |b| b.iter(|| black_box(&zone).digest()));
    }
    group.finish();
}

criterion_group!(benches, digest);
criterion_main!(benches);
