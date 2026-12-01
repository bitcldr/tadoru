//! The cost of the ZONEMD digest of a zone, `zonemd::simple_digest` (RFC 8976 section 3.3), by
//! SHA-384 and by SHA-512, on a zone of the size of the root and on one at `zone::MAX_RECORDS`.
//!
//! A secondary computes the digest once for each copy that a transfer brings, and once for each
//! saved copy at a start. RFC 8976 section 7.1 measured 0.13 seconds for 22,000 records and 2.5
//! seconds for 300,000, on hardware of 2020.
//!
//! The zones have the shape of the root: the SOA and the NS set of the apex, then delegations.
//! Each delegation holds four NS records, a DS with its RRSIG, an NSEC with its RRSIG, and an A and
//! an AAAA of glue. Each RRSIG holds 256 octets of signature, as a key of RSA of 2048 bits makes.
//! The root holds about 22,000 records, so the first zone holds 22,002. The second holds exactly
//! `MAX_RECORDS`. The benchmark checks the count of each zone before it times anything, and builds
//! the records outside the time. The cases are `zonemd/<zone>/<algorithm>`.
//!
//! ```bash
//! cargo bench -p zone --bench zonemd
//! ```
//!
//! Record the numbers with the commit.

// A benchmark panics where a program would answer, the same as a test: a fixture it cannot build is
// a run that measures nothing, and the message says which step failed.
#![allow(clippy::expect_used)]

use std::hint::black_box;
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use dns_proto::text::Word;
use dns_proto::{Class, Name, RData, Record, RecordType, Ttl};
use zone::MAX_RECORDS;
use zone::zonemd::{HashAlgorithm, simple_digest};

/// The records of each delegation.
const PER_DELEGATION: usize = 10;

/// The SOA and the NS of the apex.
const APEX: usize = 2;

/// The record of `owner` of type `rtype` whose data is the text `data`.
fn record(owner: &str, ttl: u32, rtype: RecordType, data: &str) -> Record<'static> {
    let words: Vec<Word> = data
        .split_whitespace()
        .map(|word| Word::new(word, false))
        .collect();
    Record::new(
        Name::from_text(owner).expect("an owner"),
        Class::IN,
        Ttl::new(ttl).expect("a lifetime"),
        RData::from_text(rtype, &words, &Name::root()).expect("the data"),
    )
}

/// The records of a zone at the root of the shape of the root, `records` of them: the apex, and as
/// many delegations as fit, the last one cut short.
fn zone(records: usize) -> Vec<Record<'static>> {
    // 256 octets of signature in base64: 85 groups of three octets and one octet more.
    let signature = format!("{}AA==", "A".repeat(340));
    let mut zone = vec![
        record(
            ".",
            86400,
            RecordType::SOA,
            "a.root-servers.net. nstld.verisign-grs.com. 2026113000 1800 900 604800 86400",
        ),
        record(".", 518400, RecordType::NS, "a.root-servers.net."),
    ];
    let mut delegation = 0;
    while zone.len() < records {
        let tld = format!("tld{delegation}.");
        let next = format!("tld{}.", delegation + 1);
        let mut group = Vec::with_capacity(PER_DELEGATION);
        for server in 0..4 {
            group.push(record(
                &tld,
                172800,
                RecordType::NS,
                &format!("ns{server}.nic.{tld}"),
            ));
        }
        group.push(record(
            &tld,
            86400,
            RecordType::DS,
            "12345 8 2 49FD46E6C4B45C55D4AC69CBD3CD34AC1AFE51DE4A36F2D7C2E1A3B5D3E8C9F0",
        ));
        for covered in ["DS", "NSEC"] {
            group.push(record(
                &tld,
                86400,
                RecordType::RRSIG,
                &format!("{covered} 8 1 86400 20261213050000 20261130040000 46441 . {signature}"),
            ));
        }
        group.push(record(
            &tld,
            86400,
            RecordType::NSEC,
            &format!("{next} NS DS RRSIG NSEC"),
        ));
        group.push(record(
            &format!("ns0.nic.{tld}"),
            172800,
            RecordType::A,
            "192.0.2.53",
        ));
        group.push(record(
            &format!("ns0.nic.{tld}"),
            172800,
            RecordType::AAAA,
            "2001:db8::53",
        ));
        let room = records - zone.len();
        zone.extend(group.into_iter().take(room));
        delegation += 1;
    }
    assert_eq!(zone.len(), records, "the records of the zone");
    zone
}

fn zonemd(c: &mut Criterion) {
    let mut group = c.benchmark_group("zonemd");
    // A digest of the larger zone takes some hundred milliseconds, so ten samples keep a run short.
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(10));
    let root_size = APEX + 2_200 * PER_DELEGATION;
    for (records, label) in [(root_size, "root"), (MAX_RECORDS, "100k")] {
        let zone = zone(records);
        let apex = Name::root();
        for (algorithm, name) in [
            (HashAlgorithm::Sha384, "sha384"),
            (HashAlgorithm::Sha512, "sha512"),
        ] {
            group.bench_function(format!("{label}/{name}"), |b| {
                b.iter(|| simple_digest(black_box(&apex), black_box(&zone), algorithm))
            });
        }
    }
    group.finish();
}

criterion_group!(benches, zonemd);
criterion_main!(benches);
