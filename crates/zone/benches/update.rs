//! The cost of an RFC 2136 update in the zone crate: `Zone::update` on zones of 1,000 and 100,000
//! records, and `Zones::with_zone` on a set of one million.
//!
//! `Zone::update` builds a new `Zone` from the old one and the change, so a zone of 100,000 records
//! costs a copy of its maps per update (`docs/09-authoritative-zones/05-dynamic-updates.md`). The
//! design names a persistent map as the answer where that is too slow for a DHCP server, and this
//! is where the number comes from. `Zones::with_zone` puts the new zone in the set in place of the
//! old one, and shares every other zone by its `Arc`, so it must not cost a copy of the set.
//!
//! A zone of `size` holds exactly `size` records: the SOA, the NS of the apex and its address, and
//! the hosts, two labels below the apex. A zone of 100,000 is at `zone::MAX_RECORDS`, so the change
//! of these cases keeps the size of the zone rather than adds to it. The cases, at each size:
//!
//! - `replace`: a host gets a new address, its record deleted and another added. It changes the
//!   zone and moves the serial, so the zone is built again and compiled, and the change is
//!   replayed onto it.
//! - `delete`: one A record of a host.
//! - `unchanged`: an add of a record the zone holds, which changes nothing.
//! - `prerequisite`: an update whose prerequisite fails with NXRRSET, which reads the zone and
//!   changes nothing.
//!
//! `with_zone/1m` puts the zone after `replace` into a set of ten zones of 100,000 records, so the
//! set holds `zone::MAX_SET_RECORDS` records, the most it can. `with_zone/1m-ptr` does the same in a
//! set whose last zone is a reverse zone of 100,000 records instead: a PTR record at the address of
//! each host of zone 1, to that host. There every owner past the apex names a target that the
//! alias rule of the set checks, which is the case that rule costs the most. `with_zone/1m-cname`
//! puts a zone of 100,000 aliases last, `cnames.test`: a CNAME at `alias<n>` to each host of the
//! first zone. So each owner starts a chain that the chain checks walk. `with_zone/1m-cname-dname`
//! adds one DNAME to that zone, `old.cnames.test` to `cnames.test`, so the set also counts the DNAME
//! links into each alias, the third pass of `Zones::check_chains`.
//!
//! Each update is parsed once, before anything is timed, and `they_apply` asserts what each case
//! does, so no case is fast because it does something else. Each iteration starts from the same
//! zone, because `update` takes the zone by reference. The zone an iteration builds is dropped
//! outside the time (`iter_with_large_drop`): the server drops the zone it replaced later, after the
//! publish.
//!
//! ```bash
//! cargo bench -p zone --bench update
//! ```
//!
//! The record goes in `docs/99-reference/benchmarks.md` with the commit.

// A benchmark panics where a program would answer, the same as a test: a fixture it cannot build is
// a run that measures nothing, and the message says which step failed.
#![allow(clippy::expect_used)]

use std::hint::black_box;
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};

use criterion::{
    BenchmarkGroup, Criterion, criterion_group, criterion_main, measurement::WallTime,
};
use dns_proto::{Class, Name, RData, Record, RecordType, Ttl, Update};
use zone::{Origin, SerialScheme, Served, Zone, ZoneId, Zones};

/// The sizes of the zones that `update` runs on.
const SIZES: [usize; 2] = [1_000, 100_000];

/// The zones of the set of one million records.
const SET_ZONES: usize = 10;

/// The records of a zone besides its hosts: the SOA, the NS of the apex and its address.
const BESIDES_HOSTS: usize = 3;

/// 2026-10-15 12:00:00 UTC, the time of every update.
fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_791_979_200)
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name")
}

/// The apex of zone `at`.
fn apex(at: usize) -> String {
    format!("zone{at}.test")
}

/// The address of host `host`, one of its own in 10.0.0.0/8.
fn address(host: usize) -> Ipv4Addr {
    Ipv4Addr::from(0x0a00_0000 + u32::try_from(host).expect("a host number"))
}

/// The owner of host `host` of zone `at`.
fn host(at: usize, host: usize) -> String {
    format!("host{host}.group{}.{}", host % 100, apex(at))
}

/// Zone `at`, holding `records` records.
fn zone(at: usize, records: usize) -> Zone {
    let origin = apex(at);
    let mut text = format!(
        "$TTL 300\n\
         @ IN SOA ns.{origin}. admin.{origin}. ( 1 3600 600 604800 300 )\n\
         @ IN NS  ns.{origin}.\n\
         ns IN A 192.0.2.1\n"
    );
    for each in 0..records - BESIDES_HOSTS {
        text.push_str(&format!("{}. IN A {}\n", host(at, each), address(each)));
    }
    let zone = Zone::read(
        ZoneId::new(&format!("zone{at}")).expect("an id"),
        name(&origin),
        &text,
    )
    .expect("the zone");
    assert_eq!(zone.holds().count(), records, "the records of zone {at}");
    zone
}

/// The reverse zone of `with_zone/1m-ptr`, `10.in-addr.arpa`, holding `records` records: the SOA,
/// the NS of the apex and its address, and a PTR record at the address of each host of zone 1.
fn reverse_zone(records: usize) -> Zone {
    let origin = "10.in-addr.arpa";
    let mut text = format!(
        "$TTL 300\n\
         @ IN SOA ns.{origin}. admin.{origin}. ( 1 3600 600 604800 300 )\n\
         @ IN NS  ns.{origin}.\n\
         ns IN A 192.0.2.1\n"
    );
    for each in 0..records - BESIDES_HOSTS {
        let [_, b, c, d] = address(each).octets();
        text.push_str(&format!(
            "{d}.{c}.{b}.{origin}. IN PTR {}.\n",
            host(1, each)
        ));
    }
    let zone = Zone::read(ZoneId::new("reverse").expect("an id"), name(origin), &text)
        .expect("the reverse zone");
    assert_eq!(
        zone.holds().count(),
        records,
        "the records of the reverse zone"
    );
    zone
}

/// The zone of aliases of `with_zone/1m-cname`, `cnames.test`, holding `records` records: the SOA,
/// the NS of the apex and its address, and a CNAME at `alias<n>` to host `n` of zone 1. With
/// `dname`, one alias less and the DNAME `old.cnames.test` to `cnames.test`.
fn alias_zone(records: usize, dname: bool) -> Zone {
    let origin = "cnames.test";
    let mut text = format!(
        "$TTL 300\n\
         @ IN SOA ns.{origin}. admin.{origin}. ( 1 3600 600 604800 300 )\n\
         @ IN NS  ns.{origin}.\n\
         ns IN A 192.0.2.1\n"
    );
    let mut aliases = records - BESIDES_HOSTS;
    if dname {
        text.push_str(&format!("old IN DNAME {origin}.\n"));
        aliases -= 1;
    }
    for each in 0..aliases {
        text.push_str(&format!("alias{each} IN CNAME {}.\n", host(1, each)));
    }
    let zone = Zone::read(ZoneId::new("cnames").expect("an id"), name(origin), &text)
        .expect("the zone of aliases");
    assert_eq!(
        zone.holds().count(),
        records,
        "the records of the zone of aliases"
    );
    zone
}

/// The last zone of a set of `with_zone`.
#[derive(Clone, Copy)]
enum Last {
    Hosts,
    Reverse,
    Aliases,
    AliasesAndDname,
}

/// One record of the update section, or of the prerequisite section, as the wire carries it.
fn record(owner: &str, class: Class, ttl: u32, rdata: RData<'static>) -> Vec<u8> {
    let mut out = Vec::new();
    Record::new(
        name(owner),
        class,
        Ttl::new(ttl).expect("a lifetime"),
        rdata,
    )
    .write(&mut out)
    .expect("a record");
    out
}

/// A prerequisite that a set exists, with any data (RFC 2136 section 2.4.1).
fn exists(owner: &str, rtype: RecordType) -> Vec<u8> {
    let mut out = Vec::new();
    name(owner).write(&mut out);
    out.extend_from_slice(&rtype.value().to_be_bytes());
    out.extend_from_slice(&Class::ANY.value().to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    out
}

/// The bytes of an update of zone `at` with these sections.
fn message(at: usize, prerequisites: &[Vec<u8>], updates: &[Vec<u8>]) -> Vec<u8> {
    let count = |records: &[Vec<u8>]| u16::try_from(records.len()).expect("a count").to_be_bytes();
    let mut out = vec![0x12, 0x34, 0x28, 0x00, 0x00, 0x01];
    out.extend_from_slice(&count(prerequisites));
    out.extend_from_slice(&count(updates));
    out.extend_from_slice(&[0x00, 0x00]);
    name(&apex(at)).write(&mut out);
    out.extend_from_slice(&[0x00, 0x06, 0x00, 0x01]);
    for record in prerequisites.iter().chain(updates) {
        out.extend_from_slice(record);
    }
    out
}

/// One case: its label, and the bytes of its update of zone 0 of `records` records.
struct Case {
    label: &'static str,
    bytes: Vec<u8>,
}

/// The four cases on zone 0 of `records` records. The host they name sits in the middle of the
/// zone.
fn cases(records: usize) -> Vec<Case> {
    let middle = (records - BESIDES_HOSTS) / 2;
    let owner = host(0, middle);
    let held = RData::A(address(middle));
    // The host moves to an address that no host of the zone holds.
    let replace = [
        record(&owner, Class::NONE, 0, held.clone()),
        record(
            &owner,
            Class::IN,
            300,
            RData::A(Ipv4Addr::new(192, 0, 2, 77)),
        ),
    ];
    vec![
        Case {
            label: "replace",
            bytes: message(0, &[], &replace),
        },
        Case {
            label: "delete",
            bytes: message(0, &[], &[record(&owner, Class::NONE, 0, held.clone())]),
        },
        Case {
            label: "unchanged",
            bytes: message(0, &[], &[record(&owner, Class::IN, 300, held)]),
        },
        Case {
            label: "prerequisite",
            bytes: message(0, &[exists(&owner, RecordType::TXT)], &replace),
        },
    ]
}

/// Every case does what its label says, before anything is timed.
fn they_apply(zone: &Zone, cases: &[Case]) {
    let records = zone.holds().count();
    for case in cases {
        let update = Update::parse(&case.bytes).expect("an update that reads");
        let applied = zone.update(&update, SerialScheme::default(), now());
        match case.label {
            "replace" | "delete" => {
                let applied = applied.expect("an update that applies");
                let (removed, added) = match case.label {
                    "replace" => (2, 2),
                    _ => (2, 1),
                };
                assert_eq!(
                    (applied.change.removed.len(), applied.change.added.len()),
                    (removed, added),
                    "{}: the records and the SOA",
                    case.label
                );
                assert_ne!(
                    applied.zone.soa().serial,
                    zone.soa().serial,
                    "{}",
                    case.label
                );
                let after = if case.label == "replace" {
                    records
                } else {
                    records - 1
                };
                assert_eq!(applied.zone.holds().count(), after, "{}", case.label);
            }
            "unchanged" => {
                let applied = applied.expect("an update that applies");
                assert!(applied.change.is_empty(), "an add of a held record");
            }
            _ => {
                let refused = applied.expect_err("a prerequisite that fails");
                assert_eq!(refused.rcode(), dns_proto::Rcode::NXRRSET);
            }
        }
    }
}

fn update(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("update");
    for size in SIZES {
        let zone = zone(0, size);
        assert_eq!(zone.holds().count(), size, "the zone that `update` gets");
        let cases = cases(size);
        they_apply(&zone, &cases);
        if size > 10_000 {
            group.sample_size(10);
            group.measurement_time(Duration::from_secs(10));
        }
        for case in &cases {
            let update = Update::parse(&case.bytes).expect("an update that reads");
            let label = format!("{}/{}", case.label, label_of(size));
            group.bench_function(label, |bench| {
                bench.iter_with_large_drop(|| {
                    black_box(&zone).update(black_box(&update), SerialScheme::default(), now())
                });
            });
        }
    }
    group.finish();
}

/// `1k` and `100k`.
fn label_of(size: usize) -> String {
    format!("{}k", size / 1_000)
}

/// The zones of the operator in `set`, without the ones that this build serves itself.
fn operators(set: &Zones) -> impl Iterator<Item = &Zone> {
    set.iter().filter(|zone| zone.origin() == Origin::Operator)
}

/// The set of ten zones of 100,000 records, and the zone 0 after `replace`. The last of the ten is
/// a zone of hosts, the reverse zone of zone 1, or a zone of aliases, as `last` says.
fn set(last: Last) -> (Zones, Zone) {
    let zones = (0..SET_ZONES)
        .map(|at| match (at == SET_ZONES - 1, last) {
            (true, Last::Reverse) => reverse_zone(zone::MAX_RECORDS),
            (true, Last::Aliases) => alias_zone(zone::MAX_RECORDS, false),
            (true, Last::AliasesAndDname) => alias_zone(zone::MAX_RECORDS, true),
            _ => zone(at, zone::MAX_RECORDS),
        })
        .collect();
    let set = Zones::new(zones, Served::Upstream).expect("a set of one million records");
    let records: usize = operators(&set).map(|zone| zone.holds().count()).sum();
    assert_eq!(records, zone::MAX_SET_RECORDS, "the records of the set");
    let before = set
        .iter()
        .find(|held| held.id().as_str() == "zone0")
        .expect("zone 0 in the set");
    let replace = cases(zone::MAX_RECORDS)
        .into_iter()
        .find(|case| case.label == "replace")
        .expect("the replace");
    let update = Update::parse(&replace.bytes).expect("an update that reads");
    let after = before
        .update(&update, SerialScheme::default(), now())
        .expect("the replace applies")
        .zone;
    assert_eq!(
        after.holds().count(),
        zone::MAX_RECORDS,
        "the zone that `with_zone` gets"
    );
    (set, after)
}

fn with_zone(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("with_zone");
    group.sample_size(10);
    for (label, last) in [
        ("1m", Last::Hosts),
        ("1m-ptr", Last::Reverse),
        ("1m-cname", Last::Aliases),
        ("1m-cname-dname", Last::AliasesAndDname),
    ] {
        let (set, after) = set(last);
        let with = set
            .with_zone(after.clone())
            .expect("the set takes the zone");
        // The zones that this build serves itself are made again, and the operator's are shared.
        let shared = operators(&set)
            .zip(operators(&with))
            .filter(|(before, now)| std::ptr::eq(*before, *now))
            .count();
        assert_eq!(shared, SET_ZONES - 1, "the set shares every zone it keeps");
        drop(with);
        bench_with(&mut group, label, &set, &after);
    }
    group.finish();
}

/// The cases of `with_zone`: the zone is cloned outside the time, because `with_zone`
/// takes it by value, and the set it builds is dropped outside the time too.
fn bench_with(group: &mut BenchmarkGroup<'_, WallTime>, label: &str, set: &Zones, after: &Zone) {
    group.bench_function(label, |bench| {
        bench.iter_batched(
            || after.clone(),
            |zone| black_box(set.with_zone(zone)),
            criterion::BatchSize::LargeInput,
        );
    });
}

criterion_group!(benches, update, with_zone);
criterion_main!(benches);
