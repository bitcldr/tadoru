//! The cost of the lists of differences of `docs/12-zone-replication/03-ixfr.md`, task 19:
//! `Zone::difference`, the publish that decides the lists (`Zones::with_published`), the digest that
//! the publish computes (ADR-311), and the eviction of the budget at its worst (task 19a).
//!
//! Every publish of zones runs under the lock of the applier, so the time of `with_published` is
//! the time that the lists add to that lock. The cases:
//!
//! - `difference/of/<size>` and `difference/all/<size>`: the walk of one update that moves the
//!   address of one host, at the owners of its change and over every owner, on zones of 1,000,
//!   10,000 and 100,000 records.
//! - `publish/journal/<size>` and `publish/generation/<size>`: the publish of that update, as a
//!   journal command and as a generation, onto a list that started empty. `publish/digest/<size>`
//!   is the digest of the zone after alone, which both compute.
//! - `evict/large`: 200 zones, `zone::MAX_ZONES`, whose lists hold differences of one moved address
//!   up to `DIFFERENCES_BUDGET`, then a generation that adds 16 MiB of records to one of them.
//!   `evict/none` is the same publish onto lists that hold nothing, so it evicts nothing.
//!   `evict/small` is one more moved address onto the full lists.
//! - `evict/unchanged`: a publish of the 200 full zones as they serve, the same `Arc` each, which
//!   is what a journal publish pays for the zones that it does not change (ADR-316), and
//!   `evict/whole-zone-time`: `Zones::in_whole_zone_time` of each of them, the check that
//!   `ConfigManager::with_lists` makes for each zone of a publish inside a whole-zone time
//!   (task 11a).
//!
//! The benchmark checks what each publish does before it times anything. The set that an iteration
//! gives is dropped outside the time, and what the eviction drops inside a publish is timed.
//!
//! ```bash
//! cargo bench -p zone --bench differences
//! ```
//!
//! The record goes in `docs/99-reference/benchmarks.md` with the commit.

// A benchmark panics where a program would answer, the same as a test: a fixture it cannot build is
// a run that measures nothing, and the message says which step failed.
#![allow(clippy::expect_used)]

use std::hint::black_box;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant, SystemTime};

use criterion::{Criterion, criterion_group, criterion_main};
use dns_proto::{Class, Name, RData, Record, Ttl, Update};
use zone::{
    DIFFERENCES_BUDGET, Emptied, Fresh, MAX_DIFFERENCES, MAX_ZONES, Origin, Owners, Publish,
    Published, Publishing, SerialScheme, Served, Zone, ZoneId, Zones,
};

/// The sizes of the zones of `difference` and `publish`, with the name of each case.
const SIZES: [(usize, &str); 3] = [(1_000, "1k"), (10_000, "10k"), (100_000, "100k")];

/// The records of a zone besides its hosts: the SOA, the NS of the apex and its address.
const BESIDES_HOSTS: usize = 3;

/// The octets of data of the records of the large difference, about 1,000 a record.
const LARGE: usize = 16 * 1024 * 1024;

/// 2026-11-02 12:00:00 UTC, the time of every update.
fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_620_800)
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name")
}

/// The address of host `host`, one of its own in 10.0.0.0/8.
fn address(host: usize) -> Ipv4Addr {
    Ipv4Addr::from(0x0a00_0000 + u32::try_from(host).expect("a host number"))
}

/// The zone `id` at `apex`, at `serial`, with `body` after its SOA, its NS and its address.
fn read(id: &str, apex: &str, serial: u32, body: &str) -> Zone {
    Zone::read(
        ZoneId::new(id).expect("an id"),
        name(apex),
        &format!(
            "$TTL 300\n@ IN SOA ns.{apex}. admin.{apex}. ( {serial} 3600 600 604800 300 )\n\
             @ IN NS ns.{apex}.\nns IN A 192.0.2.1\n{body}"
        ),
    )
    .expect("the zone")
}

/// The hosts of a zone of `records` records, two labels below the apex.
fn hosts(records: usize) -> String {
    (0..records - BESIDES_HOSTS)
        .map(|host| format!("host{host}.group{} IN A {}\n", host % 100, address(host)))
        .collect()
}

/// The bytes of an update of `apex` that moves `owner` from the address `from` to `to`.
fn moving(apex: &str, owner: &str, from: Ipv4Addr, to: Ipv4Addr) -> Vec<u8> {
    let mut out = vec![
        0x12, 0x34, 0x28, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
    ];
    name(apex).write(&mut out);
    out.extend_from_slice(&[0x00, 0x06, 0x00, 0x01]);
    for (class, ttl, at) in [(Class::NONE, 0, from), (Class::IN, 300, to)] {
        let ttl = Ttl::new(ttl).expect("a lifetime");
        Record::new(name(owner), class, ttl, RData::A(at))
            .write(&mut out)
            .expect("a record");
    }
    out
}

/// `zone` after the update `bytes`, with the owners of its change.
fn updated(zone: &Zone, bytes: &[u8]) -> (Zone, Vec<Name<'static>>) {
    let update = Update::parse(bytes).expect("an update that reads");
    let applied = zone
        .update(&update, SerialScheme::default(), now())
        .expect("an update that applies");
    assert_eq!(applied.change.added.len(), 2, "the address and the SOA");
    let owners = applied.change.owners();
    (applied.zone, owners)
}

/// The operator's zone `id` of `zones`.
fn held<'z>(zones: &'z Zones, id: &ZoneId) -> &'z Zone {
    zones
        .iter()
        .find(|zone| zone.origin() == Origin::Operator && zone.id() == id)
        .expect("the zone")
}

/// `zones` with the list of each zone that `published` names decided against `before`.
fn publish(zones: &Zones, before: &Zones, published: &[Published<'_>]) -> Publishing {
    zones
        .with_published(before, published)
        .expect("a publish of held zones")
}

/// The set of `zones`, each with an empty list from the start.
fn started(zones: Vec<Zone>) -> Zones {
    let set = Zones::new(zones, Served::Upstream).expect("the set");
    let ids: Vec<ZoneId> = set
        .iter()
        .filter(|zone| zone.origin() == Origin::Operator)
        .map(|zone| zone.id().clone())
        .collect();
    let starts: Vec<Published<'_>> = ids
        .iter()
        .map(|id| Published {
            id,
            how: Publish::Fresh(Fresh::Start),
        })
        .collect();
    publish(&set, &Zones::default(), &starts).zones
}

fn difference(c: &mut Criterion) {
    let mut group = c.benchmark_group("difference");
    let mut publishes = Vec::new();
    for (size, label) in SIZES {
        let middle = (size - BESIDES_HOSTS) / 2;
        let zone = read("home-test", "home.test", 1, &hosts(size));
        assert_eq!(zone.holds().count(), size, "the records of the zone");
        let owner = format!("host{middle}.group{}.home.test", middle % 100);
        let bytes = moving(
            "home.test",
            &owner,
            address(middle),
            Ipv4Addr::new(192, 0, 2, 77),
        );
        let (after, owners) = updated(&zone, &bytes);
        let before = started(vec![zone]);
        let id = ZoneId::new("home-test").expect("an id");
        let zone = held(&before, &id);
        for (case, walked) in [("of", Owners::Of(&owners)), ("all", Owners::All)] {
            let one = zone.difference(&after, walked, usize::MAX).expect("one");
            assert_eq!((one.deleted().len(), one.added().len()), (1, 1), "{case}");
            group.bench_function(format!("{case}/{label}"), |b| {
                b.iter_with_large_drop(|| {
                    black_box(zone).difference(black_box(&after), walked, usize::MAX)
                });
            });
        }
        let after = before.with_zone(after).expect("the set after");
        publishes.push((label, before, after, owners, id));
    }
    group.finish();
    let mut group = c.benchmark_group("publish");
    for (label, before, after, owners, id) in &publishes {
        for (case, how) in [
            ("journal", Publish::Journal { owners }),
            ("generation", Publish::Generation),
        ] {
            let published = [Published { id, how }];
            let listed = publish(after, before, &published);
            assert!(listed.emptied.is_empty(), "{case}/{label}");
            let list = listed.zones.differences(held(&listed.zones, id));
            assert_eq!(list.map(|list| list.len()), Some(1), "{case}/{label}");
            group.bench_function(format!("{case}/{label}"), |b| {
                b.iter_with_large_drop(|| publish(black_box(after), before, &published));
            });
        }
        let zone = held(after, id);
        group.bench_function(format!("digest/{label}"), |b| {
            b.iter(|| black_box(zone).digest());
        });
    }
    group.finish();
}

/// The apex of zone `at` of the 200 zones.
fn apex(at: usize) -> String {
    format!("z{at}.test")
}

/// The body of zone `at` of the 200: the host whose address moves, at `host`, and 240,000 octets
/// of text in four records, so the octets of a whole answer leave room for a full list.
fn padded(at: usize, host: Ipv4Addr, large: bool) -> String {
    let mut body = format!("host IN A {host}\n");
    for record in 0..4 {
        let strings: String = (0..236)
            .map(|string| format!(" \"{record}{string:03}{}\"", "x".repeat(250)))
            .collect();
        body.push_str(&format!("pad IN TXT{strings}\n"));
    }
    if large {
        for record in 0..LARGE / 1_000 {
            let strings: String = (0..4)
                .map(|string| format!(" \"{at}{record}{string}{}\"", "y".repeat(240)))
                .collect();
            body.push_str(&format!("big{record} IN TXT{strings}\n"));
        }
    }
    body
}

/// The two addresses that the host of each of the 200 zones moves between.
const ADDRESSES: [Ipv4Addr; 2] = [Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)];

/// The 200 zones with empty lists, and the same zones after rounds of one moved address each, until
/// the lists hold `DIFFERENCES_BUDGET`, with the count of the rounds.
fn full_sets() -> (Zones, Zones, usize) {
    let zones = (0..MAX_ZONES)
        .map(|at| {
            read(
                &format!("zone-{at}"),
                &apex(at),
                1,
                &padded(at, ADDRESSES[0], false),
            )
        })
        .collect();
    let empty = started(zones);
    let ids: Vec<ZoneId> = (0..MAX_ZONES)
        .map(|at| ZoneId::new(&format!("zone-{at}")).expect("an id"))
        .collect();
    let mut full = empty.clone();
    let mut rounds = 0;
    let started = Instant::now();
    while rounds < MAX_DIFFERENCES && full.differences_heap_size() < DIFFERENCES_BUDGET / 200 * 199
    {
        let (from, to) = (ADDRESSES[rounds % 2], ADDRESSES[(rounds + 1) % 2]);
        let (zones, owners): (Vec<Zone>, Vec<Vec<Name<'static>>>) = ids
            .iter()
            .enumerate()
            .map(|(at, id)| {
                let host = format!("host.{}", apex(at));
                updated(held(&full, id), &moving(&apex(at), &host, from, to))
            })
            .unzip();
        let after = full.with_zones(zones).expect("the set after a round");
        let published: Vec<Published<'_>> = ids
            .iter()
            .zip(&owners)
            .map(|(id, owners)| Published {
                id,
                how: Publish::Journal { owners },
            })
            .collect();
        full = publish(&after, &full, &published).zones;
        rounds += 1;
    }
    eprintln!(
        "{rounds} rounds in {:?}: {} differences, {} octets of {DIFFERENCES_BUDGET}",
        started.elapsed(),
        full.differences_count(),
        full.differences_heap_size(),
    );
    assert!(
        full.differences_heap_size() >= DIFFERENCES_BUDGET / 200 * 199,
        "a full budget"
    );
    (empty, full, rounds)
}

fn evict(c: &mut Criterion) {
    let (empty, full, rounds) = full_sets();
    let id = ZoneId::new("zone-0").expect("an id");
    let serial = |zones: &Zones| held(zones, &id).soa().serial + 1;
    let large = |zones: &Zones, host: Ipv4Addr| {
        let zone = read("zone-0", &apex(0), serial(zones), &padded(0, host, true));
        zones.with_zone(zone).expect("the set with the large zone")
    };
    let large_on_full = large(&full, ADDRESSES[rounds % 2]);
    let large_on_empty = large(&empty, ADDRESSES[0]);
    let generation = [Published {
        id: &id,
        how: Publish::Generation,
    }];
    let evicted = publish(&large_on_full, &full, &generation);
    assert_eq!(
        evicted.emptied,
        vec![(id.clone(), Emptied::Budget)],
        "evict/large"
    );
    assert!(evicted.zones.differences_heap_size() <= DIFFERENCES_BUDGET);
    // The list of the large zone is the largest, so it loses every difference, and no other list
    // loses one.
    let own = full
        .differences(held(&full, &id))
        .map_or(0, |list| list.len());
    assert_eq!(
        evicted.zones.differences_count(),
        full.differences_count() - own,
        "evict/large"
    );
    let kept = publish(&large_on_empty, &empty, &generation);
    assert!(kept.emptied.is_empty(), "evict/none");
    let list = kept
        .zones
        .differences(held(&kept.zones, &id))
        .expect("a list");
    assert!(list.len() == 1 && list.heap_size() > LARGE, "evict/none");
    eprintln!("the large difference holds {} octets", list.heap_size());

    let other = ZoneId::new("zone-1").expect("an id");
    let host = format!("host.{}", apex(1));
    let (from, to) = (ADDRESSES[rounds % 2], ADDRESSES[(rounds + 1) % 2]);
    let (small, owners) = updated(held(&full, &other), &moving(&apex(1), &host, from, to));
    let small_on_full = full
        .with_zone(small)
        .expect("the set with one more address");
    let journal = [Published {
        id: &other,
        how: Publish::Journal { owners: &owners },
    }];
    let ids: Vec<ZoneId> = full
        .iter()
        .filter(|zone| zone.origin() == Origin::Operator)
        .map(|zone| zone.id().clone())
        .collect();
    let unchanged: Vec<Published<'_>> = ids
        .iter()
        .map(|id| Published {
            id,
            how: Publish::Generation,
        })
        .collect();
    let same = publish(&full, &full, &unchanged);
    assert!(same.emptied.is_empty(), "evict/unchanged");
    assert_eq!(same.zones.differences_count(), full.differences_count());

    let mut group = c.benchmark_group("evict");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(10));
    for (case, after, before) in [
        ("large", &large_on_full, &full),
        ("none", &large_on_empty, &empty),
    ] {
        group.bench_function(case, |b| {
            b.iter_with_large_drop(|| publish(black_box(after), before, &generation));
        });
    }
    group.bench_function("small", |b| {
        b.iter_with_large_drop(|| publish(black_box(&small_on_full), &full, &journal));
    });
    group.bench_function("unchanged", |b| {
        b.iter_with_large_drop(|| publish(black_box(&full), &full, &unchanged));
    });
    group.bench_function("whole-zone-time", |b| {
        b.iter(|| {
            let full = black_box(&full);
            full.iter()
                .filter(|zone| full.in_whole_zone_time(zone))
                .count()
        });
    });
    group.finish();
}

criterion_group!(benches, difference, evict);
criterion_main!(benches);
