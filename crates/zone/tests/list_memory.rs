//! What a full list of differences holds by `Differences::heap_size`, set beside what the allocator
//! gives it (`docs/12-zone-replication/03-ixfr.md`, task 19). The budget of the lists of all zones,
//! `DIFFERENCES_BUDGET`, counts by `heap_size`, which undercounts on purpose, as the cache does.
//! This measure says by how much, for the benchmark page, and gates nothing.
//!
//! Each case builds a full list from versions of one zone, each a generation that moves the address
//! of `moved` hosts and the serial: on 1,000 records one host a version until the octets of a whole
//! answer bound the list, on 10,000 records one host a version up to `MAX_DIFFERENCES`, and on
//! 100,000 records 10,000 hosts a version until the octets bound it.
//!
//! A child process builds the list, then copies it in steps that it keeps: each difference again,
//! behind an `Arc` of its own, its slot in a slice, and the SOA of the list. The peak measure of
//! `tests/support/peak.rs` reads each step. The blocks of the versions that the build dropped fill
//! the free lists, and the first steps take them again, so they read low. So the child reports the
//! largest step, as the test of the footprint does, and each step is 32 MiB or more by `heap_size`.
//! Linux with glibc only. Run it by hand, in a release build:
//! `cargo test -p zone --release --test list_memory -- --ignored --nocapture`.
#![cfg(all(target_os = "linux", target_env = "gnu"))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::Ipv4Addr;
use std::process::Command;
use std::sync::Arc;

use dns_proto::transfer::Difference;
use dns_proto::{Name, Record};
use zone::{Differences, Fresh, MAX_DIFFERENCES, Publish, Published, Served, Zone, ZoneId, Zones};

#[allow(dead_code)]
#[path = "support/peak.rs"]
mod peak;
use peak::{DIRECTORY, STEP, can_measure, child_step, peak_of, report};

/// Each case: its name, the records of its zone, the hosts that each version moves, and the
/// versions after the first.
const CASES: [(&str, usize, usize, usize); 3] = [
    ("1k", 1_000, 1, 400),
    ("10k", 10_000, 1, 1_000),
    ("100k", 100_000, 10_000, 8),
];

/// The steps of a child, and the least that each copies, by `heap_size`.
const STEPS: usize = 8;
const STEP_OCTETS: usize = 32 * 1024 * 1024;

const TEST: &str = "measure_the_memory_of_a_full_list";

/// Version `version` of the zone of `records` records: the SOA at `version + 1`, and each host at
/// an address of its own, the first `moved` of them at another one in each odd version.
fn version(records: usize, moved: usize, version: usize) -> Zone {
    let mut text = format!(
        "$TTL 300\n@ IN SOA ns admin {} 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
        version + 1
    );
    for host in 0..records - 3 {
        let at = match host < moved && version % 2 == 1 {
            true => host + 500_000,
            false => host,
        };
        let address = Ipv4Addr::from(0x0a00_0000 + u32::try_from(at).unwrap());
        text.push_str(&format!("host{host}.group{} IN A {address}\n", host % 100));
    }
    let id = ZoneId::new("home-test").unwrap();
    Zone::read(id, Name::from_text("home.test").unwrap(), &text).unwrap()
}

/// The full list of the case `name`.
fn full(name: &str) -> Differences {
    let (_, records, moved, versions) = CASES.into_iter().find(|case| case.0 == name).unwrap();
    let id = ZoneId::new("home-test").unwrap();
    let mut set = Zones::default();
    for at in 0..=versions {
        let (after, how) = match at {
            0 => (
                Zones::new(vec![version(records, moved, 0)], Served::Upstream).unwrap(),
                Publish::Fresh(Fresh::Start),
            ),
            _ => (
                set.with_zone(version(records, moved, at)).unwrap(),
                Publish::Generation,
            ),
        };
        set = after
            .with_published(&set, &[Published { id: &id, how }])
            .unwrap()
            .zones;
    }
    let list = set
        .differences(set.iter().find(|zone| zone.id() == &id).unwrap())
        .unwrap();
    assert!(
        list.len() < versions || list.len() == MAX_DIFFERENCES,
        "a full list"
    );
    list.clone()
}

/// The copies of a step: every difference of `list` again, behind an `Arc` of its own, in a slice
/// of their slots, and its SOA.
fn copy(list: &Differences) -> (Box<[Arc<Difference>]>, Record<'static>) {
    let differences = list
        .iter()
        .map(|one| Arc::new(Difference::clone(one)))
        .collect();
    (differences, list.soa().clone())
}

/// The largest step of the child of `name`, which copies the list `copies` times a step.
fn largest_step(name: &str, copies: usize) -> u64 {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            TEST,
            "--nocapture",
            "--test-threads=1",
            "--include-ignored",
        ])
        .env(STEP, format!("{name}:{copies}"))
        .env(DIRECTORY, std::env::temp_dir())
        .env("MALLOC_MMAP_THRESHOLD_", "131072")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "the child of {name} failed: {stdout}{stderr}"
    );
    let (_, after) = stdout.split_once("PEAK ").expect("a peak");
    after.split_once(" END").unwrap().0.parse().unwrap()
}

#[test]
#[ignore = "a measure for the benchmark page, run by hand"]
fn measure_the_memory_of_a_full_list() {
    if let Some((step, _)) = child_step() {
        let (name, copies) = step.split_once(':').unwrap();
        let list = full(name);
        let mut kept = Vec::new();
        let mut largest = 0;
        for _ in 0..STEPS {
            let mut batch = Vec::new();
            let peak = peak_of(|| batch.extend((0..copies.parse().unwrap()).map(|_| copy(&list))));
            largest = largest.max(peak.unwrap());
            kept.push(batch);
        }
        report(Ok(largest));
        return;
    }
    if !can_measure() {
        return;
    }
    println!("| Case | Differences | Octets | heap_size | Allocated | Ratio |");
    for (name, ..) in CASES {
        let list = full(name);
        let copies = STEP_OCTETS.div_ceil(list.heap_size());
        let allocated = largest_step(name, copies) / copies as u64;
        println!(
            "| {name} | {} | {} | {} | {allocated} | {:.2} |",
            list.len(),
            list.octets(),
            list.heap_size(),
            allocated as f64 / list.heap_size() as f64
        );
    }
}
