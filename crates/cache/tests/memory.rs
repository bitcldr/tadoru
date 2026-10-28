//! How far the resident memory of a process rises while the cache fills, set beside the bytes the
//! cache accounts for (`docs/02-forwarder-and-cache/02-l1-cache.md`, "The bound is on bytes, not entries").
//!
//! The cache bounds its accounted bytes, and the operating system bills the resident ones. The two
//! differ by the headers and the size classes of the allocator, and by whatever the cache does not
//! count. This file measures the gap so that the design can state it and a change cannot widen it
//! unseen.
//!
//! Each case runs in a fresh child process, which the test binary starts again with an environment
//! variable that names the case. A fresh process has no freed memory to reuse, which would hide
//! part of what the cache holds. The child reads `VmRSS` of `/proc/self/status` before it makes
//! the cache and after it filled it, and prints both that and `Cache::accounted_bytes`. The
//! control, a buffer of known size, fails the case if the measure cannot see memory at all.
//!
//! Linux with glibc only, because `/proc` and the allocator are. The server uses the system
//! allocator. The child fills the cache from one thread, and the server fills it from many, which
//! use more than one arena of the allocator, so the ratio here is not the exact one of a server.
//! Run the table for the benchmark page by hand, in a release build:
//! `cargo test -p cache --release --test memory -- --ignored --nocapture measure_the_gap`.
#![cfg(all(target_os = "linux", target_env = "gnu"))]
// A test panics where a program would answer. The message says which step of the setup failed.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::time::Instant;

use cache::{Cache, StaleLimits, TtlLimits};
use dns_proto::{Class, Name, RData, Record, RecordType, Ttl};
use tadoru_core::{CacheKey, Generation, Kept, RecordSet};

/// The step a child runs.
const STEP: &str = "TADORU_CACHE_MEMORY_STEP";

/// The budget of the cache in the cases of the test, in MiB. The counting table of admission is
/// sized from the budget, so the gap depends on it a little.
const BUDGET_MIB: usize = 64;

/// How full a child fills the cache, in percent of its budget. Every shard stays under its own
/// share at this point, so nothing is evicted or refused and the cache holds every name.
const FULL: usize = 50;

/// The size of the buffer of the control.
const CONTROL: u64 = 64 * 1024 * 1024;

/// How far the measure can read below what a step holds. The kernel adds pages to the resident
/// count in batches. A control passes when it reaches what it holds, less this.
const MISSED: u64 = 1024 * 1024;

/// The band of the ratio of resident to accounted bytes that the test holds.
const LOW: f64 = 1.0;
const HIGH: f64 = 1.4;

/// What a name holds, one shape per case.
#[derive(Clone, Copy)]
enum Shape {
    /// One address.
    OneAddress,
    /// Four addresses.
    FourAddresses,
    /// Two sets at one name: four addresses and one IPv6 address.
    TwoSets,
}

impl Shape {
    const ALL: [(&'static str, Shape); 3] = [
        ("one address", Shape::OneAddress),
        ("four addresses", Shape::FourAddresses),
        ("two sets", Shape::TwoSets),
    ];

    fn named(label: &str) -> Shape {
        Shape::ALL
            .iter()
            .find(|(name, _)| *name == label)
            .map(|(_, shape)| *shape)
            .unwrap_or_else(|| panic!("no shape {label}"))
    }
}

/// The `n`th name, such as `host-7.example.com`: twenty to thirty octets, the length of a name
/// that a client asks for.
fn name_of(n: usize) -> Name<'static> {
    let label = format!("host-{n}");
    let mut wire = vec![u8::try_from(label.len()).unwrap()];
    wire.extend_from_slice(label.as_bytes());
    wire.extend_from_slice(b"\x07example\x03com\x00");
    Name::parse(&wire, 0).unwrap().0.into_owned()
}

fn set_of(name: &Name<'static>, rdata: Vec<RData<'static>>) -> RecordSet {
    let ttl = Ttl::new(3600).unwrap();
    let records = rdata
        .into_iter()
        .map(|rdata| Record::new(name.clone(), Class::IN, ttl, rdata))
        .collect();
    RecordSet::new(records).expect("a set of records")
}

fn addresses(count: u8) -> Vec<RData<'static>> {
    (1..=count)
        .map(|last| RData::A(Ipv4Addr::new(192, 0, 2, last)))
        .collect()
}

/// The sets of the `n`th name, in the order a client asks for them.
fn sets(shape: Shape, n: usize) -> Vec<RecordSet> {
    let name = name_of(n);
    match shape {
        Shape::OneAddress => vec![set_of(&name, addresses(1))],
        Shape::FourAddresses => vec![set_of(&name, addresses(4))],
        Shape::TwoSets => vec![
            set_of(&name, addresses(4)),
            set_of(&name, vec![RData::Aaaa(Ipv6Addr::LOCALHOST)]),
        ],
    }
}

/// One field of `/proc/self/status`, in bytes, or why it cannot be read.
fn status_field(field: &str) -> Result<u64, String> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|error| format!("/proc/self/status cannot be read: {error}"))?;
    let line = status
        .lines()
        .find(|line| line.starts_with(field))
        .ok_or_else(|| format!("/proc/self/status has no {field}"))?;
    let kib: u64 = line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| format!("{line:?} holds no number"))?;
    Ok(kib * 1024)
}

/// What a child reports: how far the resident memory rose, and what the cache accounted for.
struct Measured {
    names: u64,
    resident: u64,
    accounted: u64,
}

/// Fill a cache of `budget_mib` MiB with names of `shape` until it accounts for `FULL` percent of
/// its budget, and say what it accounts for and what it cost.
fn fill(shape: Shape, budget_mib: usize) -> Result<Measured, String> {
    let budget = budget_mib * 1024 * 1024;
    let before = status_field("VmRSS:")?;
    let cache = Cache::new(TtlLimits::default(), StaleLimits::OFF, budget);
    let now = Instant::now();
    let mut names = 0;
    // The sum walks every shard, so look at it once in a thousand names.
    while names % 1000 != 0 || cache.accounted_bytes() < budget / 100 * FULL {
        let n = names;
        names += 1;
        // Ask first, as a query does: a name is stored only after it was wanted.
        let name = name_of(n);
        let key = CacheKey::new(name, Class::IN, Generation::INITIAL);
        cache.record(&key);
        assert!(cache.get(&key, RecordType::A, now).is_none());
        for set in sets(shape, n) {
            assert!(cache.insert(Generation::INITIAL, set, Kept::UNCHECKED, now));
        }
    }
    assert_eq!(cache.len(), names, "the cache evicted or refused a name");
    let after = status_field("VmRSS:")?;
    Ok(Measured {
        names: names as u64,
        resident: after.saturating_sub(before),
        accounted: cache.accounted_bytes() as u64,
    })
}

/// The control: a buffer of `CONTROL` octets that is written, so that its pages are resident.
fn control() -> Result<Measured, String> {
    let before = status_field("VmRSS:")?;
    let buffer = vec![1_u8; usize::try_from(CONTROL).unwrap()];
    let after = status_field("VmRSS:")?;
    assert_eq!(
        buffer.iter().map(|&byte| u64::from(byte)).sum::<u64>(),
        CONTROL
    );
    Ok(Measured {
        names: 0,
        resident: after.saturating_sub(before),
        accounted: CONTROL,
    })
}

/// Whether this process is the child of a case, after it ran its step and printed the result.
fn ran_as_child() -> bool {
    let Ok(step) = std::env::var(STEP) else {
        return false;
    };
    let measured = match step.as_str() {
        "control" => control(),
        case => {
            let (label, mib) = case.split_once(':').unwrap();
            fill(Shape::named(label), mib.parse().unwrap())
        }
    };
    match measured {
        Ok(Measured {
            names,
            resident,
            accounted,
        }) => println!("NAMES {names} RESIDENT {resident} ACCOUNTED {accounted} END"),
        Err(why) => println!("SKIP {why} END"),
    }
    true
}

/// Start `test` again in a fresh child process for `step`, and read what it reports. `None` where
/// the child could not measure, after saying why.
fn in_a_child(test: &str, step: &str) -> Option<Measured> {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(STEP, step)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "the child of {step} failed: {stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let between = |mark: &str| {
        let (_, after) = stdout.split_once(mark)?;
        let (inside, _) = after.split_once(" END")?;
        Some(inside.to_string())
    };
    if let Some(why) = between("SKIP ") {
        eprintln!("skipped, because {why}");
        return None;
    }
    let numbers = between("NAMES ")
        .unwrap_or_else(|| panic!("no numbers from the child of {step}: {stdout}"));
    let words: Vec<&str> = numbers.split_whitespace().collect();
    let [names, "RESIDENT", resident, "ACCOUNTED", accounted] = words[..] else {
        panic!("the child of {step} printed {numbers:?}");
    };
    let measured = Measured {
        names: names.parse().unwrap(),
        resident: resident.parse().unwrap(),
        accounted: accounted.parse().unwrap(),
    };
    eprintln!(
        "{step}: {} names, accounted {} bytes, resident rose by {}",
        measured.names, measured.accounted, measured.resident
    );
    Some(measured)
}

/// Whether this process can read its own resident memory. Where it cannot, the test says why and
/// passes as skipped: a sandbox without `/proc` is not a defect of the code.
fn can_measure() -> bool {
    match status_field("VmRSS:") {
        Ok(_) => true,
        Err(why) => {
            eprintln!("skipped, because {why}");
            false
        }
    }
}

/// The measure sees memory that is held: a buffer of 64 MiB raises the resident memory by that
/// much, less the slack of the kernel. Without this, a cache case that read zero would pass.
#[test]
fn the_measure_sees_a_buffer_that_is_held() {
    const TEST: &str = "the_measure_sees_a_buffer_that_is_held";
    if ran_as_child() || !can_measure() {
        return;
    }
    let Some(control) = in_a_child(TEST, "control") else {
        return;
    };
    assert!(
        control.resident >= CONTROL - MISSED,
        "a buffer of {CONTROL} octets raised the resident memory by {}, so the measure cannot see \
         memory, and a cache case that fails low is the fault of the measure and not of the cache",
        control.resident
    );
}

/// The resident memory of a filled cache stays within a band of its accounted bytes, for every
/// shape of name.
///
/// Measured on 2026-10-27, with the cache half full and one thread filling it, the process grows
/// by 1.13 to 1.17 times the accounted bytes (`docs/99-reference/benchmarks.md`). The band is wider
/// than that, so a change of allocator or of hash seed does not fail the test. It fails when the
/// cache holds a large table that it does not count, such as the map of names: with that map left
/// out of the count, the case of one address reached 1.65. A smaller uncounted table can pass. The
/// lower edge says the count is not above what the process pays. A count above it would waste the
/// limit, and the design says the count falls short.
#[test]
fn the_resident_bytes_of_a_filled_cache_stay_near_the_accounted_bytes() {
    const TEST: &str = "the_resident_bytes_of_a_filled_cache_stay_near_the_accounted_bytes";
    if ran_as_child() || !can_measure() {
        return;
    }
    for (label, _) in Shape::ALL {
        let Some(measured) = in_a_child(TEST, &format!("{label}:{BUDGET_MIB}")) else {
            return;
        };
        let ratio = measured.resident as f64 / measured.accounted as f64;
        assert!(
            (LOW..=HIGH).contains(&ratio),
            "{label}: the cache accounts for {} bytes and the process grew by {}, a ratio of \
             {ratio:.2}, outside {LOW} to {HIGH}",
            measured.accounted,
            measured.resident
        );
    }
}

/// The gap for each shape, for `docs/99-reference/benchmarks.md`. It prints a table row for each
/// shape. Its children run as the first case, because the harness starts a child without
/// `--ignored`. Run by hand, in a release build:
/// `cargo test -p cache --release --test memory -- --ignored --nocapture measure_the_gap`.
#[test]
#[ignore = "a measure for the benchmark page, run by hand"]
fn measure_the_gap() {
    const TEST: &str = "the_resident_bytes_of_a_filled_cache_stay_near_the_accounted_bytes";
    if ran_as_child() || !can_measure() {
        return;
    }
    for (label, _) in Shape::ALL {
        for mib in [16, BUDGET_MIB, 256] {
            if let Some(measured) = in_a_child(TEST, &format!("{label}:{mib}")) {
                println!(
                    "MEASURE {label} budget {mib} MiB names {} accounted {} resident {}",
                    measured.names, measured.accounted, measured.resident
                );
            }
        }
    }
}
