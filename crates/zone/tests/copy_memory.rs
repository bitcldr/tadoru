//! What a signed copy of the largest size holds, beside [`Copy::footprint`], and how far its build
//! raises the memory of a process.
//!
//! How a case is measured is in `tests/support/peak.rs`. Linux with glibc only, because `/proc` and the
//! threshold of `malloc` are.
#![cfg(all(target_os = "linux", target_env = "gnu"))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "support/peak.rs"]
mod peak;
use peak::{can_measure, child_step, in_a_child, note, peak_of, report, status_field};

use dns_proto::{Name, Record};
use zone::copy::Copy;
use zone::fixtures::{CopyChain, signed_copy};
use zone::{Zone, ZoneId};

/// The copies that a child keeps. The first one warms the allocator.
const COPIES: usize = 4;

fn id() -> ZoneId {
    ZoneId::new("example-test").unwrap()
}

fn apex() -> Name<'static> {
    Name::from_text("example.test").unwrap()
}

/// A transfer of about `names` names with one address each.
fn transfer(names: usize, kind: &str) -> Vec<Record<'static>> {
    let mut text = String::from(
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
    );
    for number in 0..names {
        text.push_str(&format!("h{number} IN A 192.0.2.1\n"));
    }
    let chain = match kind {
        "nsec" => CopyChain::Nsec,
        _ => CopyChain::Nsec3 {
            salt: vec![7; 8],
            iterations: 1,
            named: true,
        },
    };
    signed_copy(&Zone::read(id(), apex(), &text).unwrap(), &[chain], 1)
}

/// One step in this child, `<names>:<kind>:<step>`.
fn ran_as_child() -> bool {
    let Some((step, _)) = child_step() else {
        return false;
    };
    let parts: Vec<&str> = step.split(':').collect();
    let names = parts[0].parse().unwrap();
    let whole = |records| Copy::whole_signed(id(), apex(), records).unwrap();
    if parts[2] == "peak" {
        let records = transfer(names, parts[1]);
        let mut copy = None;
        report(peak_of(|| copy = Some(whole(records))));
        println!("FOOTPRINT {}", copy.unwrap().footprint());
        return true;
    }
    let mut copies = Vec::new();
    let mut largest = 0;
    for at in 0..COPIES {
        let before = status_field("VmRSS:").unwrap();
        copies.push(whole(transfer(names, parts[1])));
        let step = status_field("VmRSS:").unwrap().saturating_sub(before);
        if at > 0 {
            largest = step.max(largest);
        }
    }
    let charged = u64::try_from(copies[0].footprint()).unwrap();
    // The overlay is in the charge: without it the charge is below this.
    assert!(
        largest > charged / 2,
        "a copy took {largest}, and {charged} is charged"
    );
    assert!(
        largest <= charged,
        "a copy took {largest}, and {charged} is charged"
    );
    report(Ok(largest));
    true
}

/// The charge of a copy holds what a process holds for it, the records of the signer and the index
/// among them.
#[test]
fn the_footprint_of_a_signed_copy_holds_it() {
    const TEST: &str = "the_footprint_of_a_signed_copy_holds_it";
    if ran_as_child() || !can_measure() {
        return;
    }
    for kind in ["nsec", "nsec3"] {
        let step = format!("10000:{kind}:held");
        if let Some(held) = in_a_child(TEST, &step, &std::env::temp_dir()) {
            println!("{kind}: {held}{}", note());
        }
    }
}

/// The peak of the build of the largest copy, for the benchmark page. Run by hand:
/// `cargo test -p zone --release --test copy_memory -- --ignored --nocapture`.
#[test]
#[ignore = "a measure for the benchmark page, run by hand"]
fn measure_the_peak_of_a_build() {
    const TEST: &str = "the_footprint_of_a_signed_copy_holds_it";
    if ran_as_child() || !can_measure() {
        return;
    }
    for kind in ["nsec", "nsec3"] {
        let step = format!("24990:{kind}:peak");
        if let Some(peak) = in_a_child(TEST, &step, &std::env::temp_dir()) {
            println!("MEASURE {kind} {} MB", peak / 1_000_000);
        }
    }
}
