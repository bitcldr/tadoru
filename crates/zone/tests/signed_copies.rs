//! The rules of a signed copy over drawn transfers, and the seeds of the fuzz target `signed_copy`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

#[path = "support/signed_copy.rs"]
mod signed_copy;
use signed_copy::{Took, draws, hold_drawn_transfers};

/// Drawn transfers, with the assertions of the fuzz target.
#[test]
fn a_drawn_transfer_holds_the_rules() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut draw = |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % below
    };
    let mut kinds = BTreeMap::new();
    for _ in 0..1_500 {
        for took in hold_drawn_transfers(&mut draw) {
            *kinds.entry(took).or_insert(0) += 1;
        }
    }
    println!("{kinds:?}");
    assert_eq!(kinds.len(), 7, "{kinds:?}");
    assert!(kinds.values().all(|count| *count > 10), "{kinds:?}");
}

/// The seeds of the fuzz target `signed_copy`, one octet for each number that it draws. The name of
/// each says what its first version gives. Written by
/// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone --test signed_copies seeds`, and held to that here.
#[test]
fn seeds_for_the_signed_copy_target() {
    // Each version: a number for each set, the kind of its chains, the chain, the count of faults and
    // each of them.
    let all = [2; 11];
    let mut tame = all;
    tame[9] = 0;
    let seeds: [(Took, &str, Vec<u8>); 7] = [
        (Took::Nsec, "nsec", [&tame[..], &[0, 0]].concat()),
        (Took::Nsec3, "nsec3", [&all[..], &[3, 2, 1, 0, 0]].concat()),
        (Took::Plain, "plain", [&all[..], &[7, 0]].concat()),
        (Took::NoChain, "no-chain", [&all[..], &[0, 0]].concat()),
        (
            Took::Unsigned,
            "unsigned",
            [&tame[..], &[0, 1, 0, 0, 45]].concat(),
        ),
        (
            Took::OffApex,
            "off-apex",
            [&tame[..], &[0, 1, 4, 0, 0, 1, 5, 0]].concat(),
        ),
        (
            Took::Refused,
            "refused",
            [&tame[..], &[0, 1, 4, 0, 0, 12, 0, 0]].concat(),
        ),
    ];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/signed_copy");
    for (gives, label, bytes) in seeds {
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(label), &bytes).unwrap();
        }
        let held = std::fs::read(dir.join(label)).unwrap();
        assert_eq!(held, bytes, "{label} is stale");
        let [took, _] = hold_drawn_transfers(&mut draws(&bytes));
        assert_eq!(took, gives, "{label}");
    }
}
