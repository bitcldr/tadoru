//! Every hostile input of the `snapshot_decode` fuzz target, replayed under `cargo test`.
//!
//! Two layers, for the reason given in `crates/dns-proto/tests/regressions.rs`: a named test per
//! fixture stating what it must do, and a replay of every file so a new crash file joins by being
//! copied in. The first two files were written by the encoder rather than found by the fuzzer,
//! because each needs a correct checksum: `ARIADNE_WRITE_FUZZ_SEEDS=1 cargo test -p cache seeds`.

// Tests panic on purpose: a fixture that will not load, or an assertion that does not hold, is a
// failure and not something to recover from.
#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};

use cache::snapshot::{self, SnapshotProblem};

fn regressions_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join("regressions")
        .join("snapshot_decode")
}

/// Every file, in a stable order, with every failure loud. A directory that quietly reads nothing
/// tests nothing.
fn inputs() -> Vec<(String, Vec<u8>)> {
    let dir = regressions_dir();
    let entries = std::fs::read_dir(&dir)
        .unwrap_or_else(|error| panic!("reading {}: {error}", dir.display()));
    let mut found = Vec::new();
    for entry in entries {
        let path = entry
            .unwrap_or_else(|error| panic!("reading an entry of {}: {error}", dir.display()))
            .path();
        if !path.is_file() {
            continue;
        }
        let bytes = std::fs::read(&path)
            .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
        assert!(!bytes.is_empty(), "{} is empty", path.display());
        found.push((file_name(&path), bytes));
    }
    assert!(
        !found.is_empty(),
        "no regression inputs in {}; an empty directory tests nothing",
        dir.display()
    );
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .unwrap_or_else(|| panic!("{} has no file name", path.display()))
        .to_string_lossy()
        .into_owned()
}

/// The bytes the fuzz target decodes from one input: the first byte says whether to seal the rest.
fn as_the_target_reads(input: &[u8]) -> Vec<u8> {
    let (choice, rest) = input.split_first().unwrap_or((&0, &[]));
    let mut bytes = rest.to_vec();
    if choice & 1 == 1 {
        bytes.extend_from_slice(blake3::hash(&bytes).as_bytes());
    }
    bytes
}

fn fixture(name: &str) -> Vec<u8> {
    let (_, bytes) = inputs()
        .into_iter()
        .find(|(found, _)| found == name)
        .unwrap_or_else(|| panic!("no fixture named {name}"));
    as_the_target_reads(&bytes)
}

/// A count of every name a u32 holds is refused before anything is allocated from it.
#[test]
fn a_huge_name_count_is_refused_short() {
    let refused = snapshot::decode(&fixture("huge-name-count"));
    assert!(
        matches!(refused, Err(SnapshotProblem::Short { .. })),
        "{refused:?}"
    );
}

/// A name that points at itself is refused rather than followed for ever.
#[test]
fn a_name_pointing_at_itself_is_refused() {
    let refused = snapshot::decode(&fixture("name-pointer-to-itself"));
    assert!(refused.is_err(), "{refused:?}");
}

/// Every file, as the target holds it: an answer, and a snapshot that writes back to itself.
#[test]
fn every_regression_decodes_or_refuses_without_a_panic() {
    for (name, input) in inputs() {
        let bytes = as_the_target_reads(&input);
        if let Ok(read) = snapshot::decode(&bytes) {
            assert_eq!(snapshot::encode(&read), bytes, "{name} does not write back");
        }
    }
}
