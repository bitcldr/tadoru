//! Every hostile input of the `bands_decode` fuzz target, replayed under `cargo test`.
//!
//! Two layers, for the reason given in `crates/dns-proto/tests/regressions.rs`: a named test per
//! fixture stating what it must do, and a replay of every file so a new crash file joins by being
//! copied in. The first files were written by the encoder's test rather than found by the fuzzer:
//! `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p state seeds`.

// Tests panic on purpose: a fixture that will not load, or an assertion that does not hold, is a
// failure and not something to recover from.
#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};

use state::telemetry::bands::{Bands, Unreadable};

fn regressions_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join("regressions")
        .join("bands_decode")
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

fn fixture(name: &str) -> Vec<u8> {
    inputs()
        .into_iter()
        .find(|(found, _)| found == name)
        .map(|(_, bytes)| bytes)
        .unwrap_or_else(|| panic!("no fixture named {name}"))
}

/// A count of 2^31 is past the limit of a band, so the sums of a range keep their bound.
#[test]
fn a_count_past_the_limit_is_refused() {
    assert_eq!(
        Bands::decode(&fixture("a-count-past-the-limit")),
        Err(Unreadable::TooLarge)
    );
}

/// A count of six bytes is longer than any count that the encoder writes.
#[test]
fn a_count_of_six_bytes_is_refused() {
    assert_eq!(
        Bands::decode(&fixture("a-count-of-six-bytes")),
        Err(Unreadable::NotShortest)
    );
}

/// A blob of 43 counts holds more bands than an hour has.
#[test]
fn forty_three_bands_are_refused() {
    assert_eq!(
        Bands::decode(&fixture("forty-three-bands")),
        Err(Unreadable::TooMany)
    );
}

/// Every file, as the target holds it: bands or a refusal, and bands that write back to themselves.
#[test]
fn every_regression_decodes_or_refuses_without_a_panic() {
    for (name, bytes) in inputs() {
        if let Ok(bands) = Bands::decode(&bytes) {
            assert_eq!(bands.encode(), bytes, "{name} does not write back");
        }
    }
}

/// Every hostile input of the `archive_head` fuzz target, which `seeds_for_the_head` in
/// `crates/state/src/backup/mac_tests.rs` writes and names: each is refused, within the bound of a
/// head (ADR-380).
#[test]
fn every_regression_of_the_head_of_an_archive_is_refused() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join("regressions")
        .join("archive_head");
    let mut seen = 0;
    for entry in
        std::fs::read_dir(&dir).unwrap_or_else(|error| panic!("reading {}: {error}", dir.display()))
    {
        let path = entry.expect("an entry of the regressions").path();
        let bytes = std::fs::read(&path).expect("a regression input");
        assert!(
            state::backup::Head::read(&bytes[..]).is_err(),
            "{} is taken",
            path.display()
        );
        seen += 1;
    }
    assert!(seen > 0, "no regression inputs in {}", dir.display());
}
