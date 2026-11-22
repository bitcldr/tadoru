//! Every hostile input of the `archive_head` fuzz target, replayed under `cargo test`.

// Tests panic on purpose: a fixture that will not load, or an assertion that does not hold, is a
// failure and not something to recover from.
#![allow(clippy::expect_used)]

use std::path::PathBuf;

/// Every hostile input of the `archive_head` fuzz target, which `seeds_for_the_head` in
/// `crates/state/src/backup/mac_tests.rs` writes and names: each is refused, within the bound of a
/// head.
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
