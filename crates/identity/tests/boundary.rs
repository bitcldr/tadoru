//! What this crate depends on. It reads octets of a provider, so it names no crate that opens a
//! connection or a file, and one file alone calls the crypto library.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

#[test]
fn the_crate_names_no_crate_that_does_io() {
    let manifest: toml::Table = include_str!("../Cargo.toml").parse().unwrap();
    let mut named: Vec<_> = manifest["dependencies"]
        .as_table()
        .unwrap()
        .keys()
        .collect();
    named.sort();
    let known = [
        "base64",
        "ring",
        "serde",
        "serde_json",
        "tadoru-core",
        "thiserror",
    ];
    assert_eq!(named, known);
    assert!(manifest.get("target").is_none() && manifest.get("build-dependencies").is_none());
}

/// Every source file under `dir`, but those of the tests.
fn sources(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.ends_with("src/tests") {
            continue;
        }
        if path.is_dir() {
            sources(&path, found);
        } else {
            found.push(path);
        }
    }
}

#[test]
fn one_file_calls_the_crypto_library() {
    let mut found = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut found,
    );
    assert!(found.len() > 8, "{found:?}");
    // `String::new` ends with the same letters, so the character before the name counts.
    let names = |text: &str| {
        text.match_indices("ring::")
            .any(|(at, _)| !text[..at].ends_with(|before: char| before.is_alphanumeric()))
    };
    found.retain(|path| names(&std::fs::read_to_string(path).unwrap()));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].ends_with("src/signature.rs"), "{found:?}");
}
