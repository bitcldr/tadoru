//! Tests of `tadoru backup` and of the passphrase of an archive.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;
use crate::cli::tests::adopted;
use crate::cli::*;

/// A backup of a state root with secrets in it needs a passphrase, and the
/// passphrase comes from a file rather than from an argument.
#[test]
fn a_backup_with_secrets_needs_a_passphrase() {
    let (dir, roots) = adopted();
    std::fs::create_dir_all(roots.state.path.join("secrets/dnssec")).unwrap();
    std::fs::write(roots.state.path.join("secrets/dnssec/key"), "a key").unwrap();
    let archive = dir.path().join("backup.tar.gz");

    let problem = backup(&roots, Some(archive.clone()), false, None, "0.1.0")
        .expect_err("that would write a key in the clear");
    assert!(problem.contains("passphrase"), "{problem}");

    let passphrase_file = dir.path().join("passphrase");
    std::fs::write(&passphrase_file, "a long enough passphrase\n").unwrap();
    backup(
        &roots,
        Some(archive.clone()),
        false,
        Some(&passphrase_file),
        "0.1.0",
    )
    .unwrap();

    // And the archive does not hold the key in the clear.
    let bytes = std::fs::read(&archive).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("a key"));
}

/// An empty passphrase file is refused, rather than treated as no passphrase.
#[test]
fn an_empty_passphrase_file_is_refused() {
    let (dir, _roots) = adopted();
    let file = dir.path().join("passphrase");
    std::fs::write(&file, "   \n").unwrap();

    let problem = read_passphrase(Some(&file)).expect_err("that file is empty");
    assert!(problem.contains("empty"), "{problem}");
}
