//! A restore and the MAC of its archive: with a passphrase, an archive with no MAC is
//! refused, in the preview and the run, until `--without-mac`, and a restore that checked nothing
//! says so.

use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::restore_checking;

/// The archive that `tadoru backup` wrote at b924d293d, before the MAC: alice as a viewer and a
/// sealed accounts file (`crates/state/tests/fixtures/`).
fn old_archive() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../crates/state/tests/fixtures/archive-b924d293d.tar.gz")
}

fn old_passphrase(dir: &Path) -> PathBuf {
    let file = dir.join("old-passphrase");
    std::fs::write(&file, "the passphrase of the archive of b924d293d").unwrap();
    file
}

/// A restore as `tadoru restore` runs it, with its report.
fn restored(
    roots: &Roots,
    archive: &Path,
    passphrase: Option<&Path>,
    yes: bool,
    without_mac: bool,
) -> (Result<(), String>, String) {
    let mut report = Vec::new();
    let without_mac = match without_mac {
        true => state::backup::WithoutMac::Accept,
        false => state::backup::WithoutMac::Refuse,
    };
    let result = restore_checking(
        roots,
        archive,
        passphrase,
        yes,
        "0.1.0",
        (
            without_mac,
            state::backup::names::Leave::Refuse,
            crate::cli::restore_pkcs12::Pkcs12Password::Keep,
        ),
        &mut report,
    );
    (result, String::from_utf8(report).unwrap())
}

fn role_of(roots: &Roots, name: &str) -> Option<tadoru_core::Role> {
    state::AuthStore::open(&roots.state.path)
        .unwrap()
        .account_named(name)
        .unwrap()
        .map(|account| account.role)
}

/// With its passphrase, the archive of b924d293d is refused in the preview and in the run, before
/// a mark, and the refusal names the flag. With `--without-mac`, the preview and the run refuse it
/// as an archive of an older build, which kept its ledger in a file of its own, and nothing lands.
/// Break: take an archive with no MAC by default, or restore an archive that names that file.
#[test]
fn an_archive_with_no_mac_needs_its_flag() {
    let (dir, roots) = adopted();
    let passphrase = old_passphrase(dir.path());
    for yes in [false, true] {
        let (result, _) = restored(&roots, &old_archive(), Some(&passphrase), yes, false);
        let error = result.expect_err("no MAC");
        assert!(
            error.contains("this archive carries no MAC") && error.contains("--without-mac"),
            "{error}"
        );
        assert!(!state::backup::unfinished(&roots.state.path), "a mark");
    }
    for yes in [false, true] {
        let (result, _) = restored(&roots, &old_archive(), Some(&passphrase), yes, true);
        let error = result.expect_err("an archive of an older build");
        assert!(
            error.contains(&format!(
                "{} is the file of the ledger of an older build",
                state::older_build::CONTROL
            )) && error.contains("comes from an older build"),
            "{error}"
        );
        assert!(!state::backup::unfinished(&roots.state.path), "a mark");
    }
    assert!(!roots.state.path.join(state::older_build::AUTH).exists());
    assert_eq!(role_of(&roots, "alice"), None);
}

/// The archive of b924d293d with the flag and without its passphrase is refused before a mark as
/// an archive of an older build too: its sealed file of the accounts names it, whether a run opens
/// it or not. Break: refuse that file only where a passphrase opens it.
#[test]
fn an_archive_of_an_older_build_is_refused_without_its_passphrase_too() {
    let (_dir, roots) = adopted();
    for yes in [false, true] {
        let (result, _) = restored(&roots, &old_archive(), None, yes, true);
        let error = result.expect_err("an archive of an older build");
        assert!(error.contains("comes from an older build"), "{error}");
        assert!(!state::backup::unfinished(&roots.state.path), "a mark");
    }
    assert!(!roots.state.path.join(state::older_build::AUTH).exists());
}

/// An archive with a passphrase restores with it and says nothing of a MAC; without it, the
/// preview and the run say that nothing checked the MAC. Break: report the line for a checked MAC.
#[test]
fn a_restore_says_when_nothing_checked_the_mac() {
    let (dir, roots) = adopted();
    let passphrase = dir.path().join("passphrase");
    std::fs::write(&passphrase, "a passphrase of this test").unwrap();
    let archive = dir.path().join("backup.tar.gz");
    backup(
        &roots,
        Some(archive.clone()),
        false,
        Some(&passphrase),
        "0.1.0",
    )
    .unwrap();
    let (result, report) = restored(&roots, &archive, Some(&passphrase), false, false);
    result.unwrap();
    assert!(!report.contains("nothing checked"), "{report}");
    for yes in [false, true] {
        let (result, report) = restored(&roots, &archive, None, yes, false);
        result.unwrap();
        assert!(
            report.contains("no passphrase was given, so nothing checked the MAC"),
            "{report}"
        );
    }
}
