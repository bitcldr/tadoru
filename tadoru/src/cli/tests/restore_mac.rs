//! A restore and the MAC of its archive: with a passphrase, an archive with no MAC is
//! refused, in the preview and the run, until `--without-mac`, and a restore that checked nothing
//! says so.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::restore_checking;

/// The archive that `tadoru backup` wrote at b924d293d, before the MAC: alice as a viewer and a
/// sealed `auth.sqlite` (`crates/state/tests/fixtures/`).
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
        without_mac,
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
/// a mark, and the refusal names the flag. With `--without-mac`, the preview and the run say that
/// nothing checked it, and the run restores alice. Break: take an archive with no MAC by default,
/// or drop the line.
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
    assert_eq!(role_of(&roots, "alice"), None);
    for yes in [false, true] {
        let (result, report) = restored(&roots, &old_archive(), Some(&passphrase), yes, true);
        result.unwrap();
        assert!(
            report.contains("this archive carries no MAC, so nothing checked"),
            "{report}"
        );
    }
    assert_eq!(role_of(&roots, "alice"), Some(tadoru_core::Role::Viewer));
}

/// A restore of the archive of b924d293d that stops after its mark is finished by a run with its
/// passphrase and the flag, and by no run without either: one without the passphrase is refused
/// by the mark, one without the flag by the MAC. Break: let a run without the flag finish it.
#[test]
fn a_stopped_restore_of_an_old_archive_finishes_with_its_flag() {
    let (dir, roots) = adopted();
    let passphrase = old_passphrase(dir.path());
    super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(Some("before the files")));
    let (stopped, _) = restored(&roots, &old_archive(), Some(&passphrase), true, true);
    super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(None));
    assert!(stopped.is_err());
    assert!(state::backup::unfinished(&roots.state.path));

    let (result, _) = restored(&roots, &old_archive(), None, true, true);
    let error = result.expect_err("the mark of a run with the passphrase");
    assert!(
        error.contains("passphrase file of the first run"),
        "{error}"
    );
    let (result, _) = restored(&roots, &old_archive(), Some(&passphrase), true, false);
    assert!(
        result
            .expect_err("no flag")
            .contains("this archive carries no MAC")
    );
    assert!(state::backup::unfinished(&roots.state.path));

    let (result, _) = restored(&roots, &old_archive(), Some(&passphrase), true, true);
    result.unwrap();
    assert!(!state::backup::unfinished(&roots.state.path));
    assert_eq!(role_of(&roots, "alice"), Some(tadoru_core::Role::Viewer));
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
