#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use tadoru_core::{Revision, UnixSeconds};

use super::names::{Kind, Leave, checked, fold, unrestorable};
use super::{Entry, Manifest};

/// Every clash that the fold gives over `paths`, as the two paths, the kind and the revision.
fn clashes(paths: &[&str]) -> Vec<(String, String, Kind, Option<u64>)> {
    let paths: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
    let mut found = Vec::new();
    fold(&paths, PathBuf::as_path, |clash| {
        found.push((
            clash.first.display().to_string(),
            clash.second.display().to_string(),
            clash.kind,
            clash.revision,
        ));
        ControlFlow::Continue(())
    });
    found
}

/// The kinds of the clashes over `paths`.
fn kinds(paths: &[&str]) -> Vec<Kind> {
    clashes(paths)
        .into_iter()
        .map(|(_, _, kind, _)| kind)
        .collect()
}

/// A manifest of revision `revision`, written by version 0.9.0, with a plain entry at each path.
pub(super) fn manifest_of(revision: u64, paths: &[&str]) -> Manifest {
    Manifest {
        version: String::from("0.9.0"),
        revision: Revision::new(revision),
        created: UnixSeconds::new(0),
        encryption: None,
        entries: paths
            .iter()
            .map(|path| Entry {
                path: PathBuf::from(path),
                bytes: 1,
                blake3: String::new(),
                encrypted: path.starts_with("secrets/"),
            })
            .collect(),
        telemetry_copied_at: None,
        node: None,
    }
}

/// The words of the refusal of the check of the names of `manifest` under `leave`.
fn refused(manifest: &Manifest, leave: Leave) -> String {
    let error = checked(manifest, leave).expect_err("refused");
    assert!(unrestorable(&error), "{error}");
    error.to_string()
}

/// Two spellings of one directory in one revision clash, and so does a triple where the two
/// spellings are not neighbours by their text. Control: two files of one directory do not.
/// Break: a fold of whole paths finds neither.
#[test]
fn two_spellings_of_a_directory_clash() {
    assert_eq!(
        clashes(&["generations/1/Zones/a.md", "generations/1/zones/b.md"]),
        [(
            String::from("generations/1/Zones/a.md"),
            String::from("generations/1/zones/b.md"),
            Kind::CaseDirectories,
            Some(1)
        )]
    );
    assert!(kinds(&["A/x", "A/y", "a/x"]).contains(&Kind::CaseFiles));
    assert_eq!(kinds(&["zones/a.md", "zones/b.md"]), []);
}

/// Each kind of a clash is named as it is: a file beside a directory in two cases, one
/// spelling as a file and a directory, two files in two cases, and one path twice. Break: a fold
/// that calls a pair of two files a file and a directory, where both paths end at the part where
/// they meet.
#[test]
fn each_kind_of_clash_is_named() {
    assert_eq!(
        kinds(&["notes", "NOTES/a.md"]),
        [Kind::CaseFileAndDirectory]
    );
    assert_eq!(kinds(&["notes", "notes/a.md"]), [Kind::FileAndDirectory]);
    assert_eq!(kinds(&["A.md", "a.md"]), [Kind::CaseFiles]);
    assert_eq!(kinds(&["a.md", "a.md"]), [Kind::Twice]);
}

/// The order is of the parts, not of the text: `.` sorts before `/`, so a sort of the
/// whole folded text puts `notes.md` between `notes` and `NOTES/a.md`, and `a.b` between `a` and
/// `a/x`. The fold still finds both pairs, and pass 2 finds an exact conflict beside a case
/// clash.
#[test]
fn the_order_is_of_the_parts() {
    assert_eq!(
        kinds(&["notes", "notes.md", "NOTES/a.md"]),
        [Kind::CaseFileAndDirectory]
    );
    assert_eq!(kinds(&["a", "a.b", "a/x"]), [Kind::FileAndDirectory]);
    let found = kinds(&["a/x", "A/x/q", "a/x/y"]);
    assert!(found.contains(&Kind::FileAndDirectory), "{found:?}");
    assert!(found.contains(&Kind::CaseFileAndDirectory), "{found:?}");
}

/// The revision of a clash is the canonical number below `generations/`, for a clash below
/// that part alone. Break: a prefix of the text in place of the number.
#[test]
fn the_revision_of_a_clash_is_its_canonical_number() {
    let revision = |paths: &[&str]| clashes(paths).first().map(|(_, _, _, revision)| *revision);
    assert_eq!(
        revision(&["generations/2/A.md", "generations/2/a.md"]),
        Some(Some(2))
    );
    assert_eq!(revision(&["secrets/A", "secrets/a"]), Some(None));
    assert_eq!(
        revision(&["generations/02/A.md", "generations/02/a.md"]),
        Some(None)
    );
    assert_eq!(
        clashes(&["generations/2", "generations/2/x"]),
        [(
            String::from("generations/2"),
            String::from("generations/2/x"),
            Kind::FileAndDirectory,
            None
        )]
    );
    assert_eq!(
        revision(&["Generations/2/a", "generations/2/b"]),
        Some(None)
    );
}

/// Two older revisions, each with a group of three spellings, are left out under the flag,
/// and the restored one stays. Each group gives at least one pair.
#[test]
fn each_older_revision_with_a_clash_is_left_out() {
    let manifest = manifest_of(
        7,
        &[
            "generations/2/Zones/a",
            "generations/2/zones/b",
            "generations/2/ZONES/c",
            "generations/5/x.md",
            "generations/5/X.md",
            "generations/5/x.MD",
            "generations/7/zones/a",
            "generations/current",
        ],
    );
    let left_out = checked(&manifest, Leave::Clashing).unwrap();
    assert_eq!(left_out.into_iter().collect::<Vec<_>>(), [2, 5]);
    let said = refused(&manifest, Leave::Refuse);
    assert!(said.contains("--leave-out-clashing-revisions"), "{said}");
    assert!(said.contains("version 0.9.0"), "{said}");
}

/// Two spellings of a directory below a prefix of four parts are found, where the exact bytes put
/// a third name between them. Break: a comparison of the first four parts alone, which then sorts
/// by the exact bytes, `X`, `Y`, `x`, and keeps the two spellings apart.
#[test]
fn a_clash_past_the_fourth_part_is_found() {
    assert_eq!(
        kinds(&["a/b/c/d/x/1", "a/b/c/d/Y/2", "a/b/c/d/X/3"]),
        [Kind::CaseDirectories]
    );
}

/// The refusals of the check of the names, for each place of a clash, each with the version that
/// wrote the archive. A pair of two spellings of a directory in the restored revision names a
/// build of that version and its preview. A pair of two files names no build. A file and a
/// directory in two cases is as two spellings of a directory, since the builds before this check
/// took it. The flag takes no clash of the restored revision and no exact conflict.
#[test]
fn each_refusal_names_its_way_out() {
    let directory = manifest_of(3, &["generations/3/Zones/a", "generations/3/zones/b"]);
    for leave in [Leave::Refuse, Leave::Clashing] {
        let said = refused(&directory, leave);
        assert!(said.contains("revision 3, the revision that"), "{said}");
        assert!(said.contains("A build of version 0.9.0"), "{said}");
        assert!(said.contains("preview"), "{said}");
    }
    let files = manifest_of(3, &["generations/3/A.md", "generations/3/a.md"]);
    let said = refused(&files, Leave::Clashing);
    assert!(said.contains("Restore another archive"), "{said}");
    assert!(!said.contains("A build of version"), "{said}");
    let file_and_directory = manifest_of(3, &["generations/3/notes", "generations/3/NOTES/a"]);
    let said = refused(&file_and_directory, Leave::Refuse);
    assert!(said.contains("A build of version 0.9.0"), "{said}");
    let exact = manifest_of(3, &["generations/3/notes", "generations/3/notes/a"]);
    let said = refused(&exact, Leave::Clashing);
    assert!(said.contains("which no backup writes"), "{said}");
    assert!(said.contains("version 0.9.0"), "{said}");
}

/// The restored revision must hold a file strictly below its directory. A manifest whose only entry
/// of revision 3 is a file `generations/3`, and one with no entry below it, refuse. Control: one
/// file below it passes. Break: a prefix test of the text, which takes `generations/3` and
/// `generations/30/a`.
#[test]
fn the_restored_revision_holds_a_file_below_it() {
    for paths in [
        &["generations/current", "generations/30/a"][..],
        &["generations/current", "generations/3"][..],
        &["generations/current"][..],
    ] {
        let said = refused(&manifest_of(3, paths), Leave::Refuse);
        assert!(
            said.contains("holds no file of revision 3"),
            "{paths:?}: {said}"
        );
    }
    checked(
        &manifest_of(3, &["generations/current", "generations/3/a"]),
        Leave::Refuse,
    )
    .unwrap();
}

/// A path that no check of the names copies: `side_file` takes a part in any case by its bytes.
#[test]
fn a_side_file_is_known_in_any_case() {
    assert!(super::side_file("keys.SQLITE-wal"));
    assert!(super::side_file("keys.sqlite-Journal"));
    assert!(!super::side_file("keys.sqlite"));
    assert!(!super::side_file("-wal"));
    assert!(!super::in_secret_directory(Path::new("secretsx/a")));
    assert!(super::in_secret_directory(Path::new("SECRETS/a")));
}

/// The words of a clash of two spellings of a directory in the restored revision name a build of
/// the version that wrote the archive only where no pair stands that such a build refuses too: with
/// `Y/q` beside `y/Q`, two files in two cases, beside it, the words name no build. The refusal of a
/// clash in the restored revision is of its own kind, and one in an older revision is not. Break: a
/// fold that stops at the first clash under `Leave::Refuse`.
#[test]
fn the_words_of_a_clash_in_the_restored_revision_weigh_every_pair() {
    let both = manifest_of(
        3,
        &[
            "generations/3/X/a/1",
            "generations/3/x/b/1",
            "generations/3/Y/q",
            "generations/3/y/Q",
        ],
    );
    let error = checked(&both, Leave::Refuse).expect_err("refused");
    assert!(super::names::in_restored_revision(&error), "{error}");
    let said = error.to_string();
    assert!(said.contains("Restore another archive"), "{said}");
    assert!(!said.contains("A build of version"), "{said}");
    let older = manifest_of(
        3,
        &["generations/2/A", "generations/2/a", "generations/3/x"],
    );
    let error = checked(&older, Leave::Refuse).expect_err("refused");
    assert!(unrestorable(&error) && !super::names::in_restored_revision(&error));
}

/// Where an older revision and the restored revision both hold a pair, the refusal is of the
/// restored revision, which no flag takes, so its words never send the operator to the flag first.
/// Break: the refusal of the first clash of the fold.
#[test]
fn a_clash_of_the_restored_revision_comes_before_an_older_one() {
    let both = manifest_of(
        3,
        &[
            "generations/1/A/x",
            "generations/1/a/y",
            "generations/3/B/x",
            "generations/3/b/y",
        ],
    );
    let error = checked(&both, Leave::Refuse).expect_err("refused");
    assert!(super::names::in_restored_revision(&error), "{error}");
    assert!(
        !error.to_string().contains("--leave-out-clashing-revisions"),
        "{error}"
    );
}
