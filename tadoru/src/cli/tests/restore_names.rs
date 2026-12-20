//! Tests of the names and the pointer of an archive at a restore: the refusals that a restore of
//! this build gives on every volume, before its mark, and their way out where the mark of an
//! earlier run stands.

use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::restore;
use crate::cli::tests::adopted;

/// An adopted node with a backup of it at `backup.tar.gz`, taken with the lock.
fn archived() -> (tempfile::TempDir, Roots, PathBuf) {
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    (dir, roots, archive)
}

/// The archive `from` written again at `to`, with `edit` over its staged state root and manifest.
fn rewritten(from: &Path, to: &Path, edit: impl FnOnce(&Path, &mut state::backup::Manifest)) {
    state::backup::older_archive::rewritten(from, to, None, edit);
}

/// The files and the modes of the state root and the config root of `roots`, by path.
fn installation(roots: &Roots) -> std::collections::BTreeMap<PathBuf, (Vec<u8>, u32)> {
    use std::os::unix::fs::PermissionsExt as _;
    let mut found = std::collections::BTreeMap::new();
    for root in [&roots.state.path, &roots.config.path] {
        for entry in walkdir_files(root) {
            let mode = std::fs::metadata(&entry).unwrap().permissions().mode();
            found.insert(entry.clone(), (std::fs::read(&entry).unwrap(), mode));
        }
    }
    found
}

/// Every regular file below `root`, with no link followed.
fn walkdir_files(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut waiting = vec![root.to_path_buf()];
    while let Some(next) = waiting.pop() {
        for entry in std::fs::read_dir(&next).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                waiting.push(entry.path());
            } else if kind.is_file() {
                found.push(entry.path());
            }
        }
    }
    found
}

/// The pointer of an archive must name the revision of its manifest. A pointer that names another
/// revision, and one that does not read, refuse the preview and the run before any change, and
/// the files of the installation keep their bytes and their modes. Control: the archive as it was
/// written restores. Break: no check of the pointer, and the run reaches its mark.
#[test]
fn a_pointer_that_names_another_revision_refuses_before_any_change() {
    let (dir, roots, archive) = archived();
    let revision = state::backup::stage(&archive, "0.1.0", None)
        .unwrap()
        .manifest
        .revision
        .value();
    for (written, said) in [
        (
            format!("{}\n", revision + 1),
            format!("names revision {}", revision + 1),
        ),
        (String::from("x\n"), String::from("does not read")),
    ] {
        let crafted = dir.path().join("crafted.tar.gz");
        rewritten(&archive, &crafted, |state, _| {
            std::fs::write(state.join("generations/current"), &written).unwrap();
        });
        // A first preview makes the lock files of the claim, which are no change of the run.
        let _ = restore(&roots, &crafted, None, false, "0.1.0");
        let before = installation(&roots);
        for yes in [false, true] {
            let refused = restore(&roots, &crafted, None, yes, "0.1.0").expect_err("the pointer");
            assert!(refused.contains(&said), "{refused}");
            assert!(
                refused.contains(&format!("its manifest says revision {revision}")),
                "{refused}"
            );
            assert!(refused.contains("version 0.1.0"), "{refused}");
            assert!(!refused.contains("did not finish"), "{refused}");
            assert!(!state::backup::unfinished(&roots.state.path), "a mark");
        }
        assert!(before == installation(&roots), "the installation changed");
    }
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
}

/// An archive whose manifest lists no pointer refuses with the words of a missing pointer and the
/// version that wrote it, before any change. Under a mark it names the way out of that restore,
/// and a mark at whose name stands a pipe gives no hint and no wait: the words name the mark file
/// alone. Breaks: a missing pointer passed to the later check, and a read of the mark that waits on
/// a pipe.
#[test]
fn a_missing_pointer_refuses_with_its_version_and_a_pipe_as_a_mark_holds_nothing_up() {
    let (dir, roots, archive) = archived();
    let crafted = dir.path().join("crafted.tar.gz");
    rewritten(&archive, &crafted, |state, manifest| {
        std::fs::remove_file(state.join("generations/current")).unwrap();
        manifest
            .entries
            .retain(|entry| entry.path != Path::new("generations/current"));
    });
    let refused = restore(&roots, &crafted, None, true, "0.1.0").expect_err("no pointer");
    assert!(
        refused.contains("names no active configuration, generations/current"),
        "{refused}"
    );
    assert!(refused.contains("version 0.1.0"), "{refused}");
    assert!(!refused.contains("did not finish"), "{refused}");
    let mark = state::backup::unfinished_path(&roots.state.path);
    let made = std::process::Command::new("mkfifo")
        .arg(&mark)
        .status()
        .unwrap();
    assert!(made.success());
    let (sent, got) = std::sync::mpsc::channel();
    let restoring = {
        let roots = roots.clone();
        std::thread::spawn(move || {
            sent.send(restore(&roots, &crafted, None, false, "0.1.0"))
                .unwrap();
        })
    };
    let refused = got
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("the restore read no pipe")
        .expect_err("no pointer");
    restoring.join().unwrap();
    assert!(refused.contains("did not finish"), "{refused}");
    assert!(
        refused.contains(&format!("Its mark is {}", mark.display())),
        "{refused}"
    );
}

/// A restore whose archive holds two spellings of a directory in its restored revision refuses
/// before it makes its staging folder: the state root holds no new name after the refusal, and the
/// files of the installation keep their bytes and their modes. The words name the version that
/// wrote the archive and the preview of that build.
#[test]
fn a_pair_of_names_refuses_before_the_staging_folder() {
    let (dir, roots, archive) = archived();
    let crafted = dir.path().join("crafted.tar.gz");
    rewritten(&archive, &crafted, |state, manifest| {
        let revision = manifest.revision.value();
        let entry = manifest
            .entries
            .iter()
            .find(|entry| entry.path.starts_with(format!("generations/{revision}")))
            .unwrap()
            .clone();
        for name in ["Notes/a.md", "notes/b.md"] {
            let path = PathBuf::from(format!("generations/{revision}/{name}"));
            std::fs::create_dir_all(state.join(&path).parent().unwrap()).unwrap();
            std::fs::write(state.join(&path), "a note\n").unwrap();
            let mut added = entry.clone();
            added.path = path;
            manifest.entries.push(added);
        }
    });
    let names = |root: &Path| -> std::collections::BTreeSet<std::ffi::OsString> {
        std::fs::read_dir(root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect()
    };
    // A first preview makes the lock files of the claim, which are no change of the run.
    let _ = restore(&roots, &crafted, None, false, "0.1.0");
    let before = (installation(&roots), names(&roots.state.path));
    for yes in [false, true] {
        let refused = restore(&roots, &crafted, None, yes, "0.1.0").expect_err("the pair");
        assert!(
            refused.contains("name one directory in two cases"),
            "{refused}"
        );
        assert!(refused.contains("A build of version 0.1.0"), "{refused}");
        assert!(!state::backup::unfinished(&roots.state.path), "a mark");
    }
    assert!(
        before == (installation(&roots), names(&roots.state.path)),
        "the state root changed"
    );
}

/// Under the mark of a restore of archive A, a refusal of archive B by its pointer starts with the
/// way out of A: the archive that the mark names, as a hint, and the build of before an upgrade.
/// The refusal of B comes after it. A mark whose archive is a relative path, or a path with a line
/// break, names the mark file alone. The mark keeps its bytes. Breaks: the words name the refused
/// archive, take the relative path as a fact, or start with the refusal of B.
#[test]
fn a_refusal_under_a_mark_names_the_archive_of_the_mark() {
    let (dir, roots, archive) = archived();
    let crafted = dir.path().join("crafted.tar.gz");
    rewritten(&archive, &crafted, |state, _| {
        std::fs::write(state.join("generations/current"), "999\n").unwrap();
    });
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let pinned = state::backup::PinnedRoot::open(&roots.state.path).unwrap();
    let mark = state::backup::unfinished_path(&roots.state.path);
    let relative = PathBuf::from("backups/first.tar.gz");
    let broken = dir.path().join("first\nsecond.tar.gz");
    for (named, hinted) in [
        (archive.clone(), true),
        (relative.clone(), false),
        (broken.clone(), false),
    ] {
        state::backup::mark_unfinished(
            &pinned,
            &named,
            &staged.manifest,
            &staged.sealed,
            state::NodeMark::Known(None),
        )
        .unwrap();
        let before = std::fs::read(&mark).unwrap();
        let refused = restore(&roots, &crafted, None, true, "0.1.0").expect_err("the pointer");
        assert!(refused.contains("names revision 999"), "{refused}");
        assert!(
            refused.starts_with("A restore of another archive started here"),
            "{refused}"
        );
        assert!(
            refused.find("Finish that restore first") < refused.find("names revision 999"),
            "{refused}"
        );
        assert!(refused.contains("did not finish"), "{refused}");
        assert!(
            refused.contains("the build of before an upgrade"),
            "{refused}"
        );
        assert!(refused.contains(&mark.display().to_string()), "{refused}");
        assert!(
            !refused.contains(&crafted.display().to_string()),
            "{refused}"
        );
        assert_eq!(
            refused.contains(&format!("names the archive {}", archive.display())),
            hinted,
            "{refused}"
        );
        assert!(
            !refused.contains(&relative.display().to_string()),
            "{refused}"
        );
        assert_eq!(std::fs::read(&mark).unwrap(), before);
    }
}

/// The words under a mark tell the archive of the mark from the refused one by the manifest that
/// the stage read, never by a second open of the path: the archive of the mark copied over the path
/// of the refused one after its stage leaves the refusal of another archive. Break: the fingerprint
/// of a fresh open of the path.
#[test]
fn a_refusal_under_a_mark_goes_by_the_manifest_that_the_stage_read() {
    let (dir, roots, archive) = archived();
    let crafted = dir.path().join("crafted.tar.gz");
    rewritten(&archive, &crafted, |state, _| {
        std::fs::write(state.join("generations/current"), "999\n").unwrap();
    });
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let pinned = state::backup::PinnedRoot::open(&roots.state.path).unwrap();
    state::backup::mark_unfinished(
        &pinned,
        &archive,
        &staged.manifest,
        &staged.sealed,
        state::NodeMark::Known(None),
    )
    .unwrap();
    drop(staged);
    let (from, over) = (archive.clone(), crafted.clone());
    crate::cli::restore::STAGE_IN_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |_: &Path| {
            std::fs::copy(&from, &over).unwrap();
        }));
    });
    let refused = restore(&roots, &crafted, None, true, "0.1.0").expect_err("the pointer");
    crate::cli::restore::STAGE_IN_HOOK.with(|hook| *hook.borrow_mut() = None);
    assert!(refused.contains("names revision 999"), "{refused}");
    assert!(
        refused.starts_with("A restore of another archive started here"),
        "{refused}"
    );
}
