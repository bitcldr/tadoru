//! The copies of the secondary zones over a restore. A restore deletes every file of a copy of the
//! state root under its mark, at each run and through the pinned state root, and its preview names
//! each file. A stop or a failure in the delete keeps the mark, and the same archive again finishes
//! the delete before it clears the mark. A `zones` that does not read refuses before the mark.

#[cfg(debug_assertions)]
use zone_store::secondary_copies::RestoreFault;
use zone_store::secondary_copies::{CHECKED, COPY, DAMAGED};

use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::{restore, restore_reporting};
use crate::cli::restore_lines::deletion_lines;

/// The zones whose directories hold the files of a copy here.
const ZONES: [&str; 2] = ["home-arpa", "lab-test"];

/// The files of a copy that stand in the directory of each zone of [`ZONES`] after the backup, as
/// a run of a secondary leaves them: the copy, its check, a damaged copy and a temporary file. Then
/// the next signed version of a primary.
const FILES: [&str; 5] = [
    COPY,
    CHECKED,
    DAMAGED,
    ".secondary.zone.77.1.tmp",
    "signed.next",
];

/// A node that served `home.arpa` through one start, its archive, and then the files of a copy in
/// the directories of [`ZONES`], which no archive holds. The paths of those files.
fn copied() -> (tempfile::TempDir, Roots, PathBuf, Vec<PathBuf>) {
    let (dir, roots) = adopted_with_zone(ZONE);
    super::witness_commands::a_start(&roots);
    let archive = dir.path().join("node.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let mut paths = Vec::new();
    for zone in ZONES {
        let directory = roots.state.path.join("zones").join(zone);
        std::fs::create_dir_all(&directory).unwrap();
        for name in FILES {
            std::fs::write(directory.join(name), "a file of a copy\n").unwrap();
            paths.push(directory.join(name));
        }
    }
    (dir, roots, archive, paths)
}

/// The names under the directory of `zone` in the state root of `roots`, sorted.
fn names_of_zone(roots: &Roots, zone: &str) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(roots.state.path.join("zones").join(zone))
        .map(|entries| {
            entries
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// The files of `paths` that stand.
fn standing(paths: &[PathBuf]) -> usize {
    paths.iter().filter(|path| path.exists()).count()
}

/// A restore with `--yes`, stopped at `step`, as a crash there.
fn stopped_at(roots: &Roots, archive: &Path, step: &'static str) -> String {
    super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(Some(step)));
    let stopped = restore(roots, archive, None, true, "0.1.0");
    super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(None));
    stopped.unwrap_err()
}

/// The preview names each file of a copy in "this deletes", and deletes nothing. The run with
/// `--yes` deletes each of them and keeps every other name of the directory of the zone, such as
/// its journal, and the start after it serves the primary zone. Break: leave the delete out of the
/// restore, and the files stand after it.
#[test]
fn a_restore_deletes_the_copies_that_its_preview_names() {
    let (_dir, roots, archive, paths) = copied();
    let kept: Vec<String> = names_of_zone(&roots, "home-arpa")
        .into_iter()
        .filter(|name| !FILES.contains(&name.as_str()))
        .collect();
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let lines = deletion_lines(&staged, &roots.state.path, None).unwrap();
    for path in &paths {
        assert!(
            lines.contains(&format!("  {}", path.display())),
            "{path:?}: {lines:#?}"
        );
    }
    drop(staged);
    restore(&roots, &archive, None, false, "0.1.0").unwrap();
    assert_eq!(standing(&paths), paths.len());

    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(&roots.state.path));
    assert_eq!(standing(&paths), 0);
    assert_eq!(names_of_zone(&roots, "home-arpa"), kept);
    assert!(names_of_zone(&roots, "lab-test").is_empty());
    super::witness_commands::a_start(&roots);
}

/// The lines of a restore name a signed version of a zone, a link and a directory at that name,
/// each as what it is. A directory of a zone that does not read is a warning and no refusal. The run
/// keeps each octet, also those of the target of the link. Break: call every entry a version.
#[test]
fn a_restore_keeps_a_signed_version_and_says_so() {
    let (dir, roots, archive, _) = copied();
    let zones = roots.state.path.join("zones");
    let signed = zones.join("home-arpa/signed.zone");
    std::fs::write(&signed, "a signed version\n").unwrap();
    let target = dir.path().join("target");
    std::fs::write(&target, "another file\n").unwrap();
    let link = zones.join("lab-test/signed.zone");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let lines = deletion_lines(&staged, &roots.state.path, None).unwrap();
    drop(staged);
    let named: Vec<&String> = lines
        .iter()
        .filter(|line| line.contains("signed.zone"))
        .collect();
    let said = [
        format!("{} stays. It is a signed version", signed.display()),
        format!("{} stays. It is a symbolic link", link.display()),
    ];
    assert_eq!(named.len(), said.len(), "{lines:#?}");
    for (line, said) in named.iter().zip(&said) {
        assert!(line.starts_with(said), "{lines:#?}");
    }
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert_eq!(std::fs::read(&signed).unwrap(), b"a signed version\n");
    assert!(link.is_symlink());
    assert_eq!(std::fs::read(&target).unwrap(), b"another file\n");
}

/// A `zones` that does not read gives a warning in the lines of the kept versions, not a refusal.
/// Break: drop what does not read.
#[test]
fn a_kept_version_that_does_not_read_is_a_warning() {
    let dir = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("/nowhere", dir.path().join("zones")).unwrap();
    let lines = crate::cli::restore_zones::kept_signed_lines(dir.path());
    assert_eq!(lines.len(), 1, "{lines:#?}");
    assert!(
        lines[0].starts_with("warning: this restore cannot say which signed versions"),
        "{lines:#?}"
    );
}

/// A restore cut short after its mark or before the delete of the copies leaves every file, and
/// one cut before the files finds them gone already. Each keeps the mark, which refuses a start,
/// and the same archive again deletes the rest before it clears the mark. Breaks: delete only at a
/// run that finds no mark, or after the files are in place.
#[test]
fn a_restore_cut_short_deletes_the_copies_at_its_next_run() {
    for step in ["after the mark", "before the copies", "before the files"] {
        let (_dir, roots, archive, paths) = copied();
        let said = stopped_at(&roots, &archive, step);
        assert!(said.contains(step), "{said}");
        assert!(state::backup::unfinished(&roots.state.path), "{step}");
        let expected = match step {
            "before the files" => 0,
            _ => paths.len(),
        };
        assert_eq!(standing(&paths), expected, "{step}");
        restore(&roots, &archive, None, true, "0.1.0")
            .unwrap_or_else(|error| panic!("{step}: {error}"));
        assert!(!state::backup::unfinished(&roots.state.path), "{step}");
        assert_eq!(standing(&paths), 0, "{step}");
    }
}

/// A stop in the middle of the delete, after one file, a deletion that fails, and a sync of a
/// directory that fails each stop the restore with the words of a run again, and keep its mark,
/// with what went before the failure gone. The same archive again deletes the rest and clears the
/// mark. Break: clear the mark where the delete failed, and the next start serves an old copy.
#[cfg(debug_assertions)]
#[test]
fn a_delete_of_the_copies_that_fails_keeps_the_mark_until_a_run_again() {
    for fault in [
        RestoreFault::StopAfterOne,
        RestoreFault::Unlink,
        RestoreFault::Sync,
    ] {
        let (_dir, roots, archive, paths) = copied();
        zone_store::secondary_copies::fail_next_restore_delete_at(fault);
        let said = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
        assert!(
            said.contains("the copies of the secondary zones were not all deleted")
                && said.contains("Run the same archive again"),
            "{fault:?}: {said}"
        );
        assert!(state::backup::unfinished(&roots.state.path), "{fault:?}");
        let expected = match fault {
            RestoreFault::StopAfterOne => paths.len() - 1,
            RestoreFault::Unlink => paths.len(),
            RestoreFault::Sync => FILES.len(),
        };
        assert_eq!(standing(&paths), expected, "{fault:?}");
        restore(&roots, &archive, None, true, "0.1.0")
            .unwrap_or_else(|error| panic!("{fault:?}: {error}"));
        assert!(!state::backup::unfinished(&roots.state.path), "{fault:?}");
        assert_eq!(standing(&paths), 0, "{fault:?}");
    }
}

/// The delete goes through the state root that the restore pinned. Where the path of the state
/// root names another directory through a link before the delete, the files of the pinned root go,
/// and the target of the link keeps its copy; the restore then stops, and with the root put back
/// the same archive finishes. Break: delete by the path, and the copy of the target goes.
#[test]
fn the_delete_of_the_copies_goes_through_the_pinned_state_root() {
    let (dir, roots, archive, paths) = copied();
    let root = roots.state.path.clone();
    let moved = dir.path().join("state.moved");
    let target = dir.path().join("elsewhere");
    let other = target.join("zones/lab-test").join(COPY);
    std::fs::create_dir_all(other.parent().unwrap()).unwrap();
    std::fs::write(&other, "a copy of another root\n").unwrap();
    let (from, to, link) = (root.clone(), moved.clone(), target.clone());
    let swap: Box<dyn FnMut()> = Box::new(move || {
        std::fs::rename(&from, &to).unwrap();
        std::os::unix::fs::symlink(&link, &from).unwrap();
    });
    super::super::restore::RESTORE_RUNS_AT
        .with(|at| *at.borrow_mut() = Some(("before the copies", swap)));
    let swapped = restore(&roots, &archive, None, true, "0.1.0");
    super::super::restore::RESTORE_RUNS_AT.with(|at| *at.borrow_mut() = None);
    assert!(swapped.is_err(), "the restore stops at the moved root");
    assert!(other.exists(), "the copy of the target of the link went");
    for zone in ZONES {
        assert!(
            !moved.join("zones").join(zone).join(COPY).exists(),
            "{zone}"
        );
    }
    std::fs::remove_file(&root).unwrap();
    std::fs::rename(&moved, &root).unwrap();
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(&root));
    assert_eq!(standing(&paths), 0);
}

/// A `zones` of the state root that does not read, here a link, refuses the run with `--yes`
/// before its mark and the preview with the same words, and nothing is replaced. The control: with
/// the directory put back, the same archive restores. Break: read `zones` at the delete alone,
/// after the mark, and the run stops there at each run.
#[test]
fn a_zones_that_does_not_read_refuses_before_the_mark() {
    let (dir, roots, archive, paths) = copied();
    let zones = roots.state.path.join("zones");
    let real = dir.path().join("zones.real");
    std::fs::rename(&zones, &real).unwrap();
    std::os::unix::fs::symlink(&real, &zones).unwrap();
    let pointer = std::fs::read(roots.state.path.join("generations/current")).unwrap();
    let mut report = Vec::new();
    let previewed =
        restore_reporting(&roots, &archive, None, false, "0.1.0", &mut report).unwrap_err();
    let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    for said in [&previewed, &refused] {
        assert!(
            said.contains(
                "the copies of the secondary zones that a restore deletes cannot be read"
            ) && said.contains("is a symbolic link"),
            "{said}"
        );
    }
    assert!(!state::backup::unfinished(&roots.state.path));
    assert_eq!(
        std::fs::read(roots.state.path.join("generations/current")).unwrap(),
        pointer
    );
    std::fs::remove_file(&zones).unwrap();
    std::fs::rename(&real, &zones).unwrap();
    assert_eq!(standing(&paths), paths.len());
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert_eq!(standing(&paths), 0);
}

/// A run again syncs the directory of each zone that the restore covers, also one whose files
/// went at the run before: there the files went, but the sync of their directory failed, so their
/// delete is not yet durable. A sync that fails at the run again keeps the mark, and the third run
/// clears it. Break: sync only a directory where a file goes, and the run again clears the mark
/// with the deletes not durable.
#[cfg(debug_assertions)]
#[test]
fn a_run_again_syncs_a_zone_whose_files_went_before_it_clears_the_mark() {
    let (_dir, roots, archive, paths) = copied();
    std::fs::remove_dir_all(roots.state.path.join("zones/lab-test")).unwrap();
    zone_store::secondary_copies::fail_next_restore_delete_at(RestoreFault::Sync);
    let said = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(said.contains("Run the same archive again"), "{said}");
    assert_eq!(standing(&paths), 0, "the files went before the sync");
    assert!(state::backup::unfinished(&roots.state.path));

    zone_store::secondary_copies::fail_next_restore_delete_at(RestoreFault::Sync);
    let again = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(
        again.contains("the copies of the secondary zones were not all deleted"),
        "{again}"
    );
    assert!(
        state::backup::unfinished(&roots.state.path),
        "the mark stays while the sync fails"
    );

    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(&roots.state.path));
}
