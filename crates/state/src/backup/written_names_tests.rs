#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::tests::{a_server, the_running_revision};
use super::*;

/// The running revision of [`a_server`], as a backup beside a running server wants it.
fn running_wanted() -> Vec<Wanted> {
    match the_running_revision() {
        Carry::These(wanted) => wanted,
        Carry::Everything => Vec::new(),
    }
}

/// The bytes of an archive that stood at the output path before a backup.
const BEFORE: &[u8] = b"an archive of before";

/// Write `what` over an archive at `archive` that holds [`BEFORE`], and answer the refusal, with
/// the check that the file at the output path kept its bytes and no partial file stands beside it.
fn refused_over_an_archive(what: &What, archive: &Path) -> String {
    std::fs::write(archive, BEFORE).unwrap();
    let refused = write(what, archive).expect_err("refused").to_string();
    assert_eq!(std::fs::read(archive).unwrap(), BEFORE, "{refused}");
    let beside: Vec<_> = std::fs::read_dir(archive.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().starts_with('.'))
        .collect();
    assert!(beside.is_empty(), "left beside the archive: {beside:?}");
    refused
}

/// Plant the files `names` in the directory of revision `revision` of `what`.
fn planted(what: &What, revision: u64, names: &[&str]) {
    for name in names {
        let path = what
            .state_root
            .join("generations")
            .join(revision.to_string())
            .join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "a note\n").unwrap();
    }
}

/// With the lock, a backup leaves out an older revision with two spellings of a directory, by its
/// canonical number, and says why: revision 2 goes and revision 20 stays. The running revision 1
/// goes in. Control: a node with no pair leaves nothing out. Breaks: a clashing revision carried,
/// and a prefix of the text in place of the number, which takes 20 out with 2.
#[test]
fn a_backup_with_the_lock_leaves_out_a_clashing_older_revision() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    assert_eq!(write(&what, &archive).unwrap().clashing_left_out, []);
    planted(&what, 2, &["Notes/a.md", "notes/b.md"]);
    planted(&what, 20, &["notes/c.md"]);
    let backed = write(&what, &archive).unwrap();
    assert_eq!(
        backed.clashing_left_out,
        [ClashingLeftOut {
            revision: 2,
            clash: String::from(
                "generations/2/Notes/a.md and generations/2/notes/b.md name one directory in two \
                 cases, and a volume that ignores case takes them for one"
            ),
        }]
    );
    let paths: Vec<String> = backed
        .manifest
        .entries
        .iter()
        .map(|entry| entry.path.display().to_string())
        .collect();
    assert!(
        !paths.iter().any(|path| path.starts_with("generations/2/")),
        "{paths:?}"
    );
    assert!(
        paths.contains(&String::from("generations/20/notes/c.md")),
        "{paths:?}"
    );
    assert!(
        paths.contains(&String::from("generations/1/server.toml")),
        "{paths:?}"
    );
    assert!(
        backed.clashing_left_out[0]
            .line()
            .starts_with("revision 2 is not in the archive: ")
    );
    stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
}

/// Beside a running server, a backup leaves out a wanted older revision whose recorded files
/// clash, and carries the running one: the clash is of the revision of its `Wanted`, since the
/// recorded files lie below its directory.
#[test]
fn a_backup_beside_a_server_leaves_out_a_clashing_wanted_revision() {
    let (dir, mut what) = a_server();
    planted(&what, 2, &["Notes/a.md", "notes/b.md"]);
    let mut wanted = running_wanted();
    wanted.push(Wanted {
        revision: Revision::new(2),
        files: vec![PathBuf::from("Notes/a.md"), PathBuf::from("notes/b.md")],
    });
    what.carry = Carry::These(wanted);
    let backed = write(&what, &dir.path().join("backup.tar.gz")).unwrap();
    assert_eq!(
        backed
            .clashing_left_out
            .iter()
            .map(|left| left.revision)
            .collect::<Vec<_>>(),
        [2]
    );
    assert_eq!(backed.carried, Some(vec![Revision::new(1)]));
}

/// A pair in the running revision refuses the backup before its rename, with the lock and beside a
/// running server: the file at the output path keeps its bytes, and the words name the two paths
/// in the state root. Breaks: the check of the running revision after the rename, and the paths of
/// a clash beside a running server relative to the directory of its revision.
#[test]
fn a_pair_in_the_running_revision_refuses_before_the_rename() {
    let (dir, mut what) = a_server();
    planted(&what, 1, &["Notes/a.md", "notes/b.md"]);
    let archive = dir.path().join("backup.tar.gz");
    let refused = refused_over_an_archive(&what, &archive);
    assert!(
        refused.contains("in revision 1, the revision that runs"),
        "{refused}"
    );
    let mut wanted = running_wanted();
    wanted[0].files.push(PathBuf::from("Notes/a.md"));
    wanted[0].files.push(PathBuf::from("notes/b.md"));
    what.carry = Carry::These(wanted);
    let refused = refused_over_an_archive(&what, &archive);
    assert!(
        refused.contains("in revision 1, the revision that runs"),
        "{refused}"
    );
    assert!(
        refused.contains("generations/1/Notes/a.md and generations/1/notes/b.md"),
        "{refused}"
    );
}

/// Each of these refuses before the rename, and the archive at the output path keeps its bytes:
/// the running revision lost before its copy, beside a running server; a pointer that names
/// another revision, with the lock; and a file `generations/1` in place of the directory of the
/// running revision. Breaks: each check after the rename, and a prefix test of the text for the
/// running revision.
#[test]
fn each_check_of_a_backup_comes_before_its_rename() {
    let archive = |dir: &tempfile::TempDir| dir.path().join("backup.tar.gz");

    let (dir, mut what) = a_server();
    what.carry = the_running_revision();
    std::fs::remove_dir_all(what.state_root.join("generations/1")).unwrap();
    let refused = refused_over_an_archive(&what, &archive(&dir));
    assert!(
        refused.contains("no file of it is on disk now"),
        "{refused}"
    );

    let (dir, what) = a_server();
    std::fs::write(what.state_root.join("generations/current"), "7\n").unwrap();
    let refused = refused_over_an_archive(&what, &archive(&dir));
    assert!(refused.contains("holds \"7\", not revision 1"), "{refused}");

    let (dir, what) = a_server();
    std::fs::remove_dir_all(what.state_root.join("generations/1")).unwrap();
    std::fs::write(what.state_root.join("generations/1"), "max_retries = 4\n").unwrap();
    let refused = refused_over_an_archive(&what, &archive(&dir));
    assert!(
        refused.contains("no file of it is on disk now"),
        "{refused}"
    );
}

/// A mark of a restore planted after the copy of the generations refuses the backup before its
/// rename, under the hold, and the archive at the output path keeps its bytes. Break: the check of
/// the mark after the rename.
#[cfg(debug_assertions)]
#[test]
fn a_mark_after_the_copy_refuses_before_the_rename() {
    let archive = |dir: &tempfile::TempDir| dir.path().join("backup.tar.gz");
    let (dir, what) = a_server();
    let root = what.state_root.clone();
    hooks::AFTER_GENERATIONS.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            std::fs::write(root.join(UNFINISHED), "a mark").unwrap();
        }));
    });
    let refused = refused_over_an_archive(&what, &archive(&dir));
    assert!(
        refused.contains("did not finish while this backup"),
        "{refused}"
    );
}

/// Where the caller holds the share, the backup takes none of its own and keeps the hold of the
/// caller past its return: a try of the lock after the write gets nothing until the caller lets
/// it go.
#[test]
fn a_backup_with_the_share_of_its_caller_keeps_it() {
    let (dir, mut what) = a_server();
    what.carry = the_running_revision();
    let held = crate::prune_lock::PruneLock::share(&what.state_root)
        .unwrap()
        .expect("made");
    let mut report = written::Waits(&mut |_| {});
    write_with_held(
        &what,
        &dir.path().join("backup.tar.gz"),
        &mut report,
        RunHold::Share(&held),
    )
    .unwrap();
    assert!(
        crate::prune_lock::PruneLock::try_take(&what.state_root)
            .unwrap()
            .is_none()
    );
    drop(held);
    crate::free_lock::await_free(&what.state_root.join(crate::prune_lock::FILE));
    assert!(
        crate::prune_lock::PruneLock::try_take(&what.state_root)
            .unwrap()
            .is_some()
    );
}

/// The left-out revisions of a walk go by their canonical number alone.
#[test]
fn the_walk_keeps_each_revision_that_does_not_clash() {
    let mut files: Vec<(PathBuf, PathBuf)> = [
        "generations/2/Zones/a",
        "generations/2/zones/b",
        "generations/20/zones/a",
        "generations/current",
    ]
    .iter()
    .map(|path| (PathBuf::from(path), PathBuf::new()))
    .collect();
    let left = written_names::left_out_of_walk(&mut files, 20).unwrap();
    assert_eq!(
        left.iter().map(|left| left.revision).collect::<Vec<_>>(),
        [2]
    );
    let kept: Vec<_> = files
        .iter()
        .map(|(path, _)| path.display().to_string())
        .collect();
    assert_eq!(kept, ["generations/20/zones/a", "generations/current"]);
}

/// Beside a running server, a record that names no file of the running revision and an empty
/// directory of it carry no file of it, and a state root with no pointer carries no pointer: each
/// refuses before the rename, and the archive at the output path keeps its bytes. The count of the
/// revisions that changed while the backup ran leaves out the clashing ones. Breaks: no check of
/// a missing pointer, and a count of "more changed" that takes the clashing ones.
#[test]
fn a_backup_refuses_an_empty_running_revision_and_a_missing_pointer() {
    let archive = |dir: &tempfile::TempDir| dir.path().join("backup.tar.gz");
    let (dir, mut what) = a_server();
    std::fs::remove_file(what.state_root.join("generations/1/server.toml")).unwrap();
    what.carry = Carry::These(vec![Wanted {
        revision: Revision::new(1),
        files: Vec::new(),
    }]);
    let refused = refused_over_an_archive(&what, &archive(&dir));
    assert!(
        refused.contains("no file of it is on disk now"),
        "{refused}"
    );

    let (dir, what) = a_server();
    std::fs::remove_file(what.state_root.join("generations/current")).unwrap();
    let refused = refused_over_an_archive(&what, &archive(&dir));
    assert!(
        refused.contains("no pointer generations/current"),
        "{refused}"
    );

    let (dir, mut what) = a_server();
    planted(&what, 2, &["Notes/a.md", "notes/b.md"]);
    let mut wanted = running_wanted();
    wanted.push(Wanted {
        revision: Revision::new(2),
        files: vec![PathBuf::from("Notes/a.md"), PathBuf::from("notes/b.md")],
    });
    what.carry = Carry::These(wanted);
    let backed = write(&what, &archive(&dir)).unwrap();
    assert_eq!(backed.more_changed(2), 0);
    assert_eq!(backed.more_changed(3), 1);
}

/// The state root moved while the backup copies, with another put at its path: the check before
/// the rename finds that the path no longer names the directory whose lock of the prune the caller
/// holds, and refuses with no archive written. Break: no check of the hold before the rename.
#[cfg(debug_assertions)]
#[test]
fn a_state_root_moved_during_the_copy_refuses_before_the_rename() {
    let (dir, mut what) = a_server();
    what.carry = the_running_revision();
    let held = crate::prune_lock::PruneLock::share_waiting(&what.state_root, || {})
        .unwrap()
        .expect("made");
    let (path, aside) = (what.state_root.clone(), dir.path().join("state.moved"));
    hooks::AFTER_GENERATIONS.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            std::fs::rename(&path, &aside).unwrap();
            std::fs::create_dir(&path).unwrap();
        }));
    });
    let archive = dir.path().join("backup.tar.gz");
    let mut report = written::Waits(&mut |_| {});
    let refused = write_with_held(&what, &archive, &mut report, RunHold::Share(&held))
        .expect_err("another directory")
        .to_string();
    assert!(
        refused.contains("is no longer the directory whose prune.lock"),
        "{refused}"
    );
    assert!(!archive.exists());
}

/// The words of a left-out revision beside a running server name the paths below the directory of
/// the revision, as the walk with the lock names them.
#[test]
fn the_line_of_a_wanted_revision_names_its_paths_in_the_state_root() {
    let (dir, mut what) = a_server();
    planted(&what, 2, &["Notes/a.md", "notes/b.md"]);
    let mut wanted = running_wanted();
    wanted.push(Wanted {
        revision: Revision::new(2),
        files: vec![PathBuf::from("Notes/a.md"), PathBuf::from("notes/b.md")],
    });
    what.carry = Carry::These(wanted);
    let backed = write(&what, &dir.path().join("backup.tar.gz")).unwrap();
    let line = backed.clashing_left_out[0].line();
    assert!(
        line.contains("generations/2/Notes/a.md and generations/2/notes/b.md"),
        "{line}"
    );
}

/// A name of the state root that a restore refuses, such as `secrets/café`, refuses the backup with
/// words of a backup: the name in the state root and why, with no words of an archive to unpack.
#[test]
fn a_bad_name_refuses_the_backup_in_its_own_words() {
    let (dir, what) = a_server();
    std::fs::write(what.state_root.join("secrets/dnssec/café"), "a key").unwrap();
    let archive = dir.path().join("backup.tar.gz");
    let refused = refused_over_an_archive(&what, &archive);
    assert!(
        refused.contains("In the state root, secrets/dnssec/café"),
        "{refused}"
    );
    assert!(refused.contains("move that file aside"), "{refused}");
    assert!(!refused.contains("not one to unpack"), "{refused}");
}
