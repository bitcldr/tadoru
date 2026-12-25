//! The restore of the tree of the query log, `telemetry/`: the staging in the state root and its
//! chain of checks, the room before the unpack and before the mark, the tree in place of the tree
//! here with its kept lock and its modes, the hold back of the whole tree, the old copy of a tree
//! at a move from memory, and the removal of stale staging at a start.

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use ::query_log::backup::{ROLLUPS_LOCK, TREE};
use ::query_log::{Root, Storage};

use super::query_log_tests::{in_memory, plan};
use super::staging::{RESTORE_PREFIX, SLACK, hooks};
use super::staging_tests::{folder, names};
use super::tests::a_server_with_telemetry;
use super::tree_tests::{COPIED, a_tree};
use super::*;

/// An archive of a server with a tree, and a target state root beside it with its own tree: other
/// bytes in each copied file, a newer segment, `set-aside/`, a `.new`, a job and `rollups.lock`.
/// The paths are real, as the walk of a safe path gives them.
fn a_target() -> (tempfile::TempDir, What, PathBuf, PathBuf) {
    let (dir, what) = a_server_with_telemetry();
    a_tree(&what.state_root);
    let archive = dir.path().canonicalize().unwrap().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let target = folder(&dir.path().canonicalize().unwrap().join("target"), 0o755);
    let tree = a_tree(&target);
    for path in COPIED {
        std::fs::write(target.join(path), b"here").unwrap();
    }
    folder(&tree.join("log/2026/12/12"), 0o700);
    std::fs::write(tree.join("log/2026/12/12/009.seg"), b"newer").unwrap();
    (dir, what, archive, target)
}

fn staged_into(target: &Path, archive: &Path, what: &What) -> Result<Staged, StoreError> {
    let root = PinnedRoot::open(target).unwrap();
    stage_in(
        &root,
        &inputs::Archive::opened(archive).unwrap(),
        "0.1.0",
        what.passphrase.as_ref(),
        WithoutMac::Refuse,
    )
    .map_err(|refused| refused.error)
}

/// The files below `folder`, by their paths from it, with no link followed.
fn files_below(folder: &Path) -> Vec<String> {
    let mut found: Vec<String> = walk(folder, folder)
        .unwrap()
        .into_iter()
        .map(|(relative, _)| relative.display().to_string())
        .collect();
    found.sort();
    found
}

/// A restore stages in a folder of its state root, of mode 0700, and puts the tree of the archive
/// in place of the tree here: the files of the archive with their bytes and mode 0600 in folders of
/// 0700, and no newer segment, set aside file, `.new` or job of the target. `rollups.lock` stays,
/// with its inode, and the preview does not name it. The staging folder goes with the stage.
/// Breaks: no owned `telemetry`, so the newer segment stays; or the stage in `TMPDIR`, so the
/// folder is outside the state root.
#[test]
fn a_restore_stages_in_its_state_root_and_puts_the_tree_in_place() {
    let (_dir, what, archive, target) = a_target();
    let lock = target.join(TREE).join(ROLLUPS_LOCK);
    let inode = std::fs::metadata(&lock).unwrap().ino();
    let staged = staged_into(&target, &archive, &what).unwrap();
    let staging = staged.directory.path().to_path_buf();
    assert_eq!(staging.parent(), Some(target.as_path()), "{staging:?}");
    assert!(
        staging
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with(RESTORE_PREFIX)
    );
    assert_eq!(
        std::fs::metadata(&staging).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    assert!(staged.places_tree());
    let going = would_remove(&staged, &target).unwrap();
    for gone in ["log/2026/12/12/009.seg", "set-aside/old.seg", "notes.txt"] {
        assert!(going.contains(&target.join(TREE).join(gone)), "{going:?}");
    }
    assert!(!going.contains(&lock), "{going:?}");

    put_in_place(&staged, &PinnedRoot::open(&target).unwrap()).unwrap();
    let mut wanted: Vec<String> = COPIED
        .iter()
        .map(|path| path.strip_prefix("telemetry/").unwrap().to_owned())
        .chain([ROLLUPS_LOCK.to_owned()])
        .collect();
    wanted.sort();
    assert_eq!(files_below(&target.join(TREE)), wanted);
    for path in COPIED {
        assert_eq!(
            std::fs::read(target.join(path)).unwrap(),
            std::fs::read(what.state_root.join(path)).unwrap(),
            "{path}"
        );
        let mode = std::fs::metadata(target.join(path))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{path}");
    }
    for folder in ["telemetry", "telemetry/log/2026/12/11", "telemetry/rollups"] {
        let mode = std::fs::metadata(target.join(folder))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700, "{folder}");
    }
    assert_eq!(std::fs::metadata(&lock).unwrap().ino(), inode);
    drop(staged);
    assert!(!staging.exists());
    assert!(
        !names(&target)
            .iter()
            .any(|name| name.starts_with(RESTORE_PREFIX))
    );
}

/// The chain of a staging in the state root: a state root that the group can write refuses, with
/// the sticky bit too, which the walk of a safe path lets pass on Linux; and so does one under a
/// folder that the group can write with no sticky bit. Each refusal names the folder and stages
/// nothing. The control: the same state root with mode 0755 stages. Break: no look at the mode of
/// the state root itself, so the sticky state root stages.
#[test]
fn a_state_root_that_is_not_safe_refuses_the_restore() {
    let (dir, what, archive, target) = a_target();
    for mode in [0o775, 0o1777] {
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(mode)).unwrap();
        let error = staged_into(&target, &archive, &what)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(&format!(
                "{} is not safe: group or other can write it (mode {mode:04o})",
                target.display()
            )),
            "{error}"
        );
        assert!(
            !names(&target)
                .iter()
                .any(|name| name.starts_with(RESTORE_PREFIX))
        );
    }
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
    let shared = folder(&dir.path().canonicalize().unwrap().join("shared"), 0o770);
    let under = folder(&shared.join("state"), 0o755);
    let error = staged_into(&under, &archive, &what)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains(&shared.display().to_string()) && error.contains("Nothing was replaced"),
        "{error}"
    );
    assert_eq!(names(&under), Vec::<String>::new());
    assert!(staged_into(&target, &archive, &what).is_ok());
}

/// The room before the unpack: a state root with less room than the bytes of the archive refuses
/// before any entry is unpacked, and names both sizes.
#[test]
fn a_state_root_with_too_little_room_refuses_before_the_unpack() {
    let (_dir, what, archive, target) = a_target();
    hooks::FREE.with(|free| free.borrow_mut().push((target.clone(), 1024)));
    let error = staged_into(&target, &archive, &what)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("has 1024 bytes free")
            && error.contains("the staged archive of the restore needs"),
        "{error}"
    );
    assert!(
        !names(&target)
            .iter()
            .any(|name| name.starts_with(RESTORE_PREFIX))
    );
}

/// The room before the mark counts each byte that the put in place copies, `telemetry.place` and
/// the slack, less the blocks that the sweep surely frees: a dense file of 1 MiB with one link
/// frees 1 MiB, a file with two names that both go frees nothing, and a sparse file of 64 MiB
/// with no block frees nothing. Free room one byte under that refuses, says that nothing was
/// replaced, and free room at it passes. The credit is given here by hand. Breaks: count only the
/// bytes of the tree; credit the length of each file that goes.
#[test]
fn the_room_before_the_mark_counts_each_file_put_in_place() {
    use std::io::Write as _;
    const MIB: u64 = 1024 * 1024;
    let (dir, what) = a_server_with_telemetry();
    a_tree(&what.state_root);
    let archive = dir.path().canonicalize().unwrap().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let target = folder(&dir.path().canonicalize().unwrap().join("target"), 0o755);
    let aside = folder(&target.join(TREE).join("set-aside"), 0o700);
    let mut dense = std::fs::File::create(aside.join("dense.seg")).unwrap();
    dense.write_all(&vec![7u8; 1024 * 1024]).unwrap();
    dense.sync_all().unwrap();
    drop(dense);
    std::fs::write(aside.join("linked.seg"), vec![7u8; 1024 * 1024]).unwrap();
    folder(&target.join(TREE).join("log/2026/12/12"), 0o700);
    std::fs::hard_link(
        aside.join("linked.seg"),
        target.join(TREE).join("log/2026/12/12/009.seg"),
    )
    .unwrap();
    std::fs::File::create(aside.join("sparse.seg"))
        .unwrap()
        .set_len(64 * MIB)
        .unwrap();
    let blocks = |name: &str| std::fs::metadata(aside.join(name)).unwrap().blocks() * 512;
    assert_eq!(blocks("dense.seg"), MIB, "the file system of the test");
    assert_eq!(blocks("sparse.seg"), 0, "the file system of the test");
    let staged = staged_into(&target, &archive, &what).unwrap();
    let going = would_remove(&staged, &target).unwrap();
    for name in ["dense.seg", "linked.seg", "sparse.seg"] {
        assert!(going.contains(&aside.join(name)), "{going:?}");
    }
    let written: u64 = staged
        .manifest
        .entries
        .iter()
        .filter(|entry| {
            !staged.left_in_archive(&entry.path)
                && !under_witness_copy(&entry.path)
                && !under_parts(&entry.path)
        })
        .map(|entry| entry.bytes)
        .sum();
    let needed = written + 4096 + SLACK - MIB;
    let root = PinnedRoot::open(&target).unwrap();
    for (free, fits) in [(needed - 1, false), (needed, true)] {
        hooks::FREE.with(|hook| *hook.borrow_mut() = vec![(target.clone(), free)]);
        let checked = room_before_mark(&staged, &root);
        assert_eq!(checked.is_ok(), fits, "{free}: {checked:?}");
        if let Err(refusal) = checked {
            let refusal = refusal.to_string();
            assert!(
                refusal.contains(&format!("needs {needed} bytes"))
                    && refusal.contains("Nothing was replaced"),
                "{refusal}"
            );
        }
    }
}

/// The fourth link of the chain alone: a run pins its state root, the folder at that path is
/// then renamed and a new one made there, and the stage with the old pin refuses, because the
/// walk reaches another folder than the one that the run holds. No staging folder is in either.
/// Break: no compare of the device and the inode of the walked folder with the pinned one.
#[test]
fn a_state_root_that_moved_under_its_pin_refuses_the_restore() {
    let (dir, what, archive, target) = a_target();
    let root = PinnedRoot::open(&target).unwrap();
    let moved = dir.path().canonicalize().unwrap().join("moved");
    std::fs::rename(&target, &moved).unwrap();
    let fresh = folder(&target, 0o755);
    let error = stage_in(
        &root,
        &inputs::Archive::opened(&archive).unwrap(),
        "0.1.0",
        what.passphrase.as_ref(),
        WithoutMac::Refuse,
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains(&format!(
            "{} no longer names the state root that this run holds",
            target.display()
        )) && error.contains("Nothing was replaced"),
        "{error}"
    );
    for root in [&fresh, &moved] {
        assert!(
            !names(root)
                .iter()
                .any(|name| name.starts_with(RESTORE_PREFIX)),
            "{root:?}"
        );
    }
}

/// A query log that the plan leaves out holds back every entry of the tree with the old file: no
/// entry of the tree is in the selection, the restore puts none in place, and the tree here stays.
/// Break: hold back only `telemetry.sqlite`.
#[test]
fn a_query_log_left_out_holds_back_its_tree() {
    let (dir, what, archive, target) = a_target();
    let mut staged = staged_into(&target, &archive, &what).unwrap();
    let runtime = folder(&dir.path().join("run"), 0o700);
    let planned = plan(&mut staged, &target, &runtime, Storage::Memory).unwrap();
    assert!(matches!(planned, QueryLogPlan::LeftOut(_)), "{planned:?}");
    assert!(!staged.places_tree());
    assert!(
        !staged.selection().iter().any(|path| path.starts_with(TREE)),
        "{:?}",
        staged.selection()
    );
    let before = files_below(&target.join(TREE));
    let written = put_in_place(&staged, &PinnedRoot::open(&target).unwrap()).unwrap();
    assert!(!written.iter().any(|path| path.starts_with(TREE)));
    assert_eq!(files_below(&target.join(TREE)), before);
}

/// A move from memory: the tree in the state root may hold `rollups.lock` and the file of the part of
/// an earlier build with its side files and its make alone, which hold no row of the log. Any other
/// file under `telemetry/` is an old copy of the tree, and the restore refuses and names it. Break:
/// count only `log/` and `rollups/` as an old copy.
#[test]
fn a_move_from_memory_over_an_old_copy_of_the_tree_refuses() {
    let (dir, what, archive, target) = a_target();
    let runtime = folder(&dir.path().join("run"), 0o700);
    std::fs::remove_dir_all(target.join(TREE)).unwrap();
    let tree = folder(&target.join(TREE), 0o700);
    for name in [
        "state.sqlite",
        "state.sqlite-wal",
        "state.sqlite.make",
        ROLLUPS_LOCK,
    ] {
        std::fs::write(tree.join(name), b"stays").unwrap();
    }
    in_memory(&target, &runtime);
    let mut staged = staged_into(&target, &archive, &what).unwrap();
    let planned = plan(&mut staged, &target, &runtime, Storage::Disk).unwrap();
    assert!(
        matches!(&planned, QueryLogPlan::StateRoot { place: Some(place), .. } if place.place.root() == Root::State),
        "{planned:?}"
    );
    folder(&tree.join("set-aside"), 0o700);
    std::fs::write(tree.join("set-aside/x"), b"old").unwrap();
    let mut staged = staged_into(&target, &archive, &what).unwrap();
    let error = plan(&mut staged, &target, &runtime, Storage::Disk)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("holds an old copy of the query log: telemetry/set-aside/x (3 octets)"),
        "{error}"
    );
}

/// The start of the server, under the claim of the state root, removes each stale staging folder
/// of a restore there, a link under the prefix as a link with its target whole, and the kept list
/// of a restore where no mark stands. Where a mark stands, the list stays.
#[test]
fn the_start_removes_the_stale_staging_of_a_restore() {
    let (dir, _what, _archive, target) = a_target();
    let stale = folder(&target.join(".restore-stage-0123456789abcdef"), 0o700);
    folder(&stale.join("state/telemetry"), 0o700);
    std::fs::write(stale.join("state/telemetry/state.sqlite"), b"a copy").unwrap();
    // An opened secret that a killed run left.
    folder(&stale.join("state/secrets/dnssec/a"), 0o700);
    std::fs::write(stale.join("state/secrets/dnssec/a/keys.toml"), b"a key").unwrap();
    let outside = folder(&dir.path().join("outside"), 0o700);
    std::fs::write(outside.join("kept"), b"kept").unwrap();
    std::os::unix::fs::symlink(&outside, target.join(".restore-stage-link")).unwrap();
    let list = kept_list::path(&target);
    std::fs::write(&list, b"tadoru-kept-redactions-1\n").unwrap();
    std::fs::write(unfinished_path(&target), b"a mark").unwrap();
    restore_staging_swept(&target);
    assert!(
        !names(&target)
            .iter()
            .any(|name| name.starts_with(RESTORE_PREFIX)),
        "{:?}",
        names(&target)
    );
    assert_eq!(std::fs::read(outside.join("kept")).unwrap(), b"kept");
    assert!(list.exists(), "the list went while its mark stands");
    std::fs::remove_file(unfinished_path(&target)).unwrap();
    restore_staging_swept(&target);
    assert!(!list.exists());
}

/// The kept list of an older form reads back whole, from the bytes that its form gives the lines,
/// with a line break inside a line written as a space. A file of no bytes reads as a list that a
/// person gave up. A file that does not start with the tag, or ends with no line break, or is
/// missing, does not read, and the error names it. `seen` takes a missing file as none.
#[test]
fn the_kept_list_reads_back_or_names_why_not() {
    let (_dir, _what, _archive, target) = a_target();
    let root = PinnedRoot::open(&target).unwrap();
    let lines = vec![String::from("one"), String::from("two\nlines")];
    let path = kept_list::path(&target);
    assert_eq!(kept_list::seen(&root).unwrap(), None);
    std::fs::write(&path, kept_list::encoded(&lines)).unwrap();
    assert_eq!(
        kept_list::read(&root).unwrap(),
        kept_list::Kept::Lines(vec![String::from("one"), String::from("two lines")])
    );
    std::fs::write(&path, b"").unwrap();
    assert_eq!(kept_list::read(&root).unwrap(), kept_list::Kept::GivenUp);
    for bytes in [&b"junk\n"[..], b"tadoru-kept-redactions-1\nhalf"] {
        std::fs::write(&path, bytes).unwrap();
        let error = kept_list::read(&root).unwrap_err().to_string();
        assert!(error.contains(&path.display().to_string()), "{error}");
    }
    assert!(kept_list::removed(&root).unwrap());
    assert!(kept_list::read(&root).is_err());
    assert!(!kept_list::removed(&root).unwrap());
}
