//! A restore of an archive that holds a side file of a database that its manifest does not list,
//! or that lists a name of the node: the restore refuses it, writes no mark, and every file of the
//! installation stays as it was. The entries under `parts/` reach only the new state file.

use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::restore;

/// The bytes of each regular file under `root`, by its path below it.
fn every_file(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                directories.push(entry.path());
            } else if kind.is_file() {
                let path = entry.path();
                let bytes = std::fs::read(&path).unwrap();
                found.push((path.strip_prefix(root).unwrap().to_path_buf(), bytes));
            }
        }
    }
    found.sort();
    found
}

/// `archive` again at `crafted`, with an unlisted log of another database in `state/` that `tar` appends.
fn with_an_unlisted_log(archive: &Path, crafted: &Path) {
    let work = tempfile::tempdir().unwrap();
    let plain = work.path().join("archive.tar");
    let unpacked = std::process::Command::new("gzip")
        .arg("-dc")
        .arg(archive)
        .stdout(std::fs::File::create(&plain).unwrap())
        .status()
        .unwrap();
    assert!(unpacked.success());
    std::fs::create_dir(work.path().join("state")).unwrap();
    std::fs::write(
        work.path().join("state/other.sqlite-wal"),
        b"frames of another store",
    )
    .unwrap();
    // Records of one block, so the archive grows by the entry alone, within the slack that a
    // restore allows past what the manifest lists.
    let appended = std::process::Command::new("tar")
        .args(["--blocking-factor=1", "-rf"])
        .arg(&plain)
        .arg("-C")
        .arg(work.path())
        .arg("state/other.sqlite-wal")
        .status()
        .unwrap();
    assert!(appended.success());
    let packed = std::process::Command::new("gzip")
        .arg("-c")
        .arg(&plain)
        .stdout(std::fs::File::create(crafted).unwrap())
        .status()
        .unwrap();
    assert!(packed.success());
}

/// The restore refuses the crafted archive with the name of the side file, writes no mark, and
/// leaves every file of the state root byte for byte. The control: the archive as the backup wrote
/// it restores. Break: drop the side-file check of the walk, and the restore goes on.
#[test]
fn an_unlisted_log_of_another_database_is_refused_and_changes_nothing() {
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let crafted = dir.path().join("crafted.tar.gz");
    with_an_unlisted_log(&archive, &crafted);
    let before = every_file(&roots.state.path);
    let refused = restore(&roots, &crafted, None, true, "0.1.0").expect_err("a side file");
    assert!(
        refused.contains("other.sqlite-wal is a side file of a database"),
        "{refused}"
    );
    assert!(!state::backup::unfinished(&roots.state.path));
    // The restore takes its locks first, and a lock is no file of the installation.
    let locks = [state::auth_lock::FILE, state::auth_lock::GATE];
    let after: Vec<_> = every_file(&roots.state.path)
        .into_iter()
        .filter(|(path, _)| !locks.iter().any(|lock| path == Path::new(lock)))
        .collect();
    let before: Vec<_> = before
        .into_iter()
        .filter(|(path, _)| !locks.iter().any(|lock| path == Path::new(lock)))
        .collect();
    assert_eq!(after, before);
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
}

/// `archive` unpacked into `into`, with its manifest read.
fn unpacked(archive: &Path, into: &Path) -> state::backup::Manifest {
    std::fs::create_dir_all(into).unwrap();
    let unpacked = std::process::Command::new("tar")
        .arg("-xzf")
        .arg(archive)
        .arg("-C")
        .arg(into)
        .status()
        .unwrap();
    assert!(unpacked.success());
    serde_json::from_slice(&std::fs::read(into.join(state::backup::MANIFEST)).unwrap()).unwrap()
}

/// `archive` again at `crafted`, with an entry at `name` that its manifest lists: the octets, the
/// size and the checksum of its first entry, so the checksum of the entry holds.
pub(super) fn with_a_listed(archive: &Path, crafted: &Path, name: &str) {
    with_a_listed_copy(archive, crafted, name, |_| true);
}

/// [`with_a_listed`], with the octets of the first entry for which `copied` holds.
pub(super) fn with_a_listed_copy(
    archive: &Path,
    crafted: &Path,
    name: &str,
    copied: impl Fn(&Path) -> bool,
) {
    let work = tempfile::tempdir().unwrap();
    let tree = work.path().join("tree");
    let mut manifest = unpacked(archive, &tree);
    let mut planted = manifest
        .entries
        .iter()
        .find(|entry| copied(&entry.path))
        .expect("an entry to copy")
        .clone();
    std::fs::copy(
        tree.join("state").join(&planted.path),
        tree.join("state").join(name),
    )
    .unwrap();
    planted.path = PathBuf::from(name);
    manifest.entries.push(planted);
    std::fs::write(
        tree.join(state::backup::MANIFEST),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    // The manifest first, as a backup writes it, then the files.
    let packed = std::process::Command::new("tar")
        .arg("-czf")
        .arg(crafted)
        .arg("-C")
        .arg(&tree)
        .arg(state::backup::MANIFEST)
        .arg("state")
        .status()
        .unwrap();
    assert!(packed.success());
}

/// Each file under `root` but the locks that a restore takes first, which are no file of the
/// installation.
fn files_but_the_locks(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let locks = [state::auth_lock::FILE, state::auth_lock::GATE];
    every_file(root)
        .into_iter()
        .filter(|(path, _)| !locks.iter().any(|lock| path == Path::new(lock)))
        .collect()
}

/// An archive whose manifest lists an entry at a name of the state file, of its side files, of
/// the build of a restore or of the lock of the node, with a checksum that holds, refuses with the
/// words of that name before the mark, and no file of the state root changes. The control: the
/// archive as the backup wrote it restores, and then no file of the state root has the name or the
/// octets of an entry under `parts/`, which reach only the copy of a part into the new state file.
/// Breaks: drop the refusal of the names of the state file in the stage, or put the entries under
/// `parts/` in place as files.
#[test]
fn a_listed_name_of_the_node_refuses_and_the_parts_reach_only_the_state_file() {
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let crafted = dir.path().join("crafted.tar.gz");
    for (name, words) in [
        (
            "state.sqlite.restore",
            "is a name of the state file of a node",
        ),
        ("STATE.SQLITE", "is a name of the state file of a node"),
        ("state.sqlite-wal", "is a name of the state file of a node"),
        (state::owner::FILE, "is a lock of the node"),
    ] {
        with_a_listed(&archive, &crafted, name);
        let before = files_but_the_locks(&roots.state.path);
        let refused = restore(&roots, &crafted, None, true, "0.1.0").expect_err(name);
        assert!(refused.contains(words), "{name}: {refused}");
        assert!(!state::backup::unfinished(&roots.state.path), "{name}");
        assert_eq!(files_but_the_locks(&roots.state.path), before, "{name}");
    }

    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    let tree = dir.path().join("tree");
    let manifest = unpacked(&archive, &tree);
    let parts: Vec<_> = manifest
        .entries
        .iter()
        .filter(|entry| entry.path.starts_with("parts"))
        .map(|entry| {
            let octets = std::fs::read(tree.join("state").join(&entry.path)).unwrap();
            (entry.path.clone(), octets)
        })
        .collect();
    assert!(!parts.is_empty(), "{:?}", manifest.entries);
    for (path, octets) in every_file(&roots.state.path) {
        for (part, held) in &parts {
            assert!(
                path != *part && path.file_name() != part.file_name(),
                "{}",
                path.display()
            );
            assert!(
                octets != *held,
                "{} holds {}",
                path.display(),
                part.display()
            );
        }
    }
}
