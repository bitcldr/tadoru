//! A restore of an archive that holds a side file of a database that its manifest does not list
//! (task 18a of `11-console-parity/04-logs-and-stats.md`, review PB-A-005): the restore refuses it,
//! writes no mark, and every file of the installation stays as it was.

use super::*;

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

/// `archive` again at `crafted`, with an unlisted `state/control.sqlite-wal` that `tar` appends.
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
        work.path().join("state/control.sqlite-wal"),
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
        .arg("state/control.sqlite-wal")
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
fn an_unlisted_log_of_the_ledger_is_refused_and_changes_nothing() {
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let crafted = dir.path().join("crafted.tar.gz");
    with_an_unlisted_log(&archive, &crafted);
    let before = every_file(&roots.state.path);
    let refused = restore(&roots, &crafted, None, true, "0.1.0").expect_err("a side file");
    assert!(
        refused.contains("control.sqlite-wal is a side file of a database"),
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
