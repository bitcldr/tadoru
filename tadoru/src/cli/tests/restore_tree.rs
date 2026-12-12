//! The tree of the query log, `telemetry/`, in `tadoru backup` and `tadoru restore`: the lines of a
//! backup as each event happens, while it still waits.

use std::sync::mpsc;
use std::time::Duration;

use super::*;
use crate::cli::archive::backup_reporting;

/// How long a test waits for another thread at most, so a test that fails cannot hang.
const AT_MOST: Duration = Duration::from_secs(30);

/// What a report sends, chunk by chunk, so a test reads it while the command runs.
struct Told(mpsc::Sender<Vec<u8>>);

impl std::io::Write for Told {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let _ = self.0.send(bytes.to_vec());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A folder at `path` with the mode `mode`, whatever the umask.
fn folder(path: &Path, mode: u32) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::create_dir_all(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    path.to_path_buf()
}

/// The query log of `roots` with a tree of a month file and a segment, and its `rollups.lock`,
/// which the answer names.
fn a_tree(roots: &Roots) -> PathBuf {
    drop(
        query_log::TelemetryStore::open(&roots.state.path, query_log::Retention::default())
            .unwrap(),
    );
    let tree = folder(&roots.state.path.join(query_log::backup::TREE), 0o700);
    folder(&tree.join("rollups"), 0o700);
    folder(&tree.join("log/2026/12/11"), 0o700);
    std::fs::write(tree.join("rollups/2026-12.rollup"), b"a month").unwrap();
    std::fs::write(tree.join("log/2026/12/11/001.seg"), b"a segment").unwrap();
    query_log::backup::make_lock(&tree).unwrap();
    tree.join(query_log::backup::ROLLUPS_LOCK)
}

/// While a writer of the query log holds `rollups.lock`, the report of the backup already holds
/// the stale folder that it kept with its test, the line of its staging folder with the path, and
/// the wait for the month files. The staging folder stands while the backup waits, and goes at
/// its end. Breaks: no try of the lock before the hold of the cut, so no wait line comes; or the
/// lines of the staging after the success alone, so none comes while the backup waits.
#[test]
fn a_backup_says_its_staging_and_its_wait_while_it_waits() {
    let (dir, roots) = adopted();
    let lock = a_tree(&roots);
    let kept = folder(&dir.path().join(".tadoru-backup-kept"), 0o700);
    let writer = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock)
        .unwrap();
    rustix::fs::flock(&writer, rustix::fs::FlockOperation::LockExclusive).unwrap();
    let archive = dir.path().join("archive.tar.gz");
    let (sent, chunks) = mpsc::channel();
    let (finished, result) = mpsc::channel();
    let backup = {
        let (roots, archive) = (roots.clone(), archive.clone());
        std::thread::spawn(move || {
            let backed =
                backup_reporting(&roots, Some(archive), true, None, "0.1.0", &mut Told(sent));
            finished.send(backed).unwrap();
        })
    };
    let wait = format!(
        "the query log writes its month files and holds {}. The backup waits for it to finish",
        lock.display()
    );
    let mut said = String::new();
    while !said.contains(&wait) {
        let chunk = chunks
            .recv_timeout(AT_MOST)
            .unwrap_or_else(|_| panic!("the report says no wait: {said}"));
        said.push_str(&String::from_utf8(chunk).unwrap());
    }
    let staged = said
        .lines()
        .find_map(|line| {
            line.strip_prefix("the backup stages in ")?
                .strip_suffix(", which it removes when it ends")
        })
        .unwrap_or_else(|| panic!("no line of the staging before the wait: {said}"))
        .to_owned();
    assert!(
        Path::new(&staged).is_dir(),
        "the staging folder is not there while the backup waits"
    );
    assert!(
        said.contains(&format!("kept {}: it holds no claim", kept.display())),
        "{said}"
    );
    assert!(said.find("kept ").unwrap() < said.find("the backup stages in").unwrap());
    assert!(!archive.exists(), "the backup waits for the writer");
    drop(writer);
    result
        .recv_timeout(AT_MOST)
        .expect("the backup ends")
        .unwrap();
    backup.join().unwrap();
    said.extend(
        chunks
            .try_iter()
            .map(|chunk| String::from_utf8(chunk).unwrap()),
    );
    assert!(said.contains("wrote "), "{said}");
    assert!(
        said.contains("the archive carries 2 files of the tree of the query log"),
        "{said}"
    );
    assert_eq!(said.matches(&wait).count(), 1, "{said}");
    assert!(!Path::new(&staged).exists(), "the staging folder stayed");
    assert!(kept.exists());
}

/// A folder of the archive that the group can write is no place to stage: the report says why, with
/// the part that failed, that the backup stages in `TMPDIR`, and where it writes the partial
/// archive. Only the archive stays in the folder.
#[test]
fn a_backup_says_why_it_stages_in_tmpdir() {
    let (dir, roots) = adopted();
    a_tree(&roots);
    let shared = folder(&dir.path().join("shared"), 0o770);
    let mut report = Vec::new();
    backup_reporting(
        &roots,
        Some(shared.join("archive.tar.gz")),
        true,
        None,
        "0.1.0",
        &mut report,
    )
    .unwrap();
    let said = String::from_utf8(report).unwrap();
    let fell_back = format!(
        "the backup does not stage beside the archive, because {} is not safe: group or other can \
         write it",
        shared.display()
    );
    assert!(said.contains(&fell_back), "{said}");
    assert!(said.contains(". It stages in TMPDIR"), "{said}");
    assert!(
        said.contains(&format!(
            "the backup writes the archive as {}/.tadoru-archive-",
            shared.display()
        )),
        "{said}"
    );
    let names: Vec<_> = std::fs::read_dir(&shared)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, ["archive.tar.gz"]);
}
