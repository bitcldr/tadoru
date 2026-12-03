//! The open of a part keeps the locks of another connection of its process.
//!
//! SQLite holds its locks of a file as POSIX locks of the process, and the close of any descriptor
//! of the file in the process lets them all go. Another process can then take the file for itself,
//! fold the log in and delete it, under a reader of the first process. The test runs the first
//! process as a child of itself.

use std::path::Path;
use std::time::{Duration, Instant};

use rusqlite::Connection;
use sqlite_base::part::{self, Part};

use super::fixtures::{open, root};

/// The variable that tells a run of this test that it is the child, with the state root.
const CHILD: &str = "TADORU_PARTS_LOCK_CHILD";

/// How long either side waits for the other.
const WAIT: Duration = Duration::from_secs(60);

/// Wait for `file` to stand, up to [`WAIT`].
fn wait_for(file: &Path) -> bool {
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        if file.exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

/// A child that holds a read of the part `auth` and then opens the part `control` keeps the shared
/// lock of its connections: a connection of another process cannot take the file alone, and the
/// log stays. Break: read the header through a descriptor of its own whatever the process holds,
/// and its close lets the lock go, and the other process takes the file.
#[test]
fn a_read_of_one_part_keeps_its_lock_while_another_part_opens() {
    if let Some(dir) = std::env::var_os(CHILD) {
        child(Path::new(&dir));
        return;
    }
    let (dir, path) = root();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "locks::a_read_of_one_part_keeps_its_lock_while_another_part_opens",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, dir.path())
        .spawn()
        .unwrap();
    let ready = wait_for(&dir.path().join("ready"));
    let log = dir.path().join(format!("{}-wal", part::FILE));
    // A connection that asks for the file alone needs the exclusive lock of the main file, which
    // the shared lock of a connection of the child holds off.
    let kept = ready && {
        let other = Connection::open(&path).unwrap();
        other.busy_timeout(Duration::ZERO).unwrap();
        other
            .execute_batch("PRAGMA locking_mode = EXCLUSIVE")
            .unwrap();
        let took = other.execute_batch("BEGIN EXCLUSIVE; COMMIT").is_ok();
        drop(other);
        !took && log.exists()
    };
    std::fs::write(dir.path().join("done"), b"").unwrap();
    let deadline = Instant::now() + WAIT;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(ready, "the child opened both parts");
    assert!(kept, "the log of the child stays while its read runs");
    assert!(status.is_some_and(|status| status.success()), "{status:?}");
}

/// The child: a write and a read of `auth` held open, then the open of `control`, and the read
/// still held until the parent is done.
fn child(dir: &Path) {
    let auth = open(dir, Part::Auth);
    auth.execute("INSERT INTO accounts (value) VALUES ('a')", [])
        .unwrap();
    auth.execute_batch("BEGIN").unwrap();
    let rows: i64 = auth
        .query_row("SELECT count(*) FROM accounts", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 1);
    let control = open(dir, Part::Control);
    std::fs::write(dir.join("ready"), b"").unwrap();
    assert!(wait_for(&dir.join("done")), "the parent ends");
    auth.execute_batch("COMMIT").unwrap();
    drop((control, auth));
}
