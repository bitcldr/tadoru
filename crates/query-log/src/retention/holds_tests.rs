//! The tests of the holds of the reads: one file, not a path, and its charge until its last
//! descriptor closes, across a replace, a delete, the reuse of a name, and the start scope.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::File;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::account::Pause;
use super::account_tests::{bound, on_disk};

const PATH: &str = "log/2026/12/06/001.seg";
const OTHER: &str = "log/2026/12/06/002.seg";

/// Wait for `holds`, for 10 seconds at most.
fn until(what: &str, holds: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !holds() {
        assert!(Instant::now() < end, "never: {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn opener(
    root: &std::path::Path,
    path: &str,
) -> impl FnOnce() -> std::io::Result<Option<File>> + use<> {
    let path = root.join("telemetry").join(path);
    move || match File::open(path) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn write(tree: &crate::durable::Tree, path: &str, len: usize) {
    let file = tree.create(path).unwrap();
    file.write_at(0, &vec![9u8; len]).unwrap();
    file.sync_data().unwrap();
}

/// A read that holds A and pauses before its open, then after it: the writer's replace of A by a
/// larger B and its delete of B wait for the read, and growth meanwhile finds no room that B
/// freed. The read then holds A, whose charge stays until it drops.
#[test]
fn a_replace_and_a_delete_wait_for_a_read_between_its_hold_and_its_check() {
    let (root, tree, account) = bound(16 << 20);
    write(&tree, PATH, 4096);
    let (paused, pauses) = mpsc::channel();
    let (go, gone) = mpsc::channel::<()>();
    *account.pauses.lock().unwrap() = Some(Box::new(move |at| {
        paused.send(at).unwrap();
        gone.recv().unwrap();
    }));
    let reading = {
        let account = std::sync::Arc::clone(&account);
        let open = opener(root.path(), PATH);
        std::thread::spawn(move || account.open(PATH, open).unwrap())
    };
    assert_eq!(pauses.recv().unwrap(), Pause::BeforeOpen);
    let before = account.usage().bytes;
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            let out = tree.backups_out().unwrap().unwrap();
            let mut rewrite = tree.rewrite(PATH).unwrap();
            rewrite.write(&vec![8u8; 2 << 20]).unwrap();
            rewrite.finish(&out).unwrap();
            tree.remove(&out, PATH).unwrap();
        });
        until("the replace waits for the read", || {
            account.waits.load(Ordering::Acquire) >= 1
        });
        assert_eq!(
            std::fs::metadata(root.path().join("telemetry").join(PATH))
                .unwrap()
                .len(),
            4096
        );
        go.send(()).unwrap();
        assert_eq!(pauses.recv().unwrap(), Pause::BeforeCheck);
        // Growth while the read holds a descriptor: no room that the replace or the delete freed.
        assert!(account.usage().bytes >= before);
        assert!(!writer.is_finished());
        go.send(()).unwrap();
        writer.join().unwrap();
    });
    *account.pauses.lock().unwrap() = None;
    let held = reading.join().unwrap().expect("the read holds A");
    assert_eq!(held.file().metadata().unwrap().len(), 4096);
    let usage = account.usage();
    assert_eq!(usage.held, 1);
    let descriptor = super::blocks(&rustix::fs::fstat(held.file()).unwrap());
    assert!(usage.bytes >= descriptor + on_disk(&tree), "{usage:?}");
    drop(held);
    let usage = account.usage();
    assert_eq!(usage.held, 0);
    assert_eq!(usage.bytes, on_disk(&tree));
}

/// A descriptor of another file than the one of the hold is refused, though the path is the same:
/// the read treats the segment as gone.
#[test]
fn a_read_whose_descriptor_is_not_the_file_of_its_hold_is_refused() {
    let (root, tree, account) = bound(16 << 20);
    write(&tree, PATH, 4096);
    write(&tree, OTHER, 4096);
    assert!(
        account
            .open(PATH, opener(root.path(), OTHER))
            .unwrap()
            .is_none()
    );
    assert_eq!(account.usage().held, 0);
    assert!(
        account
            .open(PATH, opener(root.path(), PATH))
            .unwrap()
            .is_some()
    );
    assert!(
        account
            .open("log/2026/12/06/003.seg", opener(root.path(), PATH))
            .unwrap()
            .is_none()
    );
}

/// A deleted file that a read holds, and a new file at its path: two entries side by side, and the
/// last descriptor of the old one frees its charge alone.
#[test]
fn a_held_file_and_a_new_file_of_its_path_live_side_by_side() {
    let (root, tree, account) = bound(16 << 20);
    write(&tree, PATH, 1 << 20);
    let held = account
        .open(PATH, opener(root.path(), PATH))
        .unwrap()
        .unwrap();
    tree.remove(&tree.backups_out().unwrap().unwrap(), PATH)
        .unwrap();
    assert_eq!(account.usage().held, 1);
    write(&tree, PATH, 4096);
    let usage = account.usage();
    assert_eq!((usage.held, usage.segments), (1, 1));
    let old = super::blocks(&rustix::fs::fstat(held.file()).unwrap());
    assert!(usage.bytes >= old + on_disk(&tree));
    let new = account.generation(PATH).unwrap();
    assert_ne!(new, held.generation());
    drop(held);
    let usage = account.usage();
    assert_eq!((usage.held, usage.segments), (0, 1));
    assert_eq!(usage.bytes, on_disk(&tree));
    assert_eq!(account.generation(PATH), Some(new));
    // A hold of the new file, after the old one went, reads the new file.
    assert!(
        account
            .open(PATH, opener(root.path(), PATH))
            .unwrap()
            .is_some()
    );
}

/// The start reads a segment and seals it again while it holds its descriptor: the old file keeps
/// its charge until the start ends.
#[test]
fn a_file_that_the_start_replaces_keeps_its_charge_until_the_start_ends() {
    let (root, tree, account) = bound(16 << 20);
    write(&tree, PATH, 1 << 20);
    account.scoped(|| {
        let reading = File::open(root.path().join("telemetry").join(PATH)).unwrap();
        let out = tree.backups_out().unwrap().unwrap();
        let mut rewrite = tree.rewrite(PATH).unwrap();
        rewrite.write(&vec![1u8; 4096]).unwrap();
        rewrite.finish(&out).unwrap();
        let usage = account.usage();
        assert_eq!(usage.held, 1);
        let old = super::blocks(&rustix::fs::fstat(&reading).unwrap());
        assert!(usage.bytes >= old + on_disk(&tree), "{usage:?}");
        drop(reading);
    });
    let usage = account.usage();
    assert_eq!(usage.held, 0);
    assert_eq!(usage.bytes, on_disk(&tree));
}
