//! The tests of the open of the state root and of the sweep of the copies.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::fixture::{FILE, fixture};
use super::*;

/// RW-003. Run as root over a state root of another user, the open refuses before any lock or
/// sweep, so a refused run makes no file that the user of the server cannot open. Break: no check
/// of the owner of the root.
#[test]
fn root_over_a_root_of_another_user_is_refused_before_anything() {
    let (dir, _) = fixture("NONE", 4096, true);
    if rustix::process::geteuid().as_raw() == 0 {
        // Under root, the root of the fixture is root's too, and the case does not arise.
        return;
    }
    let copy = dir.path().join(format!("{FILE}{COPY_SUFFIX}"));
    std::fs::write(&copy, b"a copy").unwrap();
    let names = |dir: &std::path::Path| {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        names
    };
    let before = names(dir.path());
    super::hooks::give_euid(0);
    let opened = Root::open(dir.path());
    super::hooks::clear();
    let words = opened.unwrap_err().to_string();
    assert!(words.contains("belongs to user"), "{words}");
    assert_eq!(names(dir.path()), before);
}

/// RW-A-003, RW-R3-001. A flush that fails after the sweep says that it followed the delete of the
/// copies, not a rename, and it is a harmless failure, not an unresolved store. Breaks: one text for
/// every flush of the directory; the failure called unresolved.
#[test]
fn a_failed_flush_after_the_sweep_says_so() {
    let (dir, _) = fixture("NONE", 4096, true);
    std::fs::write(dir.path().join(format!("{FILE}{COPY_SUFFIX}")), b"a copy").unwrap();
    let root = Root::open(dir.path()).unwrap().unwrap();
    super::hooks::fail(Fault::SyncSweep);
    let swept = sweep_copies(&root, FILE);
    super::hooks::clear();
    let swept = swept.unwrap();
    let failed = swept.last().unwrap();
    assert!(matches!(failed, Swept::Failed(..)), "{swept:?}");
    assert!(!failed.unresolved());
    let words = failed.to_string();
    assert!(words.contains("after deleting the copies"), "{words}");
    assert!(!words.contains("rename"), "{words}");
}

/// RW-A-002. The gate and the lock of the accounts are made and held in the directory that the
/// root opened, though a path above it names another directory by the time they are taken: the
/// other directory gets no file, and the opened one gets both. This is the lock that the sweep of
/// the start takes. Break: the lock by a path (the files go to the directory that the path names).
#[test]
fn the_accounts_lock_of_an_opened_root_is_made_in_that_root() {
    let dir = tempfile::tempdir().unwrap();
    let (one, other) = (dir.path().join("one"), dir.path().join("other"));
    for root in [&one, &other] {
        std::fs::create_dir_all(root.join("state")).unwrap();
    }
    let root = Root::open(&one.join("state")).unwrap().unwrap();
    // The parent now names the other directory.
    std::fs::rename(&one, dir.path().join("one-moved")).unwrap();
    std::os::unix::fs::symlink(&other, &one).unwrap();

    let waited = std::cell::Cell::new(false);
    let lock = root.take_accounts_waiting(|| waited.set(true)).unwrap();

    assert!(!waited.get(), "nobody held the lock");
    let names = |directory: &std::path::Path| {
        let mut names: Vec<String> = std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    };
    assert_eq!(names(&other.join("state")), Vec::<String>::new());
    assert_eq!(
        names(&dir.path().join("one-moved").join("state")),
        [crate::auth_lock::GATE, crate::auth_lock::FILE]
    );
    // The hold is the one in the opened directory: an account command there finds it busy.
    let busy =
        crate::auth_lock::AuthLock::share_now(&dir.path().join("one-moved").join("state")).unwrap();
    assert!(matches!(busy, crate::auth_lock::Shared::Busy));
    drop(lock);
}
