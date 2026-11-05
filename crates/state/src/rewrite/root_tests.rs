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
