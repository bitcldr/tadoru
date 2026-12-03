//! The tests of the claim of the state root through its descriptor.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::fixture::fixture;
use super::*;

/// The claim takes `owner.lock` in the opened root through its descriptor, and a second claim finds
/// it held. A root with no lock file is refused, and gets none. A directory that took the path of
/// the root since the open gets no file. Break: the claim by the path of the root, or a claim that
/// makes the lock file.
#[test]
fn the_claim_is_the_lock_file_of_the_opened_root() {
    let (dir, _) = fixture("NONE", 4096, true);
    let place = tempfile::tempdir().unwrap();
    let state = place.path().join("state");
    std::fs::rename(dir.path(), &state).unwrap_or_else(|_| {
        // Another file system: copy the files over.
        std::fs::create_dir(&state).unwrap();
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), state.join(entry.file_name())).unwrap();
        }
    });
    let _ = std::fs::remove_file(state.join(crate::owner::FILE));
    let root = Root::open(&state).unwrap().unwrap();
    let missing = root.claim();
    assert!(
        matches!(&missing, Err(StoreError::Unopenable { problem, .. }) if problem.contains("no server took")),
        "{missing:?}"
    );
    assert!(!state.join(crate::owner::FILE).exists());
    drop(crate::Owner::take(&state).unwrap());
    let root = Root::open(&state).unwrap().unwrap();
    // The root moves, and another directory takes its path.
    std::fs::rename(&state, place.path().join("moved")).unwrap();
    std::fs::create_dir(&state).unwrap();
    let owner = crate::owner::testing::retried(|| root.claim()).unwrap();
    assert!(place.path().join("moved").join(crate::owner::FILE).exists());
    assert!(
        !state.join(crate::owner::FILE).exists(),
        "the other directory got a file"
    );
    let again = root.claim();
    assert!(matches!(again, Err(StoreError::Owned { .. })), "{again:?}");
    drop(owner);
    assert!(crate::owner::testing::retried(|| root.claim()).is_ok());
}
