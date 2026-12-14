//! A store of the tests of the record changes, made once and opened again as a copy for each case.
//! The make of a state file runs every migration and flushes each one, which takes most of a
//! second, and a copy of its closed files takes a few milliseconds. Each copy is a state root of
//! its own, so no case sees the rows of another.

#![allow(clippy::unwrap_used)]

use super::super::ControlStore;

/// The state root of `made`, with its store closed, for [`copy_of`].
pub(super) fn closed(made: (tempfile::TempDir, ControlStore)) -> tempfile::TempDir {
    let (dir, store) = made;
    drop(store);
    dir
}

/// A store opened on a copy of each file of `made`, a state root that [`closed`] gave. Its bytes
/// are those of the store that was closed.
pub(super) fn copy_of(made: &tempfile::TempDir) -> (tempfile::TempDir, ControlStore) {
    let dir = tempfile::tempdir().unwrap();
    for entry in std::fs::read_dir(made.path()).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), dir.path().join(entry.file_name())).unwrap();
    }
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    (dir, store)
}
