//! The faults of the copy of a secondary zone that a test makes on its thread, which only a test
//! build and a debug build with the feature `test-support` hold: a step of a move aside of a copy
//! that does not read, and a point of a delete of the files of a zone for a restore. A build
//! without them has the fallbacks of `secondary_copies.rs`, which fail nothing.

use std::cell::Cell;

use super::PlaceError;
use super::place::Directory;

/// A step of [`super::set_aside`] that a test makes fail once on its thread, before the step does
/// anything: the deletion of `secondary.checked`, the rename of the copy, and the sync after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsideStep {
    Check,
    Rename,
    Sync,
}

/// A point of [`super::remove_for_restore`] that a test makes fail once on its thread: the
/// deletion of a file before it runs, a stop after the first file went with no sync, as a crash
/// there leaves it, and the sync of a directory of a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreFault {
    Unlink,
    StopAfterOne,
    Sync,
}

thread_local! {
    /// The step of the next move aside of this thread that fails.
    static FAIL_ASIDE: Cell<Option<AsideStep>> = const { Cell::new(None) };
    /// The point of the next delete of a restore of this thread that fails.
    static FAIL_RESTORE: Cell<Option<RestoreFault>> = const { Cell::new(None) };
}

/// Make `step` of the next move aside of this thread fail once ([`super::set_aside`]).
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn fail_next_set_aside_at(step: AsideStep) {
    FAIL_ASIDE.with(|fail| fail.set(Some(step)));
}

/// Make `fault` of the next delete of a restore of this thread fail once
/// ([`super::remove_for_restore`]).
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn fail_next_restore_delete_at(fault: RestoreFault) {
    FAIL_RESTORE.with(|fail| fail.set(Some(fault)));
}

/// `step` of a move aside in `directory` comes next. It fails where a test asked for it.
pub(super) fn aside_step(directory: &Directory, step: AsideStep) -> Result<(), PlaceError> {
    if FAIL_ASIDE.with(Cell::get) == Some(step) {
        FAIL_ASIDE.with(|fail| fail.set(None));
        return Err(PlaceError::Io {
            path: directory.path_of(super::COPY),
            source: std::io::Error::other(format!("{step:?} of the move aside failed in a test")),
        });
    }
    Ok(())
}

/// `fault` of a delete of a restore at `name` in `directory` comes next. It fails where a test
/// asked for it.
pub(super) fn restore_fault(
    directory: &Directory,
    name: &str,
    fault: RestoreFault,
) -> Result<(), PlaceError> {
    if FAIL_RESTORE.with(Cell::get) == Some(fault) {
        FAIL_RESTORE.with(|fail| fail.set(None));
        return Err(PlaceError::Io {
            path: directory.path_of(name),
            source: std::io::Error::other(format!("{fault:?} of the delete failed in a test")),
        });
    }
    Ok(())
}
