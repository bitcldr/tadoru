//! The hooks of the checks of the access lists. A test of this crate gives the reads of a check, so
//! the code of macOS runs on each system. A test of another crate gives the path whose check
//! refuses. In a build for use each hook is its fallback, which lets everything pass and asks the
//! system for nothing.

/// The reads that a test of this crate gives the checks on its thread.
#[cfg(test)]
pub(crate) mod reads {
    use std::cell::RefCell;
    use std::os::fd::BorrowedFd;
    use std::path::Path;

    use crate::access_lists::{Exposed, KeyLook, Reads, walk};
    use crate::backup::SafePathError;
    use crate::error::StoreError;

    thread_local! {
        /// The reads that the checks on this thread run with too. With none, they do nothing more.
        static GIVEN: RefCell<Option<Reads>> = const { RefCell::new(None) };
    }

    /// Give the checks on this thread `reads`, or none.
    pub(crate) fn give(reads: Option<Reads>) {
        GIVEN.with(|given| *given.borrow_mut() = reads);
    }

    /// What `run` gives with the reads of this thread, where a test gave them.
    fn given<T>(run: impl FnOnce(&mut Reads) -> T) -> Option<T> {
        GIVEN.with(|given| given.borrow_mut().as_mut().map(run))
    }

    pub(in crate::access_lists) fn check(
        root: BorrowedFd<'_>,
        shown: &Path,
    ) -> Result<(), StoreError> {
        given(|reads| walk::check(root, shown, reads)).unwrap_or(Ok(()))
    }

    pub(in crate::access_lists) fn check_at(
        state_root: &Path,
        held: Option<(u64, u64)>,
    ) -> Result<(), StoreError> {
        given(|reads| walk::check_at(state_root, held, reads)).unwrap_or(Ok(()))
    }

    pub(in crate::access_lists) fn check_key(
        state_root: &Path,
        key: BorrowedFd<'_>,
    ) -> Result<KeyLook, StoreError> {
        given(|reads| walk::check_key(state_root, key, reads)).unwrap_or(Ok(KeyLook::Passes))
    }

    pub(in crate::access_lists) fn place(
        folder: BorrowedFd<'_>,
        path: &Path,
    ) -> Result<(), SafePathError> {
        given(|reads| walk::place(folder, path, reads)).unwrap_or(Ok(()))
    }

    pub(in crate::access_lists) fn exposed(
        file: BorrowedFd<'_>,
        path: &Path,
    ) -> Option<Vec<Exposed>> {
        given(|reads| walk::exposed(file, path, reads))
    }
}

/// Outside the tests of this crate, a check has no reads but those of the system.
#[cfg(not(test))]
pub(super) mod reads {
    use std::os::fd::BorrowedFd;
    use std::path::Path;

    use crate::access_lists::{Exposed, KeyLook};
    use crate::backup::SafePathError;
    use crate::error::StoreError;

    #[inline(always)]
    pub(in crate::access_lists) fn check(_: BorrowedFd<'_>, _: &Path) -> Result<(), StoreError> {
        Ok(())
    }

    #[inline(always)]
    pub(in crate::access_lists) fn check_at(
        _: &Path,
        _: Option<(u64, u64)>,
    ) -> Result<(), StoreError> {
        Ok(())
    }

    #[inline(always)]
    pub(in crate::access_lists) fn check_key(
        _: &Path,
        _: BorrowedFd<'_>,
    ) -> Result<KeyLook, StoreError> {
        Ok(KeyLook::Passes)
    }

    #[inline(always)]
    pub(in crate::access_lists) fn place(_: BorrowedFd<'_>, _: &Path) -> Result<(), SafePathError> {
        Ok(())
    }

    #[inline(always)]
    pub(in crate::access_lists) fn exposed(_: BorrowedFd<'_>, _: &Path) -> Option<Vec<Exposed>> {
        None
    }
}

/// The answer that a test of another crate gives the checks on its thread. Only the feature
/// `test-support` builds it, and only in a build with debug assertions.
#[cfg(all(debug_assertions, feature = "test-support"))]
pub(crate) mod elsewhere {
    use std::cell::RefCell;
    use std::os::fd::BorrowedFd;
    use std::path::{Path, PathBuf};

    use crate::access_lists::KeyLook;
    use crate::error::StoreError;

    type Look = Box<dyn FnMut(&Path, BorrowedFd<'_>) -> Result<KeyLook, StoreError>>;

    thread_local! {
        static OPENED: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
        static LOOK: RefCell<Option<Look>> = const { RefCell::new(None) };
    }

    /// Let each look at a key of TLS on this thread give what `look` gives for the state root and
    /// the open key, or let each pass with `None`.
    #[cfg(all(debug_assertions, feature = "test-support"))]
    pub fn set_key_look_for_tests(look: Option<Look>) {
        LOOK.with(|slot| *slot.borrow_mut() = look);
    }

    pub(in crate::access_lists) fn check_key(
        root: &Path,
        key: BorrowedFd<'_>,
    ) -> Result<KeyLook, StoreError> {
        LOOK.with(|look| match look.borrow_mut().as_mut() {
            Some(look) => look(root, key),
            None => Ok(KeyLook::Passes),
        })
    }

    /// Let each check on this thread of the state root `path` refuse, as it does where a list opens
    /// a secret there, or let each pass with `None`.
    #[cfg(all(debug_assertions, feature = "test-support"))]
    pub fn set_opened_for_tests(path: Option<PathBuf>) {
        OPENED.with(|opened| *opened.borrow_mut() = path);
    }

    /// Refuse the state root `path` where a test let its check refuse.
    pub(in crate::access_lists) fn check(path: &Path) -> Result<(), StoreError> {
        match OPENED.with(|opened| opened.borrow().as_deref() == Some(path)) {
            true => Err(StoreError::Unopenable {
                path: path.to_path_buf(),
                problem: String::from("has a list of a test"),
            }),
            false => Ok(()),
        }
    }
}

/// Outside the feature `test-support`, or in a build without debug assertions, no test answers.
#[cfg(not(all(debug_assertions, feature = "test-support")))]
pub(super) mod elsewhere {
    #[inline(always)]
    pub(in crate::access_lists) fn check(
        _: &std::path::Path,
    ) -> Result<(), crate::error::StoreError> {
        Ok(())
    }

    #[inline(always)]
    pub(in crate::access_lists) fn check_key(
        _: &std::path::Path,
        _: std::os::fd::BorrowedFd<'_>,
    ) -> Result<crate::access_lists::KeyLook, crate::error::StoreError> {
        Ok(crate::access_lists::KeyLook::Passes)
    }
}
