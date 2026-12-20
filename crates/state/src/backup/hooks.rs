//! The test hooks of the backup and the restore. `sweep` holds the points where a test of this
//! crate steps into the sweep of a restore, the copy of its files and the checksum of a file.
//! `stops` holds the stops of the files of a restore that a test of the binary sets. A build where
//! the gate of a module is off has its fallback, which does nothing.

/// The points where a test of the sweep steps in. Nothing happens at them outside the tests.
#[cfg(not(test))]
pub(in crate::backup) mod sweep {
    use std::path::Path;

    #[inline(always)]
    pub(in crate::backup) fn listed(_: &Path) {}

    #[inline(always)]
    pub(in crate::backup) fn removed(_: &Path) -> Result<(), crate::error::StoreError> {
        Ok(())
    }

    #[inline(always)]
    pub(in crate::backup) fn flushed(_: &Path) {}

    #[inline(always)]
    pub(in crate::backup) fn writing(_: &Path) {}

    #[inline(always)]
    pub(in crate::backup) fn checksum_read() {}

    #[inline(always)]
    pub(in crate::backup) fn after_databases() {}

    #[inline(always)]
    pub(in crate::backup) fn after_generations() {}
}

/// The points where a test of another crate stops the files of a restore, as a crash would there:
/// right before or right after the file of one path is put in place. Only the feature
/// `test-support` builds them, and only in a build with debug assertions. Only the tests of
/// `tadoru` turn the feature on, so an ordinary build of the binary has none, and a release build
/// of `--all-targets` has none either. Review asked for a stop inside the real loop of the files.
#[cfg(all(debug_assertions, feature = "test-support"))]
pub mod stops {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    use crate::error::StoreError;

    /// The side of the write of its file that a stop is on.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Side {
        Before,
        After,
    }

    /// What a test runs on the thread of a restore, at the file of a path.
    pub type Run = (PathBuf, Box<dyn FnMut()>);

    thread_local! {
        static AT: RefCell<Option<(PathBuf, Side)>> = const { RefCell::new(None) };
        static RENAMING: RefCell<Option<Run>> = const { RefCell::new(None) };
    }

    /// Stop each restore on this thread at the file of `at`, on its side, or nowhere with `None`.
    pub fn stop_at(at: Option<(PathBuf, Side)>) {
        AT.with(|cell| *cell.borrow_mut() = at);
    }

    /// Run something in each restore on this thread at the file of a path, after the leftovers of a
    /// database beside it are removed and its copy is written, right before the rename that puts it
    /// in place, or nowhere with `None`.
    pub fn run_before_rename(at: Option<Run>) {
        RENAMING.with(|cell| *cell.borrow_mut() = at);
    }

    pub(in crate::backup) fn renaming(path: &Path) {
        RENAMING.with(|cell| {
            if let Some((at, run)) = cell.borrow_mut().as_mut()
                && at == path
            {
                run();
            }
        });
    }

    /// End the process at the step `step` of a restore, where `TADORU_TEST_RESTORE_ABORT` names
    /// it, as a crash there would: no unwind, and no close of a database. A line on standard error
    /// says first that the step was reached, for the test that waits for it.
    pub fn abort_at(step: &str) {
        if std::env::var("TADORU_TEST_RESTORE_ABORT").is_ok_and(|named| named == step) {
            eprintln!("reached {step}");
            std::process::abort();
        }
    }

    pub(in crate::backup) fn reached(path: &Path, side: Side) -> Result<(), StoreError> {
        abort_at(&format!(
            "{}:{}",
            path.display(),
            match side {
                Side::Before => "before",
                Side::After => "after",
            }
        ));
        AT.with(|cell| match cell.borrow().as_ref() {
            Some((at, on)) if at == path && *on == side => Err(StoreError::failed(
                "restoring a file",
                &crate::backup::Message(format!(
                    "a test stopped the restore {} {}",
                    match side {
                        Side::Before => "before",
                        Side::After => "after",
                    },
                    path.display()
                )),
            )),
            _ => Ok(()),
        })
    }
}

/// Outside the feature `test-support`, or in a build without debug assertions, the stops of the
/// files do nothing.
#[cfg(not(all(debug_assertions, feature = "test-support")))]
pub(in crate::backup) mod stops {
    use std::path::Path;

    use crate::error::StoreError;

    pub(in crate::backup) enum Side {
        Before,
        After,
    }

    pub(in crate::backup) fn reached(_: &Path, _: Side) -> Result<(), StoreError> {
        Ok(())
    }

    pub(in crate::backup) fn renaming(_: &Path) {}

    /// The step of a restore where a test of the binary ends the process: nothing here.
    pub fn abort_at(_: &str) {}
}

#[cfg(test)]
pub(crate) use sweep::*;
#[cfg(not(test))]
pub(in crate::backup) use sweep::*;

/// The points where a test of the sweep steps in: after a directory is listed, after each
/// removal, which can fail as a crash there would, after each flush, which it records, and before
/// each restored file is written.
#[cfg(test)]
pub(crate) mod sweep {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    type Listed = Box<dyn FnMut(&Path)>;

    thread_local! {
        pub(crate) static LISTED: RefCell<Option<Listed>> = RefCell::new(None);
        pub(crate) static WRITING: RefCell<Option<Listed>> = RefCell::new(None);
        pub(crate) static FAIL_AFTER: RefCell<Option<usize>> = const { RefCell::new(None) };
        pub(crate) static FLUSHED: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
    }

    pub(in crate::backup) fn listed(relative: &Path) {
        LISTED.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook(relative);
            }
        });
    }

    pub(in crate::backup) fn removed(relative: &Path) -> Result<(), crate::error::StoreError> {
        FAIL_AFTER.with(|left| match left.borrow_mut().as_mut() {
            Some(0) => Err(crate::error::StoreError::failed(
                "a test",
                &crate::backup::Message(format!(
                    "a fault after the removal of {}",
                    relative.display()
                )),
            )),
            Some(left) => {
                *left -= 1;
                Ok(())
            }
            None => Ok(()),
        })
    }

    pub(in crate::backup) fn flushed(relative: &Path) {
        FLUSHED.with(|flushed| flushed.borrow_mut().push(relative.to_path_buf()));
    }

    pub(in crate::backup) fn writing(relative: &Path) {
        WRITING.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook(relative);
            }
        });
    }

    thread_local! {
        /// How many files this thread read for their checksum, for the tests that count the reads.
        pub(crate) static CHECKSUM_READS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
        /// What a test runs in `write` after the first snapshot of the state file, on its own
        /// thread.
        pub(crate) static AFTER_DATABASES: RefCell<Option<Box<dyn FnOnce()>>> =
            const { RefCell::new(None) };
    }

    #[cfg(debug_assertions)]
    thread_local! {
        /// What a test runs in `write` after the copy of the generations and before the copy of
        /// the serial witness, on its own thread.
        pub(crate) static AFTER_GENERATIONS: RefCell<Option<Box<dyn FnOnce()>>> =
            const { RefCell::new(None) };
    }

    pub(in crate::backup) fn checksum_read() {
        CHECKSUM_READS.with(|reads| reads.set(reads.get() + 1));
    }

    pub(in crate::backup) fn after_databases() {
        AFTER_DATABASES.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
    }

    #[cfg(debug_assertions)]
    pub(in crate::backup) fn after_generations() {
        AFTER_GENERATIONS.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
    }

    #[cfg(not(debug_assertions))]
    pub(in crate::backup) fn after_generations() {}
}
