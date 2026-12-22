//! The hook of the tests of the lists of sources: the newer refusals of a source `path` off, on one
//! thread. Only a test of this crate, or a test build with debug assertions and the feature
//! `test-support`, builds it. `blocking.rs` holds the fallback of every other build, where the
//! refusals always hold.

use std::cell::Cell;

thread_local! {
    /// Whether this thread takes the `path` of a source that the path refusals reject, as a build
    /// before them did ([`without_list_path_refusals`]).
    static SKIPPED_PATHS_TAKEN: Cell<bool> = const { Cell::new(false) };
}

/// Whether this thread runs inside [`without_list_path_refusals`].
pub(super) fn skipped_paths_taken() -> bool {
    SKIPPED_PATHS_TAKEN.with(Cell::get)
}

/// Run `run` with none of the newer refusals of a source `path` on this thread: a name that the
/// walk skips, `.` alone, a path that the zones directory does not take, and a file of the set in
/// another case. Refuse again when `run` returns or panics. For a test that needs the revision that
/// a build before the refusal wrote, such as a config root of today at an upgrade. Every other
/// check still runs, and another thread still refuses. The feature `test-support` turns it on in a
/// build with debug assertions.
pub fn without_list_path_refusals<T>(run: impl FnOnce() -> T) -> T {
    /// Gives the state before it back on its drop, a panic included.
    struct Held(bool);
    impl Drop for Held {
        fn drop(&mut self) {
            SKIPPED_PATHS_TAKEN.with(|held| held.set(self.0));
        }
    }
    let _held = Held(SKIPPED_PATHS_TAKEN.with(|held| held.replace(true)));
    run()
}
