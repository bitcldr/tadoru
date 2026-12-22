//! The hook of the tests of `node.toml`: no refusal of a list of proxies that trusts a whole
//! family, on one thread. Only a test of this crate, or a test build with debug assertions and the
//! feature `test-support`, builds it. `node.rs` holds the fallback of every other build, where the
//! refusal always holds.

use std::cell::Cell;

thread_local! {
    /// Set while [`without_whole_family_refusal`] runs on this thread.
    static WHOLE_FAMILY_UNCHECKED: Cell<bool> = const { Cell::new(false) };
}

/// Whether this thread runs inside [`without_whole_family_refusal`].
pub(super) fn whole_family_unchecked() -> bool {
    WHOLE_FAMILY_UNCHECKED.with(Cell::get)
}

/// Run `run` with no refusal of a list of proxies that trusts a whole family on this thread, and
/// refuse again when `run` returns or panics. For a test of another crate that needs what a build
/// from before the refusal of such a list wrote, such as a generation with `http_trust =
/// ["0.0.0.0/0"]` in the history of an archive. Every other check of `node.toml` still runs, and
/// another thread still refuses. The feature `test-support` turns it on in a build with debug
/// assertions. A release build of the tests of this crate has no caller of it, so the function
/// is left out there, as the re-export of the crate is.
#[cfg(debug_assertions)]
pub fn without_whole_family_refusal<T>(run: impl FnOnce() -> T) -> T {
    /// Gives the state before it back on its drop, a panic included.
    struct Held(bool);
    impl Drop for Held {
        fn drop(&mut self) {
            WHOLE_FAMILY_UNCHECKED.with(|held| held.set(self.0));
        }
    }
    let _held = Held(WHOLE_FAMILY_UNCHECKED.with(|held| held.replace(true)));
    run()
}
