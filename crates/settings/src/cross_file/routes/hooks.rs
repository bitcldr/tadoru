//! The hook of the tests of the routes: a thread that judges as a build from before the refusal of
//! a listed forwarder under `onion` in a new generation. Only a test of this crate, or a test build
//! with debug assertions and the feature `test-support`, builds it. `routes.rs` holds the fallback
//! of every other build.

use std::cell::Cell;

thread_local! {
    /// Whether this thread judges as a build from before the refusal of a listed `onion` forwarder.
    static ON: Cell<bool> = const { Cell::new(false) };
}

/// Whether this thread judges as a build from before the refusal of a listed `onion` forwarder, as
/// a test set it.
pub(super) fn older_build() -> bool {
    ON.with(Cell::get)
}

/// Make each new generation on this thread take a listed forwarder under `onion` while `on` holds,
/// as a build from before the refusal of a listed `onion` forwarder did. For a test of a server, a
/// start or an archive that such a build left.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn take_onion_as_an_older_build_for_tests(on: bool) {
    ON.with(|held| held.set(on));
}
