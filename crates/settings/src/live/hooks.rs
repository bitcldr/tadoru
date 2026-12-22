//! The hooks of the tests of a publish of [`Live`]: a step that a test runs right before the
//! activation of a snapshot or right after its store, and the question whether a caller holds the
//! lock of the publish. Only a test of this crate, or a test build with debug assertions and the
//! feature `test-support`, builds it. `live.rs` holds the fallbacks of every other build, which give
//! what a publish does alone.

use std::sync::{Mutex, PoisonError};

use super::Live;

/// A step that runs once, in the next publish that reaches its point.
#[derive(Default)]
struct Step(Mutex<Option<Box<dyn FnOnce() + Send>>>);

impl Step {
    fn set(&self, step: Box<dyn FnOnce() + Send>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(step);
    }

    fn run(&self) {
        let step = self.0.lock().ok().and_then(|mut step| step.take());
        if let Some(step) = step {
            step();
        }
    }
}

impl std::fmt::Debug for Step {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("Step")
    }
}

/// What a [`Live`] holds for its hooks: the step right after the store of a new revision, before
/// its warnings, and the step in a publish right before its activation.
#[derive(Debug, Default)]
pub(super) struct Held {
    after_store: Step,
    before_activate: Step,
}

/// What a new [`Live`] holds for its hooks: no step.
pub(super) fn held() -> Held {
    Held::default()
}

/// Run the step of a test right before the activation of a snapshot, where it set one.
pub(super) fn before_activate(held: &Held) {
    held.before_activate.run();
}

/// Run the step of a test right after the store of a snapshot, where it set one.
pub(super) fn after_store(held: &Held) {
    held.after_store.run();
}

impl Live {
    /// Whether a caller holds the lock of the publish now, for a test of a caller that must run
    /// under it, such as the spawn of a try of the refresh task. It builds for the tests and with
    /// the feature `test-support` in a build with debug assertions alone.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn publish_held_for_tests(&self) -> bool {
        self.publishing.try_lock().is_err()
    }

    /// Run `step` in the next publish right after the store of its snapshot, before its warnings,
    /// for a test that unwinds there. It builds for the tests and with the feature `test-support`
    /// in a build with debug assertions alone.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn set_after_store_for_tests(&self, step: Box<dyn FnOnce() + Send>) {
        self.hooks.after_store.set(step);
    }

    /// Run `step` in the next publish right before its activation, for a test that unwinds there.
    /// It builds for the tests and with the feature `test-support` in a build with debug assertions
    /// alone.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn set_before_activate_for_tests(&self, step: Box<dyn FnOnce() + Send>) {
        self.hooks.before_activate.set(step);
    }
}
