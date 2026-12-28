//! The hooks of the zone clock, which only a test build and a debug build with the feature
//! `test-support` hold. A build without them has the fallbacks of `zone_clock.rs`.
//!
//! A test of another crate fails the next write of the clock in a state root, on any thread, and
//! counts the failures that no write met yet. A test of this crate reads the state of the last
//! good write, to hold the disk to it.

use std::path::Path;

use super::Stored;
use super::file::{WriteStep, hooks as file};

/// The state of the last good write. Only a test of this crate keeps it, since only it reads it.
#[derive(Debug)]
#[cfg(test)]
pub(super) struct Published(Option<Stored>);

/// Outside the tests of this crate, a clock keeps no state of its last good write.
#[derive(Debug)]
#[cfg(not(test))]
pub(super) struct Published;

/// The state of the last good write that a start found, `stored`.
#[cfg(test)]
pub(super) fn published(stored: Option<Stored>) -> Published {
    Published(stored)
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn published(_: Option<Stored>) -> Published {
    Published
}

/// A write of `stored` took.
#[cfg(test)]
pub(super) fn publish(published: &mut Published, stored: Stored) {
    published.0 = Some(stored);
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn publish(_: &mut Published, _: Stored) {}

#[cfg(test)]
impl super::ZoneClock {
    /// The state of the last good write.
    pub(super) fn published(&self) -> Option<&Stored> {
        self.published.0.as_ref()
    }
}

/// The next write of the zone clock in `state_root` fails at the sync of its directory, on any
/// thread, for a test of a route. Never in a build without debug assertions.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn fail_next_directory_sync_for_tests(state_root: &Path) {
    file::arm(state_root, WriteStep::SyncDirectory);
}

/// The next write of the zone clock in `state_root` fails before its rename, at its first step, on
/// any thread, so the file stays as it was.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn fail_next_write_for_tests(state_root: &Path) {
    file::arm(state_root, WriteStep::Write);
}

/// The failures of a test in `state_root` that no write met yet.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn clock_failures_left_for_tests(state_root: &Path) -> usize {
    file::left(state_root)
}

/// A clock that starts now with its file in `state_root`, reads the clocks of the host and counts as
/// synchronized, for a test of another crate whose server signs zones.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn synchronized_for_tests(state_root: &Path) -> super::SharedClock {
    let (clock, _) =
        super::ZoneClock::start(state_root, super::Reading::now(), super::Reliance::Nothing);
    super::SharedClock::new(clock, super::Reading::now, |_| {
        tadoru_core::Clock::Synchronized
    })
}
