//! The faults of the tests of the record of the lists that a pass owes: a write or a delete, a
//! flush and a read that fail, and the count of the flushes that did not. Only a test of this crate
//! builds it, and `pending.rs` holds the fallbacks of every other build, which give what the
//! record does alone.

use std::cell::Cell;

thread_local! {
    /// Whether the next write or delete of the record on this thread fails before it changes
    /// anything, as a state root that cannot be written fails it.
    pub(crate) static FAIL_NEXT_PUBLISH: Cell<bool> = const { Cell::new(false) };
    /// Whether the next flush of the state root on this thread, after a write or a delete of the
    /// record or alone, fails, as a flush that the disk refuses fails.
    pub(crate) static FAIL_NEXT_FLUSH: Cell<bool> = const { Cell::new(false) };
    /// Whether the next read of the record on this thread fails, as a state root fails to open
    /// with too many files open.
    pub(crate) static FAIL_NEXT_READ: Cell<bool> = const { Cell::new(false) };
    /// How many flushes of the state root for the record succeeded on this thread.
    pub(crate) static FLUSHES: Cell<u64> = const { Cell::new(0) };
}

/// Why the next write or delete of the record fails, where a test asked for it to fail.
pub(super) fn publish_fails() -> Option<String> {
    FAIL_NEXT_PUBLISH
        .with(|fail| fail.replace(false))
        .then(|| String::from("the write failed before it changed anything (a failure of a test)"))
}

/// Why the next flush of the state root fails, where a test asked for it to fail. A platform with
/// no open of a directory of Unix gives words of its own.
pub(super) fn flush_fails() -> Option<String> {
    FAIL_NEXT_FLUSH.with(|fail| fail.replace(false)).then(|| {
        String::from(
            "the state root was not flushed (a failure of a test), so whether the change lasts \
             is not known",
        )
    })
}

/// Count a flush that succeeded, for a test.
pub(super) fn flushed() {
    FLUSHES.with(|count| count.set(count.get() + 1));
}

/// Why the next read of the record fails, where a test asked for it to fail. A platform with no
/// open of a directory of Unix gives words of its own.
pub(super) fn read_fails() -> Option<String> {
    FAIL_NEXT_READ
        .with(|fail| fail.replace(false))
        .then(|| String::from("the state root does not open (a failure of a test)"))
}
