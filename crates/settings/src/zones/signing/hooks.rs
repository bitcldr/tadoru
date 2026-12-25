//! The switch of the tests of signing: a thread, or a whole child process, for which
//! `[signing] enabled = true` is no error. Only a test of this crate, or a test build with debug
//! assertions and the feature `test-support`, builds it. `signing.rs` holds the fallback of every
//! other build.

use std::cell::Cell;
use std::marker::PhantomData;

thread_local! {
    /// Whether signing is open on this thread.
    static OPEN: Cell<bool> = const { Cell::new(false) };
}

/// Whether signing is open here: a test opened it on this thread, or the process started with
/// `TADORU_TEST_SIGNING=1`, which a test sets for a child process.
pub(super) fn open() -> bool {
    OPEN.with(Cell::get) || std::env::var("TADORU_TEST_SIGNING").is_ok_and(|value| value == "1")
}

/// Signing is open on the thread that holds this, until it goes. Another thread needs its own.
#[derive(Debug)]
#[must_use]
pub struct SigningOpen {
    before: bool,
    /// The value belongs to one thread, so its guard does not leave that thread.
    _thread: PhantomData<*const ()>,
}

/// Open signing on this thread, for a test.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn open_signing_for_tests() -> SigningOpen {
    SigningOpen {
        before: OPEN.with(|open| open.replace(true)),
        _thread: PhantomData,
    }
}

impl Drop for SigningOpen {
    fn drop(&mut self) {
        OPEN.with(|open| open.set(self.before));
    }
}
