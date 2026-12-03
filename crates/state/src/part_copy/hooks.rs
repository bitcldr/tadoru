//! The hooks of the tests of the copy of a part.

use std::cell::RefCell;

thread_local! {
    /// What runs once the copy held the schema of the source to the reference, before it reads a
    /// row: a test that changes the source there.
    static HELD: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

/// Run `hook` once, in the next copy on this thread, right after it held the schema of the source.
pub(super) fn on_held(hook: impl FnOnce() + 'static) {
    HELD.with(|held| *held.borrow_mut() = Some(Box::new(hook)));
}

/// The point after the hold of the schema of the source.
pub(super) fn held() {
    if let Some(hook) = HELD.with(|held| held.borrow_mut().take()) {
        hook();
    }
}
