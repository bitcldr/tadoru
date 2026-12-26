//! What a test does at a step of a renewal.

use std::cell::RefCell;

use zone_store::signed_zones::SettleError;

/// What a test does right before the file of a version takes its name, with the error to give there.
pub(in crate::command::signing) type BeforeSettle = Box<dyn FnOnce() -> Option<SettleError>>;

thread_local! {
    pub(in crate::command::signing) static BEFORE_SETTLE: RefCell<Option<BeforeSettle>> =
        const { RefCell::new(None) };
}

/// Run [`BEFORE_SETTLE`] once.
pub(super) fn before_settle() -> Option<SettleError> {
    BEFORE_SETTLE
        .with(|hook| hook.borrow_mut().take())
        .and_then(|hook| hook())
}
