//! A stop of the server at a step of an update of a signed zone, for a test.

use std::cell::Cell;

/// What the update did last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command::signing) enum Step {
    /// The version is at `signed.next`.
    Version,
    /// The row of the command is in the ledger.
    Begun,
    /// The append returned, and the server did not take note of it.
    Append,
    /// The frame is in the journal.
    Frame,
    /// The row names the version.
    Row,
    /// The clients get the version.
    Served,
}

thread_local! {
    /// Panic right after this step, once.
    pub(in crate::command::signing) static STOP_AFTER: Cell<Option<Step>> =
        const { Cell::new(None) };
}

pub(in crate::command::signing) fn after(step: Step) {
    if STOP_AFTER.get() == Some(step) {
        STOP_AFTER.set(None);
        panic!("a stop after {step:?}, for a test");
    }
}
