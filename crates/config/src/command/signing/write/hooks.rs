//! A stop of the server at a step of an update of a signed zone, for a test.

use std::cell::{Cell, RefCell};

/// What the update did last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command::signing) enum Step {
    /// The version is at `signed.next`.
    Version,
    /// The open work stands, with no row of a change of records or of an expiry.
    Open,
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

/// What a test runs at a step.
type First = Box<dyn FnOnce()>;

thread_local! {
    /// Panic right after this step, once.
    pub(in crate::command::signing) static STOP_AFTER: Cell<Option<Step>> =
        const { Cell::new(None) };

    /// Run this right after this step, once.
    pub(in crate::command::signing) static AT: RefCell<Option<(Step, First)>> =
        const { RefCell::new(None) };
}

/// Run `first` right after `step`, once.
#[cfg(debug_assertions)]
pub(in crate::command::signing) fn at(step: Step, first: impl FnOnce() + 'static) {
    AT.set(Some((step, Box::new(first))));
}

pub(in crate::command::signing) fn after(step: Step) {
    let first = AT.with_borrow_mut(|at| at.take_if(|(at, _)| *at == step));
    if let Some((_, first)) = first {
        first();
    }
    if STOP_AFTER.get() == Some(step) {
        STOP_AFTER.set(None);
        panic!("a stop after {step:?}, for a test");
    }
}
