//! The hooks of an expiry sweep: the id of a test, a step before the row of the ledger and after
//! the publish, the crash after a step, and the faults of the row, the settle of a failed sweep,
//! the append, and the finish with its record of the highest place.

use std::cell::{Cell, RefCell};

use tadoru_core::CommandId;

use super::super::expiry_sweep::SweepCrash;
use super::super::updates::Append;

thread_local! {
    /// Set by a test to give the next sweep of this thread this id, in place of a random one.
    pub(in crate::command) static NEXT_ID: RefCell<Option<CommandId>> = const { RefCell::new(None) };
    /// Set by a test to stop the next sweep of this thread after a step, as a crash there does.
    pub(in crate::command) static CRASH: Cell<Option<SweepCrash>> = const { Cell::new(None) };
    /// Set by a test to make the next finish of a sweep, both tries, and then its record of the
    /// highest place fail where the second is set.
    pub(in crate::command) static FINISH_FAILS: Cell<Option<bool>> = const { Cell::new(None) };
    /// Set by a test to make the next settle of a failed sweep fail.
    pub(in crate::command) static SETTLE_FAILS: Cell<bool> = const { Cell::new(false) };
    /// Set by a test to make the next row of the ledger of a sweep fail.
    pub(in crate::command) static RECORD_FAILS: Cell<bool> = const { Cell::new(false) };
    /// Set by a test to make the journal refuse the next append of a sweep, before anything of it
    /// is written, as a frame that the journal cannot take is refused.
    pub(in crate::command) static APPEND_REFUSES: Cell<bool> = const { Cell::new(false) };
    /// Set by a test to run right after the publish of the next sweep, before its finish, with
    /// every lock of the sweep held.
    pub(in crate::command) static AFTER_PUBLISH: RefCell<Option<Box<dyn FnOnce()>>> =
        const { RefCell::new(None) };
    /// Set by a test to run right before the row of the ledger of the next sweep, with every lock
    /// of the sweep held.
    pub(in crate::command) static BEFORE_ROW: RefCell<Option<Box<dyn FnOnce()>>> =
        const { RefCell::new(None) };
}

/// The id that a test gives the next sweep ([`NEXT_ID`]), which it spends.
pub(in crate::command) fn next_id() -> Option<CommandId> {
    NEXT_ID.with(|next| next.borrow_mut().take())
}

/// Run what a test asked to run before the row of the ledger of a sweep ([`BEFORE_ROW`]).
pub(in crate::command) fn before_row() {
    if let Some(before) = BEFORE_ROW.with(|hook| hook.borrow_mut().take()) {
        before();
    }
}

/// Run what a test asked to run after the publish of a sweep ([`AFTER_PUBLISH`]).
pub(in crate::command) fn after_publish() {
    if let Some(after) = AFTER_PUBLISH.with(|hook| hook.borrow_mut().take()) {
        after();
    }
}

/// The reason of a sweep that a test stops after `step` ([`CRASH`]), which it spends.
pub(in crate::command) fn crash_after(step: SweepCrash) -> Option<String> {
    CRASH.with(|crash| match crash.get() {
        Some(at) if at == step => {
            crash.set(None);
            Some(String::from("a test crashes the sweep"))
        }
        _ => None,
    })
}

/// The error of the row of the ledger of a sweep that a test fails ([`RECORD_FAILS`]).
pub(in crate::command) fn record_fails() -> Result<(), state::StoreError> {
    match RECORD_FAILS.with(|fails| fails.replace(false)) {
        true => Err(state::StoreError::Refused {
            problem: String::from("the row fails, for a test"),
        }),
        false => Ok(()),
    }
}

/// The error of the settle of a failed sweep that a test fails ([`SETTLE_FAILS`]).
pub(in crate::command) fn settle_fails() -> Result<(), state::StoreError> {
    match SETTLE_FAILS.with(|fails| fails.replace(false)) {
        true => Err(state::StoreError::Refused {
            problem: String::from("the settle fails, for a test"),
        }),
        false => Ok(()),
    }
}

/// The refusal of the append of a sweep that a test asked for ([`APPEND_REFUSES`]).
pub(in crate::command) fn append_refused() -> Result<(), Append> {
    match APPEND_REFUSES.with(|refuses| refuses.replace(false)) {
        true => Err(Append::Refused(String::from(
            "the journal refuses the frame, for a test",
        ))),
        false => Ok(()),
    }
}

/// The faults of the finish of one sweep, taken once for its tries ([`FINISH_FAILS`]).
#[derive(Debug, Clone, Copy)]
pub(in crate::command) struct FinishFails(Option<bool>);

/// The faults that a test puts in the finish of the next sweep, which it spends.
pub(in crate::command) fn finish_fails() -> FinishFails {
    FinishFails(FINISH_FAILS.with(|fails| fails.replace(None)))
}

/// The error of a try of the finish of a sweep that a test fails.
pub(in crate::command) fn finish_refused(fails: FinishFails) -> Result<(), state::StoreError> {
    match fails.0 {
        Some(_) => Err(state::StoreError::Refused {
            problem: String::from("the finish fails, for a test"),
        }),
        None => Ok(()),
    }
}

/// The error of the record of the highest place of a sweep that a test fails.
pub(in crate::command) fn place_refused(fails: FinishFails) -> Result<(), state::StoreError> {
    match fails.0 {
        Some(true) => Err(state::StoreError::Refused {
            problem: String::from("the place fails, for a test"),
        }),
        _ => Ok(()),
    }
}
