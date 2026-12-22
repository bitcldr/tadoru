//! The hooks of the try of an owed result: the crash after a step, the count and the faults of
//! the calls of the ledger and of the reads of the places, the count of the warnings, whether the
//! try held the lock of the applier, and the steps of a test after the read of a row and after the
//! version.

use std::cell::{Cell, RefCell};

use super::submit::{BeforeAdmission, fault_error};
use crate::command::ConfigManager;
use crate::command::applying::{Locked, TurnHook};
use crate::command::journal::record_submit::settle::owed::{Owing, TryStep};

thread_local! {
    /// Set by a test to end the next try right after a step, as a crash leaves it.
    pub(in crate::command) static CRASH_AFTER: Cell<Option<TryStep>> = const { Cell::new(None) };
    /// Set by a test so that the step of [`CRASH_AFTER`] unwinds, and nothing after it runs, as
    /// a crash of the process there leaves it.
    pub(in crate::command) static CRASH_UNWINDS: Cell<bool> = const { Cell::new(false) };
    /// How many times a try of this thread called the ledger to settle.
    pub(in crate::command) static LEDGER_CALLS: Cell<usize> = const { Cell::new(0) };
    /// How many of the next calls of a try of this thread to the ledger fail.
    pub(in crate::command) static LEDGER_FAILS: Cell<usize> = const { Cell::new(0) };
    /// How many of the next reads of the places of a command, by a try of this thread, fail.
    pub(in crate::command) static PLACES_FAILS: Cell<usize> = const { Cell::new(0) };
    /// How many warnings that a result stays owed the tries of this thread logged.
    pub(in crate::command) static WARNINGS: Cell<usize> = const { Cell::new(0) };
    /// The reason of the last of those warnings.
    pub(in crate::command) static LAST_WARNING: Cell<Option<Owing>> = const { Cell::new(None) };
    /// Whether the last try of this thread ran with the lock of the applier held.
    pub(in crate::command) static TRIED_UNDER_LOCK: Cell<Option<bool>> = const { Cell::new(None) };
    /// What a test runs once in a try of a change with no version known, after its first read of
    /// the row and before the settlement.
    pub(in crate::command) static AFTER_ROW_READ: RefCell<Option<BeforeAdmission>> =
        const { RefCell::new(None) };
    /// What a test runs once in a try of a change with no version known, after the version and
    /// before the ledger, with the turn of the gate that the try holds.
    pub(in crate::command) static AFTER_TRY_VERSION: RefCell<Option<TurnHook>> =
        const { RefCell::new(None) };
}

/// Whether a test ends the try right after `step` ([`CRASH_AFTER`]), which it spends. Where the
/// test asked for it ([`CRASH_UNWINDS`]), the step unwinds.
pub(in crate::command) fn crashes_after(step: TryStep) -> bool {
    CRASH_AFTER.with(|crash| {
        let now = crash.get() == Some(step);
        if now {
            crash.set(None);
            if CRASH_UNWINDS.with(Cell::get) {
                panic!("a test crashes the try after {step:?}");
            }
        }
        now
    })
}

/// Keep whether a try ran with `applier` held ([`TRIED_UNDER_LOCK`]).
pub(in crate::command) fn tried<W>(applier: &crate::gate::Gate<W>) {
    TRIED_UNDER_LOCK.with(|under| under.set(Some(applier.held_for_tests())));
}

/// Run what a test asked to run after the version of a try, with the turn `locked`
/// ([`AFTER_TRY_VERSION`]).
pub(in crate::command) fn after_try_version(locked: &Locked<'_>) {
    if let Some(after) = AFTER_TRY_VERSION.with(|hook| hook.borrow_mut().take()) {
        after(*locked);
    }
}

/// Run what a test asked to run after the first read of the row of a try in `manager`
/// ([`AFTER_ROW_READ`]).
pub(in crate::command) fn after_row_read(manager: &ConfigManager) {
    if let Some(after) = AFTER_ROW_READ.with(|hook| hook.borrow_mut().take()) {
        after(manager);
    }
}

/// The error of a read of the places of a command that a test fails ([`PLACES_FAILS`]), which
/// spends one.
pub(in crate::command) fn places_fail() -> Result<(), state::StoreError> {
    match PLACES_FAILS.with(|fails| fails.replace(fails.get().saturating_sub(1))) > 0 {
        true => Err(fault_error()),
        false => Ok(()),
    }
}

/// Count a call of a try to the ledger ([`LEDGER_CALLS`]), and give the error of one that a test
/// fails ([`LEDGER_FAILS`]), which spends one.
pub(in crate::command) fn ledger_call() -> Result<(), state::StoreError> {
    LEDGER_CALLS.with(|calls| calls.set(calls.get() + 1));
    match LEDGER_FAILS.with(|fails| fails.replace(fails.get().saturating_sub(1))) > 0 {
        true => Err(fault_error()),
        false => Ok(()),
    }
}

/// Count a warning that a try left a result owed, for the reason `owing` ([`WARNINGS`],
/// [`LAST_WARNING`]).
pub(in crate::command) fn warned(owing: Owing) {
    WARNINGS.with(|warnings| warnings.set(warnings.get() + 1));
    LAST_WARNING.with(|last| last.set(Some(owing)));
}
