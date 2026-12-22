//! The hooks of the recovery of the changes of records at a start: the steps of a test before a
//! settlement and after the heads of the replay, and the faults of the read of whose journal each
//! row names, of a settlement, of the finish of a new journal and of the read of a record for the
//! version of a settlement.

use std::cell::{Cell, RefCell};

use tadoru_core::CommandId;

use crate::command::applying::{Locked, TurnHook};
use crate::command::journal::updates::UpdateFailed;
use crate::command::{CommandError, ConfigManager};

/// What a test runs at a step of the recovery, as another writer of the ledger would.
pub(in crate::command) type Hook = Box<dyn FnOnce(&ConfigManager)>;

thread_local! {
    /// What a test runs once at the start of the settlement after the replay, after the heads of
    /// the replay are set and held, with the turn of the gate that the start holds.
    pub(in crate::command) static AFTER_HEADS: RefCell<Option<TurnHook>> = const { RefCell::new(None) };
    /// Whether the next read of whose journal each row names fails, for a test.
    pub(in crate::command) static FAIL_JOURNALS_OF: Cell<bool> = const { Cell::new(false) };
    /// What a test runs once before the next settlement of a start.
    pub(in crate::command) static BEFORE_SETTLE: RefCell<Option<Hook>> = const { RefCell::new(None) };
    /// How many of the next calls of the ledger by a settlement of a start fail.
    pub(in crate::command) static SETTLE_FAILS: Cell<usize> = const { Cell::new(0) };
    /// Set by a test to make the next finish of a new journal of a zone of a row fail.
    pub(in crate::command) static FAIL_FINISH: Cell<bool> = const { Cell::new(false) };
    /// Whether the next read of a record for the version of a settlement fails, for a test.
    pub(in crate::command) static RECORD_FAILS: Cell<bool> = const { Cell::new(false) };
}

/// Run what a test asked to run after the heads of the replay are set ([`AFTER_HEADS`]), with
/// the turn `locked`.
pub(in crate::command) fn after_heads(locked: &Locked<'_>) {
    if let Some(hook) = AFTER_HEADS.with(|hook| hook.borrow_mut().take()) {
        hook(*locked);
    }
}

/// The error of the read of whose journal each row names, where a test fails it
/// ([`FAIL_JOURNALS_OF`]).
pub(in crate::command) fn journals_of_fails() -> Result<(), state::StoreError> {
    match FAIL_JOURNALS_OF.with(|fail| fail.replace(false)) {
        true => Err(state::StoreError::Refused {
            problem: String::from("a read of the journals fails, for a test"),
        }),
        false => Ok(()),
    }
}

/// Run what a test asked to run before the next settlement of a start of `manager`
/// ([`BEFORE_SETTLE`]).
pub(in crate::command) fn before_settle(manager: &ConfigManager) {
    if let Some(before) = BEFORE_SETTLE.with(|hook| hook.borrow_mut().take()) {
        before(manager);
    }
}

/// Whether a test fails this call of the ledger by the settlement of `command` at a start
/// ([`SETTLE_FAILS`]), which spends one. A failure logs its words, as the ledger would.
pub(in crate::command) fn settle_fails(command: &CommandId) -> bool {
    let fails = SETTLE_FAILS.with(|fails| {
        let left = fails.get();
        fails.set(left.saturating_sub(1));
        left > 0
    });
    if fails {
        tracing::error!(%command, "a settlement of the start fails, for a test");
    }
    fails
}

/// The failure of the finish of a new journal of a zone of a row, where a test asked for it
/// ([`FAIL_FINISH`]).
pub(in crate::command) fn finish_fails() -> Result<(), UpdateFailed> {
    match FAIL_FINISH.with(|fail| fail.replace(false)) {
        true => Err(UpdateFailed::failed("a finish that fails, for a test")),
        false => Ok(()),
    }
}

/// The error of the read of a record for the version of a settlement, where a test fails it
/// ([`RECORD_FAILS`]).
pub(in crate::command) fn record_read_fails() -> Result<(), CommandError> {
    match RECORD_FAILS.with(|fails| fails.replace(false)) {
        true => Err(CommandError::Storage(state::StoreError::Refused {
            problem: String::from("a read of the record fails, for a test"),
        })),
        false => Ok(()),
    }
}
