//! The test hooks of the commands that run with the server stopped: the step of the order of a new
//! journal at which a test makes the next cut or remake fail, and the points where a test stops a
//! statement as a crash there leaves it. The module is behind `cfg(test)` or debug assertions with
//! `test-support`, so no release binary holds one. `stopped.rs` holds the fallbacks of a build
//! without it, which give what the commands do alone. A hook of the tests of this crate alone has
//! its fallback here too, for a debug build with the feature.

use std::cell::Cell;

use super::remake::JournalCommandError;
use super::statement::StatementStop;

thread_local! {
    /// The step of the order of a new journal at which a test makes the next cut or remake of this
    /// thread fail.
    static FAIL_STEP: Cell<Option<u8>> = const { Cell::new(None) };
}

/// Make step `step` of the order of a new journal of the next cut or remake of this thread fail,
/// for a test of the binary, which cannot make the ledger or the disk fail at a given step. At step
/// 2 the ledger refuses the id of zeros, which it records for no journal, inside the transaction of
/// the record, as a ledger that fails before its commit does. At step 3 the move of the old journal
/// aside fails. At step 5 the record in place lands, and the step fails after it. No other step
/// takes it.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn fail_journal_step_for_tests(step: u8) {
    FAIL_STEP.with(|fail| fail.set(Some(step)));
}

/// The words of the failure of step `step` of the next cut or remake, where a test asked for it
/// ([`fail_journal_step_for_tests`]), which takes the request.
pub(super) fn step_fails(step: u8) -> Option<&'static str> {
    FAIL_STEP.with(|fail| {
        let asked = fail.get() == Some(step);
        if asked {
            fail.set(None);
        }
        asked.then_some(match step {
            5 => "a failure after the record, for a test",
            _ => "a step that fails, for a test",
        })
    })
}

#[cfg(test)]
thread_local! {
    /// The stop of the next statement of this thread.
    static STOP: Cell<Option<StatementStop>> = const { Cell::new(None) };
}

/// Stop the next statement of this thread at `stop`.
#[cfg(all(test, debug_assertions))]
pub(in crate::command) fn stop_next_statement(stop: StatementStop) {
    STOP.with(|next| next.set(Some(stop)));
}

/// The error of the stop that a test set for `point`, as a crash there leaves the steps, which
/// takes the stop.
#[cfg(test)]
pub(super) fn statement_stops(point: StatementStop) -> Option<JournalCommandError> {
    spend_stop(point).then(|| {
        JournalCommandError::Unfinished(format!("the test stops the statement at {point:?}"))
    })
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn statement_stops(_: StatementStop) -> Option<JournalCommandError> {
    None
}

/// The failure of a settle after the append, while a test set the stop `point` of a settle that
/// fails. It leaves the stop, so the second try fails too.
#[cfg(test)]
pub(super) fn settle_fails(point: StatementStop) -> Option<state::StoreError> {
    (STOP.with(Cell::get) == Some(point)).then(|| state::StoreError::Refused {
        problem: String::from("a settle that fails, for a test"),
    })
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn settle_fails(_: StatementStop) -> Option<state::StoreError> {
    None
}

/// Whether a test set the stop `point`, which this takes.
#[cfg(test)]
pub(super) fn spend_stop(point: StatementStop) -> bool {
    STOP.with(|next| {
        let here = next.get() == Some(point);
        if here {
            next.set(None);
        }
        here
    })
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn spend_stop(_: StatementStop) -> bool {
    false
}
