//! The commands that run with the server stopped.

pub(super) mod cut;
pub mod export;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub(super) mod hooks;
pub(super) mod remake;
pub(super) mod statement;

/// A build without the hooks of the commands that run with the server stopped has their
/// fallbacks, which give what the commands do alone: no step of a new journal fails, and no
/// statement stops.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
mod hooks {
    use super::remake::JournalCommandError;
    use super::statement::StatementStop;

    #[inline(always)]
    pub(super) fn step_fails(_: u8) -> Option<&'static str> {
        None
    }

    #[inline(always)]
    pub(super) fn statement_stops(_: StatementStop) -> Option<JournalCommandError> {
        None
    }

    #[inline(always)]
    pub(super) fn settle_fails(_: StatementStop) -> Option<state::StoreError> {
        None
    }

    #[inline(always)]
    pub(super) fn spend_stop(_: StatementStop) -> bool {
        false
    }
}
