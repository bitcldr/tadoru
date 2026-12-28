//! The clean-up of the audit after the days of `[audit]`: the words of old changes, the old acts and the
//! old acts of the sessions.
//!
//! Each batch holds the lock of the applier, so no change of the configuration sets another number of
//! days, and no generation goes or comes, between the read of them and the commit.

use std::sync::{MutexGuard, PoisonError};
use std::time::Instant;

use state::{ActAction, AuditClock, AuthStore, Cleaned, NewAct, StoreError};
use tadoru_core::{Acting, UnixSeconds};

use crate::command::ConfigManager;
use crate::command::applying::Purpose;
use crate::command::handles::ActsHandle;

/// Why a clean-up took nothing.
#[derive(Debug, thiserror::Error)]
pub enum CleanFailure {
    /// No configuration is published, so no number of days is in force.
    #[error("no configuration is published")]
    NoConfiguration,
    /// The kept revisions do not list, so no change loses its words.
    #[error("the kept revisions do not list: {0}")]
    Kept(String),
    /// A store refused the batch, which rolled back.
    #[error("{0}")]
    Store(#[from] StoreError),
}

impl ConfigManager {
    /// The clock of the clean-ups, with the lock of the applier held.
    pub(super) fn audit_clock(&self) -> MutexGuard<'_, AuditClock> {
        self.audit_clock
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl ActsHandle<'_> {
    /// One batch of the clean-up of the ledger. `clock` and `timer` are read once the lock is held.
    /// `None` where the applier is closed, because the server stops.
    pub fn clean(
        self,
        clock: &dyn Fn() -> UnixSeconds,
        timer: &dyn Fn() -> Instant,
    ) -> Result<Option<Cleaned>, CleanFailure> {
        let Ok(applying) = self.manager.hold_for(Purpose::Ledger) else {
            return Ok(None);
        };
        let days = self.audit_days()?;
        let kept = self
            .manager
            .generations
            .try_revisions()
            .map_err(|error| CleanFailure::Kept(error.to_string()))?;
        let done = self.manager.control.clean_audit(
            &mut self.manager.audit_clock(),
            (clock(), timer()),
            days,
            &kept,
        )?;
        drop(applying);
        Ok(Some(done))
    }

    /// One batch of the clean-up of the acts of the sessions in `auth`, and whether it took a row. It takes
    /// nothing before [`ActsHandle::clean`] looked at the clock, or after a jump. The two
    /// stores have no transaction in common, so the row that says what went begins first and ends after.
    pub fn clean_sessions(
        self,
        auth: &AuthStore,
        clock: &dyn Fn() -> UnixSeconds,
        timer: &dyn Fn() -> Instant,
    ) -> Result<bool, CleanFailure> {
        let Ok(applying) = self.manager.hold_for(Purpose::Ledger) else {
            return Ok(false);
        };
        let days = self.audit_days()?;
        let now = clock();
        let at = (now, timer());
        let is_steady = self
            .manager
            .control
            .is_steady(&mut self.manager.audit_clock(), at)?;
        if !is_steady {
            return Ok(false);
        }
        let age = i64::from(days).saturating_mul(86_400);
        let before = UnixSeconds::new(now.value().saturating_sub(age));
        if !auth.session_acts_due(before)? {
            return Ok(false);
        }
        let act = self.begin(&NewAct {
            action: ActAction::AuditPruned,
            object: Some("sessions"),
            detail: Some(&format!(
                "the acts of the sessions older than {days} days, and those past {} of an account",
                state::SESSION_ACTS_OF_AN_ACCOUNT
            )),
            by: &Acting::server(),
            now,
        })?;
        let took = auth.clean_session_acts(before);
        if let Some(act) = act {
            let ended = took.as_ref().map(|_| None).map_err(ToString::to_string);
            let ended = ended.as_ref().map(|none| *none).map_err(String::as_str);
            self.end(act, ended, now)?;
        }
        let (old, extra) = took?;
        drop(applying);
        Ok(old + extra > 0)
    }

    /// The days of the audit in the running configuration.
    fn audit_days(self) -> Result<u32, CleanFailure> {
        self.manager
            .live
            .as_ref()
            .map(|live| live.snapshot().server.audit().keep_days())
            .ok_or(CleanFailure::NoConfiguration)
    }
}

#[cfg(test)]
mod tests;
