//! The ledger arm of the rounds of the prunes (ADR-157, ADR-163, ADR-166; tasks L2a1a, L2a1b and
//! L2d4 of `09-authoritative-zones/10-dynamic-updates-later.md`).
//!
//! A row of the ledger answers a repeat of its id while it stands, and an ACME add retries with
//! the same id, so a row must stay 7 days of real time after it finishes (ADR-157 point 5). The
//! store keeps that guarantee with a stamp of its own (ADR-166): each batch stamps the rows that
//! finished with the frame time of this process, and deletes a row once the frame time is 7 days
//! and 1 hour past its stamp. The frame is the wall time and the instant of the first batch of
//! the process. Every stamp and cutoff of one process holds the same wall time, so its error
//! cancels, and no row goes in the first 7 days and 1 hour of a process (the start hold).
//!
//! The guarantee assumes a monotonic clock within 500 ppm of real time. A suspend of the host
//! stops it, which keeps rows longer.

use std::time::Instant;

use super::ConfigManager;
use super::prune_rounds::{Batch, Marked, PruneFailure};

/// How far the wall clock could run ahead of the anchor of the arm before it held the arm, in
/// seconds: the step rule that ADR-166 replaced. Read by nothing; L2d4c deletes it.
pub const LEDGER_STEP_SECONDS: i64 = 300;

/// Why the ledger arm of the step rule deleted nothing at a batch. Read by nothing since ADR-166;
/// L2d4c deletes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ClockHold {
    /// The manager has no clock gate, as in a test or a command line that hands in none.
    #[error("the server has no clock gate")]
    NoGate,
    /// The clock gate does not say `Synchronized`.
    #[error("the clock is {}", .0.as_str())]
    Gate(tadoru_core::Clock),
    /// The wall clock stepped this many seconds ahead of the anchor of the arm. The arm stays held
    /// until the server restarts.
    #[error("the wall clock stepped {ahead} seconds ahead")]
    Stepped { ahead: i64 },
}

/// The anchor of the ledger arm, under the lock of the applier: the wall time and the instant of
/// its first batch that the gate let through, and the step that holds it, once one is seen.
#[derive(Debug, Default)]
#[allow(dead_code, reason = "L2d4c of 10-dynamic-updates-later.md deletes it")]
pub(super) struct LedgerAnchor {
    at: Option<(i64, Instant)>,
    stepped: Option<i64>,
}

#[allow(dead_code, reason = "L2d4c of 10-dynamic-updates-later.md deletes it")]
impl LedgerAnchor {
    /// The time that the prune can take at `wall` and `now`: the wall time where no anchor is set
    /// yet, which becomes the anchor, and otherwise the earlier of the wall time and the anchor
    /// plus the whole seconds since it. A wall time more than [`LEDGER_STEP_SECONDS`] ahead holds
    /// the arm for the life of the anchor.
    pub(super) fn trusted(&mut self, wall: i64, now: Instant) -> Result<i64, ClockHold> {
        if let Some(ahead) = self.stepped {
            return Err(ClockHold::Stepped { ahead });
        }
        let Some((anchor_wall, anchor_at)) = self.at else {
            self.at = Some((wall, now));
            return Ok(wall);
        };
        let passed =
            i64::try_from(now.saturating_duration_since(anchor_at).as_secs()).unwrap_or(i64::MAX);
        let trusted = anchor_wall.saturating_add(passed);
        let ahead = wall.saturating_sub(trusted);
        if ahead > LEDGER_STEP_SECONDS {
            self.stepped = Some(ahead);
            return Err(ClockHold::Stepped { ahead });
        }
        Ok(wall.min(trusted))
    }
}

/// A point of the batch where a test looks at the lock, or panics.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LedgerPoint {
    /// Right after the frame is read, before the store is called.
    BeforeStore,
    /// Right after the batch is in its slot, with the lock still held.
    AfterStore,
}

/// What a test runs at a point of a batch.
#[cfg(test)]
pub(super) type LedgerHook = fn(&ConfigManager, LedgerPoint);

#[cfg(test)]
thread_local! {
    /// Run by a test at each point of a batch, on the thread of the batch.
    pub(super) static LEDGER_HOOK: std::cell::Cell<Option<LedgerHook>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn at_point(manager: &ConfigManager, point: LedgerPoint) {
    if let Some(hook) = LEDGER_HOOK.with(std::cell::Cell::get) {
        hook(manager, point);
    }
}

#[allow(
    dead_code,
    reason = "L2b2 of 10-dynamic-updates-later.md gives the batch of the ledger to the rounds"
)]
impl ConfigManager {
    /// One batch of the prune of the ledger, under the lock of the applier
    /// ([`state::ControlStore::ledger_batch`]). The first batch of the process sets its frame from
    /// the wall time that `clock` gives and the instant that `timer` gives. The store reads `timer`
    /// again once it holds the writer lock of SQLite. The batch goes into `done` before the lock
    /// goes, so a panic after the commit loses no count. `done` stays empty where the applier is
    /// closed.
    pub(super) fn ledger_batch(
        &self,
        clock: &dyn Fn() -> i64,
        timer: &dyn Fn() -> Instant,
        done: &mut Option<Batch>,
    ) {
        let Ok(applying) = self.hold_applying() else {
            return;
        };
        let frame = *self
            .ledger_frame
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(|| state::LedgerFrame {
                wall: clock(),
                at: timer(),
            });
        #[cfg(test)]
        at_point(self, LedgerPoint::BeforeStore);
        *done = Some(match self.control.ledger_batch(frame, timer) {
            Ok(counts) => Batch {
                outcome: Ok(counts.deleted),
                marked: Marked {
                    stamped: counts.stamped,
                    capped: counts.capped,
                },
                more: counts.full,
            },
            Err(error) => Batch {
                outcome: Err(PruneFailure::Store(error.to_string())),
                marked: Marked::default(),
                more: false,
            },
        });
        #[cfg(test)]
        at_point(self, LedgerPoint::AfterStore);
        drop(applying);
    }
}

#[cfg(test)]
mod anchor;
#[cfg(test)]
mod journals;
#[cfg(test)]
mod reads;
#[cfg(test)]
mod rounds;
#[cfg(test)]
mod tests;
