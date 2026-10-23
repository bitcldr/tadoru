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
use super::prune_rounds::{Batch, HoldPhase, Marked, PruneFailure};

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
    /// goes, so a panic after the commit loses no count. Then the batch reads the phase of the start
    /// hold at its end ([`ConfigManager::ledger_phase`]), committed or failed. `done` stays empty
    /// where the applier is closed.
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
                    hold: None,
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
        if let Some(batch) = done.as_mut() {
            batch.marked.hold = Some(self.ledger_phase(timer));
        }
        drop(applying);
    }

    /// The phase of the start hold now, the one rule of the gauge of the hold for every event of
    /// the ledger, committed, failed or panicked (reviews L2B-001, L2BF-001, L2BF-002): from the
    /// frame of the process at the instant that `timer` gives, and [`HoldPhase::Held`] where no
    /// batch set a frame yet, because the hold starts with the first frame.
    pub(super) fn ledger_phase(&self, timer: &dyn Fn() -> Instant) -> HoldPhase {
        let frame = *self
            .ledger_frame
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match frame {
            Some(frame) => HoldPhase::of(frame.holds_at(timer())),
            None => HoldPhase::Held,
        }
    }
}

#[cfg(test)]
mod clocks;
#[cfg(test)]
mod journals;
#[cfg(test)]
mod properties;
#[cfg(test)]
mod reads;
#[cfg(test)]
mod rounds;
#[cfg(test)]
mod tests;
