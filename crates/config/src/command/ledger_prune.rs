//! The ledger arm of the rounds of the prunes (ADR-157, ADR-163; tasks L2a1a and L2a1b of
//! `09-authoritative-zones/10-dynamic-updates-later.md`).
//!
//! A row of the ledger answers a repeat of its id while it stands, and an ACME add retries with
//! the same id, so a row must stay 7 days of real time after it finishes (ADR-157 point 5). Two
//! rules keep that guarantee where the wall clock is wrong:
//!
//! - The clock gate. The batch prunes only where the gate says `Synchronized`, that is, a time
//!   client set the clock. At `Wrong`, `Unconfirmed` and `Assumed`, and with no gate, it deletes
//!   nothing.
//! - The step. The gate sees no step forward, so the arm keeps an anchor of its own: the wall time
//!   and the instant of its first batch that the gate let through. A wall clock more than
//!   [`LEDGER_STEP_SECONDS`] ahead of the anchor plus the time that passed since holds the arm
//!   until a restart. Below that, the cutoff takes the earlier of the two times, so no step
//!   forward moves it past 7 days of real time since the anchor.
//!
//! A step forward before the process starts, with the witness file there, is not seen. A suspend
//! of the host reads as a step forward, because an `Instant` does not count it.

use std::time::Instant;

/// How far the wall clock can run ahead of the anchor of the arm before it holds the arm, in
/// seconds: 5 minutes, as ADR-156 measures a step of the clock of aging.
pub const LEDGER_STEP_SECONDS: i64 = 300;

/// Why the ledger arm deletes nothing at a batch: it waits for a clock that it trusts.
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
#[allow(dead_code, reason = "the batch of the ledger of L2a1b reads it")]
pub(super) struct LedgerAnchor {
    at: Option<(i64, Instant)>,
    stepped: Option<i64>,
}

#[allow(dead_code, reason = "the batch of the ledger of L2a1b reads it")]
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

#[cfg(test)]
mod anchor;
