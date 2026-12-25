//! `Payload::RecordExpiry`, the writer of the expiry sweep.
//!
//! A sweep removes the records of one zone whose expiry time is at or before the limit of the
//! zone clock, as one transaction of its journal. It runs under one hold of the lock of the
//! applier, as every writer of a journal: the owed result first, the state of
//! the zone, the repair of a missing journal, the limit, the change, the serial witness, the room,
//! the checks across files and the list of differences. Only then does it write: the row of the
//! ledger, the first journal of a zone with none, the row of the witness, the append and the
//! publish (`write.rs`). So a sweep that removes nothing, or that a check refuses, writes no row
//! and no frame.
//!
//! The limit is read under the lock of the clock, and that lock is held through the publish, so no
//! hold and no stop of the clock lands between the limit and the commit of the sweep. The locks go
//! in one order: the applier, then the clock.

use dns_proto::Serial;
use tadoru_core::Clock;

use zone_store::zone_clock::{ClockGone, HoldEnd};

mod states;
mod sweep;
mod write;

#[cfg(test)]
pub(in crate::command) use super::hooks::sweep::{
    APPEND_REFUSES, CRASH, FINISH_FAILS, NEXT_ID, RECORD_FAILS,
};
// Only the tests that also make a write of the journal fail read these, and those tests need debug
// assertions.
#[cfg(all(test, debug_assertions))]
pub(in crate::command) use super::hooks::sweep::{AFTER_PUBLISH, BEFORE_ROW, SETTLE_FAILS};

/// The step of a sweep after which a test makes the process crash. A build without the hooks
/// crashes at none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum SweepCrash {
    /// Every check passed, before the row of the ledger.
    Change,
    /// The row of the ledger, before the journal and the row of the witness.
    Ledger,
    /// The row of the witness, before the append.
    Row,
    /// The append, before the publish.
    Append,
    /// The publish, before the finish of the ledger.
    Publish,
}

/// What one expiry sweep of a zone came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpiryOutcome {
    /// No record is due at the limit that a frame can hold, and none is due that no frame can
    /// hold: no row, no frame.
    Nothing,
    /// One frame removed `removed` records, served and turned off, and the serial went from
    /// `from` to `to`. `left` due records wait for the next sweep, which follows at once, and
    /// `bound` due records are past what one frame can hold.
    Removed {
        removed: usize,
        from: Serial,
        to: Serial,
        left: usize,
        bound: usize,
        finished: SweepFinished,
    },
    /// The clock lets no sweep run now: no row, no frame.
    Blocked(ClockBlock),
    /// The writer passes over the zone in its state: no row, no frame.
    Passed(PassedOver),
    /// A change of signed zones is not at its end, for this reason: no row, no frame. It is no
    /// failure, and the scheduler tries again after a minute.
    Deferred { reason: String },
    /// A check refused the zone after the sweep, so every record stays: no row, no frame. The
    /// scheduler tries again after one hour.
    Refused {
        check: SweepCheck,
        reason: String,
        /// The due records that the refusal keeps.
        kept: usize,
    },
    /// A read or a write failed. `recorded` says what the ledger holds of the sweep. The scheduler
    /// tries again after its wait.
    Failed {
        reason: String,
        recorded: SweepRecorded,
    },
}

/// Why the zone clock lets no sweep run now. `Gate` gives the word `gate` of `blocked`, and the
/// rest give `clock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockBlock {
    /// The gate says `Wrong` or `Unconfirmed`.
    Gate(Clock),
    /// A step or a start holds the clock.
    Held(HoldEnd),
    /// The two clocks of the host did not read together.
    Unsampled,
    /// The clock is stopped, or a panic broke it.
    Gone(ClockGone),
}

/// A state of a zone that the sweep passes over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassedOver {
    /// No zone of the operator has the id, or nothing is published.
    NotHeld,
    Off,
    Stopped,
    Frozen,
    /// The last append or publish of the zone did not settle in this process.
    Unsettled,
    /// The zone serves its files, by a reason of the start or of a remake.
    AtFiles,
    /// The record of the revision lists the zone at its files.
    Listed,
    /// A command of the zone waits at `received`, or the zone owes the result of one.
    Received,
    /// The zone does not turn its expiry times on.
    ExpiryOff,
}

impl PassedOver {
    /// The word of `state` in `expiry` of a zone, where `blocked` is `state`, for the states that
    /// block a sweep. `NotHeld` and `ExpiryOff` have none: such a zone has no `expiry` to show.
    pub fn as_str(self) -> Option<&'static str> {
        match self {
            Self::Off => Some("off"),
            Self::Stopped => Some("stopped"),
            Self::Frozen => Some("frozen"),
            Self::Unsettled => Some("unsettled"),
            Self::AtFiles => Some("at-files"),
            Self::Listed => Some("listed"),
            Self::Received => Some("received"),
            Self::NotHeld | Self::ExpiryOff => None,
        }
    }
}

/// Which check refused a sweep. `CrossFile` is the reason `cross-file`, and the rest the reason
/// `rule`, `Bound` included: it refuses a sweep whose due records pass what one frame can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SweepCheck {
    /// A rule of a zone, on the zone after the sweep.
    Rule,
    /// The room that a writer leaves for the checkpoint of the zone, for the file of the zone.
    Room,
    /// A check across files.
    CrossFile,
    /// The due records are past what one frame can hold, and nothing else is due.
    Bound,
}

/// What the ledger holds of a sweep that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SweepRecorded {
    /// No row.
    Nothing,
    /// Its row, `failed`, with the reason.
    Failed,
    /// Its row at `received`, or a row whose settle did not say that it took. The zone waits for
    /// the next start, which decides the row by the journal.
    Received,
}

/// How the row of a sweep that is served finished.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SweepFinished {
    /// `activated`, with its place.
    Activated,
    /// At `received`, and the ledger took the place alone: the next start finishes it from the
    /// journal.
    Received,
    /// At `received`, with no place in the ledger. The row of the witness covers the serial, so
    /// a start that cuts the frame as a torn tail moves the serial past the row.
    Unwitnessed,
}
