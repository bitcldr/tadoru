//! What the scheduler of the expiry sweep last knew of each zone, for `GET /api/zones/{id}`, the
//! health report and its metrics (task 22 of `11-console-parity/01-zone-editing.md`, "What blocks a
//! sweep").
//!
//! In `core` because the binary writes it and the API reads it, and the API does not depend on the
//! binary. A plain value with no free text, so no error of the system reaches a reader (review
//! ES22-P-002): each reason is a word. The task publishes a new one after each read and after each
//! sweep, with one pointer swap.

use std::collections::BTreeMap;

/// What the scheduler of the expiry sweep last knew.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExpiryReport {
    /// Where the task is.
    pub task: ExpiryTask,
    /// The wall time of the observation of the report, in seconds since 1970. `None` before the
    /// first read.
    pub checked_at: Option<i64>,
    /// The verdict of the clock gate, where it holds a zone past its time: at the last look, or
    /// at a sweep since (review ES22-002).
    pub gate: Option<ExpiryGate>,
    /// The clocks of the host gave no coherent reading at the last look, or at a sweep since,
    /// and that holds a zone past its time. The snapshot of the zone clock does not say it.
    pub unsampled: bool,
    /// Each zone with `record_expiry`, by its id.
    pub zones: BTreeMap<String, ZoneExpiry>,
}

/// Where the task of the sweep is (review ES22-P-006).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ExpiryTask {
    /// Made, and not yet read anything.
    #[default]
    Starting,
    /// Reads and sweeps.
    Running,
    /// A stop ended it.
    Stopped,
    /// A broken clock, a panic or an abort ended it, and no sweep runs in this run.
    Failed,
}

/// The verdict of the clock gate that lets no sweep run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiryGate {
    Wrong,
    Unconfirmed,
}

/// What the scheduler knew of one zone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZoneExpiry {
    /// The first reason that holds a group of the zone that is past its time, where one does.
    pub blocked: Option<ExpiryBlocked>,
    /// When the zone is tried again after a failure or a refusal, in seconds since 1970: an
    /// estimate from the wall clock of the report and the time that the wait had left. Only with
    /// `Rule`, `CrossFile` or `Failed` (review ES22-A-011).
    pub retry_at: Option<i64>,
    /// The version of the records of the zone that the scheduler read (ADR-095 Decision 7), from
    /// the view of the same snapshot as the records; `None` where the two did not match. A reader
    /// of another version of the zone, or of none, reads no reason of this one (reviews ES22-P-003,
    /// ES22-001).
    pub version: Option<String>,
}

/// Why a group of a zone that is past its time is still there, in the order of "What blocks a
/// sweep".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiryBlocked {
    /// The clock gate says `Wrong` or `Unconfirmed`.
    Gate,
    /// A step or a start holds the zone clock, its sample is not coherent, or the clock or the
    /// task is gone.
    Clock,
    /// The record waits for the outage rule of the zone clock.
    Outage,
    /// The zone is in a state that the sweep passes over.
    State(ExpiryState),
    /// A rule of the zone, its room or the bound of a frame refused the last sweep.
    Rule,
    /// A check across files refused the last sweep.
    CrossFile,
    /// The last sweep failed.
    Failed,
}

impl ExpiryBlocked {
    /// The word of `blocked`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gate => "gate",
            Self::Clock => "clock",
            Self::Outage => "outage",
            Self::State(_) => "state",
            Self::Rule => "rule",
            Self::CrossFile => "cross-file",
            Self::Failed => "failed",
        }
    }

    /// Every reason, with a state of each kind, in the order of their words, for the gauge.
    pub const WORDS: [&'static str; 7] = [
        "gate",
        "clock",
        "outage",
        "state",
        "rule",
        "cross-file",
        "failed",
    ];
}

/// A state of a zone that the sweep passes over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiryState {
    Frozen,
    Off,
    Stopped,
    AtFiles,
    Unsettled,
    Listed,
    Received,
}

impl ExpiryState {
    /// The word of `state`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Frozen => "frozen",
            Self::Off => "off",
            Self::Stopped => "stopped",
            Self::AtFiles => "at-files",
            Self::Unsettled => "unsettled",
            Self::Listed => "listed",
            Self::Received => "received",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each reason and each state has the word of "What blocks a sweep", and the words of the gauge
    /// are those of the reasons.
    #[test]
    fn each_reason_has_its_word() {
        let reasons = [
            (ExpiryBlocked::Gate, "gate"),
            (ExpiryBlocked::Clock, "clock"),
            (ExpiryBlocked::Outage, "outage"),
            (ExpiryBlocked::State(ExpiryState::Frozen), "state"),
            (ExpiryBlocked::Rule, "rule"),
            (ExpiryBlocked::CrossFile, "cross-file"),
            (ExpiryBlocked::Failed, "failed"),
        ];
        for (reason, word) in reasons {
            assert_eq!(reason.as_str(), word);
        }
        assert_eq!(ExpiryBlocked::WORDS, reasons.map(|(_, word)| word));
        let states = [
            (ExpiryState::Frozen, "frozen"),
            (ExpiryState::Off, "off"),
            (ExpiryState::Stopped, "stopped"),
            (ExpiryState::AtFiles, "at-files"),
            (ExpiryState::Unsettled, "unsettled"),
            (ExpiryState::Listed, "listed"),
            (ExpiryState::Received, "received"),
        ];
        for (state, word) in states {
            assert_eq!(state.as_str(), word);
        }
    }
}
