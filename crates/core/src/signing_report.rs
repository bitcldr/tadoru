//! What the task that renews the signatures last knew of each signed zone, for the health, the
//! signing route and the metrics.
//!
//! In `core` because the task writes it and the API reads it, and the API does not depend on the
//! task. A plain value with no free text, so no path and no error of the system reaches a reader:
//! each reason is a word. The times in it are absolute, so its age changes no judgment.

use std::collections::BTreeMap;

use crate::UnixSeconds;

const HOUR: i64 = 60 * 60;
const DAY: i64 = 24 * HOUR;

/// What the task last knew.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SigningReport {
    /// Where the task is.
    pub task: SigningTask,
    /// The last look at the zones panicked, so `zones` is what an earlier one found.
    pub is_blind: bool,
    /// Each zone with a signing policy, by its id.
    pub zones: BTreeMap<String, ZoneSigningReport>,
}

/// Where the task that renews the signatures is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SigningTask {
    /// Made, and no look ended yet.
    #[default]
    Starting,
    Running,
    /// A stop of the server ended it.
    Stopped,
    /// A panic or an abort ended it, and nothing renews a signature in this run.
    Failed,
}

/// What the task knew of one zone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZoneSigningReport {
    /// The apex of the zone as text, with its final dot. A zone can go and its id come back at another
    /// apex with the same serial, so a reader compares it too.
    pub apex: String,
    /// The serial of the signed version that the look saw. `None` where the zone serves none.
    pub serial: Option<u32>,
    /// When the first signature of that version ends. `None` where the zone serves none.
    pub first_end: Option<UnixSeconds>,
    /// The newest inception of that version.
    pub newest_inception: Option<UnixSeconds>,
    /// When the zone is due for new signatures. `None` where no renewal can run in its state.
    pub due_at: Option<UnixSeconds>,
    /// The first look of this run since which the zone is late: it is past its due time, or past
    /// half of its days while no renewal can run.
    pub overdue_since: Option<UnixSeconds>,
    /// Why the last try gave nothing. Another state of the zone clears it.
    pub last_try: Option<RenewalFault>,
    /// The EXPIRE of the zone and the longest one that is safe, where it is longer.
    pub long_expire: Option<(u32, u32)>,
    /// The records of the whole set at the peak of a rollover of the zone and the most that a set
    /// can have, where the rollover does not fit.
    pub rollover: Option<(usize, usize)>,
}

/// Why a try to renew the signatures of a zone gave nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenewalFault {
    /// The clock allows no signature.
    Clock,
    NoKey,
    KeyUnreadable,
    /// Another key file stands than the one that the zone was served with.
    KeyChanged,
    /// The signed zone does not fit into the set of zones or into its file.
    NoRoom,
    /// A read or a write of the state root failed or did not end.
    Disk,
    /// The facts of its signing are lost, or a change of its signing did not end.
    NotSettled,
    /// Too many changes wait for a signature, or the zone changed in each run.
    Busy,
    /// The file of the new version was lost before the version was served.
    FileLost,
    /// Another reason, which the log has.
    Other,
}

impl RenewalFault {
    /// The word of the fault, for a label and an answer.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clock => "clock",
            Self::NoKey => "no-key",
            Self::KeyUnreadable => "key-unreadable",
            Self::KeyChanged => "key-changed",
            Self::NoRoom => "no-room",
            Self::Disk => "disk",
            Self::NotSettled => "not-settled",
            Self::Busy => "busy",
            Self::FileLost => "file-lost",
            Self::Other => "other",
        }
    }
}

/// What is wrong with the signatures of a zone, the worst one first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningTrouble {
    /// A signature of the zone ended, so a validator refuses its answers.
    Ended,
    /// A signature of the zone begins later than now, so a validator refuses it.
    FromTheFuture,
    /// The zone is late with its new signatures, and the old ones still hold.
    RenewalFailing,
    /// The task that makes new signatures ended or cannot look at the zone.
    NotRenewed,
}

/// How long a zone can be late before that is a trouble.
const LATE: i64 = HOUR;
/// With less than this left, a late zone is a trouble at once.
const SHORT: i64 = 3 * DAY;

/// What is wrong at `now` with a zone with a signing policy. `entry` is what `report` knows of the
/// version that the zone serves, and `None` where it knows only another version or nothing.
pub fn judge(
    entry: Option<&ZoneSigningReport>,
    report: &SigningReport,
    now: UnixSeconds,
) -> Option<SigningTrouble> {
    let has_failed = report.task == SigningTask::Failed;
    let Some(entry) = entry else {
        return (has_failed || report.is_blind).then_some(SigningTrouble::NotRenewed);
    };
    let Some(end) = entry.first_end else {
        // A stop has its own words, and no renewal ends it. A zone that waits for its first
        // signature waits for the task.
        let waits = entry.due_at.is_some();
        return (has_failed && waits).then_some(SigningTrouble::NotRenewed);
    };
    let left = end.value().saturating_sub(now.value());
    if left <= 0 {
        return Some(SigningTrouble::Ended);
    }
    if entry.newest_inception.is_some_and(|newest| newest > now) {
        return Some(SigningTrouble::FromTheFuture);
    }
    // No look says that a zone became late while each look panics, so its due time says it.
    let due = (entry.due_at).filter(|due| report.is_blind && *due <= now);
    let is_failing = entry
        .overdue_since
        .or(due)
        .is_some_and(|since| left < SHORT || now.value().saturating_sub(since.value()) > LATE);
    if is_failing {
        return Some(SigningTrouble::RenewalFailing);
    }
    has_failed.then_some(SigningTrouble::NotRenewed)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
