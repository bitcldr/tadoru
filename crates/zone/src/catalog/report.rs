//! The report of the sync of each secondary catalog zone, which the refresh task stores and the API
//! reads with no lock, and the release of a plan of a catalog zone that waits for the operator.

use std::collections::BTreeMap;
use std::fmt;
use std::time::SystemTime;

use dns_proto::Serial;

use super::{Held, Moving, PlanDigest, Refused};
use crate::ZoneId;

/// The refusals that the report of one catalog zone keeps. [`CatalogReport::refused_more`] counts
/// the rest.
pub const REFUSED_REPORT: usize = 100;

/// The report of every secondary catalog zone that the refresh task knows, by its id.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatalogReports {
    pub catalogs: BTreeMap<ZoneId, CatalogReport>,
}

/// What the last plan of one secondary catalog zone found, and the last sync of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogReport {
    pub state: CatalogState,
    /// Why, in the words of the log, for every state but `valid` and `off`.
    pub reason: Option<String>,
    /// The serial of the copy that the last plan read, or `None` where no copy read.
    pub serial: Option<Serial>,
    /// The first [`REFUSED_REPORT`] refusals of the last plan, in its order.
    pub refused: Vec<Refused>,
    pub refused_more: usize,
    /// The members of this catalog zone that it gives a `coo`.
    pub leaving: Vec<Moving>,
    /// The plan that waits for the operator.
    pub held: Option<Held>,
    pub last_sync: Option<LastSync>,
    /// Where the catalog zone is `paced`: the moment its bound frees.
    pub frees_at: Option<SystemTime>,
}

impl CatalogReport {
    /// A report in `state`, with nothing else known.
    pub fn new(state: CatalogState) -> Self {
        Self {
            state,
            reason: None,
            serial: None,
            refused: Vec::new(),
            refused_more: 0,
            leaving: Vec::new(),
            held: None,
            last_sync: None,
            frees_at: None,
        }
    }

    /// Keep the first [`REFUSED_REPORT`] of `refused`, and count the rest.
    pub fn set_refused(&mut self, refused: &[Refused]) {
        let kept = refused.len().min(REFUSED_REPORT);
        self.refused = refused[..kept].to_vec();
        self.refused_more = refused.len() - kept;
    }
}

/// The state of a secondary catalog zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogState {
    Valid,
    Broken,
    Expired,
    Unloaded,
    Stopped,
    Off,
    OverLimit,
    Held,
    Paced,
    Failed,
}

impl CatalogState {
    /// The word of the report, the log and the API.
    pub fn word(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Broken => "broken",
            Self::Expired => "expired",
            Self::Unloaded => "unloaded",
            Self::Stopped => "stopped",
            Self::Off => "off",
            Self::OverLimit => "over-limit",
            Self::Held => "held",
            Self::Paced => "paced",
            Self::Failed => "failed",
        }
    }
}

/// The last sync of a secondary catalog zone that planned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastSync {
    pub at: SystemTime,
    pub outcome: SyncOutcome,
    /// The revision that an applied sync made.
    pub revision: Option<u64>,
    pub added: usize,
    pub removed: usize,
    pub changed: usize,
}

/// How a sync ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncOutcome {
    Applied,
    /// The plan adds, removes and changes nothing.
    Unchanged,
    Held,
    /// A bound of the day, or a clock that is not confirmed, holds the plan.
    Paced,
    Failed,
    /// The submit ended in a way that does not say whether its revision runs. The task counts it
    /// as applied until it reads the ledger again.
    Unknown,
}

impl SyncOutcome {
    /// The word of the report, the log and the API.
    pub fn word(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Unchanged => "unchanged",
            Self::Held => "held",
            Self::Paced => "paced",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
        }
    }
}

/// An ask of the operator to release the plan of `catalog` that waits, for `digest` alone.
pub struct CatalogRelease {
    pub catalog: ZoneId,
    pub digest: PlanDigest,
    /// Takes what the release did. The refresh task calls it once on every path.
    pub reply: Box<dyn FnOnce(CatalogReleased) + Send>,
}

impl fmt::Debug for CatalogRelease {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("CatalogRelease")
            .field("catalog", &self.catalog)
            .field("digest", &self.digest)
            .finish_non_exhaustive()
    }
}

/// What a release did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogReleased {
    /// The plan applied as a revision.
    Synced(LastSync),
    /// No plan of the catalog zone waits.
    NotHeld,
    /// The plan that waits has another digest now: this one, or none.
    Moved(Option<Held>),
    /// The zone is no secondary catalog zone that the task knows.
    NotCatalog,
    /// A bound of the day holds the catalog zone until `frees_at`. Where `frees_at` is `None`, the
    /// pace is not known yet: the clock gate does not trust the wall clock since the start, or the
    /// ledger did not read since a result that was not certain, so no moment can be named.
    Paced { frees_at: Option<SystemTime> },
    /// Too many releases wait already.
    Busy,
    /// The release did not run, for this reason.
    Failed(String),
    /// The release ran, and its outcome is not known: the revision can run or not.
    Unknown,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Break: `kept` as `refused.len().min(REFUSED_REPORT + 1)`.
    #[test]
    fn a_report_keeps_100_refusals_and_counts_the_rest() {
        let catalog: Vec<Refused> = (0..REFUSED_REPORT + 7)
            .map(|at| {
                let name = dns_proto::Name::from_text(&format!("m{at}.example.")).unwrap();
                let label = super::super::Label::new(format!("l{at}").as_bytes()).unwrap();
                Refused::new(name, label, super::super::Reason::OutOfScope)
            })
            .collect();
        let mut report = CatalogReport::new(CatalogState::Valid);
        report.set_refused(&catalog);
        assert_eq!(report.refused.len(), REFUSED_REPORT);
        assert_eq!(report.refused_more, 7);
        assert_eq!(report.refused[..], catalog[..REFUSED_REPORT]);
        report.set_refused(&catalog[..3]);
        assert_eq!((report.refused.len(), report.refused_more), (3, 0));
    }
}
